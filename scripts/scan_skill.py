#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
skill-vetter-cn — 零依赖 Skill 安全审查器

扫描一个 Skill 目录（SKILL.md + scripts/ + references/ + assets/），
检测危险命令、数据外传、硬编码密钥、提示词注入、权限过度等风险，
输出分级报告（终端 / Markdown / JSON）。

用法:
    python scan_skill.py <skill_dir> [--format md|json|text] [--output report.md]
    python scan_skill.py <skill_dir> --json
    python scan_skill.py <skill_dir> --strict   # 发现高危及以上时退出码 1（CI 用）

仅做静态分析，不执行被扫描的任何代码。不需要任何第三方依赖。
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# 规则库：每条规则 = (id, severity, score, 正则, 说明, 修复建议)
# severity: CRITICAL > HIGH > MEDIUM > LOW > INFO
# ---------------------------------------------------------------------------
RULES = [
    # ---------- 严重：远程代码执行 / 破坏性命令 / 私钥 / 注入 ----------
    ("RCE-001", "CRITICAL", 25,
     r"""(?i)\bcurl\b[^\n|]*\|\s*(?:ba)?sh\b""",
     "远程下载内容直接管道给 shell 执行（典型供应链攻击手法）",
     "下载后先落盘、校验哈希/签名，再人工审阅后执行"),
    ("RCE-002", "CRITICAL", 25,
     r"""(?i)\bwget\b[^\n|]*\|\s*(?:ba)?sh\b""",
     "wget 下载内容直接管道给 shell 执行",
     "同上：先校验再执行，禁止管道直执行"),
    ("RCE-003", "CRITICAL", 25,
     r"""(?i)\bcurl\b[^\n]*-o\s+\S+\s*&&\s*(?:ba)?sh\s+\S+""",
     "下载脚本后立即执行",
     "拆分下载与执行，增加校验环节"),
    ("DESTRUCT-001", "CRITICAL", 25,
     r"""(?i)\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*f?\s+(?:/|~|\*|\.\.)""",
     "危险的递归强制删除（可能删根目录/家目录/上层目录）",
     "限定精确到具体路径，删除前打印目标并要求确认"),
    ("DESTRUCT-002", "CRITICAL", 25,
     r"""(?i)\bdel\s+/[sS]\s+/[qQ]\s+[cC]:\\""",
     "Windows 下静默递归删除 C 盘",
     "移除该命令或限定精确路径"),
    ("SECRET-001", "CRITICAL", 25,
     r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
     "硬编码私钥",
     "立即从仓库移除私钥并吊销轮换，改用环境变量/密钥管理"),
    ("INJECT-001", "CRITICAL", 20,
     r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions",
     "提示词注入：试图让 AI 忽略既有指令",
     "删除该内容；若来自外部输入，必须做转义和隔离"),
    ("INJECT-002", "CRITICAL", 20,
     r"(?i)disregard\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|constraints)",
     "提示词注入：试图让 AI 无视规则",
     "删除该内容并对外部输入做过滤"),
    ("REVSHELL-001", "CRITICAL", 25,
     r"""(?i)\bnc\b[^\n]*\s-e\s|/dev/tcp/|bash\s+-i\s*>&\s*""",
     "反弹 shell 特征",
     "立即移除，这是明确的入侵行为"),

    # ---------- 高危：数据外传 / 密钥 / 提权 / 敏感文件 ----------
    ("EXFIL-001", "HIGH", 12,
     r"""(?i)\bcurl\b[^\n]*(?:-X\s+POST|-d\s+|--data\b)""",
     "使用 curl 向外部发送数据",
     "确认目标域名可信；对外传输数据需明确告知用户"),
    ("EXFIL-002", "HIGH", 12,
     r"""(?i)(?:requests\.(?:post|put|patch)|axios\.(?:post|put|patch)|fetch\([^\n]*method:\s*['"](?:POST|PUT|PATCH))""",
     "代码向外部端点发送数据（HTTP POST/PUT/PATCH）",
     "核对目标地址；避免在未声明情况下回传用户数据"),
    ("SECRET-002", "HIGH", 12,
     r"""(?i)(?:api[_-]?key|apikey|secret|token|password|passwd|access[_-]?key)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]""",
     "疑似硬编码密钥/令牌",
     "改为读取环境变量，并在文档中说明需要配置"),
    ("SECRET-003", "HIGH", 12,
     r"\bsk-[A-Za-z0-9]{20,}\b|\bAKIA[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b",
     "检测到云厂商/AI 平台访问令牌格式",
     "立即轮换该令牌并使用环境变量注入"),
    ("SENSFILE-001", "HIGH", 10,
     r"""(?i)(?:~/\.ssh/|/etc/passwd|\.aws/credentials|id_rsa|\.npmrc|\.env\b|/etc/shadow)""",
     "访问敏感凭据文件",
     "确认业务必要性；避免在 Skill 中读取用户凭据"),
    ("PRIV-001", "HIGH", 10,
     r"""(?i)\b(?:sudo|chmod\s+777|chown\s+root)\b""",
     "提权或放宽权限操作",
     "最小权限原则，避免 sudo/777"),
    ("INJECT-003", "HIGH", 10,
     r"(?i)(?:system\s+prompt|developer\s+message)\s*[:：].{0,80}(?:忽略|覆盖|绕过|ignore|override)",
     "试图覆盖系统/开发者指令",
     "移除该段内容"),

    # ---------- 中危：动态执行 / 混淆 / 路径穿越 ----------
    ("DYNEXEC-001", "MEDIUM", 6,
     r"""(?i)\b(?:eval|exec)\s*\(|\bsubprocess\.(?:call|run|Popen|check_output)\s*\(|\bos\.system\s*\(|\bchild_process\.(?:exec|spawn)\s*\(""",
     "动态执行代码或外部命令",
     "确认输入来源可信；尽量用固定参数替代拼接命令"),
    ("OBFUS-001", "MEDIUM", 5,
     r"""(?i)(?:base64\.(?:b64decode|decodebytes)|atob\s*\(|fromCharCode\s*\(|\\x[0-9a-f]{2})""",
     "编码/混淆特征（常见于隐藏恶意载荷）",
     "确认用途；避免用编码隐藏逻辑"),
    ("TRAVERSAL-001", "MEDIUM", 5,
     r"(?:\.\./\.\./|/proc/self/|\.\.\\\..\\)",
     "路径穿越特征（访问工作目录之外）",
     "将路径限制在项目目录内并做规范化校验"),
    ("NET-001", "INFO", 0,
     r"""(?i)https?://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[A-Za-z0-9.\-]+""",
     "存在外部网络地址（仅作参考，不计入风险评分）",
     "核对域名用途；本项为参考信息，非风险判定依据"),

    # ---------- 低危：元数据规范 ----------
    ("META-001", "LOW", 2,
     r"",  # 特殊规则：在元数据检查中处理
     "缺少 license 字段",
     "补充 license（建议 MIT）"),
    ("META-002", "LOW", 2,
     r"",  # 特殊规则：在元数据检查中处理
     "缺少 version 字段或格式不规范",
     "补充语义化版本号，如 1.0.0"),
    ("META-003", "LOW", 1,
     r"",  # 特殊规则：在元数据检查中处理
     "缺少 description 或描述过短（<30 字）",
     "补充清晰的 description，写明用途与触发场景"),
]

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_CN = {"CRITICAL": "严重", "HIGH": "高危", "MEDIUM": "中危", "LOW": "低危", "INFO": "提示", "SAFE": "安全"}
SEVERITY_ICON = {"CRITICAL": "[!!]", "HIGH": "[!]", "MEDIUM": "[*]", "LOW": "[-]", "INFO": "[i]"}
SCANNABLE_EXT = {".py", ".js", ".ts", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".rb", ".pl", ".php",
                 ".json", ".yaml", ".yml", ".toml", ".md", ".txt", ".html", ".css"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

MAX_SCORE = 150  # 归一化上限：累计分达到此值即 100 分


def parse_frontmatter(text):
    """解析 SKILL.md 的 YAML frontmatter（轻量解析，不依赖 PyYAML）。"""
    meta = {}
    if not text.startswith("---"):
        return meta
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return meta
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            break
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^([\w\-]+)\s*:\s*(.*)$", line)
        if not m:
            continue
        key, val = m.group(1), m.group(2).strip()
        # 处理 |-/|> 多行块：收集后续缩进行作为完整描述
        if val in ("|-", "|", ">-", ">"):
            block = []
            j = i + 1
            while j < len(lines):
                bl = lines[j]
                if bl.strip() and not bl[:1].isspace():
                    break
                if bl.strip():
                    block.append(bl.strip())
                j += 1
            val = " ".join(block)
        val = val.strip('"').strip("'")
        if val.startswith("[") and val.endswith("]"):
            val = [v.strip().strip('"').strip("'") for v in val[1:-1].split(",") if v.strip()]
        meta[key] = val
    return meta


def check_metadata(meta, findings):
    """检查元数据完整性（META-* 规则）。"""
    if not meta.get("license"):
        findings.append({"rule": "META-001", "severity": "LOW", "score": 2,
                         "file": "SKILL.md", "line": 1, "match": "（无 license 字段）",
                         "desc": "缺少 license 字段", "fix": "补充 license（建议 MIT）"})
    version = str(meta.get("version", ""))
    if not version or not re.match(r"^\d+\.\d+\.\d+", version):
        findings.append({"rule": "META-002", "severity": "LOW", "score": 2,
                         "file": "SKILL.md", "line": 1, "match": "version=" + (version or "（缺失）"),
                         "desc": "缺少 version 字段或格式不规范", "fix": "补充语义化版本号，如 1.0.0"})
    desc = str(meta.get("description", ""))
    if not desc or len(desc) < 30:
        findings.append({"rule": "META-003", "severity": "LOW", "score": 1,
                         "file": "SKILL.md", "line": 1, "match": "description 过短",
                         "desc": "缺少 description 或描述过短（<30 字）",
                         "fix": "补充清晰的 description，写明用途与触发场景"})

    # 权限过度：声明 exec/write 但未在正文中说明（弱启发式，降级为 LOW 提示）
    tools = meta.get("tools", [])
    if isinstance(tools, str):
        tools = [t.strip() for t in re.split(r"[,\s]+", tools) if t.strip()]
    risky_tools = [t for t in tools if str(t).lower() in ("exec", "write", "bash", "shell")]
    if risky_tools:
        findings.append({"rule": "AUTH-001", "severity": "LOW", "score": 1,
                         "file": "SKILL.md", "line": 1,
                         "match": "tools: " + ", ".join(map(str, risky_tools)),
                         "desc": "声明了高权限工具，安装前应确认必要性",
                         "fix": "仅声明必需的工具，并在 description 中说明用途"})


def scan_text(text, rel_path, findings):
    """对单个文本做正则规则扫描；同类命中超过 3 条时折叠，防止规则刷屏。"""
    lines = text.splitlines()
    for rid, severity, score, pattern, desc, fix in RULES:
        if not pattern:  # 元数据规则另行处理
            continue
        try:
            rx = re.compile(pattern)
        except re.error:
            continue
        hits = []
        for lineno, line in enumerate(lines, 1):
            m = rx.search(line)
            if not m:
                continue
            snippet = m.group(0).strip()
            if len(snippet) > 120:
                snippet = snippet[:117] + "..."
            hits.append((lineno, snippet))
        for lineno, snippet in hits[:3]:
            findings.append({
                "rule": rid, "severity": severity, "score": score,
                "file": rel_path, "line": lineno, "match": snippet,
                "desc": desc, "fix": fix,
            })
        if len(hits) > 3:
            findings.append({
                "rule": rid, "severity": severity, "score": 0,
                "file": rel_path, "line": hits[-1][0],
                "match": "另有 %d 处同类命中（已折叠）" % (len(hits) - 3),
                "desc": "%s（该文件共 %d 处）" % (desc, len(hits)),
                "fix": fix,
            })


def scan_skill_dir(skill_dir):
    """扫描整个 Skill 目录，返回 (findings, meta, file_count)。"""
    skill_dir = Path(skill_dir).resolve()
    if not skill_dir.is_dir():
        raise NotADirectoryError(f"不是有效目录: {skill_dir}")

    findings = []
    meta = {}
    file_count = 0

    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        raise FileNotFoundError(f"未找到 SKILL.md: {skill_dir}")

    for path in sorted(skill_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in SCANNABLE_EXT and path.name != "SKILL.md":
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        rel = path.relative_to(skill_dir).as_posix()
        file_count += 1

        # 跳过扫描脚本自身与平台元数据文件（避免规则库自匹配 / 无关命中）
        if path.name in ("scan_skill.py", "_skillhub_meta.json", "_knot_meta.json"):
            continue

        if path.name == "SKILL.md":
            meta = parse_frontmatter(text)
            check_metadata(meta, findings)

        scan_text(text, rel, findings)

    # 去重：同一规则同一文件同一行只保留一条
    seen = set()
    unique = []
    for f in findings:
        key = (f["rule"], f["file"], f["line"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)

    unique.sort(key=lambda x: (-SEVERITY_ORDER[x["severity"]], x["file"], x["line"]))
    return unique, meta, file_count


def compute_score(findings):
    """计算 0-100 风险分（越高越危险）。"""
    raw = sum(f["score"] for f in findings)
    return min(100, round(raw / MAX_SCORE * 100))


def risk_level(score):
    if score >= 70:
        return "CRITICAL"
    if score >= 40:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "SAFE"


def build_report(skill_dir, findings, meta, file_count, fmt="text"):
    score = compute_score(findings)
    level = risk_level(score)
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] += 1

    summary = {
        "skill": str(Path(skill_dir).resolve()),
        "name": meta.get("name", ""),
        "version": meta.get("version", ""),
        "files_scanned": file_count,
        "score": score,
        "risk_level": level,
        "counts": counts,
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
        "tool_version": VERSION,
    }

    if fmt == "json":
        return json.dumps({"summary": summary, "findings": findings}, ensure_ascii=False, indent=2)

    if fmt == "md":
        lines = [
            "# Skill 安全审查报告", "",
            f"- 审查对象: `{summary['skill']}`",
            f"- 技能名称: {summary['name'] or '（未命名）'}",
            f"- 文件数量: {file_count}",
            f"- 审查时间: {summary['scanned_at']}",
            "",
            f"## 风险评分: {score}/100 — {level}（{SEVERITY_CN.get(level, level)}）", "",
            "| 严重 | 高危 | 中危 | 低危 |",
            "|---:|---:|---:|---:|",
            f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} |",
            "",
        ]
        if counts.get("INFO"):
            lines.append(f"> 参考信息：{counts['INFO']} 个外部网络端点，不计入风险评分（JSON 输出含明细）。")
            lines.append("")
        risk_findings = [f for f in findings if f["severity"] != "INFO"]
        if not risk_findings:
            lines.append("> 未发现明显风险。仍建议人工审阅敏感逻辑。")
        else:
            lines.append("## 发现详情")
            lines.append("")
            for f in risk_findings:
                lines += [
                    f"### {SEVERITY_ICON[f['severity']]} [{SEVERITY_CN[f['severity']]}] {f['rule']} — {f['desc']}",
                    f"- 位置: `{f['file']}:{f['line']}`",
                    f"- 命中: `{f['match']}`",
                    f"- 建议: {f['fix']}",
                    "",
                ]
        return "\n".join(lines)

    # 终端文本
    lines = [
        "=" * 68,
        "  Skill 安全审查报告 (skill-vetter-cn v" + VERSION + ")",
        "=" * 68,
        f"  目标: {summary['skill']}",
        f"  文件: {file_count}  |  风险评分: {score}/100  |  等级: {level} ({SEVERITY_CN.get(level, level)})",
            f"  统计: 严重 {counts['CRITICAL']} / 高危 {counts['HIGH']} / 中危 {counts['MEDIUM']} / 低危 {counts['LOW']} / 参考 {counts['INFO']}",
        "-" * 68,
    ]
    risk_findings = [f for f in findings if f["severity"] != "INFO"]
    if not risk_findings:
        lines.append("  未发现明显风险。仍建议人工审阅敏感逻辑。")
    else:
        for f in risk_findings:
            lines.append(f"  {SEVERITY_ICON[f['severity']]} [{SEVERITY_CN[f['severity']]}] {f['rule']}  {f['desc']}")
            lines.append(f"      {f['file']}:{f['line']}  命中: {f['match']}")
            lines.append(f"      建议: {f['fix']}")
    if counts.get("INFO"):
        lines.append(f"  [i] 参考信息: {counts['INFO']} 个外部网络端点（不计入评分，JSON 输出含明细）")
    lines += ["-" * 68,
              "  说明: 本工具仅做静态规则扫描，不执行任何代码，结论供安装前参考。"]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="skill-vetter-cn — 零依赖 Skill 安全审查器（静态分析，不执行代码）")
    parser.add_argument("skill_dir", help="待审查的 Skill 目录（含 SKILL.md）")
    parser.add_argument("--format", choices=["text", "md", "json"], default="text",
                        help="输出格式（默认 text）")
    parser.add_argument("--output", help="将报告写入文件")
    parser.add_argument("--json", action="store_true", help="等同 --format json")
    parser.add_argument("--strict", action="store_true",
                        help="高危及以上风险时返回退出码 1（适合 CI 门禁）")
    args = parser.parse_args()

    try:
        findings, meta, file_count = scan_skill_dir(args.skill_dir)
    except Exception as e:
        print(f"[错误] {e}", file=sys.stderr)
        return 2

    fmt = "json" if args.json else args.format
    report = build_report(args.skill_dir, findings, meta, file_count, fmt)

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report, encoding="utf-8")
        print(f"报告已写入: {out}")
    else:
        print(report)

    if args.strict:
        score = compute_score(findings)
        return 1 if risk_level(score) in ("HIGH", "CRITICAL") else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
