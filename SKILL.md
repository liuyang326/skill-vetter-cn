---
name: skill-vetter-cn
version: "1.0.0"
displayName: Skill 安全审查器
display_name: Skill 安全审查器
display_name_en: Skill Security Vetter (CN)
author: liuyang326
description_zh: 安装前静态审查任意 Skill 目录，检测危险命令、数据外传、硬编码密钥、提示词注入与权限过度，输出 0-100 风险评分和分级报告。
description_en: Statically audit any Skill directory before installation. Detects dangerous commands, data exfiltration, hardcoded secrets, prompt injection, and excessive permissions; outputs a 0-100 risk score with graded reports.
summary: "安装前静态审查任意 Skill 目录：检测危险命令、数据外传、硬编码密钥、提示词注入、权限过度，输出 0-100 风险评分与分级报告，零第三方依赖。"
description: |-
  中文增强的 Skill 安全审查工具。通过静态规则扫描待安装的 Skill 目录（SKILL.md 及 scripts/references/assets 中的文本），检测远程代码执行、破坏性命令、数据外传、硬编码密钥、提示词注入、反弹 shell、动态执行、混淆代码、路径穿越与元数据缺失等风险，输出 0-100 风险评分和分级报告（终端/Markdown/JSON），并支持 --strict 作为 CI 门禁。Use when 用户要求"审查/检查这个 skill 安不安全"、"安装前看看有没有风险"、"扫描技能包"、"给 skill 做安全审计"、"skill 合规检查"，或准备安装来自第三方市场/GitHub 的 Skill 时。仅做静态分析，不执行被扫描代码。
agent_created: true
license: MIT
tags:
  - 安全审查
  - Skill 审计
  - 供应链安全
  - 静态分析
  - 提示词注入
  - CI 门禁
tools:
  - read
  - exec
category: Security
pricing_tier: "L1-基础级"
---

# Skill 安全审查器（中文增强版）

安装任何第三方 Skill 之前，先做一次静态安全审查。把"这个 Skill 会不会偷偷删文件、传数据、藏密钥、注入指令"这类问题，变成一份可核对的分级报告。

## 适用场景

| 用户怎么说 | 执行动作 |
|---|---|
| "这个 skill 安全吗？" / "装之前帮我看看" | 扫描目标目录，输出终端报告并给出安装建议 |
| "扫一下这个技能包，出个报告" | 生成 Markdown 报告文件 |
| "批量检查几个 skill" | 逐个扫描并汇总为 JSON，便于程序处理 |
| "把安全审查加到 CI 里" | 使用 `--strict`，高危及以上返回退出码 1 |
| "这个 skill 要 exec 权限，合理吗？" | 重点查看元数据权限声明与动态执行规则命中项 |

**不适用**：二进制文件内的恶意逻辑、混淆到无法静态识别的载荷、运行时才产生的行为。审查结论是"安装前参考"，不能替代人工审阅。

## 快速开始

```bash
# 终端报告（默认）
python scripts/scan_skill.py <skill目录>

# Markdown 报告文件
python scripts/scan_skill.py <skill目录> --format md --output report.md

# JSON（便于程序处理 / 批量汇总）
python scripts/scan_skill.py <skill目录> --json --output result.json

# CI 门禁：高危及以上退出码 1
python scripts/scan_skill.py <skill目录> --strict
```

脚本为 Python 3 标准库实现，零第三方依赖，不联网，不执行被扫描目录中的任何代码。

## 审查工作流

### Step 1：确认审查目标

定位待审查的 Skill 目录（必须包含 `SKILL.md`）。若用户提供的是 zip 包，先解压到临时目录再扫描；若提供的是市场链接，先下载/克隆到本地。

### Step 2：执行扫描

运行 `scripts/scan_skill.py`。完整命令行参数见脚本头部文档。默认扫描 `.py/.js/.ts/.sh/.ps1/.json/.md` 等文本格式，自动跳过 `.git`、`node_modules`、`__pycache__` 等目录，并排除扫描器脚本自身（避免规则库自匹配）。

### Step 3：解读报告

评分越高越危险，分级规则：

| 分数 | 等级 | 含义 | 建议 |
|---:|---|---|---|
| 0 | SAFE | 未发现明显风险 | 可安装，仍建议快速人工过目 |
| 1–19 | LOW | 轻微规范问题 | 可安装，留意元数据提示 |
| 20–39 | MEDIUM | 存在需确认的行为 | 逐条核对命中项再决定 |
| 40–69 | HIGH | 明确 risky 行为 | 默认不安装，除非确认来源可信且必要 |
| 70–100 | CRITICAL | 严重恶意特征 | 不安装，并上报来源 |

命中项按 `严重 > 高危 > 中危 > 低危` 排序，每条包含规则编号、文件行号、命中片段和修复建议。

### Step 4：给出结论

基于评分和命中项，输出明确结论：

- **可安装**：列出仍需用户知悉的低危项（如调用了外部 API）。
- **谨慎安装**：指出具体高危项，要求用户确认来源与必要性。
- **不建议安装**：列出严重项（如反弹 shell、私钥、提示词注入），建议上报。

不要只丢报告不给判断。用户要的是"装还是不装"的结论。

### Step 5：（可选）复检

用户或作者修复后，重新扫描同一目录对比评分变化，确认风险项已消除。

## 规则概览

共 24 条规则，分四级：

- **严重（CRITICAL）**：远程代码执行（curl/wget 管道给 shell）、破坏性删除、硬编码私钥、提示词注入、反弹 shell。
- **高危（HIGH）**：数据外传（POST/PUT/PATCH）、硬编码令牌、读取敏感凭据文件、提权操作、覆盖系统指令。
- **中危（MEDIUM）**：动态执行命令（eval/subprocess/os.system）、编码混淆、路径穿越、引入外部网络地址。
- **低危（LOW）**：缺少 license/version/description、声明高权限工具。

完整规则编号、正则与误报处理见 `references/risk-patterns.md`。

## 误报处理

静态规则必然有误报。遇到以下情况，按此处理：

1. **文档中的示例代码**：若命中位于 `SKILL.md` 的说明性示例（教用户如何写危险命令，而非执行），在结论中标注"文档示例，非实际执行"，不据此判定高危。
2. **扫描器自身**：脚本已自动跳过 `scan_skill.py`；若扫描其他安全工具目录，人工确认命中是否为规则库本身。
3. **测试文件**：`tests/` 下的恶意样本用于测试检测器时，降级看待。
4. **白名单域名**：NET-001 对 localhost/127.0.0.1 已豁免；企业内网域名需用户自行确认。

处理误报后，在报告中注明豁免理由，不要静默删除命中项。

## CI 集成示例

```bash
# GitHub Actions / GitLab CI
python scripts/scan_skill.py ./my-skill --format md --output vetter-report.md --strict
# 退出码 1 会阻断流水线
```

## 局限与边界

- 只分析文本内容，不解析二进制、压缩包内嵌套文件、加壳脚本。
- 不做控制流分析，无法确认"危险命令是否真的会被执行"。
- 无法检测作者刻意构造的、规则库未覆盖的新型攻击载荷。
- 结论是"安装前尽调"的一部分，不代表绝对安全。

## 资源

- `scripts/scan_skill.py`：核心扫描器（零依赖，支持 text/md/json 输出与 --strict 门禁）。
- `references/risk-patterns.md`：完整规则表、误报处理与扩展指南。
