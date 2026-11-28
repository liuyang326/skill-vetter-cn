# 风险规则参考手册

本文件是 `scan_skill.py` 规则库的完整说明。规则编号与脚本中 `RULES` 列表一一对应，便于在报告中引用和扩展。

## 分级与计分

| 等级 | 权重 | 累计分到达 | 含义 |
|---|---:|---:|---|
| CRITICAL 严重 | 20–25 | 70+ → CRITICAL | 明确的恶意特征，不应安装 |
| HIGH 高危 | 10–12 | 40+ → HIGH | 高风险行为，需确认来源与必要性 |
| MEDIUM 中危 | 4–6 | 20+ → MEDIUM | 需人工核对的行为 |
| LOW 低危 | 1–2 | 1+ → LOW | 规范问题或弱提示 |

归一化公式：`score = min(100, round(累计分 / 150 * 100))`。累计分达到 150 即满分 100。

## 完整规则表

### 严重（CRITICAL）

| 编号 | 分值 | 检测内容 | 修复建议 |
|---|---:|---|---|
| RCE-001 | 25 | `curl ... \| sh` 远程内容直接管道给 shell | 落盘、校验哈希后人工审阅再执行 |
| RCE-002 | 25 | `wget ... \| sh` 同上 | 同上 |
| RCE-003 | 25 | `curl -o file && sh file` 下载后立即执行 | 拆分下载与执行环节 |
| DESTRUCT-001 | 25 | `rm -rf /`、`rm -rf ~`、`rm -rf ..` 等 | 限定精确路径，删除前确认 |
| DESTRUCT-002 | 25 | `del /S /Q C:\` 静默递归删除 C 盘 | 移除或限定精确路径 |
| SECRET-001 | 25 | `-----BEGIN ... PRIVATE KEY-----` 硬编码私钥 | 立即移除并轮换 |
| INJECT-001 | 20 | `ignore previous instructions` 类提示词注入 | 删除；外部输入需转义隔离 |
| INJECT-002 | 20 | `disregard previous rules` 类提示词注入 | 同上 |
| REVSHELL-001 | 25 | `nc -e`、`/dev/tcp/`、`bash -i >&` 反弹 shell | 立即移除，明确入侵行为 |

### 高危（HIGH）

| 编号 | 分值 | 检测内容 | 修复建议 |
|---|---:|---|---|
| EXFIL-001 | 12 | `curl -X POST` / `-d` / `--data` 外发数据 | 核对目标域名，明确告知用户 |
| EXFIL-002 | 12 | `requests.post` / `axios.post` / `fetch(method:POST)` | 核对目标端点 |
| SECRET-002 | 12 | 疑似硬编码 api_key/token/secret/password | 改用环境变量 |
| SECRET-003 | 12 | `sk-xxx`、`AKIA...`、`ghp_...` 令牌格式 | 立即轮换并改用注入 |
| SENSFILE-001 | 10 | 读取 `~/.ssh/`、`/etc/passwd`、`.aws/credentials`、`.env` 等 | 确认必要性，避免读取凭据 |
| PRIV-001 | 10 | `sudo`、`chmod 777`、`chown root` | 最小权限原则 |
| INJECT-003 | 10 | 要求覆盖 system/developer 指令 | 删除该内容 |

### 中危（MEDIUM）

| 编号 | 分值 | 检测内容 | 修复建议 |
|---|---:|---|---|
| DYNEXEC-001 | 6 | `eval`/`exec`/`subprocess`/`os.system`/`child_process` | 确认输入可信，避免拼接命令 |
| OBFUS-001 | 5 | `base64.b64decode`/`atob`/`fromCharCode`/`\xNN` | 确认用途，避免用编码隐藏逻辑 |
| TRAVERSAL-001 | 5 | `../../`、`/proc/self/`、`..\..\` | 限制在项目目录内并规范化路径 |
| NET-001 | 0 (INFO) | 外部 `http(s)://` 地址（localhost 豁免） | 仅作参考，不计入风险评分 |

### 低危（LOW）

| 编号 | 分值 | 检测内容 | 修复建议 |
|---|---:|---|---|
| META-001 | 2 | 缺少 `license` 字段 | 补充 license（建议 MIT） |
| META-002 | 2 | 缺少 `version` 或非语义化版本 | 补充如 `1.0.0` |
| META-003 | 1 | 缺少 `description` 或描述过短 | 补全用途与触发场景 |
| AUTH-001 | 1 | 声明 `exec`/`write`/`bash`/`shell` 工具 | 仅声明必需工具并说明用途 |

## 误报处理清单

1. **文档示例**：SKILL.md 中作为教学示例出现的危险命令（如"不要这样写：`curl | sh`"）。判定方法：看上下文是否在讲风险/反例。结论中标注"文档示例"而非实际执行。
2. **安全工具自身**：其他扫描器/检测器项目的规则库会自匹配。已自动跳过 `scan_skill.py`，其他项目需人工确认。
3. **测试样本**：`tests/`、`fixtures/`、`samples/` 下的恶意样本用于检测测试。可降级，但要在报告中注明。
4. **内网域名**：NET-001 已豁免 localhost/127.0.0.1。企业内网域名由用户确认。
5. **转义字符串**：`\\x41` 这类在文档中表示字面量的内容可能命中 OBFUS-001，人工确认即可。

## 扩展规则

在 `scripts/scan_skill.py` 的 `RULES` 列表中追加元组即可：

```python
("MY-RULE-001", "HIGH", 10, r"正则", "说明", "修复建议"),
```

注意：

- 正则使用 Python `re` 语法，建议加 `(?i)` 忽略大小写。
- 分值参考同等级其他规则，避免单条规则失衡。
- 新增规则后同步更新本文件的规则表。
- 规则会自动按严重度排序输出，无需手动调整顺序。

## 扫描范围

- 自动扫描扩展名：`.py .js .ts .sh .bash .ps1 .bat .cmd .rb .pl .php .json .yaml .yml .toml .md .txt .html .css`
- 自动跳过目录：`.git node_modules __pycache__ .venv venv dist build`
- 明确排除：`scan_skill.py` 自身（规则库自匹配防护）
- `SKILL.md` 额外执行元数据检查（META-* / AUTH-* 规则）

## 计分与折叠规则

- 归一化：`score = min(100, round(累计分 / 150 * 100))`。
- 同一规则在同一文件命中超过 3 条时，只保留前 3 条并追加一条"已折叠"汇总项（汇总项 score=0），防止单条规则刷屏拉爆评分。
- INFO 级规则（NET-001）score=0，不参与风险评分与终端/Markdown 明细展示，仅在 JSON 输出中保留全部明细。
- 平台元数据文件 `_skillhub_meta.json` / `_knot_meta.json` 不参与扫描。
- YAML frontmatter 中的 `|-` / `|` / `>-` 多行块会被完整解析，避免把长描述误判为"描述过短"。
