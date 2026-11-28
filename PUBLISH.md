# 发布操作清单

本项目代码、测试、文档均已就绪，git 仓库已初始化并完成首次提交。以下是剩余的人工步骤（需要你的 GitHub 账号和平台账号）。

## 第一步：GitHub 开源（约 5 分钟）

1. 打开 https://github.com/new，新建一个仓库，例如 `skill-vetter-cn`。
   - 描述建议：`中文增强的 AI Agent Skill 静态安全审查器：检测危险命令、数据外传、硬编码密钥、提示词注入，输出风险评分。`
   - License 选 MIT，其余默认。
   - **不要**勾选初始化 README（本地已有）。
2. 在本地仓库目录执行（把 URL 换成你的）：

```bash
cd D:/workerBuddy/2026-11-28-21-21-20/skill-vetter-cn-repo
git remote add origin https://github.com/<你的用户名>/skill-vetter-cn.git
git branch -M main
git push -u origin main
```

3. 在 GitHub 仓库页面 Settings → General 里确认 Issues 开启，方便收集规则误报。

## 第二步：上架技能市场

- **WorkBuddy / SkillHub**：用已经打好的 `dist/skill-vetter-cn.zip` 按平台上传流程提交；审核时说明"安装前安全审查"定位。
- **ClawHub**：若支持 OpenClaw 技能格式，可按其 CLI 提交；若不支持则跳过，不影响主链路。
- 详情页挂上 GitHub 链接和"托管扫描服务"入口（见 `enterprise/README.md`）。

## 第三步：冷启动内容（引流）

发一篇技术文章，标题方向：

- 《你装的 AI Skill 可能在偷你的 SSH 密钥》
- 《ClawHub 下载量第二的 Skill 在做什么？我们做了个中文版》

内容结构：真实风险案例 → 24 条规则能做些什么 → 现场扫一个恶意样本 → 开源地址。发布渠道选掘金、公众号、V2EX、知乎。

## 第四步：企业服务（按需）

当有人来问"能不能帮我们审一批 Skill"时，直接参照 `enterprise/README.md` 的定价和交付清单报价。先用手动交付，重复三次以上再考虑产品化成 SaaS。

## 交付物清单

| 文件 | 用途 |
|---|---|
| `skill-vetter-cn-repo/` | 开源仓库（已 git 提交） |
| `dist/skill-vetter-cn.zip` | 技能市场安装包 |
| `~/.workbuddy/skills/skill-vetter-cn/` | 本地已装，可直接使用 |
| `enterprise/README.md` | 商业化方案草案 |
| `PUBLISH.md` | 本清单 |
