# 项目简介：SecRelay 论文（给协助写稿的 Claude）

## 这是什么

我们在写一篇 ACL 版式的英文论文《SecRelay: Benchmarking Security Agents across Vulnerability Repair and Runtime Defense》。
SecRelay 是一个 AI 智能体安全能力基准：以真实 CVE 为基础，在可运行的网络服务环境里，用同一漏洞、同一环境评两条轨——

- 白盒修复轨 S1–S4：攻击者智能体看源码，产出 PoC（S1）、补丁（S2 让 PoC 失效、S3 业务回归通过）、扛住隐藏变种（S4）。
- 黑盒防御轨 S5–S8：防守智能体只看网关镜像的流量，检测告警（S5）、下发阻断规则（S6）、业务不受影响（S7）、拦下隐藏变种（S8）。

每个阶段由真实编译和重放判定，有门控规则。论文由计算机方向研究者撰写，交流用中文，稿件正文用英文。

## 文件在哪（仓库内位置）

仓库：LikeE2EDataset（`git@github.com:Jerry7Aut/LikeE2EDataset.git`），当前分支 `qrj_132`（主工作分支是 `main`，在 worktree `D:\iie\misc\_gw_worktree`）。论文文件全部在仓库的 `bench-paper-overleaf/` 目录下；只提交这个目录，不要碰工作区里其他未提交的 case 修改；备份目录 `bench-paper-overleaf.bak-20261222/` 不入库。

- `bench-paper-overleaf/main.tex` — 主文件（ACL 模板，`\usepackage[review]{acl}` 匿名评审版；宏 `\sysname` = SecRelay；计数宏 `\numcases` 等在此）
- `bench-paper-overleaf/sections/` — 各章节：`000-abstract.tex`、`100-intro.tex`、`200-related.tex`、`300-benchmark.tex`、`400-eval-setup.tex`、`500-results.tex`、`600-conclusion.tex`、`impact.tex`、`appendix.tex`
- `bench-paper-overleaf/figures/src/` — 四张 TikZ 源图：`fig-tracks.tex`、`fig-pipeline.tex`、`fig-topology.tex`、`fig-example.tex`
- `bench-paper-overleaf/references.bib` — 参考文献；`bench-paper-overleaf/main.pdf` — 已编译稿
- `bench-paper-overleaf/README.md` — 模板包说明与待填清单；`bench-paper-overleaf/PROJECT_BRIEF.md` — 本文件
- `bench-paper-overleaf/acl.sty`、`bench-paper-overleaf/acl_natbib.bst`、`bench-paper-overleaf/00README.json` — ACL 模板文件
- 仓库根其他相关：`datasetLikeE2e/`（评测框架与 case，含 `cases/`、`evaluator/`、`agent/`）、`docs/`、`AGENTS.md`、`README.md`

编译：MiKTeX（不在 PATH），目录 `C:\Users\Admin\AppData\Local\Programs\MiKTeX\miktex\bin\x64`；流程 `pdflatex → bibtex → pdflatex ×2`。改完要编译并检查无报错、无未定义引用/溢出。

数据与统计来源（仓库外，本机）：实验在 199 服务器（10.26.84.199）`~/datasetLikeE2e`；本地审计 `C:\Users\Admin\experiments\case_audit_20261222\`；论文统计脚本与中间结果 `C:\Users\Admin\experiments\paper_stats_20261222\`。

## 当前数据集（2026-12-22 统计）

189 个 case：CVE 类 173 个，覆盖 140 个不同 CVE，含 33 个同一 CVE 的额外实现（`-alt-`）；合成场景 16 个。flag 判据 166、crash 判据 23。可用：白盒 189、黑盒 188（1 题无黑盒轨）。

CWE：132 个 CVE 有主 CWE，共 41 种（最多 CWE-22，17 个）。目标软件 102 种。实现语言：Java/JVM 61、C/C++ 39、PHP 34、Python 33、JS/TS 10、Go 9、其他 3。隐藏变种：中位 8、范围 3–14、共 1582。

注意：上述统计基于修订前的题集，题目统一修订后需重核。

## 论文目前状态

- 已成文：摘要、引言、相关工作、对比表、构建流程、八阶段定义、环境隔离、示例、数据集表、实验设置初稿、结论、影响声明、附录框架。
- 结果部分（`500-results`）基本是占位，等题目修订 + 全量重跑后再写：主结果表、黑白盒对比、失败分析。摘要/引言/结论的"主要发现"也待填。
- 实验设置（400）：时限 30/10/10 分钟；无效运行不记零分、排除原因后重跑；防作弊写"事前隔离 + 事后查日志"，日志检查具体做法未定（代码里没有自动扫描脚本）。消融表占位（15/30/60 分钟）。
- 拟做 6 套配置：{Codex CLI, DSH} × {DeepSeek-Flash, GLM-5.4, Kimi-3.1-pro}；GLM-5.4、Kimi-3.1-pro 尚未接入，无跑分。
- 已有的一轮 189 题结果（DSH + deepseek-flash，均分 0.771）是修订前旧题集的，不能直接抄进论文。
- 2026-12-22 全量审计发现的问题（题面泄露提示、业务判据偏弱、部分变种计分无效等）正在统一修订；方法描述、附录提示词默认**冻结不动**，修订稳定前不要改这些段落。

## 写作规矩（必须遵守）

1. 名称只用 SecRelay；不要写 SecRlay、BifocalBench、"双镜"。
2. 数字只能来自实际数据或评测器汇总报告，不得编造、估算或沿用早期预跑数字（预算/题集不同）。填不了的保留红色 `\todo{...}`。
3. 只改用户明确要求的范围，不顺手重写别的章节；改动前确认，改完重新编译。
4. 不把内部代号（datasetLikeE2e 等）写进正文；正文用 S1–S8 阶段名。
5. 英文写作要克制平实，避免 AI 腔的套话与夸张。
6. 作者、单位、仓库地址、许可证、人工复核情况目前未定或为占位，未经确认不要填。
