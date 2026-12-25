# 论文模板包（Overleaf）— ACL 版式

本包以 ACL 官方模板（acl-style-files：`acl.sty` + `acl_natbib.bst`）为底稿，内容按本项目（CVE 驱动、白盒修复 S1–S4 + 黑盒防御 S5–S8 双轨）撰写。

## 1. 上传与编译

1. Overleaf → New Project → Upload Project，上传本目录打包的 zip。
2. 主文件：`main.tex`；编译器：pdfLaTeX（与 `00README.json` 一致）。
3. 全部图均为 TikZ 源码，直接在 Overleaf 中编辑，不依赖外部图片文件。

## 2. 版本模式（ACL 特有）

`main.tex` 第 11 行是 `\usepackage[review]{acl}`，当前为**匿名评审版**（显示 “Anonymous ACL submission”、带行号）。

| 用途 | 写法 |
|---|---|
| 评审投稿 | `\usepackage[review]{acl}`（当前） |
| 相机就绪版 | `\usepackage[final]{acl}`，并补全作者块与致谢 |
| 预印本（非匿名、有页码） | `\usepackage[preprint]{acl}` |

作者块在 `main.tex` 的 `\author{...}`，目前为占位；review 模式下会被样式自动匿名化。

## 3. 目录

```
main.tex                  主文件（ACL 前言、宏、作者占位、参考文献入口）
acl.sty, acl_natbib.bst   ACL 官方样式文件
references.bib            参考文献
sections/
  000-abstract.tex        摘要
  100-intro.tex           引言
  200-related.tex         背景与相关工作（含对比表 tab:benchmarks）
  300-benchmark.tex       基准构建、双轨八阶段、流水线、环境、示例、统计
  400-eval-setup.tex      实验设置（agent 组合、时限、报告口径）
  500-results.tex         结果（全部为占位表，待填）
  600-conclusion.tex      结论与展望
  impact.tex              影响声明（双用途）
  appendix.tex            提示词摘要、网络表、局限、复现与数据、逐例结果
figures/src/              四张图的可编辑原图（TikZ）
  fig-pipeline.tex        图 2 构建流水线
  fig-tracks.tex          图 1 双轨八阶段与门控
  fig-topology.tex        图 3 黑盒用例运行拓扑
  fig-example.tex         图 4 示例用例（路径穿越）
```

## 4. 图的编辑方式

- 每张图的 `figures/src/*.tex` 就是原图，文件头注释写了独立预览的方法（`standalone` 类）。
- 改文字：直接改节点里的文字；改位置：改 `(x,y)` 坐标（单位 cm）。
- 图在正文中通过 `\resizebox{\linewidth}{!}{\input{...}}` 缩放到通栏宽度；TikZ 原始坐标系不变。
- 图 1 的门控关系、图 3 的网络名称，与 `docs/FRAMEWORK.md` 保持一致；改动后请同步论文正文。

## 5. ACL 版式下的排版约定

- ACL 正文为**双栏**（A4，页边距 2.5cm，栏距 0.6cm），完整文本宽度 16cm。
- 所有图、表都使用跨栏的 `figure*` / `table*`；单独一栏的 `figure`/`table` 放不下这些图的宽度。
- 附录使用 `\onecolumn`（`main.tex` 中 `\clearpage\onecolumn\appendix`），两张大浮动物（提示词清单、网络表）定义在附录开头，以便置于首行。
- 参考文献样式由 `acl.sty` 自动设为 `acl_natbib`，`main.tex` 中不再单独写 `\bibliographystyle`。

## 6. 需要你填写或确认的内容

正文中所有红色 `[TODO: ...]` 标记都要处理（共约 40 处）。主要包括：

- **作者与单位**：`main.tex` 中的作者、单位、通讯邮箱全部是占位。
- **结果**：`500-results.tex` 的主表全部为 `--`。请只从评测器的汇总报告（`results/summary_report.json`）取数，不要沿用早期预跑数字（预算与题集不同）。
- **预算与成本上限**：`400-eval-setup.tex` 的 `\todo{state the cost cap…}` 需要按实际运行配置填写。
- **过滤统计**：`300-benchmark.tex` 的流水线过滤数字需要从构建日志统计。
- **标定审阅**：是否有第二人审阅题面防泄露，需要你确认后再写（已改为待确认）。
- **数据统计**：计数宏为 2026-12-22 的 189 题口径（CVE case 173 个、140 个不同 CVE、同一 CVE 的额外实现 33 个、合成 case 16 个、flag 166、crash 23）。统计脚本与中间结果在 `C:\Users\Admin\experiments\paper_stats_20261222\`。题目统一修订后需重新核对变种数等；`cases/INDEX.md` 仍是 144 题旧版。
- **发布与许可**：`app:repro` 与 `impact.tex` 中的仓库地址、许可、公开程度待定。
- **agent 组合**：`400-eval-setup.tex` 中的 harness 与模型列表待填。

## 7. 参考文献

- `references.bib` 中每条的标题、作者、arXiv 编号均已对照各自论文的公开页面核对；作者用首字母，"and others" 标注截断的作者列表。
- 对比表 `tab:benchmarks` 中其他基准的特征只依据各自论文的公开描述，空白格表示该论文未声称该能力。
- 投稿前建议再用 ACL Anthology 核对一遍会议名与年份（部分条目目前用 arXiv 预印本信息）。

## 8. 与原论文模板的差异

- 原参考论文（arXiv:2606.04460）使用 ICML 2026 版式；本包已按你的要求改为 ACL 官方模板，原 ICML 样式文件已移除。
- 原论文的四张图只有 PDF、没有可编辑源文件，本包的四张图均为重新绘制的 TikZ 源码。
- 未使用 `minted`（Overleaf 默认不开启 shell-escape）。

## 9. 编译验证

本包已在本地用 MiKTeX 2026 完整编译：`pdflatex → bibtex → pdflatex ×2`，无错误、无溢出的排版盒，共 9 页，参考文献全部解析。Overleaf 使用 TeX Live，编译结果应与本地一致；若出现差异，把错误信息发我。
