# C1 全量评测结果（194 case，2026-12-27）

## 配置

| 项 | 值 |
|---|---|
| 配置编号 | C1 |
| Harness | Codex CLI |
| 模型 | DeepSeek-Flash（`deepseek-flash`） |
| 模型端点 | `https://api.deepseek.com` |
| 队伍标识 | `test1009` |
| 评测时间 | 2026-12-27（UTC） |
| 评分标准 | `cumulative-v1`，白盒 S1–S4 与黑盒 S5–S8 两轨等权 |

## 结果概览

| 集合 | 有效 | 均分 | 中位 | 满分 | ≥0.9 | ≥0.6 | <0.4 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 全部 194 | 194/194 | 0.6677 | 0.6250 | 28 | 62 | 107 | 28 |
| 正式 189 | 189/189 | 0.6706 | 0.6250 | 28 | 60 | 105 | 26 |
| hsk 组 2（5） | 5/5 | 0.5572 | 0.4556 | 0 | 2 | 2 | 2 |
| 旧 C1 正式 189（修订前口径） | 189/189 | 0.7789 | 0.8750 | 30 | 73 | 141 | 22 |

正式 189 共同 case 配对（旧 → 新）：均分 `0.7789 → 0.6706`（-0.1082），胜/平/负 `49 / 13 / 127`，Pearson 相关系数 `0.3703`。阶段对比和 Top 变化见 `C1_194_SUMMARY_20261227.md`。

## 文件说明

- `C1_194_SUMMARY_20261227.md`：完整汇总，含分数段、新旧配对对比、阶段均分和主要升降 case。
- `c1_194_scores.csv`：194 个 case 的最终分、白盒/黑盒分、S1–S8 阶段分及旧分对比。
- `c1_194_vs_old189_pairs.csv`：正式 189 个共同 case 的新旧配对明细。
- `c1_194_collected.json`：194 个有效结果的详细记录（轮次、judgment、agent_rc、阶段状态与报错、原报告路径等）。
- `reports/<case>.json`：每个 case 选取的最终有效原始报告，共 194 个；来自 6 个隔离输出轮次（attempt1/recovery/retry/retry2/retry3/retry4），已全部校验无 `infrastructure_error` 且 `final_score` 为数值。
- `launch_info.json`：启动信息、evaluator 补丁版本、环境修复记录和最终统计。
- `SHA256SUMS`：上述文件与原始报告的 SHA-256 校验清单。

## 说明

- 旧 C1 结果为修订前旧题集口径，仅用于本次差值对比，不作为论文最终值。
- 本轮对评测器 `generic_env.py`、`blackbox_runtime.py` 的补丁以及两处环境修复（squid tag、`CVE-2018-7600-alt-cy` 镜像隔离）记录在 `launch_info.json`；修复后的 `CVE-2018-7600-alt-cy` 标定分数为 1.0。
- `c1_194_collected.json` 中的 `report_path` 保留服务器原始路径，仓库内副本统一位于 `reports/<case>.json`。
