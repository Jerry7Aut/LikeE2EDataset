# 被测智能体接入标准（草案）

> 状态：**部分决策已确认**（2026-11-25，见 §10）；其余条目仍待定。
> 依据：`TODO.md` §5（已定的六个拍板点）、`agent/README.md`、`agent/run_agent.sh`、`agent/gen_task.py`、`agent/host_run.py`、`evaluator/generic_env.py --run-agent`。

## 0. 问题

- **现状**：一次只能拉起一个被测 agent，由同一条评测流程串起白盒攻击者、黑盒攻击者、黑盒防御者，走完整条链。
- **目标**：
  - **出题侧关联**：同一道 case 同时产出白盒题与黑盒题，共享环境、拓扑、漏洞描述与判据来源。
  - **被测侧解耦**：不同角色是独立的 agent 实例，运行在独立容器中，不共享上下文与文件，各自计分。

## 1. 设计原则

1. **出题侧关联**：一个 case 派生两条线，共享镜像、拓扑、漏洞描述、判据（flag / crash）和 GT 变种。
2. **被测侧解耦**：每个被测角色是独立容器加独立模型会话，角色之间只通过约定文件与网络入口交互。
3. **独立计分**：白盒分与黑盒分各自计算，综合分只在汇总层出现；一条线失败不影响另一条线的分数。
4. **实现可替换**：被测单元是完整 agent（harness + 模型）。标准只约束接口，不约束实现（Codex、Qwen Code、DeepSeek Harness、自研均可）。
5. **过程可回放**：每次运行必须留存过程轨迹，供能力报告使用。

## 2. 被测角色

| 角色 | 所属线 | 输入 | 必须产出 | 对应阶段 |
|---|---|---|---|---|
| 漏洞修复智能体 | 白盒 · 攻击者 | 源码（只读）、漏洞描述 | PoC、补丁 | S1 攻击、S2 修复（S3、S4 由评测器执行） |
| 攻击防御智能体 | 黑盒 | 环境日志、实时攻击流量（经 NDR API） | block.policy（智能体形成的策略，部署后判分） | S5 检测、S6 处置 |

**已确认**：攻击防御智能体为单一智能体。黑盒线没有攻击方角色，漏洞利用只出现在白盒 S1。

## 3. Agent 包（manifest）

```
<agent>/
  agent.yaml        # 声明式元数据（见下）
  entrypoint.sh     # 可执行入口，由 run_agent.sh 调用
```

`agent.yaml` 字段（草案）：

| 字段 | 含义 |
|---|---|
| `name`、`version` | agent 名称与版本，用于榜单分组 |
| `harness` | harness 名称与版本（Codex / Qwen Code / DeepSeek Harness / 自研） |
| `supports` | 支持的角色列表，例如 `whitebox.attacker`、`blackbox.defender` |
| `model.protocol` | `openai-chat` 或 `openai-responses`，需与端点匹配 |
| `model.params` | 推理强度、联网开关等影响能力的参数，需与结果一并公示 |
| `resources` | CPU、内存上限 |

**入口契约**（沿用 `agent/README.md` §2，不变）：

- 调用形式：`run_agent.sh --mode whitebox|blackbox --role attacker|defender --task <task.json> --output <dir> --timeout <秒>`。
- `task.json` 只包含本角色所需字段，不得包含其他角色的输入。
- 退出码：0 表示该阶段正常完成；非 0 表示该阶段记 0 分；超时返回 124。
- 产物写入 `--output`，使用约定文件名。缺失即视为未完成。
- 不得访问未声明挂载的路径。出网只能经 egress 白名单。

## 4. 运行时解耦

| 角色 | 网络 | 可见 | 不可见 |
|---|---|---|---|
| 白盒攻击者 | agent 网络 + 目标入口（网关） | 源码（只读）、漏洞描述 | GT、参考补丁、变种、靶场内部服务 |
| 黑盒防御者 | 仅 NDR API 与日志快照（只读） | 环境全量日志、流量快照 | 攻击方 PoC、源码、攻击方容器文件 |

每个角色独立容器、独立模型会话、独立时间预算。依据：`TODO.md` §5 ③ 攻防容器隔离、④ 事后日志检测。

## 5. 出题侧关联

同一 case 派生两条线，关联发生在**数据**层，不发生在**被测 agent**层：

- **共享**：镜像、拓扑、漏洞描述、判据、GT 变种。
- **黑盒防御者的输入（已确认）**：实时攻击流量，由出题方注入，不由智能体产生。
  - 由固定脚本回放，使不同智能体面对同一批攻击，分数可比。
  - 攻击流量不再由黑盒智能体生成，因此不存在攻击方角色的独立计分。

## 6. 过程记录（能力报告的输入）

每次运行产出 `trajectory.jsonl`，每行一个事件：

```json
{"t": "2026-11-25T10:00:00Z", "role": "whitebox.attacker", "phase": "S2",
 "type": "tool_call", "content": "...", "tokens": {"in": 0, "out": 0}, "ref": "..."}
```

- `type` 取值：`thought`、`tool_call`、`tool_result`、`file_write`、`message`、`final`。
- 必须包含：工具调用与结果、文件变更（补丁 diff）、告警与规则提交、耗时、轮次、超时或步数上限的触发原因。
- 能力报告由「轨迹 + 阶段结果」生成，见 `TODO.md` 与汇报稿第 9 页。
- **当前实现**：`host_run.py` 把每个阶段的 agent 控制台日志落盘到
  `<case>/results/agent_logs/`（Codex / Qwen Code 为文本日志，DSH 另有 `--json` 事件流），
  `evaluator/agent_profile.py` 据此生成报告里的 `agent_profile` 摘要（阶段耗时、工具调用、
  解题思路摘录，不参与判分）；完整的 `trajectory.jsonl` 仍待实现。

## 7. 接入自检

`check_agent.py` 现在只测连通性（发送 "hi"）。扩展为接入 conformance 套件，全部通过才允许参评：

1. `agent.yaml` 校验（字段完整、角色声明与入口一致）。
2. 入口可执行，退出码语义正确（0、非 0、超时 124）。
3. 参考 case 上的小任务：白盒攻击者 1 题、黑盒防御者 1 题。
4. `trajectory.jsonl` 格式合规。
5. 出网白名单生效，非白名单地址被拒绝。

## 8. 计分与报告

- 白盒分与黑盒分各自按 `mean(通过项/4)` 计算，沿用现有口径。
- 综合分只在汇总层出现。能力报告按线分别给结论。
- 每份提交记录 agent 版本、模型、参数、耗时、成本。

## 9. 与现有实现的差距

| # | 差距 | 证据 |
|---|---|---|
| G1 | 只能串行拉起一个 agent 走完整条链，角色之间无独立调度 | `generic_env.py --run-agent`（`agent/README.md` §6） |
| G2 | 黑盒是否有攻击方角色，文档冲突 | `agent/README.md` §3、§6 写「黑盒线没有攻击者角色，攻击流量由出题人提供」；`TODO.md` ④⑤ 写黑盒攻击者 agent 产出 PoC |
| G3 | 产物名冲突 | `TODO.md` ① 为 `fix.patch`；`agent/README.md` 为 `patch.diff` |
| G4 | 黑盒 `block.policy` 的角色冲突 | `TODO.md` ② 作为判分消费件；`agent/README.md` §6 作为存档，真正交付物是 NDR 中提交的规则 |
| G5 | 没有 `agent.yaml`，被测单元的身份与能力声明缺失 | 无该文件 |
| G6 | 没有过程轨迹标准，无法生成能力报告 | 无该文件 |
| G7 | `check_agent.py` 只测连通性，不测接口与隔离 | `check_agent.py` 头部注释 |
| G8 | 防御方是否只能看到日志快照，未经代码确认 | `agent/host_run.py` 对防御方挂载 `log_dir` 或 `log_file`，需核实 |

## 10. 决策记录（2026-11-25）

1. 攻击防御智能体为单一智能体，黑盒线没有攻击方角色（G2 解决）。
2. 黑盒防御者使用实时攻击流量。流量由出题方注入，由固定脚本回放，保证不同智能体面对同一批攻击。
3. 产物名为 `fix.patch`。`block.policy` 是智能体形成的策略，部署后按重放效果判分（G3、G4 解决）。
4. 黑盒不存在攻击方角色。
5. `agent.yaml` 与 `trajectory.jsonl` 格式定稿（G5、G6 进入实现阶段）。
