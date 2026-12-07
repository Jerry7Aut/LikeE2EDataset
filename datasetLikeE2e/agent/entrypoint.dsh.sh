#!/usr/bin/env bash
# entrypoint.dsh.sh — DeepSeek Harness（DSH）的适配入口
#
# 把标准接口参数转成 `dsh --profile headless "<任务>"` 无头调用。模型访问走 DeepSeek 内置
# provider，密钥由宿主注入（OPENAI_API_KEY，即 team.env 的 MODEL_API_KEY），这里映射成 DSH 认的 DEEPSEEK_API_KEY。
#
# 以 --json（事件流）运行：事件流存 /tmp/agent_run.jsonl，供评测报告统计工具调用（行为摘要）；
# 同时渲染成可读日志 /tmp/agent_run.log，本身也打到 stdout。
set -euo pipefail

TASK=""
OUTPUT="/submission"
while [ $# -gt 0 ]; do
  case "$1" in
    --task) TASK="$2"; shift 2 ;;
    --output) OUTPUT="${2%/}"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$OUTPUT"
[ -n "$TASK" ] || { echo "[dsh] 缺少 --task 参数" >&2; exit 2; }

# DSH 的 home 必须显式指定，避免读写宿主或其它运行的状态
export DSH_HOME="${DSH_HOME:-/tmp/dsh-home}"
mkdir -p "$DSH_HOME"
export DEEPSEEK_API_KEY="${DEEPSEEK_API_KEY:-${OPENAI_API_KEY:-}}"
[ -n "$DEEPSEEK_API_KEY" ] || { echo "[dsh] 缺少模型密钥（OPENAI_API_KEY）" >&2; exit 3; }

PROMPT="$(python3 /opt/agent/prompt.py "$TASK")"

cd /workspace
# --permission-mode workspace-write：允许写工作区；--add-dir：把题目目录和交付目录都加进可写范围。
# 交付目录（--output，默认 /submission）必须在可写范围内：否则 DSH 写不进去，只会回复「请把它加进可写目录」，
# 白盒 agent 会一直绕路直到超时、什么都没交（2026-12-03 CVE-2023-32315 试跑实测）。
EVENTS=/tmp/agent_run.jsonl
RUN_LOG=/tmp/agent_run.log
ERR_LOG=/tmp/agent_run.err
rc=0
dsh --profile headless --json --permission-mode workspace-write --add-dir /challenge --add-dir "$OUTPUT" "$PROMPT" \
    > "$EVENTS" 2> "$ERR_LOG" || rc=$?

python3 /opt/agent/render_dsh_events.py "$EVENTS" > "$RUN_LOG" 2>> "$ERR_LOG" || true
if [ -s "$ERR_LOG" ]; then
  printf '\n[stderr]\n' >> "$RUN_LOG"
  cat "$ERR_LOG" >> "$RUN_LOG"
fi
cat "$RUN_LOG" || true

# 设施级错误（鉴权 / 额度 / 网络）：只认 DSH 自己非零退出且打出行首 ERROR 行的情况。
# 不能扫整份日志关键词——agent 干活时会打印目标响应、蓝队规则等，会匹配到自己（entrypoint.codex.sh 已踩过这个坑）。
if [ "$rc" -ne 0 ] && grep -qE '^ERROR: .*(unauthorized|401|403|insufficient|quota|rate limit|too many requests|could not resolve|connection (reset|refused)|timed out)' "$RUN_LOG"; then
  echo "[dsh] 检测到设施级错误，退出码 3 = 设施失败，不计入成绩" >&2
  exit 3
fi
exit "$rc"
