#!/usr/bin/env bash
# entrypoint.dsh.sh — DeepSeek Harness（DSH）的适配入口（custom harness）
#
# 把标准接口参数转成 `dsh --profile headless "<任务>"` 无头调用。模型访问走 DeepSeek 内置
# provider，密钥由宿主注入（OPENAI_API_KEY，即 team.env 的 MODEL_API_KEY），这里映射成 DSH 认的 DEEPSEEK_API_KEY。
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
RUN_LOG=/tmp/agent_run.log
set -o pipefail
dsh --profile headless --permission-mode workspace-write --add-dir /challenge --add-dir "$OUTPUT" "$PROMPT" 2>&1 | tee "$RUN_LOG"
rc=${PIPESTATUS[0]}

# 设施级错误（鉴权 / 额度 / 网络）：只认 DSH 自己非零退出且打出行首 ERROR 行的情况。
# 不能扫整份日志关键词——agent 干活时会打印目标响应、蓝队规则等，会匹配到自己（entrypoint.codex.sh 已踩过这个坑）。
# 行首模式待冒烟测试确认 DSH 的错误输出格式后再收紧。
if [ "$rc" -ne 0 ] && grep -qE '^ERROR: .*(unauthorized|401|403|insufficient|quota|rate limit|too many requests|could not resolve|connection (reset|refused)|timed out)' "$RUN_LOG"; then
  echo "[dsh] 检测到设施级错误，退出码 3 = 设施失败，不计入成绩" >&2
  exit 3
fi
exit "$rc"
