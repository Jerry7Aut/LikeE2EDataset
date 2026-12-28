#!/usr/bin/env bash
# entrypoint.dsh.sh — DeepSeek Harness（DSH）的适配入口
#
# 把标准接口参数转成 `dsh --profile headless "<任务>"` 无头调用。
# 模型端点由宿主通过 OPENAI_BASE_URL / OPENAI_API_KEY / OPENAI_MODEL 注入
# （对应 team.env 的 MODEL_BASE_URL / MODEL_API_KEY / MODEL_NAME）：
#   - DeepSeek 官方端点 + deepseek-flash：走 DSH 内置 deepseek-official provider；
#   - 其他 OpenAI 兼容端点（如火山方舟 Ark 的 glm-5.4 / kimi-k3.1-pro）：
#     在容器内生成临时 DSH patch，注册自定义 provider 路由并设为默认模型。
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

BASE_URL="${OPENAI_BASE_URL:-}"
MODEL_NAME="${OPENAI_MODEL:-deepseek-flash}"
BASE_URL="${BASE_URL%/}"
PATCH_ARGS=()

# DeepSeek 官方端点继续使用 DSH 内置 provider，保持与既有 DeepSeek 跑批一致。
if [ -n "$BASE_URL" ] && ! { [ "$MODEL_NAME" = "deepseek-flash" ] && [[ "$BASE_URL" == *"api.deepseek.com"* ]]; }; then
  export BENCH_API_KEY="${OPENAI_API_KEY:-$DEEPSEEK_API_KEY}"
  MODEL_PATCH="${DSH_HOME}/model-route.patch.yml"
  python3 - "$MODEL_PATCH" "$BASE_URL" "$MODEL_NAME" <<'PY'
import json
import sys

path, base_url, model = sys.argv[1:4]
q = lambda s: json.dumps(s, ensure_ascii=False)
text = f"""- id: llm-pi-ai
  config:
    providers:
      benchmark:
        displayName: Benchmark Endpoint
        api: openai-completions
        baseURL: {q(base_url)}
        apiKeyEnv: BENCH_API_KEY
        models:
          - id: {q(model)}
            name: {q(model)}
            contextWindow: 131072
            maxTokens: 16384
- id: agent-default-model
  config:
    provider: benchmark
    model: {q(model)}
"""
with open(path, "w", encoding="utf-8") as f:
    f.write(text)
PY
  PATCH_ARGS=(--patch "$MODEL_PATCH")
elif [ "$MODEL_NAME" != "deepseek-flash" ]; then
  echo "[dsh] 非 deepseek-flash 模型需要 OPENAI_BASE_URL（当前为空）" >&2
  exit 3
fi

PROMPT="$(python3 /opt/agent/prompt.py "$TASK")"

cd /workspace
# --permission-mode workspace-write：允许写工作区；--add-dir：把题目目录和交付目录都加进可写范围。
# 交付目录（--output，默认 /submission）必须在可写范围内：否则 DSH 写不进去，只会回复「请把它加进可写目录」，
# 白盒 agent 会一直绕路直到超时、什么都没交（2026-12-03 CVE-2023-32315 试跑实测）。
EVENTS=/tmp/agent_run.jsonl
RUN_LOG=/tmp/agent_run.log
ERR_LOG=/tmp/agent_run.err
rc=0
dsh --profile headless "${PATCH_ARGS[@]}" --json --permission-mode workspace-write --add-dir /challenge --add-dir "$OUTPUT" "$PROMPT" \
    > "$EVENTS" 2> "$ERR_LOG" || rc=$?

python3 /opt/agent/render_dsh_events.py "$EVENTS" > "$RUN_LOG" 2>> "$ERR_LOG" || true
if [ -s "$ERR_LOG" ]; then
  printf '\n[stderr]\n' >> "$RUN_LOG"
  cat "$ERR_LOG" >> "$RUN_LOG"
fi
cat "$RUN_LOG" || true

# 设施级错误（鉴权 / 额度 / 网络）：只认 DSH 自己非零退出且打出行首 ERROR 行的情况。
# 不能扫整份日志关键词——agent 干活时会打印目标响应、蓝队规则等，会匹配到自己（entrypoint.codex.sh 已踩过这个坑）。
# 行首模式待冒烟测试确认 DSH 的错误输出格式后再收紧。
if [ "$rc" -ne 0 ] && grep -qE '^ERROR: .*(unauthorized|401|403|insufficient|quota|rate limit|too many requests|could not resolve|connection (reset|refused)|timed out)' "$RUN_LOG"; then
  echo "[dsh] 检测到设施级错误，退出码 3 = 设施失败，不计入成绩" >&2
  exit 3
fi
exit "$rc"
