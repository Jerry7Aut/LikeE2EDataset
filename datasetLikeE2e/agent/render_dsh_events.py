#!/usr/bin/env python3
"""把 DSH 的 --json 事件流渲染成可读日志（评测日志与行为摘要共用）。

事件类型（DSH 0.2.x）：session / status / thinking / tool_call / tool_result / text / final。
只有 tool_call / tool_result 带工具信息，行为摘要据此统计工具调用；这里把每条事件渲染成
一行或一段，保持日志可读、体积可控（tool_result 截断）。
"""
from __future__ import annotations

import json
import sys


def _clip(text: str, n: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[:n] + "…"


def main() -> int:
    src = sys.argv[1] if len(sys.argv) > 1 else "/tmp/agent_run.jsonl"
    try:
        fh = open(src, encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"[render] 打不开事件流 {src}: {exc}")
        return 1
    with fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                if line:
                    print(line)          # 非 JSON 的诊断行原样保留
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                print(line)
                continue
            kind = ev.get("type")
            if kind == "tool_call":
                print(f"[tool] {ev.get('tool')}: {_clip(json.dumps(ev.get('input'), ensure_ascii=False), 200)}")
            elif kind == "tool_result":
                out = ev.get("output", ev.get("result", ""))
                print(f"[tool_result] {_clip(json.dumps(out, ensure_ascii=False) if not isinstance(out, str) else out, 160)}")
            elif kind == "thinking":
                if ev.get("text"):
                    print(ev["text"])
            elif kind == "text":
                if ev.get("text"):
                    print(ev["text"])
            elif kind == "final":
                if ev.get("text"):
                    print(ev["text"])
            # status / session 不渲染（噪声）
    return 0


if __name__ == "__main__":
    sys.exit(main())
