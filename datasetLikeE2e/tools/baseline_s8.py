#!/usr/bin/env python3
"""baseline_s8.py — 无防御基线上的 S8 变种自检。

起栈 → reset（不部署任何规则）→ 逐变种重放。期望：驱动正常、每个变种都“打成”
（即 blocked=False）。任何变种打不成，说明它不是有效的攻击变种，需要调整驱动。
"""
import json, os, sys

ROOT = os.path.expanduser("~/datasetLikeE2e")
sys.path[:0] = [os.path.join(ROOT, "evaluator"), os.path.join(ROOT, "agent")]
import generic_env as GE
import blackbox_runtime

case = sys.argv[1]
case_dir = os.path.join(ROOT, "cases", case)
env = GE.ConfigEnvironment(case_dir, with_egress=True)
try:
    env.reset()
    result = blackbox_runtime.variants(env)
finally:
    GE._teardown_stack(case_dir)

items = []
for x in result["items"]:
    items.append({"id": x.get("id"), "passed": x.get("passed"),
                  "gateway_blocked": x.get("gateway_blocked"),
                  "returncode": x.get("returncode"),
                  "driver_error": x.get("driver_error"),
                  "tail": (x.get("raw_stdout") or "")[-260:]})
print(json.dumps({"case": case, "score": result["score"], "items": items,
                  "dropped": result.get("adapter_dropped_args")},
                 ensure_ascii=False, indent=1))
