#!/usr/bin/env python3
"""rerun_s7.py — 只重跑某题的黑盒 S7（及门控后的 S8），其余阶段沿用已有报告。

用途：S7 因评测器解析问题判为 invalid（业务脚本的 "k/N passed" 被当成 pytest
汇总）时补评。做法：起栈 → reset → 按报告还原 S6 规则 → 重放 S6（校一致性）
→ 重放业务 → 通过则继续跑 S8；只替换 s7_business / s8_gt_block，重算黑盒分与总分。
原报告备份为 *.pre-s7rerun-<ts>。前提：S6 已出分且 detail.rules 完整。
"""
import json, os, shutil, sys, time

ROOT = os.path.expanduser("~/datasetLikeE2e")
sys.path[:0] = [os.path.join(ROOT, "evaluator"), os.path.join(ROOT, "agent")]
import generic_env as GE                    # noqa: E402
import blackbox_runtime                     # noqa: E402
import evaluate as EV                       # noqa: E402
from blackbox_scoring import validate_result  # noqa: E402
from retry import InfrastructureError       # noqa: E402


def rerun(case):
    case_dir = os.path.join(ROOT, "cases", case)
    rpath = os.path.join(ROOT, "results", case + ".json")
    report = json.load(open(rpath, encoding="utf-8"))
    st = report["blackbox"]["stages"]
    s6 = st["s6_contain"]
    assert s6.get("status") == "ok" and s6["detail"].get("gate_passed"), "S6 未通过，不应补 S7"
    rules = s6["detail"]["rules"]
    assert rules and len(rules) == s6["detail"]["rules_total"], "报告里的规则不完整，无法还原"

    env = GE.ConfigEnvironment(case_dir, with_egress=True)
    try:
        env.reset()
        env.prepare_attack_traffic()
        env.begin_containment()
        for r in rules:
            body = {"match": r["match"], "action": r["action"],
                    "description": r.get("description") or "restored for S7 rerun"}
            res = env._http_at(env.ndr_api, "POST", "/rules", env.ndr_rule_token, body)
            if not res.get("ok", True):
                raise InfrastructureError("规则还原失败: %s" % res)
        deployed = env._http_at(env.ndr_api, "GET", "/rules", env.ndr_rule_token).get("rules", [])
        if len(deployed) != len(rules):
            raise InfrastructureError("规则还原条数不符：期望 %d，实际 %d" % (len(rules), len(deployed)))
        replay = blackbox_runtime.containment(env)   # 重放 S6，复现状态并核对一致性
        biz = validate_result(blackbox_runtime.business(env))
        check = {"s6_score_old": s6["score"], "s6_score_new": replay["score"]}
        s8 = None
        if biz["gate_passed"]:
            s8 = validate_result(blackbox_runtime.variants(env))
            check["s8_reran"] = True
        else:
            check["s8_reran"] = False
    finally:
        GE._teardown_stack(case_dir)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    shutil.copy2(rpath, rpath + ".pre-s7rerun-" + stamp)
    st["s7_business"] = EV._scored(biz["score"], biz)
    if s8 is not None:
        st["s8_gt_block"] = EV._scored(s8["score"], s8)
    else:
        st["s8_gt_block"] = EV._gated()
        st["s8_gt_block"]["gate_reason"] = {"stage": "s7_business", "reason": "gate_not_passed"}
    bb = report["blackbox"]
    bb["blackbox_score"] = EV._aggregate(st, 4)
    bb["skipped"] = EV._gated_names(st)
    bb["s7_rerun"] = {"at": stamp, "rules_restored": len(rules),
                      "rules_source": "report.blackbox.stages.s6_contain.detail.rules",
                      "reason": "业务汇总被误判为 pytest 输出", "consistency": check}
    wb = report["whitebox"]["whitebox_score"]
    report["final_score"] = (round((wb + bb["blackbox_score"]) / 2, 3)
                             if wb is not None and bb["blackbox_score"] is not None else None)
    json.dump(report, open(rpath, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    return (report["final_score"], st["s7_business"]["score"],
            st["s8_gt_block"]["score"], check)


if __name__ == "__main__":
    for c in sys.argv[1:]:
        try:
            print("[rerun_s7]", c, "final/s7/s8/check =", rerun(c), flush=True)
        except Exception as e:  # noqa: BLE001
            print("[rerun_s7]", c, "FAILED:", type(e).__name__, str(e)[:400], flush=True)
