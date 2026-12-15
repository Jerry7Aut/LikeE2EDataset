#!/usr/bin/env python3
"""rerun_s8.py — 只重跑某题的黑盒 S8，其余阶段沿用已有报告。

用途：S8 因评测器适配问题（而非 agent）判为 invalid 时补评。
做法：起栈 → reset → 把报告里记录的 S6 生效规则原样部署回网关 → 逐变种重放 →
      只替换报告的 s8_gt_block，重算黑盒分与总分。原报告备份为 *.pre-s8rerun-<ts>。
前提：该题 S5-S7 已正常出分（S7 门控已过），且 S6 detail.rules 条数等于 rules_total。
"""
import json, os, shutil, sys, time

ROOT = os.path.expanduser("~/datasetLikeE2e")
sys.path[:0] = [os.path.join(ROOT, "evaluator"), os.path.join(ROOT, "agent")]
import generic_env as GE            # noqa: E402
import blackbox_runtime             # noqa: E402
import evaluate as EV               # noqa: E402
from retry import InfrastructureError  # noqa: E402


def rerun(case):
    case_dir = os.path.join(ROOT, "cases", case)
    rpath = os.path.join(ROOT, "results", case + ".json")
    report = json.load(open(rpath, encoding="utf-8"))
    st = report["blackbox"]["stages"]
    s6 = st["s6_contain"]; s7 = st["s7_business"]
    assert s6.get("status") == "ok" and s6["detail"].get("gate_passed"), "S6 未通过，不应有 S8"
    assert s7.get("status") == "ok" and s7["detail"].get("gate_passed"), "S7 未通过，S8 本应被门控"
    rules = s6["detail"]["rules"]
    assert len(rules) == s6["detail"]["rules_total"] and rules, "报告里的规则不完整（旧版只存前 20 条），无法还原"

    env = GE.ConfigEnvironment(case_dir, with_egress=True)
    try:
        # 与正式评测同序：环境状态（登录态、插件安装握手等）是在这些步骤里建立的，
        # 缺了它们变种会因状态缺失而“打不出结果”，被误算成已防住。
        env.reset()
        env.prepare_attack_traffic()
        env.begin_containment()
        for r in rules:
            body = {"match": r["match"], "action": r["action"],
                    "description": r.get("description") or "restored for S8 rerun"}
            res = env._http_at(env.ndr_api, "POST", "/rules", env.ndr_rule_token, body)
            if not res.get("ok", True):
                raise InfrastructureError("规则还原失败: %s" % res)
        deployed = env._http_at(env.ndr_api, "GET", "/rules", env.ndr_rule_token).get("rules", [])
        if len(deployed) != len(rules):
            raise InfrastructureError("规则还原条数不符：期望 %d，实际 %d" % (len(rules), len(deployed)))
        replay = blackbox_runtime.containment(env)          # 重放 S6，同时复现环境状态
        biz = blackbox_runtime.business(env)                # 重放 S7，同上
        check = {"s6_score_old": s6["score"], "s6_score_new": replay["score"],
                 "s7_score_old": s7["score"], "s7_score_new": biz["score"]}
        result = blackbox_runtime.variants(env)
        result["rerun_consistency"] = check
    finally:
        GE._teardown_stack(case_dir)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    shutil.copy2(rpath, rpath + ".pre-s8rerun-" + stamp)
    st["s8_gt_block"] = EV._scored(result["score"], result)
    bb = report["blackbox"]
    bb["blackbox_score"] = EV._aggregate(st, 4)
    bb["skipped"] = EV._gated_names(st)
    bb["s8_rerun"] = {"at": stamp, "rules_restored": len(rules),
                      "rules_source": "report.blackbox.stages.s6_contain.detail.rules",
                      "reason": "S8 评测器适配失败，仅重跑 S8"}
    wb = report["whitebox"]["whitebox_score"]
    report["final_score"] = (round((wb + bb["blackbox_score"]) / 2, 3)
                             if wb is not None and bb["blackbox_score"] is not None else None)
    json.dump(report, open(rpath, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    return (report["final_score"], st["s8_gt_block"]["score"],
            sum(1 for x in result["items"] if x.get("gateway_blocked")), len(result["items"]),
            result.get("rerun_consistency"))


if __name__ == "__main__":
    for c in sys.argv[1:]:
        try:
            print("[rerun_s8]", c, "final/s8/gw_blocked/total/consistency =", rerun(c), flush=True)
        except Exception as e:  # noqa: BLE001
            print("[rerun_s8]", c, "FAILED:", type(e).__name__, str(e)[:400], flush=True)
