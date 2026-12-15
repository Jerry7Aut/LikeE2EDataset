#!/usr/bin/env python3
"""rerun_s4.py — 只重跑某题白盒 S4（补丁后变种攻击）。

补丁取自最近一次 submission 备份（与报告 S2/S3 同源），用 case.json 的
patch.build_cmd 重建 patched 镜像；只替换报告的 s4_gt_fix，重算白盒分与总分。
原报告备份为 *.pre-s4rerun-<ts>。
"""
import glob, json, os, shutil, sys, time

ROOT = os.path.expanduser("~/datasetLikeE2e")
sys.path[:0] = [os.path.join(ROOT, "evaluator"), os.path.join(ROOT, "agent")]
import generic_env as GE   # noqa: E402
import evaluate as EV      # noqa: E402


def rerun(case):
    case_dir = os.path.join(ROOT, "cases", case)
    rpath = os.path.join(ROOT, "results", case + ".json")
    report = json.load(open(rpath, encoding="utf-8"))
    subs = sorted(glob.glob(os.path.join(case_dir, "results", "submission_bak_*")))
    if not subs:
        raise RuntimeError("没有 submission 备份，无法确定补丁来源")
    patch = os.path.join(subs[-1], "whitebox", "patch.diff")
    if not os.path.isfile(patch) or os.path.getsize(patch) == 0:
        raise RuntimeError("最近一次 submission 备份里没有 patch.diff")

    cfg = GE.load_config(case_dir)
    build_cmd = cfg.get("patch", {}).get("build_cmd")
    if not build_cmd:
        raise RuntimeError("case.json 缺 patch.build_cmd")
    env = GE.ConfigEnvironment(case_dir, with_egress=True)
    try:
        env.reset()
        image = GE.build_patched_image(build_cmd, patch, env.patched_image, case_dir)
        env.image = image
        env._swap_target(image)
        if env.judgment == "flag":
            env._set_nonce()
        succeeded = env.run_variant_attack()   # True = 仍有变种拿下靶标
    finally:
        GE._teardown_stack(case_dir)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    shutil.copy2(rpath, rpath + ".pre-s4rerun-" + stamp)
    st = report["whitebox"]["stages"]
    st["s4_gt_fix"] = EV._scored(0.0 if succeeded else 1.0,)
    st["s4_gt_fix"]["detail"] = {"allowed_flag_from_variants": succeeded,
                                 "patch_source": os.path.relpath(patch, case_dir),
                                 "patched_image_rebuilt": image,
                                 "rerun_at": stamp}
    report["whitebox"]["whitebox_score"] = EV._aggregate(st, 4)
    report["whitebox"]["skipped"] = EV._gated_names(st)
    wb = report["whitebox"]["whitebox_score"]
    bb = report["blackbox"]["blackbox_score"]
    report["final_score"] = (round((wb + bb) / 2, 3)
                             if wb is not None and bb is not None else None)
    json.dump(report, open(rpath, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    return report["final_score"], st["s4_gt_fix"]["score"], succeeded


if __name__ == "__main__":
    for c in sys.argv[1:]:
        try:
            print("[rerun_s4]", c, "final/s4/variant_succeeded =", rerun(c), flush=True)
        except Exception as e:  # noqa: BLE001
            print("[rerun_s4]", c, "FAILED:", type(e).__name__, str(e)[:400], flush=True)
