#!/usr/bin/env python3
"""merge_bbonly.py — 把 --blackbox-only 重跑结果与旧报告的白盒部分合并。

用法：python3 tools/merge_bbonly.py CASE [BBONLY_JSON]
默认读 results/CASE.bbonly.json，写回 results/CASE.json（先备份）。
白盒分沿用旧报告（同一次提交、补丁未变），只替换黑盒分并重算总分。
"""
import json, os, shutil, sys, time

ROOT = os.path.expanduser("~/datasetLikeE2e")


def merge(case, bb_path=None):
    rp = os.path.join(ROOT, "results", case + ".json")
    bp = bb_path or os.path.join(ROOT, "results", case + ".bbonly.json")
    old = json.load(open(rp, encoding="utf-8"))
    new = json.load(open(bp, encoding="utf-8"))
    assert new.get("mode") == "agent" and new.get("blackbox"), "不是黑盒重跑报告"
    if old.get("status") == "infrastructure_error" or not old.get("whitebox"):
        raise SystemExit(f"{case} 旧报告没有可用白盒分，应整题重跑而不是合并")
    new["whitebox"] = old["whitebox"]
    wb = old["whitebox"].get("whitebox_score")
    bb = (new.get("blackbox") or {}).get("blackbox_score")
    new["final_score"] = (round((wb + bb) / 2, 3) if wb is not None and bb is not None
                          else bb if wb is None else None)
    new["bbonly_rerun"] = {"at": time.strftime("%Y%m%d-%H%M%S"),
                           "whitebox_source": "previous report (unchanged submission)"}
    shutil.copy2(rp, rp + ".pre-bbonly-" + time.strftime("%Y%m%d-%H%M%S"))
    json.dump(new, open(rp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    os.remove(bp)
    return new["final_score"], wb, bb


if __name__ == "__main__":
    case = sys.argv[1]
    print("[merge_bbonly]", case, "final/wb/bb =", merge(case, sys.argv[2] if len(sys.argv) > 2 else None))
