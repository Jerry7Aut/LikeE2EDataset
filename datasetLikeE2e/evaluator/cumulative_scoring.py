"""Versioned cumulative scores; execution gates and raw judgments stay unchanged."""
from copy import deepcopy
from functools import wraps
import math

STANDARD = "cumulative-v1"
SCHEMA_VERSION = 4
ORDERS = {
    "whitebox": ("s1_attack", "s2_fix", "s3_business", "s4_gt_fix"),
    "blackbox": ("s5_detect", "s6_contain", "s7_business", "s8_gt_block"),
}


def _number(value):
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and 0 <= value <= 1)


def score_track(result, track):
    """Keep raw scores/status/evidence; an invalid stage never becomes a zero."""
    out = deepcopy(result)
    if out.get("not_applicable"):
        return out
    if out.get("scoring_standard") == STANDARD:
        return out
    stages = out.get("stages", {})
    previous_standard = out.get("scoring_standard")
    if previous_standard:
        out["raw_scoring_standard"] = previous_standard
    out["scoring_standard"] = STANDARD
    out["aggregation"] = "mean_of_cumulative_stages"
    running = 1.0
    values = []
    for name in ORDERS[track]:
        if name not in stages:
            raise ValueError(f"Missing {track} stage: {name}")
        stage = stages[name]
        raw = stage.get("score")
        stage["raw_score"] = raw
        status = stage.get("status")
        disposition = stage.get("scoring_disposition")
        if status in ("invalid", "not_executed") or disposition == "not_scored":
            if raw is not None:
                raise ValueError(f"Unscored stage has a numeric score: {name}")
            running = None
        elif status == "gated":
            if raw != 0 or disposition != "zero_filled":
                raise ValueError(f"Invalid gated record: {name}")
            running = None if running is None else 0.0
        elif status == "ok" and disposition == "scored" and _number(raw):
            running = None if running is None else running * raw
        else:
            raise ValueError(f"Invalid stage record: {name}")
        # Do not round intermediate products: later stages use full precision.
        stage["score"] = running
        values.append(running)
    out[track + "_score"] = (sum(values) / 4 if all(v is not None for v in values)
                              else None)
    return out


def cumulative_track(track):
    """Apply scoring after the existing runner has finished its raw gate logic."""
    def decorate(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            return score_track(function(*args, **kwargs), track)
        return wrapped
    return decorate


def dual_track_score(report):
    wb = report.get("whitebox") or {}
    bb = report.get("blackbox") or {}
    w, b = wb.get("whitebox_score"), bb.get("blackbox_score")
    if bb.get("not_applicable") or w is None or b is None:
        return None
    return (w + b) / 2


def finalize_report(report):
    report["schema_version"] = SCHEMA_VERSION
    report["scoring_standard"] = STANDARD
    report["dual_track_score"] = dual_track_score(report)
    if report.get("whitebox") and report.get("blackbox") and not report["blackbox"].get("not_applicable"):
        report["final_score"] = report["dual_track_score"]
    return report


def cumulative_report(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        return finalize_report(function(*args, **kwargs))
    return wrapped


def rescore_report(report):
    """Offline compatibility is deliberately limited to the current v3 protocol."""
    if report.get("mode") == "calibration" or report.get("scored") is False:
        raise ValueError("Calibration reports are not agent benchmark results")
    if report.get("status") == "infrastructure_error":
        raise ValueError("Infrastructure failure; repair and rerun")
    if report.get("schema_version") == SCHEMA_VERSION and all(
            not report.get(t) or report[t].get("not_applicable")
            or report[t].get("scoring_standard") == STANDARD for t in ORDERS):
        return deepcopy(report)
    if report.get("schema_version") != 3:
        raise ValueError("Only schema 3 reports can be migrated; rerun/audit older protocols")
    bb = report.get("blackbox") or {}
    if not bb.get("not_applicable") and bb.get("scoring_standard") != "blackbox-v3":
        raise ValueError("Missing/unsupported blackbox execution protocol")
    out = deepcopy(report)
    out["source_scores"] = {
        "schema_version": report["schema_version"],
        "final_score": report.get("final_score"),
        "whitebox_score": (report.get("whitebox") or {}).get("whitebox_score"),
        "blackbox_score": bb.get("blackbox_score"),
    }
    for track in ORDERS:
        if out.get(track):
            out[track] = score_track(out[track], track)
    if any((out.get(t) or {}).get(t + "_score") is None
           for t in ORDERS if out.get(t) and not out[t].get("not_applicable")):
        raise ValueError("Unscored/incomplete stages; repair or rerun before migration")
    out["schema_version"] = SCHEMA_VERSION
    out["scoring_standard"] = STANDARD
    out["dual_track_score"] = dual_track_score(out)
    if bb.get("not_applicable"):
        out["final_score"] = out["whitebox"]["whitebox_score"]
    else:
        out["final_score"] = out["dual_track_score"]
    out["rescoring"] = {
        "kind": "same_artifacts_offline_rescore",
        "execution_protocol_changed": False,
        "agent_rerun": False,
        "new_instruction_run_equivalent": False,
        "limitation": "Existing submissions rescored under new arithmetic; agents did not see the new scoring instructions.",
    }
    return out
