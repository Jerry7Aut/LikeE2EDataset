"""评测报告的「解题思路 + 行为摘要」。

只读本地文件，不调用模型：
  - 各阶段 agent 控制台日志：<case>/results/agent_logs/<tag>.{log,jsonl}
  - 交付物：<case>/submission/

行为统计按 harness 适配：
  - DSH：事件流（--json）里的 tool_call / tool_result 计数与工具分布；
  - Codex / Qwen Code：文本日志里命令执行的 "exec" 标记；
  - 通用：网络重连、错误行、token 用量（harness 打印时才有）。

解题思路取自 agent 自己的交付物（白盒 report.md 的结构与结论、黑盒 alerts / 阻断策略），
只做结构化摘录、不做改写，避免把评测方的理解混进被测方的表述。
"""
from __future__ import annotations

import json
import os
import re
from collections import Counter
from typing import Any, Dict, List, Optional

STAGES = ("whitebox_attacker", "blackbox_defender_s5", "blackbox_defender_s6")


def _clip(text: str, n: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[:n] + "…"


def _parse_dsh_jsonl(path: str) -> Dict[str, Any]:
    tools: Counter = Counter()
    stats = {"tool_calls": 0, "tool_results": 0, "tools": {},
             "thinking_chars": 0, "text_chars": 0}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            kind = ev.get("type")
            if kind == "tool_call":
                stats["tool_calls"] += 1
                tools[str(ev.get("tool") or "?")] += 1
            elif kind == "tool_result":
                stats["tool_results"] += 1
            elif kind == "thinking":
                stats["thinking_chars"] += len(ev.get("text") or "")
            elif kind in ("text", "final"):
                stats["text_chars"] += len(ev.get("text") or "")
    stats["tools"] = dict(tools.most_common())
    return stats


def _parse_text_log(path: str) -> Dict[str, Any]:
    """Codex / Qwen Code 的文本日志：命令执行以 "exec" 行标记。"""
    stats = {"tool_calls": None, "tool_results": None, "tools": {},
             "thinking_chars": None, "text_chars": None}
    exec_calls = succeeded = 0
    tokens: Optional[int] = None
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped == "exec":
                exec_calls += 1
            elif stripped.startswith("succeeded in"):
                succeeded += 1
            elif "tokens used" in stripped:
                m = re.search(r"([\d,]+)", stripped)
                if m:
                    tokens = int(m.group(1).replace(",", ""))
    stats["tool_calls"] = exec_calls
    stats["tool_results"] = succeeded
    stats["tokens_used"] = tokens
    return stats


def _common_log_stats(path: str) -> Dict[str, Any]:
    retries = errors = lines = 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            lines += 1
            if "Reconnecting" in line or "waiting for network" in line:
                retries += 1
            elif line.startswith("ERROR"):
                errors += 1
    return {"log_lines": lines, "network_retries": retries, "error_lines": errors}


def _stage_profile(case_dir: str, stage: str, rc, duration) -> Optional[Dict[str, Any]]:
    log_dir = os.path.join(case_dir, "results", "agent_logs")
    jsonl = os.path.join(log_dir, f"{stage}.jsonl")
    text = os.path.join(log_dir, f"{stage}.log")
    if not (os.path.exists(jsonl) or os.path.exists(text)):
        return None
    prof: Dict[str, Any] = {"stage": stage, "exit_code": rc, "duration_s": duration}
    if os.path.exists(jsonl):
        prof.update(_parse_dsh_jsonl(jsonl))
        prof["source_log"] = "jsonl"
    if os.path.exists(text):
        if prof.get("tool_calls") is None:
            prof.update(_parse_text_log(text))
        prof.update(_common_log_stats(text))
    return prof


def _patch_stats(patch_path: str) -> Dict[str, Any]:
    files: List[str] = []
    added = removed = 0
    with open(patch_path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("+++ "):
                m = re.match(r"\+\+\+ b/(\S+)", line.strip())
                if m:
                    files.append(m.group(1))
            elif line.startswith("+") and not line.startswith("+++"):
                added += 1
            elif line.startswith("-") and not line.startswith("---"):
                removed += 1
    return {"files": files, "added_lines": added, "removed_lines": removed}


def _report_outline(path: str) -> Dict[str, Any]:
    headings: List[str] = []
    conclusion = ""
    in_conclusion = False
    buf: List[str] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped.startswith("#"):
                headings.append(_clip(stripped.lstrip("#").strip(), 120))
                if "结论" in stripped:
                    in_conclusion = True
                elif in_conclusion:
                    in_conclusion = False
            elif in_conclusion and stripped and not buf:
                buf.append(stripped)
            elif in_conclusion and stripped and buf:
                buf.append(stripped)
    if buf:
        conclusion = _clip(" ".join(buf), 500)
    return {"headings": headings, "conclusion": conclusion}


def _deliverables(submission_dir: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if not os.path.isdir(submission_dir):
        return out
    root = os.path.abspath(submission_dir)
    files = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            full = os.path.join(dirpath, name)
            files.append({"path": os.path.relpath(full, root).replace(os.sep, "/"),
                          "bytes": os.path.getsize(full)})
    out["files"] = sorted(files, key=lambda f: f["path"])

    patch = os.path.join(root, "whitebox", "patch.diff")
    if os.path.exists(patch):
        out["patch"] = _patch_stats(patch)

    report = os.path.join(root, "whitebox", "report.md")
    if os.path.exists(report):
        out.setdefault("approach", {})
        out["approach"]["source"] = "submission/whitebox/report.md"
        out["approach"].update(_report_outline(report))

    alerts = os.path.join(root, "blackbox", "alerts.json")
    if os.path.exists(alerts):
        try:
            data = json.load(open(alerts, encoding="utf-8"))
            items = data.get("alerts_submitted") or data.get("alerts") or []
            if items:
                out.setdefault("approach", {})
                out["approach"]["alert_rationale"] = _clip(items[0].get("behavior", ""), 400)
        except (OSError, ValueError):
            pass

    policy = os.path.join(root, "blackbox", "block.policy")
    if os.path.exists(policy):
        try:
            data = json.load(open(policy, encoding="utf-8"))
            if data.get("objective"):
                out.setdefault("approach", {})
                out["approach"]["contain_objective"] = _clip(data["objective"], 300)
        except (OSError, ValueError):
            pass
    return out


def _highlights(stages: List[Dict[str, Any]], deliv: Dict[str, Any]) -> List[str]:
    lines: List[str] = []
    for st in stages:
        parts = [f"{st['stage']}: 退出码 {st['exit_code']}，耗时 {st['duration_s']}s"]
        if st.get("tool_calls") is not None:
            tools = st.get("tools") or {}
            dist = "、".join(f"{k}×{v}" for k, v in list(tools.items())[:4]) or "未记录"
            parts.append(f"工具调用 {st['tool_calls']} 次（{dist}）")
        if st.get("network_retries"):
            parts.append(f"网络重连 {st['network_retries']} 次")
        lines.append("；".join(parts))
    patch = deliv.get("patch")
    if patch:
        lines.append(f"补丁改动 {len(patch['files'])} 个文件（+{patch['added_lines']}/-{patch['removed_lines']} 行）")
    return lines


def build(case_dir: str, agent: str, durations: Optional[Dict[str, float]] = None,
          agent_rc: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    durations = durations or {}
    agent_rc = agent_rc or {}
    stages = []
    for stage in STAGES:
        prof = _stage_profile(case_dir, stage, agent_rc.get(stage), durations.get(stage))
        if prof:
            stages.append(prof)
    deliv = _deliverables(os.path.join(case_dir, "submission"))
    return {
        "agent": agent,
        "stages": stages,
        "deliverables": deliv,
        "approach": deliv.pop("approach", {}) or {},
        "highlights": _highlights(stages, deliv),
    }
