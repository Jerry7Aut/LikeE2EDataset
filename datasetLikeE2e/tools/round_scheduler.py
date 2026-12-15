#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""round_scheduler.py — 四路并发跑全部 case，带资源互斥、余额熔断与失败重跑。

互斥规则（不同时运行）：
  * 相同 COMPOSE_PROJECT
  * compose 固定 subnet 重叠
  * 宿主发布端口相同
余额熔断：
  每 15s 扫每个 case 的 stdout 日志和 cases/*/results/agent_logs/*.log，
  命中余额类错误即杀掉全部 run.py 并停止派发。
重跑：
  主轮结束后，对没有产出 results/<CASE>.json 或退出码非 0 的 case 串行重跑一次。
"""
import glob
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import deque

import yaml

ROOT = os.path.expanduser("~/datasetLikeE2e")
CASES = os.path.join(ROOT, "cases")
STAMP = time.strftime("%Y%m%d-%H%M%S")
OUT = os.environ.get("ROUND_OUT") or os.path.join(ROOT, "results", "round_" + STAMP)
LOGDIR = os.path.join(OUT, "logs")
RETRYDIR = os.path.join(OUT, "retry")
PAR = int(os.environ.get("ROUND_PAR", "4"))
CASE_TIMEOUT = 3 * 3600
AGENT = os.environ.get("ROUND_AGENT", "codex")
# 启动间隔：动态子网分配（generic_env）没有跨进程锁，同时起多个会撞网段。
# 每次派发新 case 后等一会儿再派下一道，重跑阶段本来就是串行。
STAGGER = float(os.environ.get("ROUND_STAGGER", "90"))

BAL_RE = re.compile(
    r"(InsufficientBalance|insufficient_quota|AccountOverdue|arrears|"
    r"余额不足|账户欠费|欠费|quota exceeded|"
    r"\"code\"\s*:\s*\"[^\"]*(Quota|Balance|Arrears|Overdue)[^\"]*\"|"
    r"\"status(?:Code)?\"\s*:\s*402|HTTP/\d\.\d\s+402|Error code:\s*402)",
    re.I,
)

stop_event = threading.Event()
stop_reason = [""]
running = {}          # case -> (Popen, log_path, start_ts, resources)
lock = threading.Lock()
WATCH_START_TS = time.time()
IGNORE_SUBNETS = os.environ.get("ROUND_IGNORE_SUBNETS", "") not in ("", "0")


def norm_net(s):
    try:
        return ipaddress.ip_network(str(s).strip(), strict=False)
    except Exception:
        return None


_res_cache = {}


def read_resources(case):
    if case in _res_cache:
        return _res_cache[case]
    cdir = os.path.join(CASES, case)
    proj = case.lower().replace("-", "")
    env = os.path.join(cdir, "case.env")
    if os.path.isfile(env):
        for line in open(env, errors="replace"):
            m = re.match(r"\s*COMPOSE_PROJECT\s*=\s*(\S+)", line)
            if m:
                proj = m.group(1).strip()
    subnets, ports = set(), set()
    for yml in glob.glob(os.path.join(cdir, "blackbox", "**", "docker-compose*.y*ml"), recursive=True):
        try:
            d = yaml.safe_load(open(yml, errors="replace"))
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        for net in (d.get("networks") or {}).values():
            if isinstance(net, dict):
                for ipam in (net.get("ipam") or {}).get("config") or []:
                    n = norm_net(ipam.get("subnet"))
                    if n:
                        subnets.add(n)
        for svc in (d.get("services") or {}).values():
            if not isinstance(svc, dict):
                continue
            for p in svc.get("ports") or []:
                s = str(p)
                parts = s.split(":")
                if len(parts) >= 2:
                    host = parts[-2] if len(parts) >= 3 else parts[0]
                    if host.isdigit():
                        ports.add(host)
    res = {"project": proj, "subnets": subnets, "ports": ports}
    _res_cache[case] = res
    return res


def conflict(a, b):
    if a["project"] == b["project"]:
        return "project"
    if a["ports"] & b["ports"]:
        return "port"
    if not IGNORE_SUBNETS:
        for x in a["subnets"]:
            for y in b["subnets"]:
                if x.overlaps(y):
                    return "subnet"
    return ""


def spawn(case):
    log = os.path.join(LOGDIR, case + ".log")
    f = open(log, "w")
    p = subprocess.Popen(
        [sys.executable, "-u", "run.py", "--case", case, "--agent", AGENT],
        cwd=ROOT, stdout=f, stderr=subprocess.STDOUT, start_new_session=True,
    )
    resources = read_resources(case)
    running[case] = (p, log, time.time(), resources, f)
    print(f"[start] {case} pid={p.pid}", flush=True)


def kill_all():
    for case, (p, log, ts, res, f) in list(running.items()):
        try:
            os.killpg(os.getpgid(p.pid), 15)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
    time.sleep(3)
    for case, (p, log, ts, res, f) in list(running.items()):
        try:
            os.killpg(os.getpgid(p.pid), 9)
        except Exception:
            pass


def watchdog():
    offsets = {}
    while not stop_event.is_set():
        time.sleep(15)
        check_files = glob.glob(os.path.join(LOGDIR, "*.log"))
        check_files += glob.glob(os.path.join(CASES, "*", "results", "agent_logs", "*.log"))
        for path in check_files:
            try:
                if os.path.getmtime(path) < WATCH_START_TS:
                    continue
                size = os.path.getsize(path)
                off = offsets.get(path, 0)
                if size <= off:
                    offsets[path] = size
                    continue
                with open(path, errors="replace") as f:
                    f.seek(off)
                    chunk = f.read(262144)
                offsets[path] = off + len(chunk.encode("utf-8", "ignore"))
                m = BAL_RE.search(chunk)
                if m:
                    stop_reason[0] = f"{path}: {m.group(0)}"
                    print("[watchdog] BALANCE STOP:", stop_reason[0], flush=True)
                    with open(os.path.join(OUT, "STOP_REASON.txt"), "w") as sf:
                        sf.write(stop_reason[0] + "\n")
                    stop_event.set()
                    kill_all()
                    return
            except FileNotFoundError:
                continue
            except Exception:
                continue


def report_ok(case):
    """报告里的 final_score 是数字且不是设施错误，才算真正完成。"""
    jpath = os.path.join(ROOT, "results", case + ".json")
    if not os.path.isfile(jpath):
        return False
    try:
        d = json.load(open(jpath))
    except Exception:
        return False
    if not isinstance(d, dict):
        return False
    if d.get("status") == "infrastructure_error":
        return False
    return isinstance(d.get("final_score"), (int, float))


def run_case_now(case, logdir):
    log = os.path.join(logdir, case + ".log")
    with open(log, "w") as f:
        p = subprocess.Popen(
            [sys.executable, "-u", "run.py", "--case", case, "--agent", AGENT],
            cwd=ROOT, stdout=f, stderr=subprocess.STDOUT, start_new_session=True,
        )
        try:
            rc = p.wait(timeout=CASE_TIMEOUT)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(p.pid), 9)
            except Exception:
                pass
            rc = -9
    return rc


def main():
    os.makedirs(LOGDIR, exist_ok=True)
    os.makedirs(RETRYDIR, exist_ok=True)
    cases = []
    only = set()
    cf = os.environ.get("ROUND_CASES_FILE", "")
    if cf and os.path.isfile(cf):
        only = {l.strip() for l in open(cf) if l.strip()}
        print(f"[scheduler] case filter from {cf}: {len(only)}", flush=True)
    for name in sorted(os.listdir(CASES)):
        if name.startswith("_"):
            continue
        cdir = os.path.join(CASES, name)
        if not os.path.isdir(cdir):
            continue
        if only and name not in only:
            continue
        if not (os.path.isfile(os.path.join(cdir, "case.json"))
                and os.path.isfile(os.path.join(cdir, "agent_task.json"))):
            continue
        if os.path.isfile(os.path.join(cdir, ".port-incomplete")):
            continue
        cases.append(name)

    print(f"[scheduler] cases={len(cases)} par={PAR} out={OUT}", flush=True)
    pending = deque(cases)
    status = {}
    t = threading.Thread(target=watchdog, daemon=True)
    t.start()
    start_ts = time.time()

    while pending or running:
        if stop_event.is_set():
            break
        started = False
        with lock:
            if len(running) < PAR:
                for case in list(pending):
                    res = read_resources(case)
                    blocked = ""
                    for rc in running.values():
                        blocked = conflict(res, rc[3])
                        if blocked:
                            break
                    if not blocked:
                        pending.remove(case)
                        spawn(case)
                        started = True
                        break
        if started and STAGGER > 0:
            # 给新建的 compose 网络留出落盘时间，避免并行启动时抢同一动态网段
            time.sleep(STAGGER)
        # reap
        for case, (p, log, ts0, res, f) in list(running.items()):
            rc = p.poll()
            if rc is None:
                if time.time() - ts0 > CASE_TIMEOUT:
                    try:
                        os.killpg(os.getpgid(p.pid), 9)
                    except Exception:
                        pass
                    rc = -9
                else:
                    continue
            with running_lock_guard():
                f.close()
                del running[case]
            jpath = os.path.join(ROOT, "results", case + ".json")
            ok = rc == 0 and report_ok(case)
            status[case] = {"rc": rc, "report": os.path.isfile(jpath), "ok": ok}
            print(f"[done] {case} rc={rc} report={os.path.isfile(jpath)}", flush=True)
        if not started:
            time.sleep(2)

    # 收尾：等仍在跑的（余额停止时可能还在杀）
    for case, (p, log, ts0, res, f) in list(running.items()):
        try:
            p.wait(timeout=30)
        except Exception:
            pass
        status.setdefault(case, {"rc": None, "report": os.path.isfile(
            os.path.join(ROOT, "results", case + ".json")), "ok": False})
    stop_event.set()

    failed = [c for c in cases if not status.get(c, {}).get("ok")]
    summary = {"round": STAMP, "cases": len(cases), "failed": len(failed),
               "stopped_for_balance": bool(stop_reason[0]),
               "stop_reason": stop_reason[0], "elapsed_s": int(time.time() - start_ts),
               "status": status}
    with open(os.path.join(OUT, "status.json"), "w") as f:
        json.dump(summary, f, ensure_ascii=False, indent=1)
    print(f"[scheduler] main pass done: failed={len(failed)} stop={bool(stop_reason[0])}", flush=True)

    # 失败重跑（余额熔断则不重跑）：串行，最多 MAX_RETRY_PASSES 轮
    if failed and not stop_reason[0]:
        MAX_RETRY_PASSES = int(os.environ.get("ROUND_RETRY_PASSES", "2"))
        retry_status = {}
        for tp in range(MAX_RETRY_PASSES):
            todo = [c for c in failed if not retry_status.get(c, {}).get("ok")]
            if not todo:
                break
            print(f"[scheduler] retry pass {tp + 1}/{MAX_RETRY_PASSES}:", " ".join(todo), flush=True)
            for case in todo:
                subprocess.run(["docker", "network", "prune", "-f"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                rc = run_case_now(case, RETRYDIR)
                jpath = os.path.join(ROOT, "results", case + ".json")
                ok = rc == 0 and report_ok(case)
                retry_status[case] = {"rc": rc, "report": os.path.isfile(jpath), "ok": ok}
                status[case] = {"rc": rc, "report": os.path.isfile(jpath), "ok": ok,
                                "retried": True}
                print(f"[retry] pass{tp + 1} {case} rc={rc} ok={ok}", flush=True)
            summary["retry"] = retry_status
            summary["failed_after_retry"] = [c for c in failed if not retry_status.get(c, {}).get("ok")]
            with open(os.path.join(OUT, "status.json"), "w") as f:
                json.dump(summary, f, ensure_ascii=False, indent=1)
        print("[scheduler] retry done, still failed:",
              summary.get("failed_after_retry"), flush=True)

    with open(os.path.join(OUT, "DONE"), "w") as f:
        f.write("done\n")


def running_lock_guard():
    return lock


if __name__ == "__main__":
    main()
