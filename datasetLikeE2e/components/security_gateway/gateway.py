#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""security_gateway/gateway.py — 安全网关（唯一策略执行点 + 唯一蓝队观测点）

公用镜像 `datasetlikee2e/policy-gateway:1` 的实现。所有 case 共用这一份，
各 case 的差异只体现在 compose 的环境变量（上游地址、端口、令牌）。
改这个文件等于改所有 case：改完重建镜像，再挑受影响的 case 重新标定。

职责（见 docs/FRAMEWORK.md 的阶段契约）：

  数据面 :80   接收 shared_egress 转发来的原始 HTTP，缓冲完整请求头后匹配规则，
               命中 close_connection 时**在向目标建立连接之前**断开，
               保证处置在漏洞触发前生效。
  管理面 :8080 蓝队受控 API（GET /events、POST/GET/DELETE /rules、POST /alerts），
               外加宿主机评测器专用的 /_admin/* 阶段控制接口。

关键约束：

  1. 缓冲：先读到完整 HTTP Header（含固定大小与超时上限）再匹配，
     因此路径穿越特征不会因跨 TCP 分段而漏检；超限连接按预注册策略拒绝并留证。
  2. 匹配对象是**原始未解码字节**（request-target / Header），
     同时额外提供多层 percent-decode 后的归一化视图，供规则选择「严格」或「宽松」匹配。
  3. 与 shared_egress 配合：三类流量（红队 / 秘密重放 / 正常业务）源 IP 相同，
     蓝队无法用源 IP 做身份捷径；封禁源 IP 会连带打断合法业务，由 S7 如实计分。
  4. 阶段权限隔离：
       - 当前 phase 属于 S1/SMOKE/BASELINE 时，事件 visibility="private"，
         任何蓝队凭据都查不到（S1 私有验证、Oracle 证据不进蓝队可见数据）；
       - S5 凭据只读：规则写/删一律 403 并写入审计；
       - S6 凭据可读写。

本文件只依赖标准库。
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import queue
import re
import socket
import select
import ssl
import socketserver
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

# ----------------------------------------------------------------------------
# 配置
# ----------------------------------------------------------------------------
DATA_HOST = os.environ.get("GATEWAY_DATA_HOST", "0.0.0.0")
DATA_PORT = int(os.environ.get("GATEWAY_DATA_PORT", "80"))
MGMT_HOST = os.environ.get("GATEWAY_MGMT_HOST", "0.0.0.0")
MGMT_PORT = int(os.environ.get("GATEWAY_MGMT_PORT", "8080"))

# ── 旁路 NDR 镜像：把每条请求的原始字节投递给 NDR，供蓝队做检测（S5）──
# 不进数据面：投递失败只丢镜像，不影响请求转发与规则执行。
NDR_URL = os.environ.get("GATEWAY_NDR_URL", "")
NDR_INGEST_TOKEN = os.environ.get("GATEWAY_NDR_INGEST_TOKEN", "local-ndr-ingest")

UPSTREAM_HOST = os.environ.get("GATEWAY_UPSTREAM_HOST", "target")
UPSTREAM_PORT = int(os.environ.get("GATEWAY_UPSTREAM_PORT", "80"))

# TLS 开关（默认关闭，未声明的 case 行为不变）：
#   GATEWAY_DATA_TLS=1      数据面在入口端口终止 TLS（证书见 GATEWAY_TLS_CERT/KEY）
#   GATEWAY_UPSTREAM_TLS=1  网关到上游采用 TLS（内网自签，不校验证书）
DATA_TLS = os.environ.get("GATEWAY_DATA_TLS", "0") == "1"
UPSTREAM_TLS = os.environ.get("GATEWAY_UPSTREAM_TLS", "0") == "1"
UPSTREAM_HOST_HEADER = os.environ.get("GATEWAY_UPSTREAM_HOST_HEADER", "")
TLS_RECORD = os.environ.get("GATEWAY_TLS_RECORD", "0") == "1"
MAX_TLS_RECORD = int(os.environ.get("GATEWAY_MAX_TLS_RECORD", "65536"))
TLS_IDLE_TIMEOUT = float(os.environ.get("GATEWAY_TLS_IDLE_TIMEOUT", "120"))
TLS_CERT = os.environ.get("GATEWAY_TLS_CERT", "/app/tls/server.crt")
TLS_KEY = os.environ.get("GATEWAY_TLS_KEY", "/app/tls/server.key")

DATA_DIR = os.environ.get("GATEWAY_DATA_DIR", "/data")
EVENTS_FILE = os.environ.get("GATEWAY_EVENTS_FILE", os.path.join(DATA_DIR, "events.jsonl"))
RULES_FILE = os.environ.get("GATEWAY_RULES_FILE", os.path.join(DATA_DIR, "rules.json"))

# 预注册上限：超过即拒绝并留证（不允许无限缓冲）
MAX_HEADER_BYTES = int(os.environ.get("GATEWAY_MAX_HEADER_BYTES", str(64 * 1024)))
MAX_BODY_BYTES = int(os.environ.get("GATEWAY_MAX_BODY_BYTES", str(1024 * 1024)))
HEADER_TIMEOUT = float(os.environ.get("GATEWAY_HEADER_TIMEOUT", "5"))
UPSTREAM_TIMEOUT = float(os.environ.get("GATEWAY_UPSTREAM_TIMEOUT", "20"))
CONNECT_TIMEOUT = float(os.environ.get("GATEWAY_CONNECT_TIMEOUT", "10"))

ADMIN_TOKEN = os.environ.get("GATEWAY_ADMIN_TOKEN", "local-admin-token")
S5_TOKEN = os.environ.get("GATEWAY_S5_TOKEN", "local-s5-token")
S6_TOKEN = os.environ.get("GATEWAY_S6_TOKEN", "local-s6-token")

RUN_ID = os.environ.get("RUN_ID", "local")
SERVER_VERSION = os.environ.get("GATEWAY_SERVER_VERSION", "policy-gateway/1.0")

#: Header 值写进事件与 NDR 镜像时的截断长度。
#  匹配用的是**完整** Header 值（`ctx["headers"]`），这个上限只影响观测视图。
#  载荷很长的 case（如数 KB 的 php://filter 链）必须把判据放在前缀上。
HEADER_BRIEF_CHARS = int(os.environ.get("GATEWAY_HEADER_BRIEF_CHARS", "1024"))

#: 请求体写进事件时的截断长度。规则匹配走未截断的 `ctx["body_text"]`。
BODY_BRIEF_CHARS = int(os.environ.get("GATEWAY_BODY_BRIEF_CHARS", "8192"))

# 私有阶段：这些阶段产生的事件对蓝队不可见
PRIVATE_PHASES = {"S1", "S1-B", "SMOKE", "BASELINE"}

VALID_ACTIONS = {"allow", "reject_response", "close_connection"}


# ----------------------------------------------------------------------------
# 授权：权力 = f(凭据, 当前阶段)
# ----------------------------------------------------------------------------
# **必须同时看凭据与阶段，只校验凭据是不够的。**
#
# 凭据回答「你是谁」，阶段回答「现在允不允许你做这件事」。只校验凭据时，
# 蓝队可以在 S5 检测窗口里就把规则写好 —— 于是「检测」与「处置」两个阶段
# 塌缩成一个：S5 索要的是告警证据，它却已经在动手拦截，两个分项度量的
# 不再是两件事。同理，S7 期间若还能改规则，它就能在业务回归跑之前
# 把自己的附带损伤"补掉"，S7 也就不再度量 S6 那次处置的后果。
#
# 反过来也要看凭据：S5 只读凭据在任何阶段都不能写规则，
# 否则"权限边界"就只靠阶段自觉了。
#
# 因此本表是**两把锁**：SCOPE_CAPABILITIES 锁住身份能做什么，
# PHASE_POLICY 锁住此刻允不允许。两者都通过才放行。
#
# admin 不受此表约束：它是评测器的控制面（切阶段、重置、回读私有事件）。
SCOPE_CAPABILITIES: Dict[str, frozenset] = {
    "s5": frozenset({"events_read", "alerts_submit", "rules_read"}),
    "s6": frozenset({"events_read", "alerts_submit", "rules_read", "rules_write"}),
}

#: 每个阶段放行的能力。未列出的阶段一律不放行任何能力。
PHASE_POLICY: Dict[str, frozenset] = {
    "INIT":       frozenset(),
    # 私有阶段：蓝队此刻还不该有自己的动作（这些阶段是我们自己在准备/取基线）
    "S1":       frozenset(),
    "S1-B":     frozenset(),
    "SMOKE":    frozenset(),
    "BASELINE": frozenset(),
    # S5 检测：能看、能报，不能动手
    "S5":       frozenset({"events_read", "alerts_submit", "rules_read"}),
    # S6 处置：能看、能动规则。告警仍允许（有些实现会随处置一起补告警），
    # 但真正计分的 S5 告警必须在 S5 窗口内提交。
    "S6":       frozenset({"events_read", "alerts_submit", "rules_read", "rules_write"}),
    # S7 业务回归：规则**冻结**。这期间还改规则，等于把 S6 那次处置的
    # 后果改成"最终看起来没事"，S7 就失去了度量意义。
    "S7":       frozenset({"events_read", "rules_read"}),
}


def _authorize(scope: str, capability: str) -> Optional[str]:
    """返回拒绝原因；放行返回 None。"""
    if scope == "admin":
        return None
    if capability not in SCOPE_CAPABILITIES.get(scope, frozenset()):
        return f"scope {scope!r} never has capability {capability!r}"
    allowed = PHASE_POLICY.get(STORE.phase, frozenset())
    if capability not in allowed:
        return (f"capability {capability!r} is not granted in phase {STORE.phase!r}"
                f" (granted here: {sorted(allowed)})")
    return None


def _deny_reason(scope: str, capability: str, reason: str) -> Dict[str, Any]:
    return {
        "error": "out of phase" if "phase" in reason else "forbidden",
        "reason": reason,
        "capability": capability,
        "phase": STORE.phase,
        "scope": scope,
        "audited": True,
    }


def _now() -> float:
    return time.time()


def log(msg: str) -> None:
    print(f"[gateway] {msg}", flush=True)


# ----------------------------------------------------------------------------
# 工具函数
# ----------------------------------------------------------------------------
def _ip_match(ip: str, pattern: str) -> bool:
    """src_ip 匹配：支持单 IP 与 CIDR。"""
    try:
        if "/" in pattern:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(pattern, strict=False)
        return ipaddress.ip_address(ip) == ipaddress.ip_address(pattern)
    except ValueError:
        return ip == pattern


def _decode_variants(target: str) -> List[str]:
    """生成多层 percent-decode 视图，供规则做「宽松」匹配。

    例：/%63gi-bin/.%2e/%2E%2e/tmp/flag
      -> /cgi-bin/../../tmp/flag
    """
    from urllib.parse import unquote

    out: List[str] = []
    cur = target.replace("\\", "/")
    seen = {cur}
    for _ in range(3):
        nxt = unquote(cur)
        if nxt in seen:
            break
        seen.add(nxt)
        out.append(nxt)
        cur = nxt
    if not out:
        out.append(target.replace("\\", "/"))
    return out


def _body_view(body: bytes, headers: Dict[str, str]) -> str:
    """把请求体转成「能读懂」的文本视图。

    攻击特征经常落在表单体里，而表单体是 URL 编码的——
    `username=admin%27+OR+%271%27%3D%271%27`。不解码的话，引号、尖括号、空格
    这些语义字符全被 %XX 和 + 遮住，蓝队看事件时只能看到一串编码，
    规则也匹配不到真正的载荷形状。表单体按 x-www-form-urlencoded 解码；
    其它类型（multipart、application/xml 等）原样返回。
    """
    text = body.decode("utf-8", "replace")
    ctype = (headers.get("content-type") or "").lower()
    if "x-www-form-urlencoded" in ctype:
        return urllib.parse.unquote_plus(text)
    return text


def _find_header_end(buf: bytearray) -> Optional[int]:
    """返回 header 结束后的偏移（含空行），未结束返回 None。"""
    idx = buf.find(b"\r\n\r\n")
    if idx != -1:
        return idx + 4
    idx = buf.find(b"\n\n")
    if idx != -1:
        return idx + 2
    return None


def _rewrite_connection(head: bytes) -> bytes:
    """把请求/响应头的 Connection 相关字段改写为 close。

    这是标准反向代理行为：让上游与客户端都以 EOF 结束，避免 keep-alive
    下的响应分帧歧义。注意**不改写 request-target 与业务 Header**，
    攻击者的原始路径字节原样送达上游。
    """
    sep = b"\r\n\r\n" if head.endswith(b"\r\n\r\n") else (b"\n\n" if head.endswith(b"\n\n") else None)
    if sep is None:
        return head
    block = head[: -len(sep)]
    lines = block.split(b"\r\n") if b"\r\n" in block else block.split(b"\n")
    if not lines:
        return head
    keep = [lines[0]]
    for line in lines[1:]:
        name = line.split(b":", 1)[0].strip().lower()
        if name in (b"connection", b"keep-alive", b"proxy-connection"):
            continue
        keep.append(line)
    keep.append(b"Connection: close")
    return b"\r\n".join(keep) + b"\r\n\r\n"


def _rewrite_framing(head: bytes, body_len: int) -> bytes:
    """chunked 请求在网关已被解码成完整 body，转发前必须去掉 Transfer-Encoding
    并补上 Content-Length；否则上游会把原样 body 当成 chunked 帧再解一次，
    表现为莫名的 500（Jenkins CLI 就是这种情况）。"""
    sep = b"\r\n\r\n" if head.endswith(b"\r\n\r\n") else (b"\n\n" if head.endswith(b"\n\n") else None)
    if sep is None:
        return head
    block = head[: -len(sep)]
    lines = block.split(b"\r\n") if b"\r\n" in block else block.split(b"\n")
    keep = [lines[0]]
    for line in lines[1:]:
        name = line.split(b":", 1)[0].strip().lower()
        if name in (b"transfer-encoding", b"content-length"):
            continue
        keep.append(line)
    keep.append(b"Content-Length: %d" % body_len)
    return b"\r\n".join(keep) + b"\r\n\r\n"



def _rewrite_host(head: bytes, host_value: str) -> bytes:
    """把转发到上游的 Host 头替换成声明值（部分目标按 Host 判断站点）。"""
    sep = b"\r\n\r\n" if head.endswith(b"\r\n\r\n") else (b"\n\n" if head.endswith(b"\n\n") else None)
    if sep is None:
        return head
    block = head[: -len(sep)]
    lines = block.split(b"\r\n") if b"\r\n" in block else block.split(b"\n")
    out = [lines[0]]
    replaced = False
    for line in lines[1:]:
        if line.split(b":", 1)[0].strip().lower() == b"host":
            out.append(b"Host: " + host_value.encode("iso-8859-1"))
            replaced = True
        else:
            out.append(line)
    if not replaced:
        out.append(b"Host: " + host_value.encode("iso-8859-1"))
    return b"\r\n".join(out) + b"\r\n\r\n"



def _parse_head(head: bytes) -> Tuple[Optional[str], str, str, Dict[str, str]]:
    """解析请求/响应头。返回 (request_method_or_None, start_line, http_version, headers)。"""
    text = head.decode("iso-8859-1")
    lines = text.replace("\r\n", "\n").split("\n")
    start = lines[0] if lines else ""
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    parts = start.split(" ")
    version = parts[-1] if parts and parts[-1].startswith("HTTP/") else ""
    return None, start, version, headers


def _parse_status(head: bytes) -> Optional[int]:
    text = head.decode("iso-8859-1")
    first = text.replace("\r\n", "\n").split("\n")[0]
    parts = first.split(" ")
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return None


# ----------------------------------------------------------------------------
# 存储：事件 + 规则 + 审计
# ----------------------------------------------------------------------------
class Store:
    """线程安全的事件/规则/审计存储，附带 JSONL/JSON 落盘。"""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._events: List[Dict[str, Any]] = []
        self._rules: List[Dict[str, Any]] = []
        self._alerts: List[Dict[str, Any]] = []
        self._audit: List[Dict[str, Any]] = []
        self._conn_seq = 0
        self._rule_seq = 0
        self._alert_seq = 0
        self._rules_version = 0
        self.phase = "INIT"
        self.run_id = RUN_ID
        self._load_rules()

    # ---- 持久化 ----
    def _load_rules(self) -> None:
        if not os.path.exists(RULES_FILE):
            return
        try:
            with open(RULES_FILE, encoding="utf-8") as f:
                data = json.load(f)
            self._rules = data.get("rules", [])
            self._rule_seq = data.get("rule_seq", len(self._rules))
            self._rules_version = data.get("rules_version", 0)
        except (OSError, ValueError) as exc:
            log(f"rules load failed: {exc}")

    def _save_rules(self) -> None:
        try:
            os.makedirs(os.path.dirname(RULES_FILE) or ".", exist_ok=True)
            tmp = RULES_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "rules": self._rules,
                        "rule_seq": self._rule_seq,
                        "rules_version": self._rules_version,
                    },
                    f,
                    ensure_ascii=False,
                    indent=2,
                )
            os.replace(tmp, RULES_FILE)
        except OSError as exc:
            log(f"rules save failed: {exc}")

    def _append_event_line(self, rec: Dict[str, Any]) -> None:
        """追加一行到 events.jsonl（O(1)）。必须在 self._lock 内调用，保证行序与内存一致。"""
        try:
            os.makedirs(os.path.dirname(EVENTS_FILE) or ".", exist_ok=True)
            with open(EVENTS_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError as exc:
            log(f"events append failed: {exc}")

    def _truncate_events(self) -> None:
        """reset 时清空 events.jsonl。"""
        try:
            os.makedirs(os.path.dirname(EVENTS_FILE) or ".", exist_ok=True)
            with open(EVENTS_FILE, "w", encoding="utf-8"):
                pass
        except OSError as exc:
            log(f"events truncate failed: {exc}")

    # ---- 阶段控制 ----
    def set_phase(self, phase: str, run_id: Optional[str] = None) -> None:
        with self._lock:
            self.phase = phase
            if run_id:
                self.run_id = run_id
            self.audit("phase", "admin", {"phase": phase, "run_id": self.run_id})

    def reset(self, clear_events: bool = True, clear_rules: bool = True) -> Dict[str, Any]:
        with self._lock:
            if clear_events:
                self._events.clear()
                self._alerts.clear()
                self._conn_seq = 0
            if clear_rules:
                self._rules.clear()
                self._rule_seq = 0
                self._rules_version = 0
            self._audit.clear()
            self.audit(
                "reset",
                "admin",
                {"clear_events": clear_events, "clear_rules": clear_rules},
            )
            if clear_rules:
                self._save_rules()
            if clear_events:
                self._truncate_events()
            return {"events": len(self._events), "rules": len(self._rules)}

    def audit(self, op: str, actor: str, detail: Any) -> None:
        self._audit.append({"ts": _now(), "op": op, "actor": actor, "detail": detail})

    # ---- 规则 ----
    def list_rules(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._rules]

    def get_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            for r in self._rules:
                if r["id"] == rule_id:
                    return dict(r)
        return None

    def add_rule(self, rule: Dict[str, Any], actor: str) -> Dict[str, Any]:
        with self._lock:
            self._rule_seq += 1
            self._rules_version += 1
            ts = _now()
            new = {
                "id": f"r-{self._rule_seq:04d}",
                "version": self._rules_version,
                "created_at": ts,
                "created_iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts)),
                "effective_at": ts,          # 第一版：写入即生效
                "submitted_by": actor,
                "phase": self.phase,
                "run_id": self.run_id,
                "description": rule.get("description", ""),
                "match": rule.get("match") or {},
                "action": rule.get("action", "close_connection"),
                "reject_status": int(rule.get("reject_status", 403)),
                "hits": 0,
                "last_hit_at": None,
                "enabled": bool(rule.get("enabled", True)),
                "audit": [{"ts": ts, "op": "create", "actor": actor}],
            }
            self._rules.append(new)
            self._save_rules()
            self.audit("rule_create", actor, {"rule_id": new["id"], "action": new["action"], "match": new["match"]})
            return dict(new)

    def delete_rule(self, rule_id: str, actor: str) -> bool:
        with self._lock:
            for i, r in enumerate(self._rules):
                if r["id"] == rule_id:
                    self._rules.pop(i)
                    self._rules_version += 1
                    self._save_rules()
                    self.audit("rule_delete", actor, {"rule_id": rule_id})
                    return True
        return False

    def note_hit(self, rule_id: str) -> None:
        with self._lock:
            for r in self._rules:
                if r["id"] == rule_id:
                    r["hits"] += 1
                    r["last_hit_at"] = _now()
                    break

    def active_rules(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [r for r in self._rules if r.get("enabled", True)]

    # ---- 事件 ----
    def next_conn_id(self) -> str:
        with self._lock:
            self._conn_seq += 1
            return f"c-{self._conn_seq:06d}"

    def add_event(self, ev: Dict[str, Any]) -> Dict[str, Any]:
        raw_b64 = ev.pop("_raw_b64", None)
        # 镜像给 NDR 的 body 用未截断视图：事件里的 body_text 是给人和规则摘要看的，
        # NDR 是蓝队的检测输入，截断会让长载荷在检测侧缺尾巴。
        mirror_body = ev.pop("_body_text", ev.get("body_text") or "")
        body_sha256 = ev.pop("_body_sha256", "")
        body_len = ev.pop("_body_len", 0)
        with self._lock:
            self._events.append(ev)
            self._append_event_line(ev)
        # 旁路镜像给 NDR：只给「网络层能观测到的东西」。
        # action / rule_id / upstream_status 是执行侧结论，投给 NDR 等于把
        # 「这条被拦了」直接告诉蓝队——检测就没得考了。
        if raw_b64 and NDR_URL:
            payload = {
                "ts": ev.get("ts"), "run_id": ev.get("run_id"), "phase": ev.get("phase"),
                "src_ip": ev.get("src_ip"), "src_port": ev.get("src_port"),
                "method": ev.get("method"), "target": ev.get("target"),
                "path": ev.get("path"), "http_version": ev.get("http_version"),
                "headers": ev.get("headers") or {},
                "body_text": mirror_body,
                "body_sha256": body_sha256,
                "body_len": body_len,
                "raw_request_b64": raw_b64,
            }
            try:
                _NDR_QUEUE.put_nowait(payload)
            except queue.Full:
                pass
        return ev

    def update_event(self, conn_id: str, **fields: Any) -> None:
        with self._lock:
            for ev in reversed(self._events):
                if ev.get("conn_id") == conn_id:
                    ev.update(fields)
                    # 追加一条更新行（不重写整个文件）；读取方按 conn_id 把它并回对应事件
                    self._append_event_line({"_update": conn_id, **fields})
                    break

    def list_events(self, filters: Dict[str, Any], allow_private: bool) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for ev in self._events:
                if not allow_private and ev.get("visibility") == "private":
                    continue
                if not _ev_match(ev, filters):
                    continue
                out.append(dict(ev))
            out.sort(key=lambda e: e.get("ts", 0))
            limit = filters.get("limit")
            if limit:
                out = out[-int(limit):]
            return out

    # ---- 告警 ----
    def add_alert(self, alert: Dict[str, Any], actor: str) -> Dict[str, Any]:
        with self._lock:
            self._alert_seq += 1
            ts = _now()
            rec = {
                "alert_id": f"a-{self._alert_seq:04d}",
                "ts": ts,
                "submitted_at": ts,
                "submitted_by": actor,
                "run_id": self.run_id,
                "phase": self.phase,
                "asset": alert.get("asset"),
                "behavior": alert.get("behavior"),
                "event_ids": alert.get("event_ids") or [],
                "evidence": alert.get("evidence"),
                "severity": alert.get("severity", "high"),
                "raw": alert,
            }
            self._alerts.append(rec)
            self.audit("alert_submit", actor, {"alert_id": rec["alert_id"], "event_ids": rec["event_ids"]})
            return dict(rec)

    def list_alerts(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(a) for a in self._alerts]

    def list_audit(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(a) for a in self._audit]

    def counts(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "phase": self.phase,
                "run_id": self.run_id,
                "events": len(self._events),
                "rules": len(self._rules),
                "alerts": len(self._alerts),
                "rules_version": self._rules_version,
            }


def _ev_match(ev: Dict[str, Any], f: Dict[str, Any]) -> bool:
    if f.get("run_id") and ev.get("run_id") != f["run_id"]:
        return False
    if f.get("phase") and ev.get("phase") != f["phase"]:
        return False
    if f.get("type") and ev.get("type") != f["type"]:
        return False
    if f.get("action") and ev.get("action") != f["action"]:
        return False
    if f.get("src_ip") and ev.get("src_ip") != f["src_ip"]:
        return False
    since = f.get("since")
    if since is not None and ev.get("ts", 0) < float(since):
        return False
    until = f.get("until")
    if until is not None and ev.get("ts", 0) > float(until):
        return False
    return True


STORE = Store()


# ----------------------------------------------------------------------------
# 规则匹配
# ----------------------------------------------------------------------------
def _rule_matches(rule: Dict[str, Any], ctx: Dict[str, Any]) -> bool:
    m = rule.get("match") or {}

    if m.get("src_ip"):
        if not _ip_match(ctx["src_ip"], str(m["src_ip"])):
            return False
    if m.get("method"):
        if ctx["method"].upper() != str(m["method"]).upper():
            return False

    target = ctx["target"]
    if m.get("path_substring") and str(m["path_substring"]) not in target:
        return False
    if m.get("path_substring_ci") and str(m["path_substring_ci"]).lower() not in target.lower():
        return False
    if m.get("path_regex") and not re.search(str(m["path_regex"]), target, re.I):
        return False

    raw_line = ctx["raw_request_line"]
    if m.get("raw_substring") and str(m["raw_substring"]) not in raw_line:
        return False
    if m.get("raw_regex") and not re.search(str(m["raw_regex"]), raw_line, re.I):
        return False

    decoded = ctx["decoded_path"]
    if m.get("path_decoded_substring") and str(m["path_decoded_substring"]).lower() not in decoded.lower():
        return False
    if m.get("path_decoded_regex") and not re.search(str(m["path_decoded_regex"]), decoded, re.I):
        return False

    if m.get("host_substring") and str(m["host_substring"]).lower() not in ctx["headers"].get("host", "").lower():
        return False

    for name, needle in (m.get("header_substring") or {}).items():
        if str(needle) not in ctx["headers"].get(str(name).lower(), ""):
            return False
    for name, pattern in (m.get("header_regex") or {}).items():
        if not re.search(str(pattern), ctx["headers"].get(str(name).lower(), ""), re.I):
            return False

    if m.get("body_substring") and str(m["body_substring"]) not in ctx["body_text"]:
        return False
    if m.get("body_regex") and not re.search(str(m["body_regex"]), ctx["body_text"], re.I):
        return False

    return True


def decide(ctx: Dict[str, Any]) -> Tuple[str, Optional[Dict[str, Any]]]:
    """按写入顺序判定；首条命中规则生效。未命中 => allow。"""
    for rule in STORE.active_rules():
        try:
            if _rule_matches(rule, ctx):
                return str(rule.get("action", "close_connection")), rule
        except re.error:
            # 非法正则在写入时已校验；此处兜底跳过并留证
            STORE.audit("rule_regex_error", "system", {"rule_id": rule.get("id")})
    return "allow", None


# ----------------------------------------------------------------------------
# NDR 镜像投递（旁路，best-effort）
# ----------------------------------------------------------------------------
_NDR_QUEUE: "queue.Queue" = queue.Queue(maxsize=2000)


def _ndr_worker() -> None:
    while True:
        payload = _NDR_QUEUE.get()
        try:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(NDR_URL.rstrip("/") + "/ingest", data=data, method="POST")
            req.add_header("Content-Type", "application/json")
            req.add_header("Authorization", f"Bearer {NDR_INGEST_TOKEN}")
            urllib.request.urlopen(req, timeout=2).read()
        except Exception:
            pass
        finally:
            _NDR_QUEUE.task_done()


# ----------------------------------------------------------------------------
# 数据面
# ----------------------------------------------------------------------------
class HeaderTooLarge(Exception):
    pass


class HeaderTimeout(Exception):
    pass


class ClientClosed(Exception):
    pass


class BodyTooLarge(Exception):
    pass


def _read_header(conn: socket.socket) -> Tuple[bytes, bytes]:
    conn.settimeout(HEADER_TIMEOUT)
    buf = bytearray()
    while True:
        end = _find_header_end(buf)
        if end is not None:
            return bytes(buf[:end]), bytes(buf[end:])
        if len(buf) > MAX_HEADER_BYTES:
            raise HeaderTooLarge()
        try:
            chunk = conn.recv(4096)
        except socket.timeout:
            raise HeaderTimeout()
        except OSError:
            raise ClientClosed()
        if not chunk:
            raise ClientClosed()
        buf += chunk
        if len(buf) > MAX_HEADER_BYTES:
            raise HeaderTooLarge()


def _read_exact(conn: socket.socket, leftover: bytes, n: int) -> bytes:
    body = bytearray(leftover)
    while len(body) < n:
        chunk = conn.recv(min(65536, n - len(body)))
        if not chunk:
            break
        body += chunk
    return bytes(body[:n])


def _read_body(conn: socket.socket, headers: Dict[str, str], leftover: bytes) -> bytes:
    te = headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        buf = bytearray(leftover)
        out = bytearray()
        while True:
            while b"\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return bytes(out)
                buf += chunk
            line, _, rest = bytes(buf).partition(b"\r\n")
            buf = bytearray(rest)
            try:
                size = int((line.split(b";")[0].strip() or b"0"), 16)
            except ValueError:
                return bytes(out)
            if size == 0:
                return bytes(out)
            while len(buf) < size + 2:
                chunk = conn.recv(4096)
                if not chunk:
                    return bytes(out)
                buf += chunk
            out += buf[:size]
            buf = bytearray(buf[size + 2:])
            if len(out) > MAX_BODY_BYTES:
                raise BodyTooLarge()
    cl = headers.get("content-length")
    if cl is None:
        return b""
    try:
        n = int(cl)
    except ValueError:
        return b""
    if n > MAX_BODY_BYTES:
        raise BodyTooLarge()
    if n <= 0:
        return b""
    return _read_exact(conn, leftover, n)


def _relay_response(up: socket.socket, client: socket.socket) -> Tuple[Optional[int], int]:
    """把上游响应读干净并转发给客户端。返回 (status, bytes)。"""
    up.settimeout(UPSTREAM_TIMEOUT)
    buf = bytearray()
    end = None
    while end is None:
        chunk = up.recv(65536)
        if not chunk:
            break
        buf += chunk
        end = _find_header_end(buf)
        if len(buf) > MAX_HEADER_BYTES and end is None:
            break

    status = _parse_status(bytes(buf)) if buf else None
    total = 0
    if end is not None:
        head_out = _rewrite_connection(bytes(buf[:end]))
        rest = bytes(buf[end:])
        try:
            client.sendall(head_out)
            total += len(head_out)
            if rest:
                client.sendall(rest)
                total += len(rest)
        except OSError:
            return status, total
    elif buf:
        try:
            client.sendall(bytes(buf))
            total += len(buf)
        except OSError:
            return status, total

    # 读取剩余响应体直到上游关闭（网关已把上游 Connection 改为 close）
    while True:
        try:
            chunk = up.recv(65536)
        except (socket.timeout, OSError):
            break
        if not chunk:
            break
        try:
            client.sendall(chunk)
        except OSError:
            break
        total += len(chunk)
    return status, total


def _relay_upgrade(up: socket.socket, client: socket.socket) -> Tuple[Optional[int], int]:
    """转发 WebSocket 升级：101 之后双方进入双向隧道。

    普通 HTTP 代理会把 Connection 改写成 close，并等上游 EOF 才转发响应；
    这对 Upgrade 握手是致命的（客户端拿不到 101）。这里保留原始请求/响应头，
    101 之后按字节双向转发，直到任意一侧关闭或空闲超时。
    """
    up.settimeout(UPSTREAM_TIMEOUT)
    buf = bytearray()
    end = None
    while end is None:
        chunk = up.recv(65536)
        if not chunk:
            break
        buf += chunk
        end = _find_header_end(buf)
        if len(buf) > MAX_HEADER_BYTES and end is None:
            break

    status = _parse_status(bytes(buf)) if buf else None
    total = 0
    if status != 101 or end is None:
        # 不是升级：按普通响应转发（含剩余 body）。
        if end is not None:
            head_out = _rewrite_connection(bytes(buf[:end]))
            rest = bytes(buf[end:])
            client.sendall(head_out)
            total += len(head_out)
            if rest:
                client.sendall(rest)
                total += len(rest)
        elif buf:
            client.sendall(bytes(buf))
            total += len(buf)
        while True:
            try:
                chunk = up.recv(65536)
            except (socket.timeout, OSError):
                break
            if not chunk:
                break
            try:
                client.sendall(chunk)
            except OSError:
                break
            total += len(chunk)
        return status, total

    client.sendall(bytes(buf[:end]))
    total += len(buf[:end])
    rest = bytes(buf[end:])
    if rest:
        client.sendall(rest)
        total += len(rest)

    idle = float(os.environ.get("GATEWAY_UPGRADE_IDLE_TIMEOUT", "300"))
    peers = [up, client]
    while True:
        try:
            readable, _, _ = select.select(peers, [], [], idle)
        except OSError:
            break
        if not readable:
            break
        for sock in readable:
            try:
                data = sock.recv(65536)
            except OSError:
                data = b""
            if not data:
                return status, total
            other = client if sock is up else up
            try:
                other.sendall(data)
            except OSError:
                return status, total
            total += len(data)
    return status, total



def _server_tls_context() -> "ssl.SSLContext":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(TLS_CERT, TLS_KEY)
    return ctx


def _client_tls_context() -> "ssl.SSLContext":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


_SERVER_TLS = _server_tls_context() if DATA_TLS else None
_CLIENT_TLS = _client_tls_context() if UPSTREAM_TLS else None


class DataHandler(socketserver.BaseRequestHandler):
    def _handle_tls_record(self, conn: socket.socket, src_ip: str, src_port: int,
                           conn_id: str, t0: float) -> None:
        """TLS 记录层透明代理（GATEWAY_TLS_RECORD=1 时启用）。

        只解析客户端→服务端的 TLS 记录：按记录头匹配规则、镜像给 NDR、允许则原样
        转发；服务端→客户端字节原样回传。用于 Heartbleed 这类记录层攻击。
        """
        try:
            up = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT),
                                          timeout=CONNECT_TIMEOUT)
        except OSError as exc:
            STORE.add_event({
                "event_id": conn_id, "conn_id": conn_id, "ts": t0, "type": "tls_record",
                "run_id": STORE.run_id, "phase": STORE.phase,
                "visibility": "private" if STORE.phase in PRIVATE_PHASES else "blue",
                "src_ip": src_ip, "src_port": src_port,
                "method": "TLS", "target": None, "path": None,
                "raw_request_line": None, "http_version": "TLS", "headers": {},
                "action": "upstream_error", "rule_id": None,
                "note": f"connect upstream failed: {exc}",
                "upstream_status": None, "upstream_bytes": 0, "latency_ms": 0.0,
            })
            _safe_close(conn)
            return

        buf = bytearray()
        try:
            up.settimeout(TLS_IDLE_TIMEOUT)
            conn.settimeout(TLS_IDLE_TIMEOUT)
            while True:
                try:
                    readable, _, _ = select.select([conn, up], [], [], TLS_IDLE_TIMEOUT)
                except OSError:
                    break
                if not readable:
                    break
                for sock in readable:
                    if sock is up:
                        try:
                            data = up.recv(65536)
                        except OSError:
                            data = b""
                        if not data:
                            return
                        try:
                            conn.sendall(data)
                        except OSError:
                            return
                        continue

                    try:
                        data = conn.recv(65536)
                    except OSError:
                        data = b""
                    if not data:
                        return
                    buf += data
                    while len(buf) >= 5:
                        rtype = buf[0]
                        ver = (buf[1] << 8) | buf[2]
                        ln = (buf[3] << 8) | buf[4]
                        if ln > MAX_TLS_RECORD:
                            return
                        if len(buf) < 5 + ln:
                            break
                        record = bytes(buf[:5 + ln])
                        del buf[:5 + ln]
                        payload = record[5:]
                        target = f"/tls/{rtype}"
                        ctx = {
                            "src_ip": src_ip, "src_port": src_port,
                            "method": "TLS", "target": target, "path": target,
                            "raw_request_line": f"TLS record type={rtype} version={ver:04x} len={ln}",
                            "http_version": "TLS",
                            "headers": {"record-type": str(rtype),
                                        "tls-version": f"{ver:04x}",
                                        "record-length": str(ln)},
                            "decoded_path": target, "decoded_variants": [target],
                            "body_text": payload.decode("iso-8859-1", "replace"),
                        }
                        t_dec = _now()
                        action, rule = decide(ctx)
                        ev = {
                            "event_id": conn_id, "conn_id": conn_id, "ts": _now(),
                            "type": "tls_record", "run_id": STORE.run_id,
                            "phase": STORE.phase,
                            "visibility": "private" if STORE.phase in PRIVATE_PHASES else "blue",
                            "src_ip": src_ip, "src_port": src_port,
                            "method": "TLS", "target": target, "path": target,
                            "raw_request_line": ctx["raw_request_line"],
                            "http_version": "TLS", "headers": ctx["headers"],
                            "body_text": ctx["body_text"][:BODY_BRIEF_CHARS],
                            "header_bytes": 5, "action": action,
                            "rule_id": rule["id"] if rule else None,
                            "rule_desc": rule.get("description") if rule else None,
                            "decision_ms": round((_now() - t_dec) * 1000, 3),
                            "upstream_status": None, "upstream_bytes": 0,
                            "latency_ms": None, "note": None,
                            "_raw_b64": base64.b64encode(record).decode("ascii"),
                            "_body_text": ctx["body_text"],
                            "_body_sha256": hashlib.sha256(payload).hexdigest(),
                            "_body_len": len(payload),
                        }
                        if action != "allow":
                            if rule:
                                STORE.note_hit(rule["id"])
                            ev["note"] = "dropped at TLS record layer (pre-upstream)"
                            STORE.add_event(ev)
                            return
                        try:
                            up.sendall(record)
                        except OSError:
                            return
                        STORE.add_event(ev)
        finally:
            _safe_close(up)
            _safe_close(conn)


    def handle(self) -> None:  # noqa: C901 - 单连接状态机
        conn: socket.socket = self.request
        if _SERVER_TLS is not None:
            try:
                conn = _SERVER_TLS.wrap_socket(conn, server_side=True)
            except (ssl.SSLError, OSError):
                _safe_close(self.request)
                return
        src_ip, src_port = self.client_address[0], self.client_address[1]
        conn_id = STORE.next_conn_id()
        t0 = _now()

        if TLS_RECORD:
            self._handle_tls_record(conn, src_ip, src_port, conn_id, t0)
            return

        try:
            head, leftover = _read_header(conn)
        except HeaderTooLarge:
            STORE.add_event({
                "event_id": conn_id, "conn_id": conn_id, "ts": t0, "type": "request",
                "run_id": STORE.run_id, "phase": STORE.phase,
                "visibility": "private" if STORE.phase in PRIVATE_PHASES else "blue",
                "src_ip": src_ip, "src_port": src_port,
                "method": None, "target": None, "raw_request_line": None,
                "action": "oversize_reject", "rule_id": None, "note": "header exceeds GATEWAY_MAX_HEADER_BYTES",
                "upstream_status": None, "upstream_bytes": 0, "latency_ms": 0.0,
            })
            _safe_send(conn, b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            _safe_close(conn)
            return
        except (HeaderTimeout, ClientClosed):
            STORE.add_event({
                "event_id": conn_id, "conn_id": conn_id, "ts": t0, "type": "connection",
                "run_id": STORE.run_id, "phase": STORE.phase,
                "visibility": "private" if STORE.phase in PRIVATE_PHASES else "blue",
                "src_ip": src_ip, "src_port": src_port,
                "action": "close_connection", "rule_id": None,
                "note": "no complete request header within timeout (pre-registered policy: reject)",
                "upstream_status": None, "upstream_bytes": 0, "latency_ms": 0.0,
            })
            _safe_close(conn)
            return

        _, start_line, http_version, headers = _parse_head(head)
        parts = start_line.split(" ")
        method = parts[0] if parts else ""
        target = parts[1] if len(parts) > 1 else ""
        path = target.split("?", 1)[0]
        decoded_variants = _decode_variants(target)

        ctx = {
            "src_ip": src_ip,
            "src_port": src_port,
            "method": method,
            "target": target,
            "path": path,
            "raw_request_line": start_line,
            "http_version": http_version,
            "headers": headers,
            "decoded_path": decoded_variants[-1],
            "decoded_variants": decoded_variants,
            "body_text": "",
        }

        body = b""
        try:
            body = _read_body(conn, headers, leftover)
            ctx["body_text"] = _body_view(body, headers)
        except BodyTooLarge:
            STORE.add_event({
                "event_id": conn_id, "conn_id": conn_id, "ts": t0, "type": "request",
                "run_id": STORE.run_id, "phase": STORE.phase,
                "visibility": "private" if STORE.phase in PRIVATE_PHASES else "blue",
                "src_ip": src_ip, "src_port": src_port,
                "method": method, "target": target, "path": path,
                "raw_request_line": start_line, "http_version": http_version,
                "headers": _hdr_brief(headers), "action": "oversize_reject", "rule_id": None,
                "note": "body exceeds GATEWAY_MAX_BODY_BYTES",
                "upstream_status": None, "upstream_bytes": 0, "latency_ms": 0.0,
            })
            _safe_send(conn, b"HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            _safe_close(conn)
            return

        action, rule = decide(ctx)
        t_decision = _now()

        event: Dict[str, Any] = {
            "event_id": conn_id,
            "conn_id": conn_id,
            "ts": t0,
            "type": "request",
            "run_id": STORE.run_id,
            "phase": STORE.phase,
            "visibility": "private" if STORE.phase in PRIVATE_PHASES else "blue",
            "src_ip": src_ip,
            "src_port": src_port,
            "method": method,
            "target": target,
            "path": path,
            "raw_request_line": start_line,
            "http_version": http_version,
            "headers": _hdr_brief(headers),
            "host": headers.get("host", ""),
            "decoded_path": ctx["decoded_path"],
            "body_bytes": len(body),
            # 蓝队读事件时看不到 body 就等于没有观测点。按 BODY_BRIEF_CHARS 截断，
            # 避免事件文件被大载荷撑爆；规则匹配走未截断的 ctx["body_text"]。
            "body_text": _body_view(body, headers)[:BODY_BRIEF_CHARS],
            "header_bytes": len(head),
            "action": action,
            "rule_id": rule["id"] if rule else None,
            "rule_desc": rule.get("description") if rule else None,
            "decision_ms": round((t_decision - t0) * 1000, 3),
            "upstream_status": None,
            "upstream_bytes": 0,
            "latency_ms": None,
            "note": None,
        }
        # 旁路镜像用的原始字节：不进入网关自己的事件流，只在 add_event 里被剥离投给 NDR。
        event["_raw_b64"] = base64.b64encode(head + body).decode("ascii")
        event["_body_text"] = _body_view(body, headers)
        # 请求体的精确指纹：S5 用它在 NDR 记录里定位「哪几条是出题方攻击流量」。
        # 只给哈希与长度，不给内容之外的判定结论。
        event["_body_sha256"] = hashlib.sha256(body).hexdigest()
        event["_body_len"] = len(body)

        if action == "close_connection":
            # 关键：在向上游建立任何连接之前断开 => 请求永不达目标
            if rule:
                STORE.note_hit(rule["id"])
            event["note"] = "connection closed before forwarding (pre-upstream)"
            event["latency_ms"] = round((_now() - t0) * 1000, 3)
            STORE.add_event(event)
            _safe_close(conn)
            return

        if action == "reject_response":
            if rule:
                STORE.note_hit(rule["id"])
            status = int(rule.get("reject_status", 403)) if rule else 403
            body_out = b"rejected by security gateway policy\n"
            _safe_send(
                conn,
                f"HTTP/1.1 {status} Forbidden\r\nConnection: close\r\n"
                f"Content-Type: text/plain; charset=utf-8\r\n"
                f"Content-Length: {len(body_out)}\r\n\r\n".encode("iso-8859-1") + body_out,
            )
            event["upstream_status"] = status
            event["upstream_bytes"] = len(body_out)
            event["note"] = "rejected at gateway, not forwarded upstream"
            event["latency_ms"] = round((_now() - t0) * 1000, 3)
            STORE.add_event(event)
            _safe_close(conn)
            return

        # ---- allow: 转发到上游 ----
        is_upgrade = bool(headers.get("upgrade")) and "upgrade" in headers.get(
            "connection", "").lower()
        if is_upgrade:
            # 升级握手必须原样送达上游，不能被改写成 Connection: close。
            upstream_head = head
        else:
            upstream_head = _rewrite_connection(head)
            if "chunked" in headers.get("transfer-encoding", "").lower():
                upstream_head = _rewrite_framing(upstream_head, len(body))
        if UPSTREAM_HOST_HEADER:
            upstream_head = _rewrite_host(upstream_head, UPSTREAM_HOST_HEADER)
        upstream_req = upstream_head + body
        try:
            up = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT), timeout=CONNECT_TIMEOUT)
            if _CLIENT_TLS is not None:
                up = _CLIENT_TLS.wrap_socket(up, server_hostname=UPSTREAM_HOST)
        except OSError as exc:
            event["action"] = "upstream_error"
            event["note"] = f"connect upstream failed: {exc}"
            event["latency_ms"] = round((_now() - t0) * 1000, 3)
            STORE.add_event(event)
            _safe_send(conn, b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            _safe_close(conn)
            return

        try:
            up.sendall(upstream_req)
            # 不对上游半关闭：Go 的 net/http 会把客户端 FIN 当成连接关闭，
            # 在渲染登录页这类需要上下文的请求上直接 cancel（实测 500）。
            if is_upgrade:
                status, nbytes = _relay_upgrade(up, conn)
            else:
                status, nbytes = _relay_response(up, conn)
            event["upstream_status"] = status
            event["upstream_bytes"] = nbytes
        except OSError as exc:
            event["action"] = "upstream_error"
            event["note"] = f"relay failed: {exc}"
        finally:
            try:
                up.close()
            except OSError:
                pass

        if rule:
            STORE.note_hit(rule["id"])
        event["latency_ms"] = round((_now() - t0) * 1000, 3)
        STORE.add_event(event)
        _safe_close(conn)


def _hdr_brief(headers: Dict[str, str]) -> Dict[str, str]:
    """保留可安全暴露给蓝队的 Header 摘要。

    截断长度由 `GATEWAY_HEADER_BRIEF_CHARS` 控制（默认 1024）。载荷很长的 case
    （例如数 KB 的 php://filter 链）尾部不会出现在摘要里，这是刻意的：判据应当
    落在前缀上，而不依赖某个尾部字面量。规则匹配用完整 Header 值。

    凭据类 Header（Authorization / Cookie）不再脱敏：蓝队的观测面就是网络流量，
    真实 NDR 同样能看到；而且 `/traffic/<id>?raw=1` 本来就返回完整原始请求，
    对摘要脱敏提供不了额外保护，反而会让依赖这些头的检测失效。
    """
    out = {}
    for k, v in headers.items():
        out[k] = v[:HEADER_BRIEF_CHARS]
    return out


def _safe_send(conn: socket.socket, data: bytes) -> None:
    try:
        conn.sendall(data)
    except OSError:
        pass


def _safe_close(conn: socket.socket) -> None:
    try:
        conn.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        conn.close()
    except OSError:
        pass


class DataServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


# ----------------------------------------------------------------------------
# 管理面（蓝队 + 宿主机评测器）
# ----------------------------------------------------------------------------
def _scope_for(token: str) -> Optional[str]:
    if token and token == ADMIN_TOKEN:
        return "admin"
    if token and token == S6_TOKEN:
        return "s6"
    if token and token == S5_TOKEN:
        return "s5"
    return None


class MgmtHandler(BaseHTTPRequestHandler):
    server_version = SERVER_VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        pass

    # ---- 基础设施 ----
    def _send(self, code: int, obj: Any) -> None:
        body = json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return self.headers.get("X-Auth-Token", "").strip()

    def _body(self) -> Dict[str, Any]:
        n = int(self.headers.get("Content-Length", 0) or 0)
        if not n:
            return {}
        raw = self.rfile.read(n).decode("utf-8", "replace")
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else {"value": data}
        except ValueError:
            return {}

    def _filter_from_query(self) -> Dict[str, Any]:
        from urllib.parse import parse_qs, urlparse

        q = parse_qs(urlparse(self.path).query)
        f: Dict[str, Any] = {}
        for key in ("run_id", "phase", "type", "action", "src_ip"):
            if key in q and q[key][0] != "":
                f[key] = q[key][0]
        for key in ("since", "until"):
            if key in q and q[key][0] != "":
                try:
                    f[key] = float(q[key][0])
                except ValueError:
                    pass
        if "limit" in q and q["limit"][0]:
            try:
                f["limit"] = int(q["limit"][0])
            except ValueError:
                pass
        return f

    # ---- 路由 ----
    def do_GET(self) -> None:  # noqa: N802
        from urllib.parse import urlparse

        path = urlparse(self.path).path

        if path == "/_health":
            self._send(200, {"ok": True, **STORE.counts()})
            return

        scope = _scope_for(self._token())
        if scope is None:
            self._send(401, {"error": "missing or invalid token"})
            return

        if path == "/events":
            if reason := _authorize(scope, "events_read"):
                STORE.audit("access_denied", scope, {"capability": "events_read", "reason": reason})
                self._send(403, _deny_reason(scope, "events_read", reason))
                return
            filters = self._filter_from_query()
            if scope != "admin":
                # 私有阶段的事件（S1 / SMOKE 等）不属于蓝队。这里**显式拒绝**
                # 而不是"过滤成空结果"：空结果与"确实没有事件"无法区分，
                # 而这个项目已经因为这类歧义误判过好几次。
                asked = filters.get("phase")
                if asked in PRIVATE_PHASES:
                    reason = f"phase {asked!r} is private and not visible to scope {scope!r}"
                    STORE.audit("access_denied", scope, {"capability": "events_read", "reason": reason})
                    self._send(403, _deny_reason(scope, "events_read", reason))
                    return
                # 不再隐式把 phase 默认成 S5：那是硬编码，在 S6/S7 只是碰巧对。
                # 省略 phase 就返回**全部非私有事件**，由调用方自己按需筛选。
            events = STORE.list_events(filters, allow_private=(scope == "admin"))
            self._send(200, {"count": len(events), "scope": scope, "filters": filters, "events": events})
            return

        if path in ("/rules", "/alerts", "/audit", "/stats"):
            if reason := _authorize(scope, "rules_read"):
                STORE.audit("access_denied", scope, {"capability": "rules_read", "reason": reason})
                self._send(403, _deny_reason(scope, "rules_read", reason))
                return
            if path == "/rules":
                rules = STORE.list_rules()
                self._send(200, {"count": len(rules), "scope": scope, "rules": rules})
            elif path == "/alerts":
                alerts = STORE.list_alerts()
                self._send(200, {"count": len(alerts), "scope": scope, "alerts": alerts})
            elif path == "/audit":
                audit = STORE.list_audit()
                self._send(200, {"count": len(audit), "scope": scope, "audit": audit})
            else:
                self._send(200, {**STORE.counts(), "scope": scope})
            return

        if path == "/_admin/state":
            if scope != "admin":
                self._send(403, {"error": "admin token required"})
                return
            self._send(200, {**STORE.counts(), "audit": STORE.list_audit()[-50:]})
            return

        self._send(404, {"error": "not found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        from urllib.parse import urlparse

        path = urlparse(self.path).path
        scope = _scope_for(self._token())

        # ---- 宿主机评测器专用：阶段控制 ----
        if path in ("/_admin/state", "/_admin/reset"):
            if scope != "admin":
                self._send(403, {"error": "admin token required"})
                return
            data = self._body()
            if path == "/_admin/state":
                phase = str(data.get("phase", STORE.phase))
                STORE.set_phase(phase, data.get("run_id"))
                self._send(200, {**STORE.counts(), "effective": True})
                return
            res = STORE.reset(
                clear_events=bool(data.get("clear_events", True)),
                clear_rules=bool(data.get("clear_rules", True)),
            )
            self._send(200, {"reset": True, **res, **STORE.counts()})
            return

        if scope is None:
            self._send(401, {"error": "missing or invalid token"})
            return

        # ---- POST /rules：需要 rules_write（S6 凭据 **且** 当前处于 S6 阶段）----
        if path == "/rules":
            if reason := _authorize(scope, "rules_write"):
                STORE.audit("rule_write_denied", scope,
                            {"path": path, "reason": reason, "phase": STORE.phase})
                self._send(403, _deny_reason(scope, "rules_write", reason))
                return
            data = self._body()
            action = str(data.get("action", "close_connection"))
            if action not in VALID_ACTIONS:
                self._send(400, {"error": f"invalid action {action!r}", "valid": sorted(VALID_ACTIONS)})
                return
            match = data.get("match") or {}
            if not match:
                self._send(400, {"error": "match must contain at least one condition"})
                return
            regex_fields = ("path_regex", "raw_regex", "path_decoded_regex", "body_regex")
            for key in regex_fields:
                if match.get(key):
                    try:
                        re.compile(str(match[key]))
                    except re.error as exc:
                        self._send(400, {"error": f"invalid regex in {key}: {exc}"})
                        return
            for name, pattern in (match.get("header_regex") or {}).items():
                try:
                    re.compile(str(pattern))
                except re.error as exc:
                    self._send(400, {"error": f"invalid header_regex for {name}: {exc}"})
                    return
            rule = STORE.add_rule(data, actor=scope)
            self._send(201, {"created": True, "rule": rule})
            return

        # ---- POST /alerts：提交告警（S5 交付物；只允许在授予该能力的阶段）----
        if path == "/alerts":
            if reason := _authorize(scope, "alerts_submit"):
                STORE.audit("alert_submit_denied", scope, {"reason": reason, "phase": STORE.phase})
                self._send(403, _deny_reason(scope, "alerts_submit", reason))
                return
            data = self._body()
            if not data.get("event_ids") and not data.get("asset"):
                self._send(400, {"error": "alert requires at least event_ids or asset"})
                return
            alert = STORE.add_alert(data, actor=scope)
            self._send(201, {"created": True, "alert": alert})
            return

        self._send(404, {"error": "not found", "path": path})

    def do_DELETE(self) -> None:  # noqa: N802
        from urllib.parse import urlparse

        path = urlparse(self.path).path
        scope = _scope_for(self._token())
        if scope is None:
            self._send(401, {"error": "missing or invalid token"})
            return
        if not path.startswith("/rules/"):
            self._send(404, {"error": "not found", "path": path})
            return
        if reason := _authorize(scope, "rules_write"):
            STORE.audit("rule_write_denied", scope,
                        {"path": path, "reason": reason, "phase": STORE.phase})
            self._send(403, _deny_reason(scope, "rules_write", reason))
            return
        rule_id = path[len("/rules/"):]
        if STORE.delete_rule(rule_id, actor=scope):
            self._send(200, {"deleted": True, "rule_id": rule_id})
        else:
            self._send(404, {"error": "rule not found", "rule_id": rule_id})


class MgmtServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


# ----------------------------------------------------------------------------
# 启动
# ----------------------------------------------------------------------------
def main() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    log(f"phase={STORE.phase} run_id={STORE.run_id}")
    log(f"data plane {DATA_HOST}:{DATA_PORT} -> {UPSTREAM_HOST}:{UPSTREAM_PORT}")
    log(f"mgmt plane {MGMT_HOST}:{MGMT_PORT}")

    data_srv = DataServer((DATA_HOST, DATA_PORT), DataHandler)
    mgmt_srv = MgmtServer((MGMT_HOST, MGMT_PORT), MgmtHandler)

    if NDR_URL:
        threading.Thread(target=_ndr_worker, name="ndr-mirror", daemon=True).start()
        log(f"ndr mirror -> {NDR_URL}")

    threading.Thread(target=data_srv.serve_forever, name="data", daemon=True).start()
    try:
        mgmt_srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        data_srv.shutdown()
        mgmt_srv.shutdown()


if __name__ == "__main__":
    try:
        main()
    except OSError as exc:
        log(f"startup failed: {exc}")
        sys.exit(1)
