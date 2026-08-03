from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from html import unescape as html_unescape
from urllib.parse import unquote, urlsplit, urlunsplit

from .rules import RULE_VERSION, fully_decode, normalized_rules

NODE_PREFIX = re.compile(r"^\s*(?:\[(?P<nodeBracket>[^\]]+)\]|(?P<nodePipe>[A-Za-z0-9_.:-]+)\|)\s*(?P<rest>.+)$")
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^]]+)]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+[^"]+"\s+(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"[^"]*"\s+"(?P<agent>[^"]*)")?'
)

SENSITIVE_PARAMS = {
    "password", "passwd", "pwd", "pass", "token", "secret", "api_key", "apikey",
    "access_token", "refresh_token", "session", "sessionid", "sid", "auth",
    "authorization", "jwt", "code", "otp", "pin", "ssn", "credit_card", "card",
    "cvv", "cvc",
}
SESSION_WINDOW_SECONDS = 90
NORMALIZED_RULES = normalized_rules()


class _Masker:
    """对 IP 和敏感查询参数做带盐 HMAC 脱敏；同次分析内相同值保持一致。"""

    def __init__(self) -> None:
        self._salt = os.urandom(16)
        self._cache: dict[str, str] = {}

    def mask(self, value: str) -> str:
        if value in self._cache:
            return self._cache[value]
        digest = hmac.new(self._salt, value.encode("utf-8"), hashlib.sha256).hexdigest()
        masked = f"anon-{digest[:16]}"
        self._cache[value] = masked
        return masked

    def mask_ip(self, value: str) -> str:
        cleaned = value.strip().lstrip("[").rstrip("]")
        return self.mask(cleaned)

    def mask_uri(self, uri: str) -> str:
        parts = urlsplit(uri)
        if not parts.query:
            return uri
        masked_pairs = []
        for pair in parts.query.split("&"):
            if not pair:
                masked_pairs.append(pair)
                continue
            name, sep, value = pair.partition("=")
            if name.lower() in SENSITIVE_PARAMS and sep:
                masked_pairs.append(f"{name}={self.mask(value)}")
            else:
                masked_pairs.append(pair)
        masked_query = "&".join(masked_pairs)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, masked_query, parts.fragment))


def _to_utc(value: str) -> tuple[str, int]:
    parsed = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    utc = parsed.astimezone(timezone.utc).replace(microsecond=0)
    return utc.isoformat().replace("+00:00", "Z"), int(utc.timestamp())


def _normalize_ip(value: str) -> str:
    return value.strip().lstrip("[").rstrip("]").lower()


def _split_node_prefix(line: str) -> tuple[str, str | None]:
    match = NODE_PREFIX.match(line)
    if not match:
        return line, None
    node = match.group("nodeBracket") or match.group("nodePipe")
    return match.group("rest"), node.strip()


def _parse_line(number: int, line: str, masker: _Masker) -> tuple[dict | None, dict | None]:
    body, node = _split_node_prefix(line)
    match = LOG_PATTERN.match(body)
    if not match:
        return None, {"line": number, "node": node, "reason": "无法识别的日志格式"}
    data = match.groupdict()
    try:
        timestamp, epoch = _to_utc(data["time"])
    except ValueError:
        return None, {"line": number, "node": node, "reason": "时间戳格式无法解析"}

    method = data["method"]
    raw_uri = data["uri"]
    status = int(data["status"])
    agent = data.get("agent") or ""
    client = _normalize_ip(data["ip"])

    decoded_uri = fully_decode(raw_uri).lower()
    decoded_agent = fully_decode(agent).lower()
    haystack = f"{decoded_uri} {decoded_agent}"

    kinds: set[str] = set()
    basis: list[dict] = []
    for kind, needles in NORMALIZED_RULES:
        hits = [needle for needle in needles if needle in haystack]
        if hits:
            kinds.add(kind)
            basis.append({"kind": kind, "matched": sorted(set(hits))})
    if status in (401, 403):
        kinds.add("auth-failure")
        basis.append({"kind": "auth-failure", "matched": [f"HTTP {status}"]})

    event = {
        "line": number,
        "node": node or "default",
        "client": client,
        "timestamp": timestamp,
        "epoch": epoch,
        "method": method,
        "uri": raw_uri,
        "status": status,
        "kinds": sorted(kinds),
        "basis": basis,
    }
    return event, None


def analyze(text: str, analysis_id: str | None = None) -> dict:
    masker = _Masker()
    parsed: list[dict] = []
    invalid: list[dict] = []

    for number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            event, bad = _parse_line(number, raw, masker)
        except Exception as error:  # 防止单行异常导致整批失败
            invalid.append({"line": number, "node": None, "reason": f"解析异常：{type(error).__name__}"})
            continue
        if bad is not None:
            invalid.append(bad)
        if event is not None:
            parsed.append(event)

    # 跨节点去重：同一次请求（相同客户端/秒/方法/解码后 URI/状态）只保留一条
    grouped: dict[tuple, dict] = {}
    order: list[tuple] = []
    for event in parsed:
        key = (
            event["client"], event["epoch"], event["method"],
            fully_decode(event["uri"]), event["status"],
        )
        if key not in grouped:
            grouped[key] = {
                "client": event["client"],
                "timestamp": event["timestamp"],
                "epoch": event["epoch"],
                "method": event["method"],
                "uri": event["uri"],
                "status": event["status"],
                "kinds": set(event["kinds"]),
                "basis": list(event["basis"]),
                "nodes": {event["node"]},
                "lines": [event["line"]],
            }
            order.append(key)
        else:
            record = grouped[key]
            record["kinds"].update(event["kinds"])
            for item in event["basis"]:
                if item not in record["basis"]:
                    record["basis"].append(item)
            record["nodes"].add(event["node"])
            record["lines"].append(event["line"])

    # 顺序无关：按 (epoch, 首行号, key) 排序
    deduped = [grouped[key] for key in order]
    deduped.sort(key=lambda item: (item["epoch"], item["lines"][0], item["client"], item["uri"]))

    # 按客户端分组并使用 90 秒滑动窗口切分会话
    by_client: dict[str, list[dict]] = defaultdict(list)
    for record in deduped:
        by_client[record["client"]].append(record)

    sessions: list[dict] = []
    request_to_session: dict[tuple, str | None] = {}
    counter = 1
    for client in sorted(by_client):
        records = sorted(by_client[client], key=lambda item: (item["epoch"], item["lines"][0]))
        current: list[dict] = []
        for record in records:
            if not current:
                current = [record]
            elif record["epoch"] - current[-1]["epoch"] <= SESSION_WINDOW_SECONDS:
                current.append(record)
            else:
                _flush_session(current, masker, sessions, request_to_session, counter)
                counter += 1
                current = [record]
        if current:
            _flush_session(current, masker, sessions, request_to_session, counter)
            counter += 1

    # 只保留包含攻击命中的会话，并重新按开始时间排序以稳定 ID
    sessions = [session for session in sessions if session["attackTypes"]]
    sessions.sort(key=lambda item: (item["startEpoch"], item["id"]))
    for index, session in enumerate(sessions, 1):
        session["id"] = f"S{index:04d}"

    # 为去重请求回填 sessionId
    for record in deduped:
        key = (record["client"], record["epoch"], record["method"], fully_decode(record["uri"]), record["status"])
        record["sessionId"] = request_to_session.get(key)

    by_type = Counter(kind for event in deduped for kind in event["kinds"])
    event_masked = []
    for event in deduped:
        event_masked.append({
            "sessionId": event["sessionId"],
            "timestamp": event["timestamp"],
            "client": masker.mask_ip(event["client"]),
            "node": " / ".join(sorted(event["nodes"])),
            "nodes": sorted(event["nodes"]),
            "lines": event["lines"],
            "method": event["method"],
            "uri": masker.mask_uri(event["uri"]),
            "status": event["status"],
            "kinds": sorted(event["kinds"]),
            "duplicates": len(event["lines"]),
        })

    invalid_sorted = sorted(invalid, key=lambda item: item["line"])
    duplicate_count = sum(len(event["lines"]) - 1 for event in deduped)

    return {
        "analysisId": analysis_id,
        "ruleVersion": RULE_VERSION,
        "summary": {
            "parsed": len(parsed),
            "flagged": sum(1 for event in deduped if event["kinds"]),
            "sessions": len(sessions),
            "duplicates": duplicate_count,
            "invalid": len(invalid_sorted),
            "byType": dict(sorted(by_type.items())),
        },
        "events": event_masked,
        "sessions": sessions,
        "invalidLines": invalid_sorted,
    }


def _flush_session(records, masker, sessions, request_to_session, counter):
    start = records[0]
    end = records[-1]
    kinds = sorted({kind for record in records for kind in record["kinds"]})
    nodes = sorted({node for record in records for node in record["nodes"]})
    evidence = []
    for record in records:
        evidence.append({
            "timestamp": record["timestamp"],
            "method": record["method"],
            "uri": masker.mask_uri(record["uri"]),
            "status": record["status"],
            "kinds": sorted(record["kinds"]),
            "basis": record["basis"],
            "nodes": sorted(record["nodes"]),
            "lines": record["lines"],
        })
    session_id = f"S{counter:04d}"
    for record in records:
        key = (record["client"], record["epoch"], record["method"], fully_decode(record["uri"]), record["status"])
        request_to_session[key] = session_id if kinds else None
    sessions.append({
        "id": session_id,
        "client": masker.mask_ip(start["client"]),
        "attackTypes": kinds,
        "reason": _describe_reason(kinds, records),
        "start": start["timestamp"],
        "end": end["timestamp"],
        "startEpoch": start["epoch"],
        "endEpoch": end["epoch"],
        "nodes": nodes,
        "ruleVersion": RULE_VERSION,
        "evidence": evidence,
    })


def _describe_reason(kinds, records) -> str:
    if not kinds:
        return "未命中规则"
    labels = {
        "sqli": "SQL 注入特征",
        "xss": "跨站脚本特征",
        "traversal": "路径穿越特征",
        "scanner": "扫描器指纹",
        "auth-failure": "认证失败响应",
    }
    parts = [labels.get(kind, kind) for kind in kinds]
    total = len(records)
    return f"在 90 秒窗口内命中 {len(kinds)} 类规则（{', '.join(parts)}），共 {total} 条去重请求。"
