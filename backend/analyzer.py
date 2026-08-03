import hashlib
import hmac
import html
import re
import secrets
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from .rules import RULES, RULE_VERSION, SENSITIVE_PARAM_TOKENS

# 支持行首可选的节点编号，例如 "edge-01 10.0.0.1 - - [...]"。
# 仅当节点标记后紧跟 IPv4 地址时才识别为节点前缀，避免把 IP 本身误吞。
LOG_PATTERN = re.compile(
    r'(?:(?P<node>[A-Za-z0-9][\w.-]*)\s+(?=\d{1,3}(?:\.\d{1,3}){3}\s))?'
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^]]+)]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+[^\"]+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
)

SESSION_WINDOW_SECONDS = 90  # 恰好相隔 90 秒仍属同一会话


def _timestamp(value: str) -> datetime:
    return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _normalize_text(value: str) -> str:
    """先统一网址编码和 HTML 编码，再供规则匹配使用。"""
    return html.unescape(unquote(value)).lower()


def _client_key(ip: str, agent: str) -> str:
    """规范化的客户端标识：IP + 归一化 User-Agent。"""
    normalized_agent = re.sub(r"\s+", " ", agent.strip().lower())
    return f"{ip.strip().lower()}|{normalized_agent}"


class _Masker:
    """单次分析内的确定性脱敏：相同值得到相同标识，跨批次因随机盐不可关联。"""

    def __init__(self) -> None:
        self._salt = secrets.token_bytes(16)
        self._cache = {}

    def mask(self, prefix: str, value: str) -> str:
        key = (prefix, value)
        if key not in self._cache:
            digest = hmac.new(self._salt, value.encode("utf-8"), hashlib.sha256).hexdigest()
            self._cache[key] = f"{prefix}_{digest[:10]}"
        return self._cache[key]


def _mask_uri(masker: _Masker, uri: str) -> str:
    """对敏感查询参数取值脱敏，保持键名与路径可读。"""
    try:
        parts = urlsplit(uri)
    except ValueError:
        return uri
    if not parts.query:
        return uri
    kept = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if any(token in key.lower() for token in SENSITIVE_PARAM_TOKENS):
            value = masker.mask("param", value)
        kept.append((key, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(kept), parts.fragment))


def _parse_line(line: str, number: int) -> dict:
    match = LOG_PATTERN.match(line)
    if not match:
        raise ValueError("无法识别的日志格式")
    data = match.groupdict()
    agent = data.get("agent") or ""
    try:
        moment = _timestamp(data["time"])
    except ValueError:
        raise ValueError("时间戳无法解析")
    haystack = _normalize_text(f"{data['uri']} {agent}")
    kinds = {kind for kind, needles in RULES if any(needle in haystack for needle in needles)}
    if data["status"] in {"401", "403"}:
        kinds.add("auth-failure")
    return {
        "line": number,
        "node": data.get("node") or "local",
        "ip": data["ip"],
        "agent": agent,
        "moment": moment,
        "method": data["method"],
        "uri": data["uri"],
        "status": int(data["status"]),
        "kinds": sorted(kinds),
    }


def _dedup_key(event: dict) -> tuple:
    """同一请求被多节点重复采集时只保留一条：客户端 + 方法 + 规范化 URI + 时间。"""
    return (
        _client_key(event["ip"], event["agent"]),
        event["method"],
        _normalize_text(event["uri"]),
        _iso(event["moment"]),
    )


def _merge_events(parsed: list) -> list:
    merged = {}
    for event in parsed:
        key = _dedup_key(event)
        if key in merged:
            target = merged[key]
            target["lines"].append(event["line"])
            if event["node"] not in target["nodes"]:
                target["nodes"].append(event["node"])
            target["kinds"] = sorted(set(target["kinds"]) | set(event["kinds"]))
        else:
            merged[key] = {
                "client": _client_key(event["ip"], event["agent"]),
                "ip": event["ip"],
                "moment": event["moment"],
                "method": event["method"],
                "uri": event["uri"],
                "status": event["status"],
                "kinds": list(event["kinds"]),
                "lines": [event["line"]],
                "nodes": [event["node"]],
            }
    events = list(merged.values())
    # 排序仅依赖事件内容，保证结果不受输入行顺序影响。
    events.sort(key=lambda item: (item["moment"], min(item["lines"])))
    for item in events:
        item["lines"].sort()
        item["nodes"].sort()
    return events


def _build_sessions(events: list) -> list:
    by_client = {}
    for event in events:
        by_client.setdefault(event["client"], []).append(event)
    sessions = []
    for client in sorted(by_client):
        ordered = sorted(by_client[client], key=lambda item: (item["moment"], min(item["lines"])))
        current = []
        for event in ordered:
            if current and (event["moment"] - current[-1]["moment"]).total_seconds() > SESSION_WINDOW_SECONDS:
                sessions.append(current)
                current = []
            current.append(event)
        if current:
            sessions.append(current)
    sessions.sort(key=lambda group: (group[0]["moment"], group[0]["client"]))
    return sessions


def analyze(text: str) -> dict:
    masker = _Masker()
    parsed = []
    invalid = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            parsed.append(_parse_line(line, number))
        except ValueError as error:
            invalid.append({"line": number, "reason": str(error), "raw": line})

    merged = _merge_events(parsed)
    for index, event in enumerate(merged, 1):
        event["id"] = f"ev-{index:03d}"

    sessions = []
    for index, group in enumerate(_build_sessions(merged), 1):
        kinds = sorted({kind for event in group for kind in event["kinds"]})
        rationale = []
        for kind in kinds:
            hits = [f"第 {'、'.join(str(n) for n in event['lines'])} 行" for event in group if kind in event["kinds"]]
            rationale.append(f"命中规则 {kind}：{'；'.join(hits)}")
        nodes = sorted({node for event in group for node in event["nodes"]})
        sessions.append({
            "id": f"sess-{index:03d}",
            "client": masker.mask("ip", group[0]["ip"]),
            "start": _iso(group[0]["moment"]),
            "end": _iso(group[-1]["moment"]),
            "durationSeconds": int((group[-1]["moment"] - group[0]["moment"]).total_seconds()),
            "nodes": nodes,
            "kinds": kinds,
            "rationale": rationale,
            "ruleVersion": RULE_VERSION,
            "eventIds": [event["id"] for event in group],
            "eventCount": len(group),
            "lines": sorted({line for event in group for line in event["lines"]}),
        })

    events_out = [{
        "id": event["id"],
        "lines": event["lines"],
        "nodes": event["nodes"],
        "ip": masker.mask("ip", event["ip"]),
        "timestamp": _iso(event["moment"]),
        "method": event["method"],
        "uri": _mask_uri(masker, event["uri"]),
        "status": event["status"],
        "kinds": event["kinds"],
    } for event in merged]

    counts = Counter(kind for event in merged for kind in event["kinds"])
    attack_sessions = sum(1 for session in sessions if session["kinds"])
    return {
        "ruleVersion": RULE_VERSION,
        "events": events_out,
        "sessions": sessions,
        "invalidLines": invalid,
        "summary": {
            "parsed": len(parsed),
            "flagged": sum(bool(event["kinds"]) for event in merged),
            "sessions": len(sessions),
            "alerts": attack_sessions,
            "byType": dict(sorted(counts.items())),
        },
    }
