"""哨兵会话关联分析。

在单行标记的基础上，把交错上报的访问日志还原为可审计的攻击会话：

* 支持 Common / Combined 两种格式，并兼容行首带节点编号的日志。
* 先统一处理网址编码（URL）与 HTML 编码，再进行规则匹配与关联。
* 按规范化的客户端标识 + 90 秒滑动窗口聚合事件，结果与输入行顺序无关。
* 同一请求被多个节点重复采集时只产生一条告警，但保留所有节点与原始行号。
* 报告中的 IP 与敏感查询参数会脱敏：同一次分析内相同值一致，跨批次不可关联。

仅使用 Python 标准库。
"""

import html
import hashlib
import ipaddress
import re
import secrets
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import unquote_plus

from .rules import RULES, RULE_VERSION

# 标准 Common / Combined 日志。节点编号在外层单独剥离，这里只匹配正文。
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+[^"]+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?\s*$'
)

# 行首节点编号，例如：node-3 / node3 / edge_1 / n2 / [node-3] / 纯数字编号。
NODE_PREFIX = re.compile(r'^\[?(?P<node>(?:node|edge|n)[-_]?\w+|\d+)\]?\s+', re.IGNORECASE)

# 关联使用的 90 秒滑动窗口（含边界）。
WINDOW_SECONDS = 90

# 需要脱敏的敏感查询参数名（大小写不敏感）。
SENSITIVE_PARAMS = frozenset({
    "password", "passwd", "pwd", "pass", "secret", "token", "access_token",
    "refresh_token", "api_key", "apikey", "key", "auth", "authorization",
    "session", "sessionid", "sid", "otp", "code", "credential", "credentials",
    "signature", "sig", "email",
})


def _normalize(value: str) -> str:
    """反复解码 URL 与 HTML 编码，直到稳定，返回小写规范化文本。"""
    current = value or ""
    for _ in range(3):
        decoded = html.unescape(unquote_plus(current))
        if decoded == current:
            break
        current = decoded
    return current.lower()


def _normalize_client(raw: str) -> str:
    """规范化客户端标识：压缩 IPv6、去掉端口，保证同一来源标识一致。"""
    candidate = (raw or "").strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    if candidate.count(":") == 1:  # 形如 IPv4:port
        host = candidate.rsplit(":", 1)[0]
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            pass
    return candidate.lower()


def _to_utc(value: str) -> tuple:
    """解析日志时间，返回 (UTC ISO-8601 字符串, epoch 秒)。失败抛 ValueError。"""
    parsed = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    utc = parsed.astimezone(timezone.utc)
    return utc.isoformat(), utc.timestamp()


class _Masker:
    """每次分析使用独立随机盐，保证同批一致、跨批不可关联。"""

    def __init__(self) -> None:
        self._salt = secrets.token_bytes(16)
        self._cache: dict = {}

    def _token(self, prefix: str, value: str) -> str:
        cache_key = (prefix, value)
        if cache_key not in self._cache:
            digest = hashlib.sha256(self._salt + value.encode("utf-8")).hexdigest()[:8]
            self._cache[cache_key] = f"{prefix}-{digest}"
        return self._cache[cache_key]

    def ip(self, value: str) -> str:
        return self._token("ip", value)

    def uri(self, uri: str) -> str:
        """仅替换敏感查询参数的值，保留路径与参数名，便于审计定位。"""
        path, sep, query = uri.partition("?")
        if not sep:
            return uri
        masked_pairs = []
        for pair in query.split("&"):
            name, eq, raw_value = pair.partition("=")
            if eq and name.lower() in SENSITIVE_PARAMS and raw_value:
                masked_pairs.append(f"{name}={self._token('redacted', raw_value)}")
            else:
                masked_pairs.append(pair)
        return f"{path}?{'&'.join(masked_pairs)}"


def _classify(uri: str, agent: str, status: int) -> tuple:
    """返回 (kinds, signals)。signals 记录判断依据（命中特征 / 状态码）。"""
    haystack = _normalize(f"{uri} {agent or ''}")
    kinds = []
    signals = []
    for kind, needles in RULES:
        matched = sorted({needle for needle in needles if needle in haystack})
        if matched:
            kinds.append(kind)
            signals.append({"kind": kind, "indicators": matched})
    if status in (401, 403):
        kinds.append("auth-failure")
        signals.append({"kind": "auth-failure", "indicators": [f"HTTP {status}"]})
    return sorted(set(kinds)), signals


def _parse_line(line: str) -> tuple:
    """解析单行，返回 (node, match) 或 (None, None)。node 缺省为 'unknown'。"""
    match = LOG_PATTERN.match(line)
    if match:
        return "unknown", match
    prefix = NODE_PREFIX.match(line)
    if prefix:
        remainder = line[prefix.end():]
        match = LOG_PATTERN.match(remainder)
        if match:
            return prefix.group("node"), match
    return None, None


def _collect(text: str, masker: _Masker) -> tuple:
    """扫描每一行，产出逐行事件与无效行明细。"""
    events = []
    invalid = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        node, match = _parse_line(line)
        if not match:
            invalid.append({
                "line": number,
                "reason": "无法识别的日志格式",
                "content": line.strip()[:160],
            })
            continue
        data = match.groupdict()
        try:
            timestamp, epoch = _to_utc(data["time"])
        except ValueError:
            invalid.append({
                "line": number,
                "reason": "时间字段无法解析",
                "content": line.strip()[:160],
            })
            continue
        status = int(data["status"])
        kinds, signals = _classify(data["uri"], data.get("agent"), status)
        client = _normalize_client(data["ip"])
        events.append({
            "line": number,
            "node": node,
            "client": client,
            "ip": masker.ip(client),
            "timestamp": timestamp,
            "epoch": epoch,
            "method": data["method"],
            "uri": masker.uri(data["uri"]),
            "rawUri": data["uri"],
            "status": status,
            "kinds": kinds,
            "signals": signals,
        })
    events.sort(key=lambda item: (item["epoch"], item["node"], item["line"]))
    return events, invalid


def _dedupe(events: list) -> list:
    """同一请求被多节点重复采集时合并为一条告警，保留全部节点与行号证据。"""
    alerts: dict = {}
    order = []
    for event in events:
        if not event["kinds"]:
            continue
        fingerprint = (
            event["client"], event["epoch"], event["method"],
            event["rawUri"], event["status"],
        )
        alert = alerts.get(fingerprint)
        if alert is None:
            alert = {
                "client": event["client"],
                "ip": event["ip"],
                "epoch": event["epoch"],
                "timestamp": event["timestamp"],
                "method": event["method"],
                "uri": event["uri"],
                "status": event["status"],
                "kinds": event["kinds"],
                "signals": event["signals"],
                "sources": [],
            }
            alerts[fingerprint] = alert
            order.append(fingerprint)
        alert["sources"].append({"node": event["node"], "line": event["line"]})
    result = []
    for fingerprint in order:
        alert = alerts[fingerprint]
        alert["sources"].sort(key=lambda src: (src["node"], src["line"]))
        result.append(alert)
    result.sort(key=lambda item: (item["epoch"], item["method"], item["uri"]))
    return result


def _sessionize(alerts: list) -> list:
    """按客户端 + 90 秒滑动窗口关联告警为会话（含边界，顺序无关）。"""
    by_client: dict = {}
    for alert in alerts:
        by_client.setdefault(alert["client"], []).append(alert)

    sessions = []
    for client in sorted(by_client):
        chain = sorted(by_client[client], key=lambda a: (a["epoch"], a["method"], a["uri"]))
        bucket = [chain[0]]
        for alert in chain[1:]:
            if alert["epoch"] - bucket[-1]["epoch"] <= WINDOW_SECONDS:
                bucket.append(alert)
            else:
                sessions.append(bucket)
                bucket = [alert]
        sessions.append(bucket)

    sessions.sort(key=lambda group: (group[0]["epoch"], group[0]["client"]))
    result = []
    for index, group in enumerate(sessions, 1):
        basis: dict = {}
        kinds = set()
        nodes = set()
        for alert in group:
            kinds.update(alert["kinds"])
            for source in alert["sources"]:
                nodes.add(source["node"])
            for signal in alert["signals"]:
                basis.setdefault(signal["kind"], set()).update(signal["indicators"])
        result.append({
            "id": f"S{index}",
            "client": group[0]["ip"],
            "attackTypes": sorted(kinds),
            "basis": [
                {"kind": kind, "indicators": sorted(basis[kind])}
                for kind in sorted(basis)
            ],
            "start": group[0]["timestamp"],
            "end": group[-1]["timestamp"],
            "nodes": sorted(nodes),
            "ruleVersion": RULE_VERSION,
            "evidence": [
                {
                    "timestamp": alert["timestamp"],
                    "client": alert["ip"],
                    "method": alert["method"],
                    "uri": alert["uri"],
                    "status": alert["status"],
                    "kinds": alert["kinds"],
                    "sources": alert["sources"],
                }
                for alert in group
            ],
        })
    return result


def analyze(text: str) -> dict:
    masker = _Masker()
    # 每次分析生成独立批次标识，用于会话对比时校验来源，避免跨批次误对比。
    analysis_id = secrets.token_hex(8)
    events, invalid = _collect(text, masker)
    alerts = _dedupe(events)
    sessions = _sessionize(alerts)
    for session in sessions:
        session["analysisId"] = analysis_id

    public_events = [
        {
            "line": event["line"],
            "node": event["node"],
            "ip": event["ip"],
            "timestamp": event["timestamp"],
            "method": event["method"],
            "uri": event["uri"],
            "status": event["status"],
            "kinds": event["kinds"],
        }
        for event in events
    ]
    counts = Counter(kind for event in events for kind in event["kinds"])
    nodes = sorted({event["node"] for event in events})
    return {
        "analysisId": analysis_id,
        "ruleVersion": RULE_VERSION,
        "windowSeconds": WINDOW_SECONDS,
        "events": public_events,
        "sessions": sessions,
        "invalidLines": invalid,
        "summary": {
            "parsed": len(events),
            "flagged": sum(1 for event in events if event["kinds"]),
            "sessions": len(sessions),
            "nodes": len(nodes),
            "byType": dict(sorted(counts.items())),
        },
    }


class CompareError(Exception):
    """会话对比失败，携带机器可读的错误码。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _session_lines(session: dict) -> list:
    """会话涉及的原始行号（去重升序），作为可审计证据行。"""
    lines = set()
    for alert in session.get("evidence", []):
        for source in alert.get("sources", []):
            lines.add(source["line"])
    return sorted(lines)


def _overlap_seconds(a: dict, b: dict) -> int:
    """两段会话时间范围的重叠秒数，无重叠为 0。"""
    a_start, a_end = _epoch(a["start"]), _epoch(a["end"])
    b_start, b_end = _epoch(b["start"]), _epoch(b["end"])
    overlap = min(a_end, b_end) - max(a_start, b_start)
    return int(overlap) if overlap > 0 else 0


def _epoch(iso: str) -> float:
    return datetime.fromisoformat(iso).timestamp()


def _shared_diff(left: list, right: list) -> dict:
    """给定两个可比较列表，返回共有项与各自独有项（均升序）。"""
    left_set, right_set = set(left), set(right)
    return {
        "shared": sorted(left_set & right_set),
        "onlyA": sorted(left_set - right_set),
        "onlyB": sorted(right_set - left_set),
    }


def compare_sessions(sessions: list, id_a: str, id_b: str) -> dict:
    """根据会话标识对比两段会话。对比结果完全由后端依据会话字段生成。

    校验规则：
    * 两个标识必须不同。
    * 两段会话都必须存在于本批分析中。
    * 两段会话必须来自同一批分析（analysisId 一致）。
    不满足时抛出 CompareError，由调用方转换为清晰的错误响应。
    """
    if not id_a or not id_b:
        raise CompareError("missing-selection", "请选择两段会话进行对比")
    if id_a == id_b:
        raise CompareError("same-session", "请选择两段不同的会话")

    index = {session["id"]: session for session in sessions or []}
    missing = [sid for sid in (id_a, id_b) if sid not in index]
    if missing:
        raise CompareError("session-not-found", f"未找到会话：{', '.join(missing)}")

    a, b = index[id_a], index[id_b]
    batch_a, batch_b = a.get("analysisId"), b.get("analysisId")
    if batch_a and batch_b and batch_a != batch_b:
        raise CompareError("batch-mismatch", "两段会话来自不同批次的分析，无法对比")

    lines_a, lines_b = _session_lines(a), _session_lines(b)
    same_client = a["client"] == b["client"]
    return {
        "analysisId": batch_a or batch_b,
        "a": {"id": id_a, "client": a["client"], "start": a["start"], "end": a["end"]},
        "b": {"id": id_b, "client": b["client"], "start": b["start"], "end": b["end"]},
        "attackTypes": _shared_diff(a["attackTypes"], b["attackTypes"]),
        "nodes": _shared_diff(a["nodes"], b["nodes"]),
        "evidenceLines": _shared_diff(lines_a, lines_b),
        "ruleVersion": {
            "a": a["ruleVersion"],
            "b": b["ruleVersion"],
            "same": a["ruleVersion"] == b["ruleVersion"],
        },
        "client": {
            "a": a["client"],
            "b": b["client"],
            "same": same_client,
        },
        "timeRange": {
            "overlapSeconds": _overlap_seconds(a, b),
            "overlaps": _overlap_seconds(a, b) > 0,
        },
    }


# 攻击类型的中文标签，导出内容完全由后端生成，避免依赖前端文案。
KIND_LABELS = {
    "auth-failure": "认证失败",
    "sqli": "SQL 注入",
    "xss": "跨站脚本",
    "traversal": "路径穿越",
    "scanner": "扫描器",
}

# 多会话调查摘要允许的会话数量范围。
SUMMARY_MIN = 2
SUMMARY_MAX = 4


def _kind_label(kind: str) -> str:
    return KIND_LABELS.get(kind, kind)


def _resolve_summary_sessions(sessions: list, ids: list, analysis_id: str) -> list:
    """校验并按 ids 顺序取出会话对象。失败抛出 CompareError。

    * 会话数量必须在 [SUMMARY_MIN, SUMMARY_MAX] 内。
    * 不允许重复会话。
    * 所有会话都必须存在于本批分析中。
    * 所有会话必须同属一批（且与请求的 analysisId 一致，防止过期/串批）。
    """
    ids = list(ids or [])
    if len(ids) < SUMMARY_MIN or len(ids) > SUMMARY_MAX:
        raise CompareError(
            "invalid-count",
            f"请选择 {SUMMARY_MIN} 到 {SUMMARY_MAX} 段会话生成摘要",
        )
    if len(set(ids)) != len(ids):
        raise CompareError("duplicate-session", "请勿重复选择同一段会话")

    index = {session["id"]: session for session in sessions or []}
    missing = [sid for sid in ids if sid not in index]
    if missing:
        raise CompareError("session-not-found", f"未找到会话：{', '.join(missing)}")

    chosen = [index[sid] for sid in ids]
    batches = {session.get("analysisId") for session in chosen}
    if len(batches) > 1:
        raise CompareError("batch-mismatch", "所选会话来自不同批次的分析，无法生成摘要")

    batch = next(iter(batches))
    # analysis_id 由前端回传当前批次编号；不一致说明会话已过期或串批。
    if analysis_id and batch and analysis_id != batch:
        raise CompareError("stale-analysis", "会话已过期，请重新分析后再生成摘要")
    return chosen


def _membership_sets(chosen: list, key) -> dict:
    """对给定维度做集合运算：全部共有、部分出现（附出现的会话编号）。"""
    per_session = {session["id"]: set(key(session)) for session in chosen}
    universe = set().union(*per_session.values()) if per_session else set()
    common = set.intersection(*per_session.values()) if per_session else set()
    partial = []
    for value in sorted(universe - common):
        present = sorted(sid for sid, values in per_session.items() if value in values)
        partial.append({"value": value, "sessions": present})
    return {"common": sorted(common), "partial": partial}


def _timeline(chosen: list) -> list:
    """按起始时间排序的时间先后关系，并给出与前一段的间隔/重叠秒数。"""
    ordered = sorted(chosen, key=lambda s: (_epoch(s["start"]), s["id"]))
    steps = []
    previous = None
    for session in ordered:
        entry = {
            "id": session["id"],
            "client": session["client"],
            "start": session["start"],
            "end": session["end"],
        }
        if previous is not None:
            gap = int(_epoch(session["start"]) - _epoch(previous["end"]))
            if gap >= 0:
                entry["relation"] = "after"
                entry["gapSeconds"] = gap
            else:
                entry["relation"] = "overlap"
                entry["gapSeconds"] = 0
                entry["overlapSeconds"] = -gap
        else:
            entry["relation"] = "start"
        steps.append(entry)
        previous = session
    return steps


def _render_markdown(summary: dict) -> str:
    """根据摘要结构生成 Markdown（导出内容完全由后端产出）。"""
    lines = ["# 多会话调查摘要", ""]
    lines.append(f"- 分析编号：`{summary['analysisId']}`")
    lines.append(f"- 会话数量：{len(summary['sessions'])}")
    lines.append(f"- 规则版本：{'一致' if summary['ruleVersion']['same'] else '存在差异'}")
    lines.append(
        f"- 脱敏客户端：{'一致' if summary['client']['same'] else '不一致'}"
    )
    lines.append("")

    lines.append("## 参与会话")
    lines.append("")
    lines.append("| 会话 | 脱敏客户端 | 起始 | 结束 | 规则版本 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for session in summary["sessions"]:
        lines.append(
            f"| {session['id']} | {session['client']} | {session['start']} "
            f"| {session['end']} | {session['ruleVersion']} |"
        )
    lines.append("")

    types = summary["attackTypes"]
    lines.append("## 攻击类型")
    lines.append("")
    common_types = "、".join(_kind_label(k) for k in types["common"]) or "（无）"
    lines.append(f"- 共同攻击类型：{common_types}")
    if types["partial"]:
        lines.append("- 仅部分会话出现：")
        for item in types["partial"]:
            who = "、".join(item["sessions"])
            lines.append(f"  - {_kind_label(item['value'])}（{who}）")
    lines.append("")

    nodes = summary["nodes"]
    lines.append("## 涉及节点")
    lines.append("")
    lines.append(f"- 共同节点：{('、'.join(nodes['common']) or '（无）')}")
    if nodes["partial"]:
        lines.append("- 仅部分会话出现：")
        for item in nodes["partial"]:
            who = "、".join(item["sessions"])
            lines.append(f"  - {item['value']}（{who}）")
    lines.append("")

    evidence = summary["evidenceLines"]
    lines.append("## 证据行")
    lines.append("")
    common_lines = " ".join(f"#{n}" for n in evidence["common"]) or "（无）"
    lines.append(f"- 共同证据行：{common_lines}")
    if evidence["partial"]:
        lines.append("- 仅部分会话出现：")
        for item in evidence["partial"]:
            who = "、".join(item["sessions"])
            lines.append(f"  - #{item['value']}（{who}）")
    lines.append("")

    lines.append("## 时间先后关系")
    lines.append("")
    for step in summary["timeline"]:
        if step["relation"] == "start":
            detail = "起点"
        elif step["relation"] == "overlap":
            detail = f"与前一段重叠 {step['overlapSeconds']}s"
        else:
            detail = f"距前一段 {step['gapSeconds']}s"
        lines.append(f"- {step['start']} · {step['id']}（{step['client']}）— {detail}")
    lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def summarize_sessions(sessions: list, ids: list, analysis_id: str = "") -> dict:
    """生成二到四段会话的调查摘要，含 Markdown 导出。全部由后端计算。"""
    chosen = _resolve_summary_sessions(sessions, ids, analysis_id)
    batch = chosen[0].get("analysisId")

    rule_versions = {session["ruleVersion"] for session in chosen}
    clients = {session["client"] for session in chosen}

    summary = {
        "analysisId": batch,
        "sessions": [
            {
                "id": session["id"],
                "client": session["client"],
                "start": session["start"],
                "end": session["end"],
                "ruleVersion": session["ruleVersion"],
                "attackTypes": session["attackTypes"],
            }
            for session in chosen
        ],
        "attackTypes": _membership_sets(chosen, lambda s: s["attackTypes"]),
        "nodes": _membership_sets(chosen, lambda s: s["nodes"]),
        "evidenceLines": _membership_sets(chosen, _session_lines),
        "timeline": _timeline(chosen),
        "ruleVersion": {
            "versions": sorted(rule_versions),
            "same": len(rule_versions) == 1,
        },
        "client": {
            "clients": sorted(clients),
            "same": len(clients) == 1,
        },
    }
    summary["markdown"] = _render_markdown(summary)
    return summary
