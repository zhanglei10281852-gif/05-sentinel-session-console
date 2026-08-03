import hashlib
import html
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, unquote

from .rules import KIND_LABELS, RULES, RULE_VERSION, SENSITIVE_PARAMS, SESSION_GAP_SECONDS

LOG_PATTERN = re.compile(
    r'(?:(?P<node>node\d+|\d+)\s+)?'
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+'
    r'\[(?P<time>[^]]+)]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+[^"]+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"[^"]*"\s+"(?P<agent>[^"]*)")?'
)

IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def _deep_decode(value: str, rounds: int = 3) -> str:
    current = value or ""
    for _ in range(rounds):
        decoded = html.unescape(unquote(current))
        if decoded == current:
            break
        current = decoded
    return current


def _decode_rules() -> Tuple[Tuple[str, Tuple[str, ...]], ...]:
    decoded = []
    for kind, needles in RULES:
        normalized = tuple(sorted({_deep_decode(n).lower() for n in needles}))
        decoded.append((kind, normalized))
    return tuple(decoded)


RULES_DECODED = _decode_rules()


class _Masker:
    def __init__(self) -> None:
        self._ips: Dict[str, str] = {}
        self._secrets: Dict[str, str] = {}

    def ip(self, value: str) -> str:
        if value not in self._ips:
            self._ips[value] = f"IP-{len(self._ips) + 1}"
        return self._ips[value]

    def secret(self, value: str) -> str:
        if value not in self._secrets:
            self._secrets[value] = f"HIDDEN-{len(self._secrets) + 1}"
        return self._secrets[value]


def _parse_time(value: str) -> datetime:
    parsed = datetime.strptime(value, TIME_FORMAT)
    return parsed.astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _analysis_id(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _match(decoded_uri: str, decoded_agent: str, status: int) -> Tuple[Set[str], List[dict]]:
    haystack = f"{decoded_uri} {decoded_agent}".lower()
    kinds: Set[str] = set()
    matches: List[dict] = []
    for kind, needles in RULES_DECODED:
        for needle in needles:
            if needle and needle in haystack:
                kinds.add(kind)
                matches.append({"kind": kind, "rule": needle})
    if status in (401, 403):
        kinds.add("auth-failure")
        matches.append({"kind": "auth-failure", "rule": f"HTTP {status}"})
    return kinds, matches


def _mask_uri(uri: str, masker: _Masker) -> str:
    if "?" not in uri:
        return uri
    path, query = uri.split("?", 1)
    pairs = parse_qsl(query, keep_blank_values=True)
    rendered = []
    for key, value in pairs:
        if value and key.lower() in SENSITIVE_PARAMS:
            value = masker.secret(value)
        rendered.append(f"{key}={value}")
    return f"{path}?{'&'.join(rendered)}"


def _build_reasons(matches: List[dict]) -> List[str]:
    by_kind: Dict[str, Set[str]] = {}
    for match in matches:
        by_kind.setdefault(match["kind"], set()).add(match["rule"])
    reasons: List[str] = []
    for kind in sorted(by_kind):
        label = KIND_LABELS.get(kind, kind)
        rules = sorted(by_kind[kind])
        if kind == "auth-failure":
            statuses = sorted({rule.split()[-1] for rule in rules})
            reasons.append(f"{label}：HTTP {', '.join(statuses)} 响应")
        else:
            reasons.append(f"命中{label}特征：{', '.join(rules)}")
    return reasons


def _build_sessions(events: List[dict]) -> List[dict]:
    flagged = [event for event in events if event["kinds"]]
    groups: Dict[str, List[dict]] = {}
    for event in flagged:
        groups.setdefault(event["ip"], []).append(event)

    sessions: List[dict] = []
    for ip, items in groups.items():
        items.sort(key=lambda e: (e["dt"], e["line"]))
        current: Optional[dict] = None
        for event in items:
            gap = None if current is None else (event["dt"] - current["_last_dt"]).total_seconds()
            if current is None or gap > SESSION_GAP_SECONDS:
                current = {
                    "client_ip": ip,
                    "kinds": set(),
                    "matches": [],
                    "_seen_matches": set(),
                    "start_dt": event["dt"],
                    "_last_dt": event["dt"],
                    "nodes": set(),
                    "evidence": [],
                    "_signatures": {},
                }
                sessions.append(current)
            current["_last_dt"] = event["dt"]
            current["kinds"].update(event["kinds"])
            if event["node"]:
                current["nodes"].add(event["node"])
            for match in event["matches"]:
                key = (match["kind"], match["rule"])
                if key not in current["_seen_matches"]:
                    current["_seen_matches"].add(key)
                    current["matches"].append(match)

            signature = (
                event["method"],
                event["decoded_uri"],
                event["status"],
                event["dt"].isoformat(),
            )
            existing = current["_signatures"].get(signature)
            if existing is not None:
                existing["lines"].append(event["line"])
                if event["node"]:
                    existing["nodes"].add(event["node"])
                existing["kinds"].update(event["kinds"])
                for match in event["matches"]:
                    key = (match["kind"], match["rule"])
                    if key not in existing["_seen_matches"]:
                        existing["_seen_matches"].add(key)
                        existing["matches"].append(match)
            else:
                evidence = {
                    "lines": [event["line"]],
                    "nodes": {event["node"]} if event["node"] else set(),
                    "timestamp": event["dt"],
                    "method": event["method"],
                    "uri": event["decoded_uri"],
                    "status": event["status"],
                    "kinds": set(event["kinds"]),
                    "matches": list(event["matches"]),
                    "_seen_matches": {(m["kind"], m["rule"]) for m in event["matches"]},
                }
                current["_signatures"][signature] = evidence
                current["evidence"].append(evidence)

    sessions.sort(key=lambda s: (s["start_dt"], s["client_ip"]))
    finalized: List[dict] = []
    for index, session in enumerate(sessions, 1):
        evidence = sorted(
            session["evidence"],
            key=lambda e: (e["timestamp"], e["method"], e["uri"], min(e["lines"])),
        )
        end_dt = max(item["timestamp"] for item in evidence)
        finalized.append({
            "id": f"S{index}",
            "client_ip": session["client_ip"],
            "kinds": sorted(session["kinds"]),
            "reasons": _build_reasons(session["matches"]),
            "start_dt": session["start_dt"],
            "end_dt": end_dt,
            "nodes": sorted(session["nodes"]),
            "evidence": evidence,
            "event_count": sum(len(item["lines"]) for item in evidence),
            "request_count": len(evidence),
        })
    return finalized


def analyze(text: str) -> dict:
    events: List[dict] = []
    invalid: List[dict] = []

    for number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        match = LOG_PATTERN.match(line)
        if not match:
            invalid.append({
                "line": number,
                "reason": "无法识别的日志格式",
                "content": raw_line,
            })
            continue
        data = match.groupdict()
        try:
            dt = _parse_time(data["time"])
        except ValueError as exc:
            invalid.append({
                "line": number,
                "reason": f"时间戳格式无法解析：{exc}",
                "content": raw_line,
            })
            continue

        decoded_uri = _deep_decode(data["uri"])
        decoded_agent = _deep_decode(data.get("agent") or "")
        status = int(data["status"])
        kinds, matches = _match(decoded_uri, decoded_agent, status)

        events.append({
            "line": number,
            "node": data["node"],
            "ip": data["ip"],
            "dt": dt,
            "method": data["method"],
            "uri": data["uri"],
            "decoded_uri": decoded_uri,
            "status": status,
            "kinds": kinds,
            "matches": matches,
        })

    events.sort(key=lambda e: (e["dt"], e["ip"], e["method"], e["decoded_uri"], e["status"], e["line"]))
    sessions = _build_sessions(events)

    masker = _Masker()
    output_events = []
    for event in events:
        output_events.append({
            "line": event["line"],
            "node": event["node"],
            "ip": masker.ip(event["ip"]),
            "timestamp": _iso(event["dt"]),
            "method": event["method"],
            "uri": _mask_uri(event["decoded_uri"], masker),
            "status": event["status"],
            "kinds": sorted(event["kinds"]),
        })

    output_sessions = []
    for session in sessions:
        evidence_items = []
        for item in session["evidence"]:
            evidence_items.append({
                "lines": item["lines"],
                "nodes": sorted(item["nodes"]),
                "timestamp": _iso(item["timestamp"]),
                "method": item["method"],
                "uri": _mask_uri(item["uri"], masker),
                "status": item["status"],
                "kinds": sorted(item["kinds"]),
            })
        output_sessions.append({
            "id": session["id"],
            "clientId": masker.ip(session["client_ip"]),
            "kinds": session["kinds"],
            "reasons": session["reasons"],
            "startTime": _iso(session["start_dt"]),
            "endTime": _iso(session["end_dt"]),
            "nodes": session["nodes"],
            "ruleVersion": RULE_VERSION,
            "eventCount": session["event_count"],
            "requestCount": session["request_count"],
            "evidence": evidence_items,
        })

    output_invalid = []
    for item in invalid:
        content = item["content"]
        if len(content) > 200:
            content = content[:200] + "…"
        content = IPV4_RE.sub(lambda match: masker.ip(match.group(0)), content)
        output_invalid.append({
            "line": item["line"],
            "reason": item["reason"],
            "content": content,
        })

    counts = Counter(kind for event in events for kind in event["kinds"])
    return {
        "analysisId": _analysis_id(text),
        "ruleVersion": RULE_VERSION,
        "summary": {
            "parsed": len(events),
            "flagged": sum(1 for event in events if event["kinds"]),
            "sessions": len(output_sessions),
            "invalid": len(output_invalid),
            "byType": dict(sorted(counts.items())),
        },
        "sessions": output_sessions,
        "events": output_events,
        "invalidLines": output_invalid,
    }


class SessionNotFoundError(ValueError):
    def __init__(self, session_id: str, available: List[str]) -> None:
        self.session_id = session_id
        self.available = available
        if available:
            detail = f"当前批次可用会话：{', '.join(available)}"
        else:
            detail = "当前批次没有任何可对比的攻击会话"
        super().__init__(f"会话 {session_id} 不存在于当前分析批次中。{detail}")


def _session_brief(session: dict) -> dict:
    evidence_lines: List[int] = []
    for item in session["evidence"]:
        evidence_lines.extend(item["lines"])
    return {
        "id": session["id"],
        "clientId": session["clientId"],
        "kinds": session["kinds"],
        "nodes": session["nodes"],
        "ruleVersion": session["ruleVersion"],
        "startTime": session["startTime"],
        "endTime": session["endTime"],
        "reasons": session["reasons"],
        "evidenceLines": sorted(evidence_lines),
        "requestCount": session["requestCount"],
        "eventCount": session["eventCount"],
    }


def compare_sessions(text: str, id_a: str, id_b: str) -> dict:
    if id_a == id_b:
        raise ValueError("请选择两段不同的会话进行对比")

    result = analyze(text)
    sessions = {session["id"]: session for session in result["sessions"]}
    available = sorted(sessions.keys())

    if id_a not in sessions:
        raise SessionNotFoundError(id_a, available)
    if id_b not in sessions:
        raise SessionNotFoundError(id_b, available)

    session_a = sessions[id_a]
    session_b = sessions[id_b]

    kinds_a = set(session_a["kinds"])
    kinds_b = set(session_b["kinds"])
    nodes_a = set(session_a["nodes"])
    nodes_b = set(session_b["nodes"])
    lines_a = set()
    for item in session_a["evidence"]:
        lines_a.update(item["lines"])
    lines_b = set()
    for item in session_b["evidence"]:
        lines_b.update(item["lines"])

    start_a = datetime.fromisoformat(session_a["startTime"].replace("Z", "+00:00"))
    end_a = datetime.fromisoformat(session_a["endTime"].replace("Z", "+00:00"))
    start_b = datetime.fromisoformat(session_b["startTime"].replace("Z", "+00:00"))
    end_b = datetime.fromisoformat(session_b["endTime"].replace("Z", "+00:00"))
    overlap = start_a <= end_b and start_b <= end_a

    return {
        "ruleVersion": RULE_VERSION,
        "a": _session_brief(session_a),
        "b": _session_brief(session_b),
        "comparison": {
            "clientId": {
                "same": session_a["clientId"] == session_b["clientId"],
                "a": session_a["clientId"],
                "b": session_b["clientId"],
            },
            "kinds": {
                "same": sorted(kinds_a & kinds_b),
                "aOnly": sorted(kinds_a - kinds_b),
                "bOnly": sorted(kinds_b - kinds_a),
            },
            "nodes": {
                "same": sorted(nodes_a & nodes_b),
                "aOnly": sorted(nodes_a - nodes_b),
                "bOnly": sorted(nodes_b - nodes_a),
            },
            "ruleVersion": {
                "same": session_a["ruleVersion"] == session_b["ruleVersion"],
                "a": session_a["ruleVersion"],
                "b": session_b["ruleVersion"],
            },
            "timeRange": {
                "aStart": session_a["startTime"],
                "aEnd": session_a["endTime"],
                "bStart": session_b["startTime"],
                "bEnd": session_b["endTime"],
                "overlap": overlap,
            },
            "evidenceLines": {
                "same": sorted(lines_a & lines_b),
                "aOnly": sorted(lines_a - lines_b),
                "bOnly": sorted(lines_b - lines_a),
            },
        },
    }


class AnalysisMismatchError(ValueError):
    def __init__(self, provided: str, actual: str) -> None:
        self.provided = provided
        self.actual = actual
        super().__init__(
            f"分析编号不匹配：提供的 {provided} 已过期或文本已被修改，"
            f"当前批次编号为 {actual}。请重新运行分析后再发起调查。"
        )


INVESTIGATION_MIN = 2
INVESTIGATION_MAX = 4


def _kind_label(kind: str) -> str:
    return KIND_LABELS.get(kind, kind)


def _parse_dt(iso: str) -> datetime:
    return datetime.fromisoformat(iso.replace("Z", "+00:00"))


def investigate_sessions(text: str, analysis_id: str, session_ids: List[str]) -> dict:
    if not isinstance(session_ids, list):
        raise ValueError("sessionIds 必须是数组")
    if len(session_ids) < INVESTIGATION_MIN:
        raise ValueError(f"调查至少需要选择 {INVESTIGATION_MIN} 段会话，当前仅选择 {len(session_ids)} 段")
    if len(session_ids) > INVESTIGATION_MAX:
        raise ValueError(f"调查最多支持 {INVESTIGATION_MAX} 段会话，当前选择了 {len(session_ids)} 段")

    seen: Set[str] = set()
    duplicates: List[str] = []
    for sid in session_ids:
        if not isinstance(sid, str) or not sid.strip():
            raise ValueError("会话标识不能为空")
        sid = sid.strip()
        if sid in seen:
            duplicates.append(sid)
        seen.add(sid)
    if duplicates:
        raise ValueError(f"会话编号重复：{', '.join(sorted(set(duplicates)))}，每段会话只能选择一次")

    result = analyze(text)
    actual_id = result["analysisId"]
    if analysis_id != actual_id:
        raise AnalysisMismatchError(analysis_id, actual_id)

    session_map = {session["id"]: session for session in result["sessions"]}
    available = sorted(session_map.keys())
    for sid in session_ids:
        if sid not in session_map:
            raise SessionNotFoundError(sid, available)

    ordered_ids = sorted(
        [sid.strip() for sid in session_ids],
        key=lambda sid: (session_map[sid]["startTime"], sid),
    )
    selected = [session_map[sid] for sid in ordered_ids]

    all_kinds: Set[str] = set()
    for session in selected:
        all_kinds.update(session["kinds"])
    common_kinds = sorted(
        kind for kind in all_kinds
        if all(kind in session["kinds"] for session in selected)
    )
    partial_kinds = []
    for kind in sorted(all_kinds):
        members = [session["id"] for session in selected if kind in session["kinds"]]
        if len(members) < len(selected):
            partial_kinds.append({"kind": kind, "label": _kind_label(kind), "sessions": members})

    all_nodes: Set[str] = set()
    for session in selected:
        all_nodes.update(session["nodes"])
    common_nodes = sorted(
        node for node in all_nodes
        if all(node in session["nodes"] for session in selected)
    )
    partial_nodes = []
    for node in sorted(all_nodes):
        members = [session["id"] for session in selected if node in session["nodes"]]
        if len(members) < len(selected):
            partial_nodes.append({"node": node, "sessions": members})

    session_lines: Dict[str, Set[int]] = {}
    for session in selected:
        lines: Set[int] = set()
        for item in session["evidence"]:
            lines.update(item["lines"])
        session_lines[session["id"]] = lines

    all_line_numbers: Set[int] = set()
    for lines in session_lines.values():
        all_line_numbers.update(lines)
    common_lines = sorted(
        line for line in all_line_numbers
        if all(line in session_lines[session["id"]] for session in selected)
    )
    partial_lines = []
    for line in sorted(all_line_numbers):
        members = [session["id"] for session in selected if line in session_lines[session["id"]]]
        if len(members) < len(selected):
            partial_lines.append({"line": line, "sessions": members})

    temporal = []
    for index, session in enumerate(selected):
        start_dt = _parse_dt(session["startTime"])
        end_dt = _parse_dt(session["endTime"])
        overlaps_next = False
        if index + 1 < len(selected):
            next_start = _parse_dt(selected[index + 1]["startTime"])
            overlaps_next = start_dt <= _parse_dt(selected[index + 1]["endTime"]) and next_start <= end_dt
        temporal.append({
            "id": session["id"],
            "clientId": session["clientId"],
            "startTime": session["startTime"],
            "endTime": session["endTime"],
            "durationSeconds": int((end_dt - start_dt).total_seconds()),
            "overlapsWithNext": overlaps_next,
        })

    version_groups: Dict[str, List[str]] = {}
    for session in selected:
        version_groups.setdefault(session["ruleVersion"], []).append(session["id"])
    rule_versions = [
        {"version": version, "sessions": sorted(ids)}
        for version, ids in sorted(version_groups.items())
    ]
    versions_consistent = len(rule_versions) == 1

    client_groups: Dict[str, List[str]] = {}
    for session in selected:
        client_groups.setdefault(session["clientId"], []).append(session["id"])
    client_summary = {
        "consistent": len(client_groups) == 1,
        "groups": [
            {"clientId": cid, "sessions": sorted(ids)}
            for cid, ids in sorted(client_groups.items())
        ],
    }

    generated_at = _iso(datetime.now(timezone.utc))
    session_briefs = [_session_brief(session) for session in selected]

    markdown = _render_investigation_markdown(
        actual_id, generated_at, session_briefs, common_kinds, partial_kinds,
        common_nodes, partial_nodes, common_lines, partial_lines,
        temporal, rule_versions, versions_consistent, client_summary,
    )

    return {
        "analysisId": actual_id,
        "ruleVersion": RULE_VERSION,
        "generatedAt": generated_at,
        "sessionCount": len(selected),
        "sessions": session_briefs,
        "findings": {
            "commonKinds": common_kinds,
            "partialKinds": partial_kinds,
            "commonNodes": common_nodes,
            "partialNodes": partial_nodes,
            "commonEvidenceLines": common_lines,
            "partialEvidenceLines": partial_lines,
            "temporalOrder": temporal,
            "ruleVersions": rule_versions,
            "versionsConsistent": versions_consistent,
            "clients": client_summary,
        },
        "markdown": markdown,
    }


def _render_investigation_markdown(
    analysis_id: str,
    generated_at: str,
    sessions: List[dict],
    common_kinds: List[str],
    partial_kinds: List[dict],
    common_nodes: List[str],
    partial_nodes: List[dict],
    common_lines: List[int],
    partial_lines: List[dict],
    temporal: List[dict],
    rule_versions: List[dict],
    versions_consistent: bool,
    client_summary: dict,
) -> str:
    lines: List[str] = []
    lines.append("# 哨兵会话调查摘要")
    lines.append("")
    lines.append(f"- 分析编号：`{analysis_id}`")
    lines.append(f"- 规则版本：{RULE_VERSION}")
    lines.append(f"- 调查会话数：{len(sessions)}")
    lines.append(f"- 生成时间（UTC）：{generated_at}")
    lines.append("")

    lines.append("## 会话概览")
    lines.append("")
    lines.append("| 会话 | 客户端 | 攻击类型 | 起始时间 (UTC) | 结束时间 (UTC) | 节点 | 证据行 |")
    lines.append("|------|--------|----------|----------------|----------------|------|--------|")
    for session in sessions:
        kinds = "、".join(_kind_label(k) for k in session["kinds"]) or "—"
        nodes = "、".join(session["nodes"]) or "—"
        evidence = ", ".join(str(n) for n in session["evidenceLines"]) or "—"
        lines.append(
            f"| {session['id']} | {session['clientId']} | {kinds} | "
            f"{session['startTime']} | {session['endTime']} | {nodes} | {evidence} |"
        )
    lines.append("")

    lines.append("## 攻击类型")
    lines.append("")
    if common_kinds:
        lines.append(f"**所有会话共有：** {'、'.join(_kind_label(k) for k in common_kinds)}")
    else:
        lines.append("**所有会话共有：** 无")
    if partial_kinds:
        lines.append("")
        lines.append("**仅部分会话出现：**")
        for item in partial_kinds:
            lines.append(f"- {item['label']}：{', '.join(item['sessions'])}")
    lines.append("")

    lines.append("## 节点分布")
    lines.append("")
    if common_nodes:
        lines.append(f"**所有会话共有节点：** {', '.join(common_nodes)}")
    else:
        lines.append("**所有会话共有节点：** 无")
    if partial_nodes:
        lines.append("")
        lines.append("**仅部分会话出现的节点：**")
        for item in partial_nodes:
            lines.append(f"- {item['node']}：{', '.join(item['sessions'])}")
    lines.append("")

    lines.append("## 证据行分布")
    lines.append("")
    if common_lines:
        lines.append(f"**所有会话共有证据行：** {', '.join(str(n) for n in common_lines)}")
    else:
        lines.append("**所有会话共有证据行：** 无")
    if partial_lines:
        lines.append("")
        lines.append("**仅部分会话出现的证据行：**")
        for item in partial_lines:
            lines.append(f"- 第 {item['line']} 行：{', '.join(item['sessions'])}")
    lines.append("")

    lines.append("## 时间先后关系")
    lines.append("")
    for index, item in enumerate(temporal, 1):
        overlap_note = "（与下一段时间重叠）" if item["overlapsWithNext"] else ""
        lines.append(
            f"{index}. **{item['id']}**（{item['clientId']}）："
            f"{item['startTime']} → {item['endTime']}"
            f"（持续 {item['durationSeconds']} 秒）{overlap_note}"
        )
    lines.append("")

    lines.append("## 规则版本")
    lines.append("")
    if versions_consistent:
        lines.append(f"所有会话使用相同规则版本：**{rule_versions[0]['version']}**")
    else:
        lines.append("**规则版本不一致：**")
        for item in rule_versions:
            lines.append(f"- {item['version']}：{', '.join(item['sessions'])}")
    lines.append("")

    lines.append("## 脱敏客户端一致性")
    lines.append("")
    if client_summary["consistent"]:
        lines.append(f"所有会话来自同一脱敏客户端：**{client_summary['groups'][0]['clientId']}**")
    else:
        lines.append("会话涉及多个脱敏客户端：")
        for group in client_summary["groups"]:
            lines.append(f"- {group['clientId']}：{', '.join(group['sessions'])}")
    lines.append("")

    return "\n".join(lines)
