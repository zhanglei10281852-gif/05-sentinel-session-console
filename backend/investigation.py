from __future__ import annotations

from typing import Optional

from .store import STORE

MIN_SESSIONS = 2
MAX_SESSIONS = 4


class InvestigationError(ValueError):
    """多会话调查无法完成，携带面向用户的错误码与信息。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _evidence_fingerprint(item: dict) -> tuple:
    return (
        item.get("method"),
        item.get("uri"),
        item.get("status"),
    )


def _session_brief(session: dict) -> dict:
    return {
        "id": session.get("id"),
        "client": session.get("client"),
        "attackTypes": list(session.get("attackTypes", [])),
        "start": session.get("start"),
        "end": session.get("end"),
        "startEpoch": session.get("startEpoch"),
        "endEpoch": session.get("endEpoch"),
        "nodes": list(session.get("nodes", [])),
        "ruleVersion": session.get("ruleVersion"),
        "evidenceCount": len(session.get("evidence", [])),
    }


def _resolve_sessions(analysis_id: str, session_ids: list[str]) -> tuple[dict, list[dict]]:
    if not session_ids or len(session_ids) < MIN_SESSIONS:
        raise InvestigationError(
            "too_few_sessions",
            f"请至少选择 {MIN_SESSIONS} 段会话再生成调查摘要。",
        )
    if len(session_ids) > MAX_SESSIONS:
        raise InvestigationError(
            "too_many_sessions",
            f"单次调查最多选择 {MAX_SESSIONS} 段会话，请减少选择后重试。",
        )
    if len(set(session_ids)) != len(session_ids):
        raise InvestigationError("duplicate_session", "不能重复选择同一段会话，请检查选择。")
    if not analysis_id:
        raise InvestigationError("missing_analysis", "缺少分析批次标识，请先重新运行分析。")

    result: Optional[dict] = STORE.get(analysis_id)
    if result is None:
        raise InvestigationError(
            "analysis_not_found",
            "该分析批次已过期或来自其他会话，请重新运行分析后再调查。",
        )

    indexed = {session["id"]: session for session in result.get("sessions", [])}
    missing = [sid for sid in session_ids if sid not in indexed]
    if missing:
        raise InvestigationError(
            "session_not_found",
            f"会话标识 {', '.join(missing)} 不存在于当前分析批次中，请重新选择。",
        )
    return result, [indexed[sid] for sid in session_ids]


def investigate(analysis_id: str, session_ids: list[str]) -> dict:
    """根据同一次分析中的 2-4 段会话生成调查摘要。"""
    result, sessions = _resolve_sessions(analysis_id, list(session_ids))

    # 按开始时间排序后确定时间先后关系
    ordered = sorted(sessions, key=lambda item: (item.get("startEpoch", 0), item.get("id", "")))
    timeline = [
        {
            "id": item["id"],
            "start": item.get("start"),
            "end": item.get("end"),
            "client": item.get("client"),
            "attackTypes": list(item.get("attackTypes", [])),
        }
        for item in ordered
    ]

    type_sets = [set(item.get("attackTypes", [])) for item in sessions]
    node_sets = [set(item.get("nodes", [])) for item in sessions]
    client_values = [item.get("client") for item in sessions]

    # 全交集：在所有会话中都出现
    common_types = sorted(set.intersection(*type_sets)) if type_sets else []
    all_nodes = sorted(set().union(*node_sets)) if node_sets else []
    rule_versions = sorted({item.get("ruleVersion") for item in sessions})

    # 仅部分会话出现的节点：出现于至少一段、但未在全部会话中出现
    node_presence: dict[str, list[str]] = {}
    for session in sessions:
        for node in session.get("nodes", []):
            node_presence.setdefault(node, []).append(session["id"])
    partial_nodes = [
        {"node": node, "sessions": sorted(ids)}
        for node, ids in sorted(node_presence.items())
        if len(ids) < len(sessions)
    ]

    # 仅部分会话出现的证据指纹
    evidence_presence: dict[tuple, list[str]] = {}
    evidence_lookup: dict[tuple, dict] = {}
    for session in sessions:
        for item in session.get("evidence", []):
            fp = _evidence_fingerprint(item)
            evidence_presence.setdefault(fp, []).append(session["id"])
            evidence_lookup.setdefault(fp, {
                "method": item.get("method"),
                "uri": item.get("uri"),
                "status": item.get("status"),
            })
    partial_evidence = []
    for fp, ids in sorted(evidence_presence.items()):
        if len(ids) < len(sessions):
            partial_evidence.append({
                **evidence_lookup[fp],
                "sessions": sorted(ids),
            })
    shared_evidence_count = sum(1 for ids in evidence_presence.values() if len(ids) == len(sessions))

    overlaps = _pairwise_overlaps(ordered)
    client_consistent = len(set(client_values)) == 1

    findings = _compose_findings(
        sessions=sessions,
        common_types=common_types,
        rule_versions=rule_versions,
        client_consistent=client_consistent,
        client_values=client_values,
        overlaps=overlaps,
        partial_nodes=partial_nodes,
        partial_evidence=partial_evidence,
        shared_evidence_count=shared_evidence_count,
    )

    markdown = render_markdown(
        analysis_id=analysis_id,
        sessions=sessions,
        timeline=timeline,
        common_types=common_types,
        rule_versions=rule_versions,
        client_consistent=client_consistent,
        client_values=client_values,
        overlaps=overlaps,
        partial_nodes=partial_nodes,
        partial_evidence=partial_evidence,
        shared_evidence_count=shared_evidence_count,
        findings=findings,
    )

    return {
        "analysisId": analysis_id,
        "sessions": [_session_brief(item) for item in sessions],
        "timeline": timeline,
        "common": {
            "attackTypes": common_types,
            "nodes": all_nodes,
            "sharedEvidenceCount": shared_evidence_count,
        },
        "partial": {
            "nodes": partial_nodes,
            "evidence": partial_evidence,
        },
        "ruleVersions": rule_versions,
        "clientConsistent": client_consistent,
        "clients": client_values,
        "overlaps": overlaps,
        "findings": findings,
        "markdown": markdown,
    }


def _pairwise_overlaps(ordered_sessions: list[dict]) -> list[dict]:
    result = []
    for index in range(len(ordered_sessions)):
        for other in range(index + 1, len(ordered_sessions)):
            left = ordered_sessions[index]
            right = ordered_sessions[other]
            result.append({
                "left": left["id"],
                "right": right["id"],
                "overlap": not (
                    left.get("endEpoch", 0) < right.get("startEpoch", 0)
                    or right.get("endEpoch", 0) < left.get("startEpoch", 0)
                ),
                "gapSeconds": max(
                    0,
                    int(right.get("startEpoch", 0) - left.get("endEpoch", 0)),
                ) if right.get("startEpoch", 0) > left.get("endEpoch", 0) else 0,
            })
    return result


def _compose_findings(
    sessions,
    common_types,
    rule_versions,
    client_consistent,
    client_values,
    overlaps,
    partial_nodes,
    partial_evidence,
    shared_evidence_count,
):
    findings = []
    if common_types:
        findings.append(f"全部 {len(sessions)} 段会话共同命中：{', '.join(common_types)}。")
    else:
        findings.append("没有任何攻击类型在所有被选会话中都出现。")

    if client_consistent:
        findings.append(f"所有会话来自同一脱敏客户端 {client_values[0]}。")
    else:
        findings.append(f"会话来自不同脱敏客户端：{', '.join(client_values)}。")

    if len(rule_versions) == 1:
        findings.append(f"所有会话使用相同规则版本 {rule_versions[0]}。")
    else:
        findings.append(f"会话使用了 {len(rule_versions)} 个不同规则版本：{', '.join(rule_versions)}。")

    if shared_evidence_count:
        findings.append(f"有 {shared_evidence_count} 条相同请求在所有会话中重复出现。")

    overlapping_pairs = [f"{item['left']}↔{item['right']}" for item in overlaps if item["overlap"]]
    if overlapping_pairs:
        findings.append("时间范围交叠的会话对：" + ", ".join(overlapping_pairs) + "。")
    else:
        gaps = [item["gapSeconds"] for item in overlaps if not item["overlap"]]
        if gaps:
            findings.append(f"各会话时间范围互不交叠，最小先后间隔 {min(gaps)} 秒。")

    if partial_nodes:
        findings.append(f"有 {len(partial_nodes)} 个节点仅出现在部分会话中，请核对采集范围。")
    if partial_evidence:
        findings.append(f"有 {len(partial_evidence)} 条请求仅出现在部分会话中。")
    return findings


def render_markdown(
    analysis_id,
    sessions,
    timeline,
    common_types,
    rule_versions,
    client_consistent,
    client_values,
    overlaps,
    partial_nodes,
    partial_evidence,
    shared_evidence_count,
    findings,
):
    lines = []
    lines.append("# 哨兵多会话调查摘要")
    lines.append("")
    lines.append(f"- 分析批次：`{analysis_id}`")
    lines.append(f"- 会话数量：{len(sessions)}")
    lines.append(f"- 规则版本：{', '.join(rule_versions)}")
    lines.append("")

    lines.append("## 会话概览")
    lines.append("")
    lines.append("| 顺序 | 会话 | 脱敏客户端 | 起始 (UTC) | 结束 (UTC) | 攻击类型 | 节点 | 证据 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for index, item in enumerate(timeline, 1):
        session = next(s for s in sessions if s["id"] == item["id"])
        lines.append(
            f"| {index} | {item['id']} | {item['client']} | {item['start']} | {item['end']} | "
            f"{', '.join(item['attackTypes']) or '—'} | {', '.join(session.get('nodes', [])) or '—'} | "
            f"{len(session.get('evidence', []))} |"
        )
    lines.append("")

    lines.append("## 共同点")
    lines.append("")
    lines.append(f"- 共同攻击类型：{', '.join(common_types) or '无'}")
    lines.append(f"- 跨所有会话共同证据：{shared_evidence_count} 条")
    lines.append(
        f"- 脱敏客户端一致：{'是' if client_consistent else '否'}"
        + (f"（{client_values[0]}）" if client_consistent else f"（{', '.join(client_values)}）")
    )
    lines.append("")

    lines.append("## 仅部分会话出现的节点")
    lines.append("")
    if not partial_nodes:
        lines.append("无。所有节点都覆盖了全部被选会话。")
    else:
        for item in partial_nodes:
            lines.append(f"- `{item['node']}` 仅见于会话 {', '.join(item['sessions'])}")
    lines.append("")

    lines.append("## 仅部分会话出现的证据")
    lines.append("")
    if not partial_evidence:
        lines.append("无。所有证据指纹都在全部会话中重复出现。")
    else:
        for item in partial_evidence:
            lines.append(
                f"- `{item['method']} {item['uri']}` → HTTP {item['status']}；"
                f"仅见于会话 {', '.join(item['sessions'])}"
            )
    lines.append("")

    lines.append("## 时间先后关系")
    lines.append("")
    if not overlaps:
        lines.append("仅选择了一段会话，无时间对比。")
    else:
        for pair in overlaps:
            if pair["overlap"]:
                lines.append(f"- {pair['left']} 与 {pair['right']}：时间范围交叠")
            else:
                lines.append(
                    f"- {pair['left']} → {pair['right']}：{pair['gapSeconds']} 秒间隔，无交叠"
                )
    lines.append("")

    lines.append("## 结论")
    lines.append("")
    for finding in findings:
        lines.append(f"- {finding}")
    lines.append("")
    lines.append("> 本摘要由后端根据 analysisId 与会话 ID 生成，脱敏标识仅在本批次内有效。")
    lines.append("")
    return "\n".join(lines)
