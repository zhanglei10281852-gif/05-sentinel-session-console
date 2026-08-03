from __future__ import annotations

from typing import Optional

from .store import STORE


class CompareError(ValueError):
    """会话对比无法完成，携带面向用户的错误码与信息。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _index_sessions(result: dict) -> dict[str, dict]:
    return {session["id"]: session for session in result.get("sessions", [])}


def _evidence_fingerprint(item: dict) -> tuple:
    """单条证据的稳定指纹：方法 + URI + 状态码。

    时间戳不参与指纹，因为相同请求在另一段会话中再次出现时，
    时间必然不同，但仍应视为「共同证据」。
    """
    return (
        item.get("method"),
        item.get("uri"),
        item.get("status"),
    )


def _session_evidence(session: dict) -> list[dict]:
    return list(session.get("evidence", []))


def compare_sessions(analysis_id: str, left_id: str, right_id: str) -> dict:
    """从同一次分析结果中取出两段会话并计算异同。

    所有判断均在后端完成；前端只负责展示。若任一会话不存在、
    或 ID 相同、或 analysis_id 缺失/过期，都会抛出 ``CompareError``。
    """
    if not analysis_id:
        raise CompareError("missing_analysis", "缺少分析批次标识，请先重新运行分析。")
    if not left_id or not right_id:
        raise CompareError("missing_session", "请选择两段会话再进行对比。")
    if left_id == right_id:
        raise CompareError("same_session", "请选择两段不同的会话进行对比。")

    result: Optional[dict] = STORE.get(analysis_id)
    if result is None:
        raise CompareError("analysis_not_found", "该分析批次已过期或来自其他会话，请重新运行分析后再对比。")

    sessions = _index_sessions(result)
    left = sessions.get(left_id)
    right = sessions.get(right_id)
    missing = [name for name, value in (("left", left), ("right", right)) if value is None]
    if missing:
        raise CompareError(
            "session_not_found",
            f"会话标识 {', '.join(missing)} 不存在于当前分析批次中，请重新选择。",
        )

    left_types = set(left.get("attackTypes", []))
    right_types = set(right.get("attackTypes", []))

    left_nodes = set(left.get("nodes", []))
    right_nodes = set(right.get("nodes", []))

    left_evidence = _session_evidence(left)
    right_evidence = _session_evidence(right)
    left_fingerprints = {_evidence_fingerprint(item) for item in left_evidence}
    right_fingerprints = {_evidence_fingerprint(item) for item in right_evidence}
    shared_evidence_count = len(left_fingerprints & right_fingerprints)

    same = {
        "attackTypes": sorted(left_types & right_types),
        "nodes": sorted(left_nodes & right_nodes),
        "ruleVersion": left.get("ruleVersion")
        if left.get("ruleVersion") == right.get("ruleVersion")
        else None,
        "client": left.get("client") if left.get("client") == right.get("client") else None,
        "evidenceCount": shared_evidence_count,
    }

    diff = {
        "attackTypes": {
            "leftOnly": sorted(left_types - right_types),
            "rightOnly": sorted(right_types - left_types),
        },
        "nodes": {
            "leftOnly": sorted(left_nodes - right_nodes),
            "rightOnly": sorted(right_nodes - left_nodes),
        },
        "ruleVersion": {
            "left": left.get("ruleVersion"),
            "right": right.get("ruleVersion"),
            "same": left.get("ruleVersion") == right.get("ruleVersion"),
        },
        "client": {
            "left": left.get("client"),
            "right": right.get("client"),
            "same": left.get("client") == right.get("client"),
        },
        "timeRange": {
            "left": {"start": left.get("start"), "end": left.get("end")},
            "right": {"start": right.get("start"), "end": right.get("end")},
            "overlap": _ranges_overlap(left, right),
            "durationSeconds": {
                "left": _duration_seconds(left),
                "right": _duration_seconds(right),
            },
        },
        "evidence": {
            "leftCount": len(left_evidence),
            "rightCount": len(right_evidence),
            "sharedCount": shared_evidence_count,
            "leftOnlyCount": len(left_fingerprints - right_fingerprints),
            "rightOnlyCount": len(right_fingerprints - left_fingerprints),
        },
    }

    return {
        "analysisId": analysis_id,
        "left": _session_brief(left),
        "right": _session_brief(right),
        "same": same,
        "diff": diff,
        "summary": _compose_summary(left, right, same, diff),
    }


def _session_brief(session: dict) -> dict:
    return {
        "id": session.get("id"),
        "client": session.get("client"),
        "attackTypes": list(session.get("attackTypes", [])),
        "start": session.get("start"),
        "end": session.get("end"),
        "nodes": list(session.get("nodes", [])),
        "ruleVersion": session.get("ruleVersion"),
        "evidenceCount": len(session.get("evidence", [])),
    }


def _duration_seconds(session: dict) -> int:
    start = session.get("startEpoch")
    end = session.get("endEpoch")
    if start is None or end is None:
        return 0
    return int(end - start)


def _ranges_overlap(left: dict, right: dict) -> bool:
    return not (
        left.get("endEpoch") < right.get("startEpoch")
        or right.get("endEpoch") < left.get("startEpoch")
    )


def _compose_summary(left: dict, right: dict, same: dict, diff: dict) -> list[str]:
    points = []
    if same["client"]:
        points.append(f"两段会话来自同一脱敏客户端 {same['client']}")
    else:
        points.append(
            f"客户端不同：{left.get('client')} vs {right.get('client')}"
        )
    if same["attackTypes"]:
        points.append("共同命中：" + ", ".join(same["attackTypes"]))
    if diff["attackTypes"]["leftOnly"]:
        points.append("仅左侧命中：" + ", ".join(diff["attackTypes"]["leftOnly"]))
    if diff["attackTypes"]["rightOnly"]:
        points.append("仅右侧命中：" + ", ".join(diff["attackTypes"]["rightOnly"]))
    if same["ruleVersion"]:
        points.append(f"规则版本一致（{same['ruleVersion']}）")
    else:
        points.append(
            f"规则版本不同：{diff['ruleVersion']['left']} vs {diff['ruleVersion']['right']}"
        )
    if diff["timeRange"]["overlap"]:
        points.append("时间范围存在交叠")
    else:
        points.append("时间范围无交叠")
    points.append(
        "证据 "
        f"{diff['evidence']['leftCount']} vs {diff['evidence']['rightCount']} 条，"
        f"其中共同 {diff['evidence']['sharedCount']} 条"
    )
    return points
