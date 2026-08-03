"""多会话调查摘要：共同攻击类型、仅部分会话出现的节点与证据、时间先后关系、
规则版本与脱敏客户端一致性，以及 Markdown 导出。全部内容均由后端生成。"""
from datetime import datetime

ISO = "%Y-%m-%dT%H:%M:%SZ"


def _parse(moment: str) -> datetime:
    return datetime.strptime(moment, ISO)


def _partial(items_per_session) -> list:
    """出现在部分（而非全部）会话中的条目，附带持有者会话与覆盖率。"""
    owners = {}
    for session_id, values in items_per_session:
        for value in values:
            owners.setdefault(value, []).append(session_id)
    total = len(items_per_session)
    return [
        {"value": value, "sessions": holders, "coverage": f"{len(holders)}/{total}"}
        for value, holders in sorted(owners.items(), key=lambda item: str(item[0]))
        if len(holders) < total
    ]


def _timeline(ordered: list) -> list:
    entries = []
    for index, session in enumerate(ordered):
        entry = {
            "id": session["id"],
            "start": session["start"],
            "end": session["end"],
            "durationSeconds": session["durationSeconds"],
        }
        if index + 1 < len(ordered):
            current_end, next_start = _parse(session["end"]), _parse(ordered[index + 1]["start"])
            if next_start <= current_end:  # 重叠或包含关系
                overlap = int((min(current_end, _parse(ordered[index + 1]["end"])) - max(_parse(session["start"]), next_start)).total_seconds())
                entry["relationToNext"] = {"type": "overlap", "seconds": max(0, overlap)}
            else:
                entry["relationToNext"] = {"type": "gap", "seconds": int((next_start - current_end).total_seconds())}
        entries.append(entry)
    return entries


def build_summary(analysis_id: str, sessions: list) -> dict:
    """汇总同一分析批次中的二到四段会话。"""
    ordered = sorted(sessions, key=lambda item: (item["start"], item["id"]))
    common_kinds = set(ordered[0]["kinds"])
    for session in ordered[1:]:
        common_kinds &= set(session["kinds"])
    versions = sorted({session["ruleVersion"] for session in ordered})
    clients = sorted({session["client"] for session in ordered})
    summary = {
        "analysisId": analysis_id,
        "sessionIds": [session["id"] for session in ordered],
        "sessionCount": len(ordered),
        "commonKinds": sorted(common_kinds),
        "partialNodes": _partial([(session["id"], session["nodes"]) for session in ordered]),
        "partialLines": _partial([(session["id"], session["lines"]) for session in ordered]),
        "timeline": _timeline(ordered),
        "ruleVersions": {
            "consistent": len(versions) == 1,
            "values": versions,
            "bySession": [{"id": session["id"], "ruleVersion": session["ruleVersion"]} for session in ordered],
        },
        "clients": {
            "consistent": len(clients) == 1,
            "values": clients,
            "bySession": [{"id": session["id"], "client": session["client"]} for session in ordered],
        },
        "sessions": ordered,
    }
    summary["markdown"] = render_markdown(summary)
    return summary


def render_markdown(summary: dict) -> str:
    lines = [
        f"# 调查摘要（批次 {summary['analysisId']}）",
        "",
        f"- 会话数量：{summary['sessionCount']}（{'、'.join(summary['sessionIds'])}）",
        f"- 共同攻击类型：{'、'.join(summary['commonKinds']) or '无'}",
        f"- 脱敏客户端一致：{'是' if summary['clients']['consistent'] else '否'}",
        "- 规则版本：" + (
            f"全部一致（{'、'.join(summary['ruleVersions']['values'])}）"
            if summary["ruleVersions"]["consistent"]
            else f"存在差异（{'、'.join(summary['ruleVersions']['values'])}）"
        ),
        "",
        "## 会话时间线",
    ]
    relations = {entry["id"]: entry.get("relationToNext") for entry in summary["timeline"]}
    for index, session in enumerate(summary["sessions"], 1):
        lines.append(
            f"{index}. `{session['id']}` {session['start']} → {session['end']}"
            f"（{session['durationSeconds']}s，客户端 {session['client']}，"
            f"节点 {'、'.join(session['nodes'])}，类型 {'、'.join(session['kinds']) or '无'}）"
        )
        relation = relations[session["id"]]
        if relation:
            label = "重叠" if relation["type"] == "overlap" else "间隔"
            lines.append(f"   - 与下一段：{label} {relation['seconds']} 秒")
    lines.append("")
    lines.append("## 仅部分会话出现的节点")
    if summary["partialNodes"]:
        lines += [f"- {item['value']}：{'、'.join(item['sessions'])}（{item['coverage']}）" for item in summary["partialNodes"]]
    else:
        lines.append("- 无（节点在所有会话中一致）")
    lines.append("")
    lines.append("## 仅部分会话出现的证据行")
    if summary["partialLines"]:
        lines += [f"- 第 {item['value']} 行：{'、'.join(item['sessions'])}（{item['coverage']}）" for item in summary["partialLines"]]
    else:
        lines.append("- 无（证据行在所有会话中一致）")
    lines.append("")
    lines.append("## 脱敏客户端")
    lines += [f"- {item['id']}：{item['client']}" for item in summary["clients"]["bySession"]]
    lines.append("")
    lines.append("## 规则版本")
    lines += [f"- {item['id']}：{item['ruleVersion']}" for item in summary["ruleVersions"]["bySession"]]
    return "\n".join(lines) + "\n"
