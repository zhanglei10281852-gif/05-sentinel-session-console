"""会话对比：由后端根据会话标识生成各维度的相同点与差异，前端不参与规则计算。"""
from datetime import datetime

ISO = "%Y-%m-%dT%H:%M:%SZ"


def _parse(moment: str) -> datetime:
    return datetime.strptime(moment, ISO)


def _set_dimension(key: str, label: str, a_values, b_values) -> dict:
    first, second = set(a_values), set(b_values)
    return {
        "key": key,
        "label": label,
        "a": sorted(first),
        "b": sorted(second),
        "shared": sorted(first & second),
        "onlyA": sorted(first - second),
        "onlyB": sorted(second - first),
    }


def _time_dimension(first: dict, second: dict) -> dict:
    start_a, end_a = _parse(first["start"]), _parse(first["end"])
    start_b, end_b = _parse(second["start"]), _parse(second["end"])
    overlap = max(0, int((min(end_a, end_b) - max(start_a, start_b)).total_seconds()))
    gap = 0 if overlap else int((max(start_a, start_b) - min(end_a, end_b)).total_seconds())
    return {
        "key": "timeRange",
        "label": "时间范围",
        "a": {"start": first["start"], "end": first["end"], "durationSeconds": first["durationSeconds"]},
        "b": {"start": second["start"], "end": second["end"], "durationSeconds": second["durationSeconds"]},
        "overlap": overlap > 0,
        "overlapSeconds": overlap,
        "gapSeconds": gap,
    }


def build_comparison(analysis_id: str, first: dict, second: dict) -> dict:
    """对比同一分析批次中的两段会话，输出六个维度的异同。"""
    return {
        "analysisId": analysis_id,
        "sessions": [first, second],
        "dimensions": [
            _set_dimension("kinds", "攻击类型", first["kinds"], second["kinds"]),
            _time_dimension(first, second),
            _set_dimension("nodes", "涉及节点", first["nodes"], second["nodes"]),
            _set_dimension("ruleVersions", "规则版本", [first["ruleVersion"]], [second["ruleVersion"]]),
            _set_dimension("lines", "证据行", first["lines"], second["lines"]),
            _set_dimension("clients", "脱敏客户端", [first["client"]], [second["client"]]),
        ],
    }
