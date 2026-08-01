import re
from collections import Counter
from datetime import datetime
from urllib.parse import unquote

from .rules import RULES, RULE_VERSION

LOG_PATTERN = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^]]+)]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+[^\"]+"\s+(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"[^"]*"\s+"(?P<agent>[^"]*)")?'
)


def _timestamp(value: str) -> str:
    parsed = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    return parsed.astimezone().isoformat()


def analyze(text: str) -> dict:
    events = []
    invalid = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = LOG_PATTERN.match(line)
        if not match:
            invalid.append({"line": number, "reason": "无法识别的日志格式"})
            continue
        data = match.groupdict()
        haystack = unquote(f"{data['uri']} {data.get('agent') or ''}").lower()
        kinds = [kind for kind, needles in RULES if any(needle in haystack for needle in needles)]
        if data["status"] in {"401", "403"}:
            kinds.append("auth-failure")
        events.append({
            "line": number,
            "ip": data["ip"],
            "timestamp": _timestamp(data["time"]),
            "method": data["method"],
            "uri": data["uri"],
            "status": int(data["status"]),
            "kinds": sorted(set(kinds)),
        })
    counts = Counter(kind for event in events for kind in event["kinds"])
    return {
        "ruleVersion": RULE_VERSION,
        "events": events,
        "invalidLines": invalid,
        "summary": {"parsed": len(events), "flagged": sum(bool(event["kinds"]) for event in events), "byType": dict(sorted(counts.items()))},
    }
