import json
import pathlib
import random
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from backend.analyzer import (
    AnalysisMismatchError,
    SessionNotFoundError,
    analyze,
    compare_sessions,
    investigate_sessions,
)


def _line(ip, ts, request, status=403, node=None, agent="Mozilla/5.0"):
    prefix = f"{node} " if node else ""
    return (
        f'{prefix}{ip} - - [{ts}] "{request}" {status} 12 "-" "{agent}"'
    )


class AnalyzerTests(unittest.TestCase):
    def test_parses_node_prefix_both_forms(self):
        text = "\n".join([
            _line("10.0.0.1", "01/Aug/2026:10:00:00 +0000", "GET /a HTTP/1.1", node="node7"),
            _line("10.0.0.1", "01/Aug/2026:10:00:05 +0000", "GET /b HTTP/1.1", node="3"),
            _line("10.0.0.1", "01/Aug/2026:10:00:10 +0000", "GET /c HTTP/1.1"),
        ])
        result = analyze(text)
        nodes = {event["line"]: event["node"] for event in result["events"]}
        self.assertEqual(nodes[1], "node7")
        self.assertEqual(nodes[2], "3")
        self.assertIsNone(nodes[3])

    def test_url_and_html_decoding_before_rules(self):
        text = _line(
            "10.0.0.1",
            "01/Aug/2026:10:00:00 +0000",
            "GET /q?x=%253Cscript%253E HTTP/1.1",
            agent="Mozilla",
        )
        result = analyze(text)
        self.assertIn("xss", result["events"][0]["kinds"])

    def test_session_groups_events_within_90_second_window(self):
        text = "\n".join([
            _line("10.0.0.1", "01/Aug/2026:10:00:00 +0000", "GET /?id=1%20UNION%20SELECT HTTP/1.1", 200),
            _line("10.0.0.1", "01/Aug/2026:10:01:30 +0000", "GET /?id=2%20UNION%20SELECT HTTP/1.1", 200),
        ])
        result = analyze(text)
        self.assertEqual(result["summary"]["sessions"], 1)
        session = result["sessions"][0]
        self.assertEqual(session["startTime"], "2026-08-01T10:00:00Z")
        self.assertEqual(session["endTime"], "2026-08-01T10:01:30Z")
        self.assertIn("sqli", session["kinds"])

    def test_exactly_90_seconds_still_same_session(self):
        text = "\n".join([
            _line("10.0.0.1", "01/Aug/2026:10:00:00 +0000", "GET /a?x=UNION%20SELECT HTTP/1.1", 200),
            _line("10.0.0.1", "01/Aug/2026:10:01:30 +0000", "GET /b?x=UNION%20SELECT HTTP/1.1", 200),
        ])
        self.assertEqual(analyze(text)["summary"]["sessions"], 1)

    def test_gap_over_90_seconds_splits_sessions(self):
        text = "\n".join([
            _line("10.0.0.1", "01/Aug/2026:10:00:00 +0000", "GET /a?x=UNION%20SELECT HTTP/1.1", 200),
            _line("10.0.0.1", "01/Aug/2026:10:01:31 +0000", "GET /b?x=UNION%20SELECT HTTP/1.1", 200),
        ])
        self.assertEqual(analyze(text)["summary"]["sessions"], 2)

    def test_result_independent_of_input_line_order(self):
        lines = [
            _line("10.0.0.1", "01/Aug/2026:10:00:00 +0000", "GET /a?x=UNION SELECT HTTP/1.1"),
            _line("10.0.0.1", "01/Aug/2026:10:00:30 +0000", "GET /b?q=<script HTTP/1.1"),
            _line("10.0.0.1", "01/Aug/2026:10:02:30 +0000", "GET /c?y=UNION SELECT HTTP/1.1"),
            _line("10.0.0.9", "01/Aug/2026:10:00:10 +0000", "GET /d?z=UNION SELECT HTTP/1.1"),
            "garbage line",
        ]
        baseline = analyze("\n".join(lines))
        shuffled = lines[:]
        random.Random(42).shuffle(shuffled)
        reordered = analyze("\n".join(shuffled))

        self.assertEqual(baseline["summary"]["sessions"], reordered["summary"]["sessions"])
        self.assertEqual(baseline["summary"]["parsed"], reordered["summary"]["parsed"])
        self.assertEqual(baseline["summary"]["invalid"], reordered["summary"]["invalid"])
        base_windows = [(s["startTime"], s["endTime"], s["clientId"]) for s in baseline["sessions"]]
        reordered_windows = [(s["startTime"], s["endTime"], s["clientId"]) for s in reordered["sessions"]]
        self.assertEqual(base_windows, reordered_windows)
        timestamps = [event["timestamp"] for event in reordered["events"]]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_duplicate_across_nodes_merges_evidence(self):
        text = "\n".join([
            _line("10.0.0.5", "01/Aug/2026:10:00:00 +0000", "GET /login HTTP/1.1", 401, node="node1"),
            _line("10.0.0.5", "01/Aug/2026:10:00:00 +0000", "GET /login HTTP/1.1", 401, node="node2"),
        ])
        result = analyze(text)
        self.assertEqual(result["summary"]["sessions"], 1)
        session = result["sessions"][0]
        self.assertEqual(session["requestCount"], 1)
        self.assertEqual(session["eventCount"], 2)
        evidence = session["evidence"][0]
        self.assertEqual(evidence["lines"], [1, 2])
        self.assertEqual(evidence["nodes"], ["node1", "node2"])
        self.assertEqual(session["nodes"], ["node1", "node2"])

    def test_masking_consistent_inside_batch_but_not_across_batches(self):
        text = "\n".join([
            _line("10.0.0.7", "01/Aug/2026:10:00:00 +0000", "GET /a?token=secretA HTTP/1.1"),
            _line("10.0.0.7", "01/Aug/2026:10:00:05 +0000", "GET /b?token=secretA HTTP/1.1"),
            _line("10.0.0.8", "01/Aug/2026:10:00:10 +0000", "GET /c?token=secretB HTTP/1.1"),
        ])
        first = analyze(text)
        second = analyze(text)

        first_events = first["events"]
        self.assertEqual(first_events[0]["ip"], first_events[1]["ip"])
        self.assertNotEqual(first_events[0]["ip"], first_events[2]["ip"])
        self.assertIn("HIDDEN-1", first_events[0]["uri"])
        self.assertIn("HIDDEN-1", first_events[1]["uri"])
        self.assertIn("HIDDEN-2", first_events[2]["uri"])
        self.assertNotIn("10.0.0.7", str(first))
        self.assertNotIn("secretA", str(first))
        self.assertEqual(first_events[0]["ip"], second["events"][0]["ip"])
        self.assertNotIn("10.0.0.7", str(second))

    def test_timestamps_are_utc_iso8601(self):
        text = _line("10.0.0.1", "01/Aug/2026:18:30:00 +0800", "GET /x?y=UNION SELECT HTTP/1.1")
        result = analyze(text)
        ts = result["events"][0]["timestamp"]
        self.assertTrue(ts.endswith("Z"))
        parsed = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        self.assertEqual(parsed.hour, 10)
        self.assertEqual(result["sessions"][0]["startTime"], ts)

    def test_invalid_lines_are_isolated(self):
        text = "\n".join([
            _line("10.0.0.1", "01/Aug/2026:10:00:00 +0000", "GET /ok?x=UNION SELECT HTTP/1.1"),
            "not a log line at all",
            '10.0.0.1 - - [bad-time] "GET / HTTP/1.1" 200 1',
        ])
        result = analyze(text)
        self.assertEqual(result["summary"]["parsed"], 1)
        self.assertEqual(result["summary"]["invalid"], 2)
        self.assertEqual([item["line"] for item in result["invalidLines"]], [2, 3])
        self.assertEqual(result["summary"]["sessions"], 1)

    def test_session_contains_required_audit_fields(self):
        text = _line(
            "10.0.0.1",
            "01/Aug/2026:10:00:00 +0000",
            "GET /?id=1%20UNION%20SELECT HTTP/1.1",
            agent="sqlmap",
            node="node2",
        )
        session = analyze(text)["sessions"][0]
        self.assertTrue(session["id"].startswith("S"))
        self.assertIn("sqli", session["kinds"])
        self.assertIn("scanner", session["kinds"])
        self.assertTrue(any("SQL" in reason for reason in session["reasons"]))
        self.assertEqual(session["nodes"], ["node2"])
        self.assertEqual(session["ruleVersion"], result_rule_version())
        self.assertEqual(session["startTime"], session["endTime"])

    def test_rule_version_present(self):
        self.assertTrue(analyze("")["ruleVersion"].startswith("2026.08"))

    def test_sensitive_params_non_sensitive_values_unmasked(self):
        text = _line("10.0.0.1", "01/Aug/2026:10:00:00 +0000", "GET /search?q=hello&password=pw HTTP/1.1")
        uri = analyze(text)["events"][0]["uri"]
        self.assertIn("q=hello", uri)
        self.assertNotIn("pw", uri)
        self.assertIn("password=HIDDEN-1", uri)


TWO_SESSION_TEXT = "\n".join([
    _line("10.0.0.1", "01/Aug/2026:10:00:00 +0000", "GET /a?x=1%20UNION%20SELECT HTTP/1.1", 403, node="node1", agent="sqlmap"),
    _line("10.0.0.1", "01/Aug/2026:10:00:00 +0000", "GET /a?x=1%20UNION%20SELECT HTTP/1.1", 403, node="node2", agent="sqlmap"),
    _line("10.0.0.2", "01/Aug/2026:10:05:00 +0000", "GET /b?q=%3Cscript%3E HTTP/1.1", 403, node="node1"),
    _line("10.0.0.2", "01/Aug/2026:10:05:10 +0000", "GET /c?y=../etc/passwd HTTP/1.1", 403, node="node3"),
])


class CompareSessionsTests(unittest.TestCase):
    def test_compares_kinds_nodes_evidence_and_client(self):
        result = compare_sessions(TWO_SESSION_TEXT, "S1", "S2")
        comp = result["comparison"]

        self.assertEqual(result["a"]["id"], "S1")
        self.assertEqual(result["b"]["id"], "S2")
        self.assertFalse(comp["clientId"]["same"])
        self.assertEqual(comp["clientId"]["a"], "IP-1")
        self.assertEqual(comp["clientId"]["b"], "IP-2")

        self.assertEqual(comp["kinds"]["same"], ["auth-failure"])
        self.assertEqual(comp["kinds"]["aOnly"], ["scanner", "sqli"])
        self.assertEqual(comp["kinds"]["bOnly"], ["traversal", "xss"])

        self.assertEqual(comp["nodes"]["same"], ["node1"])
        self.assertEqual(comp["nodes"]["aOnly"], ["node2"])
        self.assertEqual(comp["nodes"]["bOnly"], ["node3"])

        self.assertTrue(comp["ruleVersion"]["same"])
        self.assertEqual(comp["evidenceLines"]["aOnly"], [1, 2])
        self.assertEqual(comp["evidenceLines"]["bOnly"], [3, 4])
        self.assertEqual(comp["evidenceLines"]["same"], [])
        self.assertFalse(comp["timeRange"]["overlap"])

    def test_same_session_id_raises(self):
        with self.assertRaises(ValueError) as ctx:
            compare_sessions(TWO_SESSION_TEXT, "S1", "S1")
        self.assertIn("不同", str(ctx.exception))

    def test_missing_session_raises_not_found_with_available(self):
        with self.assertRaises(SessionNotFoundError) as ctx:
            compare_sessions(TWO_SESSION_TEXT, "S1", "S9")
        self.assertEqual(ctx.exception.session_id, "S9")
        self.assertEqual(ctx.exception.available, ["S1", "S2"])
        self.assertIn("S9", str(ctx.exception))
        self.assertIn("S1", str(ctx.exception))

    def test_session_from_other_batch_detected(self):
        other_lines = [
            _line("10.0.0.9", "01/Aug/2026:11:00:00 +0000", "GET /x?y=1%20UNION%20SELECT HTTP/1.1", 200, node="node1"),
            _line("10.0.0.8", "01/Aug/2026:11:05:00 +0000", "GET /z?q=%3Cscript%3E HTTP/1.1", 200, node="node2"),
            _line("10.0.0.7", "01/Aug/2026:11:10:00 +0000", "GET /w?a=../etc/passwd HTTP/1.1", 200, node="node3"),
        ]
        other_result = analyze("\n".join(other_lines))
        stale_id = other_result["sessions"][2]["id"]
        self.assertEqual(stale_id, "S3")
        with self.assertRaises(SessionNotFoundError) as ctx:
            compare_sessions(TWO_SESSION_TEXT, stale_id, "S2")
        self.assertEqual(ctx.exception.session_id, "S3")
        self.assertEqual(ctx.exception.available, ["S1", "S2"])

    def test_evidence_lines_merged_from_nodes(self):
        result = compare_sessions(TWO_SESSION_TEXT, "S1", "S2")
        self.assertEqual(result["a"]["evidenceLines"], [1, 2])
        self.assertEqual(result["a"]["eventCount"], 2)
        self.assertEqual(result["a"]["requestCount"], 1)

    def test_comparison_uses_masked_identifiers(self):
        result = compare_sessions(TWO_SESSION_TEXT, "S1", "S2")
        serialized = json.dumps(result)
        self.assertNotIn("10.0.0.1", serialized)
        self.assertNotIn("10.0.0.2", serialized)
        self.assertIn("IP-1", serialized)


THREE_SESSION_TEXT = "\n".join([
    _line("10.0.0.1", "01/Aug/2026:10:00:00 +0000", "GET /a?x=1%20UNION%20SELECT HTTP/1.1", 403, node="node1", agent="sqlmap"),
    _line("10.0.0.1", "01/Aug/2026:10:00:05 +0000", "GET /a?x=1%20UNION%20SELECT HTTP/1.1", 403, node="node2", agent="sqlmap"),
    _line("10.0.0.2", "01/Aug/2026:10:05:00 +0000", "GET /b?q=%3Cscript%3E HTTP/1.1", 403, node="node1"),
    _line("10.0.0.2", "01/Aug/2026:10:05:30 +0000", "GET /c?y=../etc/passwd HTTP/1.1", 403, node="node3"),
    _line("10.0.0.1", "01/Aug/2026:10:10:00 +0000", "GET /d?z=1%20UNION%20SELECT HTTP/1.1", 403, node="node2"),
])


class InvestigateSessionsTests(unittest.TestCase):
    def _id(self):
        return analyze(THREE_SESSION_TEXT)["analysisId"]

    def test_analysis_id_present_in_analyze_result(self):
        result = analyze(THREE_SESSION_TEXT)
        self.assertIn("analysisId", result)
        self.assertEqual(len(result["analysisId"]), 16)
        self.assertEqual(analyze(THREE_SESSION_TEXT)["analysisId"], result["analysisId"])

    def test_investigation_finds_common_and_partial(self):
        aid = self._id()
        result = investigate_sessions(THREE_SESSION_TEXT, aid, ["S1", "S2", "S3"])
        findings = result["findings"]

        self.assertEqual(result["sessionCount"], 3)
        self.assertIn("auth-failure", findings["commonKinds"])
        self.assertTrue(any(item["kind"] == "sqli" and item["sessions"] == ["S1", "S3"] for item in findings["partialKinds"]))
        self.assertEqual(findings["commonNodes"], [])
        self.assertTrue(any(item["node"] == "node1" and item["sessions"] == ["S1", "S2"] for item in findings["partialNodes"]))
        self.assertTrue(any(item["node"] == "node2" and item["sessions"] == ["S1", "S3"] for item in findings["partialNodes"]))
        self.assertTrue(any(item["node"] == "node3" and item["sessions"] == ["S2"] for item in findings["partialNodes"]))
        self.assertFalse(findings["clients"]["consistent"])
        self.assertTrue(findings["versionsConsistent"])

    def test_temporal_order_sorted_by_start_time(self):
        aid = self._id()
        result = investigate_sessions(THREE_SESSION_TEXT, aid, ["S3", "S1", "S2"])
        order = [item["id"] for item in result["findings"]["temporalOrder"]]
        self.assertEqual(order, ["S1", "S2", "S3"])
        self.assertFalse(result["findings"]["temporalOrder"][0]["overlapsWithNext"])

    def test_markdown_contains_all_sections(self):
        aid = self._id()
        result = investigate_sessions(THREE_SESSION_TEXT, aid, ["S1", "S2"])
        md = result["markdown"]
        self.assertIn("# 哨兵会话调查摘要", md)
        self.assertIn("分析编号", md)
        self.assertIn(aid, md)
        self.assertIn("## 会话概览", md)
        self.assertIn("## 攻击类型", md)
        self.assertIn("## 节点分布", md)
        self.assertIn("## 证据行分布", md)
        self.assertIn("## 时间先后关系", md)
        self.assertIn("## 规则版本", md)
        self.assertIn("## 脱敏客户端一致性", md)
        self.assertIn("S1", md)
        self.assertIn("S2", md)

    def test_markdown_uses_masked_identifiers(self):
        aid = self._id()
        result = investigate_sessions(THREE_SESSION_TEXT, aid, ["S1", "S2"])
        self.assertNotIn("10.0.0.1", result["markdown"])
        self.assertNotIn("10.0.0.2", result["markdown"])
        self.assertIn("IP-1", result["markdown"])

    def test_fewer_than_two_sessions_raises(self):
        aid = self._id()
        with self.assertRaises(ValueError) as ctx:
            investigate_sessions(THREE_SESSION_TEXT, aid, ["S1"])
        self.assertIn("至少需要", str(ctx.exception))

    def test_more_than_four_sessions_raises(self):
        aid = self._id()
        with self.assertRaises(ValueError) as ctx:
            investigate_sessions(THREE_SESSION_TEXT, aid, ["S1", "S2", "S3", "S1", "S2"])
        self.assertIn("最多", str(ctx.exception))

    def test_duplicate_sessions_raises(self):
        aid = self._id()
        with self.assertRaises(ValueError) as ctx:
            investigate_sessions(THREE_SESSION_TEXT, aid, ["S1", "S1", "S2"])
        self.assertIn("重复", str(ctx.exception))

    def test_analysis_mismatch_raises(self):
        with self.assertRaises(AnalysisMismatchError) as ctx:
            investigate_sessions(THREE_SESSION_TEXT, "deadbeef", ["S1", "S2"])
        self.assertEqual(ctx.exception.provided, "deadbeef")
        self.assertIn("已过期", str(ctx.exception))

    def test_session_not_found_raises_with_available(self):
        aid = self._id()
        with self.assertRaises(SessionNotFoundError) as ctx:
            investigate_sessions(THREE_SESSION_TEXT, aid, ["S1", "S9"])
        self.assertEqual(ctx.exception.session_id, "S9")
        self.assertEqual(ctx.exception.available, ["S1", "S2", "S3"])

    def test_client_consistency_detected(self):
        text = "\n".join([
            _line("10.0.0.9", "01/Aug/2026:10:00:00 +0000", "GET /a?x=UNION%20SELECT HTTP/1.1", 200, node="node1"),
            _line("10.0.0.9", "01/Aug/2026:10:05:00 +0000", "GET /b?q=%3Cscript HTTP/1.1", 200, node="node1"),
        ])
        aid = analyze(text)["analysisId"]
        result = investigate_sessions(text, aid, ["S1", "S2"])
        self.assertTrue(result["findings"]["clients"]["consistent"])
        self.assertEqual(result["findings"]["clients"]["groups"][0]["clientId"], "IP-1")


def result_rule_version():
    from backend.rules import RULE_VERSION
    return RULE_VERSION


if __name__ == "__main__":
    unittest.main()
