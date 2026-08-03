import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from backend.analyzer import analyze, compare_sessions, summarize_sessions, CompareError

COMBINED = (
    '{ip} - - [{time} +0800] "{method} {uri} HTTP/1.1" {status} 42 "-" "{agent}"'
)


def line(ip="10.0.0.1", time="01/Aug/2026:10:00:00", method="GET",
         uri="/", status="200", agent="Mozilla/5.0", node=None):
    body = COMBINED.format(ip=ip, time=time, method=method, uri=uri, status=status, agent=agent)
    return f"{node} {body}" if node else body


class ParsingTests(unittest.TestCase):
    def test_parses_common_and_combined(self):
        common = '10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] "GET /a HTTP/1.1" 200 10'
        combined = line(uri="/b")
        result = analyze(common + "\n" + combined)
        self.assertEqual(result["summary"]["parsed"], 2)

    def test_node_prefixed_lines(self):
        result = analyze(line(node="node-7", status="401"))
        self.assertEqual(result["events"][0]["node"], "node-7")
        self.assertEqual(result["sessions"][0]["nodes"], ["node-7"])

    def test_numeric_node_prefix(self):
        result = analyze(line(node="3", status="403"))
        self.assertEqual(result["events"][0]["node"], "3")

    def test_invalid_line_isolated(self):
        result = analyze(line(status="401") + "\nnot a log line at all")
        self.assertEqual(result["summary"]["parsed"], 1)
        self.assertEqual(result["invalidLines"][0]["line"], 2)
        self.assertIn("not a log", result["invalidLines"][0]["content"])

    def test_bad_timestamp_is_invalid_not_fatal(self):
        bad = '10.0.0.1 - - [99/Zzz/2026:99:99:99 +0800] "GET / HTTP/1.1" 200 1'
        result = analyze(bad + "\n" + line(status="401"))
        self.assertEqual(result["summary"]["parsed"], 1)
        self.assertEqual(result["invalidLines"][0]["reason"], "时间字段无法解析")


class NormalizationTests(unittest.TestCase):
    def test_url_and_html_encoded_xss(self):
        result = analyze(line(uri="/s?q=%3Cscript%3E", status="403"))
        self.assertIn("xss", result["events"][0]["kinds"])

    def test_double_encoded_sqli(self):
        result = analyze(line(uri="/s?q=1%2520UNION%2520SELECT"))
        self.assertIn("sqli", result["events"][0]["kinds"])

    def test_scanner_from_user_agent(self):
        result = analyze(line(agent="sqlmap/1.7"))
        self.assertIn("scanner", result["events"][0]["kinds"])

    def test_auth_failure_from_status(self):
        result = analyze(line(status="401"))
        self.assertIn("auth-failure", result["events"][0]["kinds"])


class TimestampTests(unittest.TestCase):
    def test_output_is_utc_iso8601(self):
        result = analyze(line(time="01/Aug/2026:10:00:00", status="401"))
        # +0800 10:00 -> 02:00 UTC
        self.assertEqual(result["events"][0]["timestamp"], "2026-08-01T02:00:00+00:00")


class SessionizationTests(unittest.TestCase):
    def test_window_is_order_independent(self):
        a = line(uri="/s?q=%3Cscript%3E", time="01/Aug/2026:10:00:00", status="403")
        b = line(uri="/s?q=union%20select", time="01/Aug/2026:10:01:00")
        forward = analyze(a + "\n" + b)
        reverse = analyze(b + "\n" + a)
        self.assertEqual(forward["summary"]["sessions"], reverse["summary"]["sessions"])
        self.assertEqual(forward["summary"]["sessions"], 1)

    def test_exactly_ninety_seconds_same_session(self):
        a = line(uri="/s?q=%3Cscript%3E", time="01/Aug/2026:10:00:00", status="403")
        b = line(uri="/s?q=union%20select", time="01/Aug/2026:10:01:30")  # +90s
        result = analyze(a + "\n" + b)
        self.assertEqual(result["summary"]["sessions"], 1)

    def test_ninety_one_seconds_splits(self):
        a = line(uri="/s?q=%3Cscript%3E", time="01/Aug/2026:10:00:00", status="403")
        b = line(uri="/s?q=union%20select", time="01/Aug/2026:10:01:31")  # +91s
        result = analyze(a + "\n" + b)
        self.assertEqual(result["summary"]["sessions"], 2)

    def test_different_clients_separate_sessions(self):
        a = line(ip="10.0.0.1", uri="/s?q=%3Cscript%3E", status="403")
        b = line(ip="10.0.0.2", uri="/s?q=%3Cscript%3E", status="403")
        result = analyze(a + "\n" + b)
        self.assertEqual(result["summary"]["sessions"], 2)

    def test_session_reports_required_fields(self):
        a = line(uri="/s?q=%3Cscript%3E", status="403", node="node-1")
        result = analyze(a)
        session = result["sessions"][0]
        for field in ("attackTypes", "basis", "start", "end", "nodes", "ruleVersion", "evidence"):
            self.assertIn(field, session)
        self.assertTrue(session["ruleVersion"].startswith("2026.08"))

    def test_client_normalization_ignores_port(self):
        a = line(ip="10.0.0.9:1111", uri="/s?q=%3Cscript%3E", status="403")
        b = line(ip="10.0.0.9:2222", uri="/s?q=union%20select", time="01/Aug/2026:10:00:30")
        result = analyze(a + "\n" + b)
        self.assertEqual(result["summary"]["sessions"], 1)


class DedupeTests(unittest.TestCase):
    def test_same_request_from_multiple_nodes_single_alert(self):
        one = line(uri="/s?q=%3Cscript%3E", status="403", node="node-1")
        two = line(uri="/s?q=%3Cscript%3E", status="403", node="node-2")
        result = analyze(one + "\n" + two)
        session = result["sessions"][0]
        self.assertEqual(len(session["evidence"]), 1)
        sources = session["evidence"][0]["sources"]
        self.assertEqual({s["node"] for s in sources}, {"node-1", "node-2"})
        self.assertEqual({s["line"] for s in sources}, {1, 2})
        self.assertEqual(sorted(session["nodes"]), ["node-1", "node-2"])


class MaskingTests(unittest.TestCase):
    def test_ip_is_masked(self):
        result = analyze(line(ip="203.0.113.7", status="401"))
        self.assertNotIn("203.0.113.7", str(result))
        self.assertTrue(result["events"][0]["ip"].startswith("ip-"))

    def test_sensitive_param_masked_path_preserved(self):
        result = analyze(line(uri="/login?password=hunter2&next=/home", status="401"))
        uri = result["events"][0]["uri"]
        self.assertNotIn("hunter2", uri)
        self.assertIn("redacted-", uri)
        self.assertIn("next=/home", uri)
        self.assertTrue(uri.startswith("/login?"))

    def test_same_value_consistent_within_run(self):
        a = line(ip="203.0.113.7", uri="/s?q=%3Cscript%3E", status="403")
        b = line(ip="203.0.113.7", uri="/s?q=union%20select", time="01/Aug/2026:10:00:30")
        result = analyze(a + "\n" + b)
        ips = {event["ip"] for event in result["events"]}
        self.assertEqual(len(ips), 1)

    def test_different_runs_not_correlatable(self):
        log = line(ip="203.0.113.7", status="401")
        first = analyze(log)["events"][0]["ip"]
        second = analyze(log)["events"][0]["ip"]
        self.assertNotEqual(first, second)


class SummaryTests(unittest.TestCase):
    def test_output_contains_rule_version_and_window(self):
        result = analyze("")
        self.assertTrue(result["ruleVersion"].startswith("2026.08"))
        self.assertEqual(result["windowSeconds"], 90)

    def test_analysis_id_stamped_on_sessions(self):
        result = analyze(line(uri="/s?q=%3Cscript%3E", status="403"))
        self.assertTrue(result["analysisId"])
        self.assertEqual(result["sessions"][0]["analysisId"], result["analysisId"])


def _two_session_report():
    text = "\n".join([
        line(ip="10.0.0.1", uri="/login", status="401", time="01/Aug/2026:10:00:00", node="node-1"),
        line(ip="10.0.0.1", uri="/s?q=%3Cscript%3E", status="403", time="01/Aug/2026:10:00:30", node="node-1"),
        line(ip="10.0.0.9", uri="/p?id=1%20UNION%20SELECT", time="01/Aug/2026:10:10:00", agent="sqlmap"),
    ])
    return analyze(text)


class CompareTests(unittest.TestCase):
    def test_shared_and_diff_computed_by_backend(self):
        report = _two_session_report()
        result = compare_sessions(report["sessions"], "S1", "S2")
        self.assertEqual(result["attackTypes"]["shared"], [])
        self.assertEqual(sorted(result["attackTypes"]["onlyA"]), ["auth-failure", "xss"])
        self.assertEqual(sorted(result["attackTypes"]["onlyB"]), ["scanner", "sqli"])
        self.assertFalse(result["client"]["same"])
        self.assertTrue(result["ruleVersion"]["same"])

    def test_evidence_lines_reported(self):
        report = _two_session_report()
        result = compare_sessions(report["sessions"], "S1", "S2")
        self.assertEqual(result["evidenceLines"]["onlyA"], [1, 2])
        self.assertEqual(result["evidenceLines"]["onlyB"], [3])

    def test_time_overlap_detected(self):
        report = _two_session_report()
        # S1 spans 10:00:00-10:00:30, S2 is 10:10:00 -> no overlap
        result = compare_sessions(report["sessions"], "S1", "S2")
        self.assertFalse(result["timeRange"]["overlaps"])
        self.assertEqual(result["timeRange"]["overlapSeconds"], 0)

    def test_same_session_rejected(self):
        report = _two_session_report()
        with self.assertRaises(CompareError) as ctx:
            compare_sessions(report["sessions"], "S1", "S1")
        self.assertEqual(ctx.exception.code, "same-session")

    def test_missing_session_rejected(self):
        report = _two_session_report()
        with self.assertRaises(CompareError) as ctx:
            compare_sessions(report["sessions"], "S1", "S404")
        self.assertEqual(ctx.exception.code, "session-not-found")

    def test_missing_selection_rejected(self):
        report = _two_session_report()
        with self.assertRaises(CompareError) as ctx:
            compare_sessions(report["sessions"], "", "S1")
        self.assertEqual(ctx.exception.code, "missing-selection")

    def test_cross_batch_rejected(self):
        first = _two_session_report()
        second = _two_session_report()
        mixed = [first["sessions"][0], second["sessions"][1]]
        with self.assertRaises(CompareError) as ctx:
            compare_sessions(mixed, "S1", "S2")
        self.assertEqual(ctx.exception.code, "batch-mismatch")


def _multi_session_report():
    """产生 S1(auth+xss, node-1) / S2(sqli+scanner, node-2) / S3(traversal, node-2)。"""
    text = "\n".join([
        line(ip="10.0.0.1", uri="/login", status="401", time="01/Aug/2026:10:00:00", node="node-1"),
        line(ip="10.0.0.1", uri="/s?q=%3Cscript%3E", status="403", time="01/Aug/2026:10:00:30", node="node-1"),
        line(ip="10.0.0.9", uri="/p?id=1%20UNION%20SELECT", time="01/Aug/2026:10:10:00", node="node-2", agent="sqlmap"),
        line(ip="10.0.0.9", uri="/a?x=../../etc/passwd", status="403", time="01/Aug/2026:10:20:00", node="node-2"),
    ])
    return analyze(text)


class SummaryTests2(unittest.TestCase):
    def test_membership_common_and_partial(self):
        report = _multi_session_report()
        summary = summarize_sessions(report["sessions"], ["S1", "S2", "S3"], report["analysisId"])
        # 三段会话没有共同攻击类型
        self.assertEqual(summary["attackTypes"]["common"], [])
        partial = {item["value"]: item["sessions"] for item in summary["attackTypes"]["partial"]}
        self.assertEqual(partial["auth-failure"], ["S1", "S3"])
        self.assertEqual(partial["xss"], ["S1"])
        self.assertEqual(partial["sqli"], ["S2"])
        # node-2 出现在 S2 与 S3
        node_partial = {item["value"]: item["sessions"] for item in summary["nodes"]["partial"]}
        self.assertEqual(node_partial["node-2"], ["S2", "S3"])

    def test_timeline_ordering_and_gaps(self):
        report = _multi_session_report()
        summary = summarize_sessions(report["sessions"], ["S3", "S1", "S2"], report["analysisId"])
        ids = [step["id"] for step in summary["timeline"]]
        self.assertEqual(ids, ["S1", "S2", "S3"])  # 与输入顺序无关，按时间排序
        self.assertEqual(summary["timeline"][0]["relation"], "start")
        self.assertEqual(summary["timeline"][1]["relation"], "after")
        self.assertGreater(summary["timeline"][1]["gapSeconds"], 0)

    def test_rule_and_client_consistency(self):
        report = _multi_session_report()
        summary = summarize_sessions(report["sessions"], ["S2", "S3"], report["analysisId"])
        self.assertTrue(summary["ruleVersion"]["same"])
        self.assertTrue(summary["client"]["same"])  # S2/S3 同一脱敏客户端
        summary2 = summarize_sessions(report["sessions"], ["S1", "S2"], report["analysisId"])
        self.assertFalse(summary2["client"]["same"])

    def test_markdown_export_generated_by_backend(self):
        report = _multi_session_report()
        summary = summarize_sessions(report["sessions"], ["S1", "S2"], report["analysisId"])
        md = summary["markdown"]
        self.assertIn("# 多会话调查摘要", md)
        self.assertIn("## 攻击类型", md)
        self.assertIn("## 时间先后关系", md)
        self.assertIn(report["analysisId"], md)
        self.assertTrue(md.endswith("\n"))

    def test_reject_too_few(self):
        report = _multi_session_report()
        with self.assertRaises(CompareError) as ctx:
            summarize_sessions(report["sessions"], ["S1"], report["analysisId"])
        self.assertEqual(ctx.exception.code, "invalid-count")

    def test_reject_too_many(self):
        report = _multi_session_report()
        with self.assertRaises(CompareError) as ctx:
            summarize_sessions(report["sessions"], ["S1", "S2", "S3", "S1", "S2"], report["analysisId"])
        self.assertEqual(ctx.exception.code, "invalid-count")

    def test_reject_duplicates(self):
        report = _multi_session_report()
        with self.assertRaises(CompareError) as ctx:
            summarize_sessions(report["sessions"], ["S1", "S1"], report["analysisId"])
        self.assertEqual(ctx.exception.code, "duplicate-session")

    def test_reject_missing(self):
        report = _multi_session_report()
        with self.assertRaises(CompareError) as ctx:
            summarize_sessions(report["sessions"], ["S1", "S404"], report["analysisId"])
        self.assertEqual(ctx.exception.code, "session-not-found")

    def test_reject_cross_batch(self):
        first = _multi_session_report()
        second = _multi_session_report()
        mixed = [first["sessions"][0], second["sessions"][1]]
        with self.assertRaises(CompareError) as ctx:
            summarize_sessions(mixed, ["S1", "S2"], first["analysisId"])
        self.assertEqual(ctx.exception.code, "batch-mismatch")

    def test_reject_stale_analysis(self):
        report = _multi_session_report()
        with self.assertRaises(CompareError) as ctx:
            summarize_sessions(report["sessions"], ["S1", "S2"], "stale-batch-id")
        self.assertEqual(ctx.exception.code, "stale-analysis")


if __name__ == "__main__":
    unittest.main()
