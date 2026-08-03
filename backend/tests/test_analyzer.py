import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from backend.analyzer import analyze


def line(ip="10.0.0.8", time="01/Aug/2026:10:00:00 +0800", method="GET", uri="/ok", status="200", agent="Mozilla/5.0", node=None):
    prefix = f"{node} " if node else ""
    return f'{prefix}{ip} - - [{time}] "{method} {uri} HTTP/1.1" {status} 12 "-" "{agent}"'


def canonical(payload):
    """规范化分析结果：去掉与输入行顺序相关的信息（行号、无效行位置、依据中的行号），
    并抹平带随机盐的脱敏标识，用于验证结果不受输入行顺序影响。"""
    if isinstance(payload, dict):
        return {key: canonical(value) for key, value in payload.items() if key not in {"lines", "invalidLines"}}
    if isinstance(payload, list):
        return sorted((canonical(item) for item in payload), key=repr)
    if isinstance(payload, str):
        text = re.sub(r"(ip|param)_[0-9a-f]{10}", r"\1_*", payload)
        return re.sub(r"\d+", "#", text) if "命中规则" in text else text
    return payload


class AnalyzerTests(unittest.TestCase):
    def test_flags_encoded_sqli_and_keeps_invalid_line(self):
        text = line(uri="/q?id=1%20UNION%20SELECT", status="403", agent="sqlmap") + "\nnot a log"
        result = analyze(text)
        self.assertEqual(result["summary"]["parsed"], 1)
        self.assertIn("sqli", result["events"][0]["kinds"])
        self.assertEqual(result["invalidLines"][0]["line"], 2)
        self.assertEqual(result["invalidLines"][0]["raw"], "not a log")

    def test_output_contains_rule_version(self):
        self.assertTrue(analyze("")["ruleVersion"].startswith("2026.08"))

    def test_html_entity_encoding_is_decoded_before_matching(self):
        result = analyze(line(uri="/search?q=&lt;script&gt;alert(1)"))
        self.assertIn("xss", result["events"][0]["kinds"])

    def test_node_prefix_is_parsed(self):
        result = analyze(line(node="edge-01", ip="10.1.1.1"))
        event = result["events"][0]
        self.assertEqual(event["nodes"], ["edge-01"])
        self.assertEqual(result["sessions"][0]["nodes"], ["edge-01"])

    def test_duplicate_request_across_nodes_merges_into_single_event(self):
        text = "\n".join([
            line(node="edge-01", uri="/login?u=1", status="401"),
            "garbage line",
            line(node="edge-02", uri="/login?u=1", status="401"),
        ])
        result = analyze(text)
        self.assertEqual(len(result["events"]), 1)
        event = result["events"][0]
        self.assertEqual(event["lines"], [1, 3])
        self.assertEqual(event["nodes"], ["edge-01", "edge-02"])
        self.assertEqual(result["summary"]["flagged"], 1)
        self.assertEqual(len(result["sessions"]), 1)
        self.assertEqual(len(result["invalidLines"]), 1)

    def test_exactly_ninety_seconds_apart_stays_in_one_session(self):
        text = "\n".join([
            line(time="01/Aug/2026:10:00:00 +0800"),
            line(time="01/Aug/2026:10:01:30 +0800"),
        ])
        result = analyze(text)
        self.assertEqual(len(result["sessions"]), 1)
        self.assertEqual(result["sessions"][0]["durationSeconds"], 90)

    def test_ninety_one_seconds_apart_splits_sessions(self):
        text = "\n".join([
            line(time="01/Aug/2026:10:00:00 +0800"),
            line(time="01/Aug/2026:10:01:31 +0800"),
        ])
        self.assertEqual(len(analyze(text)["sessions"]), 2)

    def test_result_is_independent_of_input_order(self):
        lines = [
            line(node="edge-02", time="01/Aug/2026:10:01:00 +0800", uri="/b"),
            "broken",
            line(node="edge-01", time="01/Aug/2026:10:00:00 +0800", uri="/a?x=<script>"),
            line(node="edge-01", time="01/Aug/2026:10:00:00 +0800", uri="/a?x=%3Cscript%3E"),
        ]
        forward = analyze("\n".join(lines))
        backward = analyze("\n".join(reversed(lines)))
        self.assertEqual(canonical(forward), canonical(backward))
        self.assertEqual(len(forward["events"]), 2)  # 编码不同的同一请求被合并

    def test_timestamps_are_utc_iso8601(self):
        result = analyze(line(time="01/Aug/2026:10:00:00 +0800"))
        self.assertEqual(result["events"][0]["timestamp"], "2026-08-01T02:00:00Z")
        self.assertEqual(result["sessions"][0]["start"], "2026-08-01T02:00:00Z")

    def test_masking_is_stable_within_batch_but_not_across_batches(self):
        text = "\n".join([line(ip="10.9.9.9", uri="/a"), line(ip="10.9.9.9", time="01/Aug/2026:10:05:00 +0800", uri="/b")])
        first = analyze(text)
        ips = {event["ip"] for event in first["events"]}
        self.assertEqual(len(ips), 1)
        self.assertRegex(ips.pop(), r"^ip_[0-9a-f]{10}$")
        second = analyze(text)
        self.assertNotEqual({event["ip"] for event in second["events"]}, {event["ip"] for event in first["events"]})

    def test_sensitive_query_params_are_masked(self):
        result = analyze(line(uri="/login?user=bob&password=hunter2"))
        uri = result["events"][0]["uri"]
        self.assertIn("user=bob", uri)
        self.assertNotIn("hunter2", uri)
        self.assertRegex(uri, r"password=param_[0-9a-f]{10}")

    def test_invalid_lines_do_not_fail_batch(self):
        result = analyze("bad one\n" + line(uri="/etc/passwd") + "\nbad two")
        self.assertEqual(result["summary"]["parsed"], 1)
        self.assertIn("traversal", result["events"][0]["kinds"])
        self.assertEqual([entry["line"] for entry in result["invalidLines"]], [1, 3])
        self.assertTrue(all(entry["reason"] for entry in result["invalidLines"]))

    def test_session_reports_attack_type_rationale_window_nodes_and_version(self):
        text = "\n".join([
            line(node="edge-01", time="01/Aug/2026:10:00:00 +0800", uri="/q?id=1%20union%20select", status="403"),
            line(node="edge-02", time="01/Aug/2026:10:01:00 +0800", uri="/q?id=1%20union%20select", status="403"),
        ])
        session = analyze(text)["sessions"][0]
        self.assertIn("sqli", session["kinds"])
        self.assertIn("auth-failure", session["kinds"])
        self.assertTrue(any("sqli" in reason for reason in session["rationale"]))
        self.assertEqual(session["start"], "2026-08-01T02:00:00Z")
        self.assertEqual(session["end"], "2026-08-01T02:01:00Z")
        self.assertEqual(session["nodes"], ["edge-01", "edge-02"])
        self.assertTrue(session["ruleVersion"].startswith("2026.08"))


if __name__ == "__main__":
    unittest.main()
