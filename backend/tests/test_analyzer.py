import pathlib
import random
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from backend.analyzer import analyze


def log(ts, ip="10.0.0.8", method="GET", uri="/", status=200, agent="Mozilla/5.0", node=None):
    line = f'{ip} - - [{ts}] "{method} {uri} HTTP/1.1" {status} 12 "-" "{agent}"'
    if node:
        return f"[{node}] {line}"
    return line


class AnalyzerTests(unittest.TestCase):
    def test_flags_encoded_sqli_and_keeps_invalid_line(self):
        text = (
            '10.0.0.8 - - [01/Aug/2026:10:00:00 +0800] '
            '"GET /q?id=1%20UNION%20SELECT HTTP/1.1" 403 12 "-" "sqlmap"\n'
            "not a log"
        )
        result = analyze(text)
        self.assertEqual(result["summary"]["parsed"], 1)
        self.assertIn("sqli", result["events"][0]["kinds"])
        self.assertIn("scanner", result["events"][0]["kinds"])
        self.assertEqual(result["invalidLines"][0]["line"], 2)

    def test_output_contains_rule_version(self):
        self.assertTrue(analyze("")["ruleVersion"].startswith("2026.08"))

    def test_node_prefix_bracket_and_pipe(self):
        text = "\n".join([
            log("01/Aug/2026:10:00:00 +0000", node="edge-a", uri="/x"),
            "edge-b|" + log("01/Aug/2026:10:00:00 +0000", uri="/x"),
        ])
        result = analyze(text)
        self.assertEqual(result["summary"]["parsed"], 2)
        self.assertEqual(len(result["events"]), 1)
        self.assertEqual(result["summary"]["duplicates"], 1)
        self.assertEqual(result["events"][0]["nodes"], ["edge-a", "edge-b"])

    def test_duplicate_request_across_nodes_produces_single_alert(self):
        text = "\n".join([
            log("01/Aug/2026:10:00:00 +0000", uri="/q?x=<script", node="edge-a"),
            log("01/Aug/2026:10:00:00 +0000", uri="/q?x=<script", node="edge-b"),
            log("01/Aug/2026:10:00:00 +0000", uri="/q?x=<script", node="edge-c"),
        ])
        result = analyze(text)
        self.assertEqual(len(result["events"]), 1)
        self.assertEqual(len(result["sessions"]), 1)
        self.assertEqual(result["summary"]["duplicates"], 2)
        self.assertEqual(result["events"][0]["lines"], [1, 2, 3])

    def test_sliding_window_groups_within_90_seconds_and_splits_beyond(self):
        text = "\n".join([
            log("01/Aug/2026:10:00:00 +0000", uri="/a?x=1 union select"),
            log("01/Aug/2026:10:01:30 +0000", uri="/b?x=<script"),
            log("01/Aug/2026:10:03:01 +0000", uri="/c?x=../etc/passwd"),
        ])
        result = analyze(text)
        self.assertEqual(len(result["sessions"]), 2)
        self.assertEqual(result["sessions"][0]["start"], "2026-08-01T10:00:00Z")
        self.assertEqual(result["sessions"][0]["end"], "2026-08-01T10:01:30Z")
        self.assertEqual(result["sessions"][1]["start"], "2026-08-01T10:03:01Z")

    def test_exact_90_second_gap_stays_same_session(self):
        text = "\n".join([
            log("01/Aug/2026:10:00:00 +0000", uri="/a?x=union select"),
            log("01/Aug/2026:10:01:30 +0000", uri="/b?x=<script"),
        ])
        result = analyze(text)
        self.assertEqual(len(result["sessions"]), 1)
        self.assertEqual(len(result["sessions"][0]["evidence"]), 2)

    def test_order_independence(self):
        base = [
            log("01/Aug/2026:10:00:00 +0000", uri="/a?x=union select"),
            log("01/Aug/2026:10:00:30 +0000", uri="/b?x=<script"),
            log("01/Aug/2026:10:01:00 +0000", uri="/c?x=../"),
        ]
        a = analyze("\n".join(base))
        shuffled = base[:]
        random.Random(7).shuffle(shuffled)
        b = analyze("\n".join(shuffled))
        self.assertEqual(
            [(e["timestamp"], e["uri"], e["kinds"]) for e in a["events"]],
            [(e["timestamp"], e["uri"], e["kinds"]) for e in b["events"]],
        )
        self.assertEqual(
            sorted(tuple(sorted(e["lines"])) for e in a["events"]),
            sorted(tuple(sorted(e["lines"])) for e in b["events"]),
        )
        self.assertEqual(a["sessions"][0]["attackTypes"], b["sessions"][0]["attackTypes"])
        self.assertEqual(a["sessions"][0]["start"], b["sessions"][0]["start"])

    def test_url_and_html_entity_decoding(self):
        text = log(
            "01/Aug/2026:10:00:00 +0000",
            uri="/q?x=%253Cscript%253E",
            agent="sqlmap&#x2f;1.0",
        )
        result = analyze(text)
        kinds = result["events"][0]["kinds"]
        self.assertIn("xss", kinds)
        self.assertIn("scanner", kinds)

    def test_sensitive_query_params_are_masked_but_ip_not_leaked(self):
        text = (
            log("01/Aug/2026:10:00:00 +0000", ip="203.0.113.7", uri="/login?password=hunter2&user=bob")
            + "\n"
            + log("01/Aug/2026:10:00:30 +0000", ip="203.0.113.7", uri="/login?password=hunter2&user=bob")
        )
        result = analyze(text)
        serialized = str(result)
        self.assertNotIn("hunter2", serialized)
        self.assertNotIn("203.0.113.7", serialized)
        masked_values = {event["client"] for event in result["events"]}
        self.assertEqual(len(masked_values), 1)
        self.assertTrue(next(iter(masked_values)).startswith("anon-"))

    def test_mask_differs_across_batches(self):
        text = log("01/Aug/2026:10:00:00 +0000", ip="203.0.113.7", uri="/x?union select")
        first = analyze(text)["events"][0]["client"]
        second = analyze(text)["events"][0]["client"]
        self.assertNotEqual(first, second)

    def test_invalid_lines_recorded_without_crash(self):
        text = "\n".join([
            "garbage line",
            log("01/Aug/2026:10:00:00 +0000", uri="/good"),
            "10.0.0.1 - - [bad-time] \"GET / HTTP/1.1\" 200 1",
        ])
        result = analyze(text)
        self.assertEqual(result["summary"]["parsed"], 1)
        self.assertEqual([item["line"] for item in result["invalidLines"]], [1, 3])

    def test_session_fields_are_present(self):
        text = log("01/Aug/2026:10:00:00 +0000", uri="/q?x=union%20select")
        result = analyze(text)
        session = result["sessions"][0]
        self.assertTrue(session["id"].startswith("S"))
        self.assertEqual(session["ruleVersion"], result["ruleVersion"])
        self.assertIn("sqli", session["attackTypes"])
        self.assertTrue(session["reason"])
        self.assertTrue(session["start"].endswith("Z"))
        self.assertTrue(session["end"].endswith("Z"))
        self.assertIsInstance(session["nodes"], list)
        self.assertGreater(len(session["evidence"]), 0)
        self.assertIn("lines", session["evidence"][0])

    def test_utc_timestamp_format(self):
        text = log("01/Aug/2026:18:30:45 +0800", uri="/q?union select")
        result = analyze(text)
        self.assertEqual(result["events"][0]["timestamp"], "2026-08-01T10:30:45Z")

    def test_unflagged_traffic_not_sessionized(self):
        text = log("01/Aug/2026:10:00:00 +0000", uri="/docs", status=200)
        result = analyze(text)
        self.assertEqual(result["summary"]["sessions"], 0)
        self.assertEqual(result["events"][0]["sessionId"], None)


if __name__ == "__main__":
    unittest.main()
