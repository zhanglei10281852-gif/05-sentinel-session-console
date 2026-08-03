import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from backend.analyzer import analyze
from backend.investigation import InvestigationError, investigate
from backend.store import STORE


def _line(ip, ts, uri, agent="Mozilla/5.0", status=403, node="edge-a"):
    return f'[{node}] {ip} - - [{ts}] "GET {uri} HTTP/1.1" {status} 12 "-" "{agent}"'


def _build_result():
    text = "\n".join([
        _line("10.0.0.8", "01/Aug/2026:10:00:00 +0000", "/a?x=union%20select", agent="sqlmap", node="edge-a"),
        _line("10.0.0.8", "01/Aug/2026:10:00:30 +0000", "/b?x=<script", node="edge-a"),
        _line("10.0.0.8", "01/Aug/2026:12:00:00 +0000", "/c?x=../etc/passwd", agent="nikto", node="edge-b"),
        _line("10.0.0.8", "01/Aug/2026:13:00:00 +0000", "/d?x=<script", node="edge-c"),
    ])
    return analyze(text)


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.result = _build_result()
        self.analysis_id = STORE.put(self.result)
        self.ids = [s["id"] for s in self.result["sessions"]]

    def test_requires_two_to_four_sessions(self):
        with self.assertRaises(InvestigationError) as ctx:
            investigate(self.analysis_id, [self.ids[0]])
        self.assertEqual(ctx.exception.code, "too_few_sessions")
        five_ids = (self.ids * 2)[:5]
        with self.assertRaises(InvestigationError) as ctx:
            investigate(self.analysis_id, five_ids)
        self.assertEqual(ctx.exception.code, "too_many_sessions")

    def test_rejects_duplicate_sessions(self):
        with self.assertRaises(InvestigationError) as ctx:
            investigate(self.analysis_id, [self.ids[0], self.ids[0]])
        self.assertEqual(ctx.exception.code, "duplicate_session")

    def test_rejects_unknown_analysis(self):
        with self.assertRaises(InvestigationError) as ctx:
            investigate("nope", self.ids[:2])
        self.assertEqual(ctx.exception.code, "analysis_not_found")

    def test_rejects_session_from_other_batch(self):
        with self.assertRaises(InvestigationError) as ctx:
            investigate(self.analysis_id, [self.ids[0], "S9999"])
        self.assertEqual(ctx.exception.code, "session_not_found")

    def test_common_types_and_client_consistency(self):
        report = investigate(self.analysis_id, self.ids[:3])
        self.assertEqual(report["analysisId"], self.analysis_id)
        self.assertEqual(report["clientConsistent"], True)
        self.assertEqual(report["common"]["attackTypes"], ["auth-failure"])
        self.assertEqual(len(report["timeline"]), 3)
        self.assertTrue(report["timeline"][0]["start"] <= report["timeline"][-1]["start"])

    def test_partial_nodes_and_evidence(self):
        report = investigate(self.analysis_id, self.ids[:3])
        nodes = {item["node"] for item in report["partial"]["nodes"]}
        self.assertIn("edge-a", nodes)
        self.assertIn("edge-b", nodes)
        edge_a_partial = next(item for item in report["partial"]["nodes"] if item["node"] == "edge-a")
        self.assertTrue(len(edge_a_partial["sessions"]) < 3)
        methods = {item["method"] for item in report["partial"]["evidence"]}
        self.assertIn("GET", methods)

    def test_timeline_ordering_independent_of_input_order(self):
        forward = investigate(self.analysis_id, self.ids[:3])["timeline"]
        reverse = investigate(self.analysis_id, list(reversed(self.ids[:3])))["timeline"]
        self.assertEqual([item["id"] for item in forward], [item["id"] for item in reverse])

    def test_markdown_export_contains_sections(self):
        report = investigate(self.analysis_id, self.ids[:2])
        md = report["markdown"]
        self.assertIn("# 哨兵多会话调查摘要", md)
        self.assertIn("## 会话概览", md)
        self.assertIn("## 共同点", md)
        self.assertIn("## 仅部分会话出现的节点", md)
        self.assertIn("## 仅部分会话出现的证据", md)
        self.assertIn("## 时间先后关系", md)
        self.assertIn("## 结论", md)
        self.assertIn(self.analysis_id, md)

    def test_client_inconsistency_detected(self):
        text = "\n".join([
            _line("10.0.0.8", "01/Aug/2026:10:00:00 +0000", "/a?x=union%20select"),
            _line("10.0.0.9", "01/Aug/2026:12:00:00 +0000", "/c?x=<script"),
        ])
        result = analyze(text)
        aid = STORE.put(result)
        ids = [s["id"] for s in result["sessions"]]
        report = investigate(aid, ids)
        self.assertEqual(report["clientConsistent"], False)
        self.assertEqual(len(set(report["clients"])), 2)


if __name__ == "__main__":
    unittest.main()
