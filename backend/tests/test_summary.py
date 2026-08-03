import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from backend.analyzer import analyze
from backend.summary import build_summary

LOG = "\n".join([
    'edge-01 10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] "GET /a?x=<script> HTTP/1.1" 403 12 "-" "Mozilla/5.0"',
    'edge-01 10.0.0.1 - - [01/Aug/2026:10:01:00 +0800] "GET /c?id=1%20union%20select HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
    'edge-02 10.0.0.2 - - [01/Aug/2026:10:00:30 +0800] "GET /b?id=1%20union%20select HTTP/1.1" 200 12 "-" "sqlmap"',
    'edge-02 10.0.0.2 - - [01/Aug/2026:10:00:50 +0800] "GET /b?id=2%20union%20select HTTP/1.1" 200 12 "-" "sqlmap"',
    'edge-03 10.0.0.3 - - [01/Aug/2026:10:05:00 +0800] "GET /d/../../etc/passwd HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
])


def summary_for(lines=(0, 1, 2)):
    result = analyze(LOG)
    sessions = [result["sessions"][index] for index in lines]
    return build_summary("batch-x", sessions)


class SummaryTests(unittest.TestCase):
    def test_common_kinds_are_intersection_across_sessions(self):
        summary = summary_for((0, 1))  # sess-001: sqli+xss+auth-failure；sess-002: sqli+scanner
        self.assertEqual(summary["commonKinds"], ["sqli"])
        summary_all = summary_for((0, 1, 2))
        self.assertEqual(summary_all["commonKinds"], [])  # 第三段只有 traversal

    def test_partial_nodes_and_lines_list_holding_sessions(self):
        summary = summary_for((0, 1))
        nodes = {item["value"]: item for item in summary["partialNodes"]}
        self.assertEqual(nodes["edge-01"], {"value": "edge-01", "sessions": ["sess-001"], "coverage": "1/2"})
        self.assertEqual(nodes["edge-02"], {"value": "edge-02", "sessions": ["sess-002"], "coverage": "1/2"})
        lines = {item["value"]: item for item in summary["partialLines"]}
        self.assertEqual(lines[3]["sessions"], ["sess-002"])
        self.assertEqual(lines[1]["sessions"], ["sess-001"])

    def test_items_shared_by_all_sessions_are_not_partial(self):
        text = "\n".join([
            'edge-01 10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] "GET /a?x=<script> HTTP/1.1" 403 12 "-" "Mozilla/5.0"',
            'edge-01 10.0.0.2 - - [01/Aug/2026:10:05:00 +0800] "GET /a?x=<script> HTTP/1.1" 403 12 "-" "Mozilla/5.0"',
        ])
        sessions = analyze(text)["sessions"]
        summary = build_summary("batch-y", sessions)
        self.assertEqual(summary["partialNodes"], [])  # edge-01 两段会话都有

    def test_timeline_orders_chronologically_and_reports_relations(self):
        summary = summary_for((0, 1, 2))
        self.assertEqual([entry["id"] for entry in summary["timeline"]], ["sess-001", "sess-002", "sess-003"])
        first, second, third = summary["timeline"]
        self.assertEqual(first["relationToNext"], {"type": "overlap", "seconds": 20})
        self.assertEqual(second["relationToNext"], {"type": "gap", "seconds": 250})
        self.assertNotIn("relationToNext", third)

    def test_clients_and_rule_versions_consistency_flags(self):
        summary = summary_for((0, 1))
        self.assertFalse(summary["clients"]["consistent"])
        self.assertEqual(len(summary["clients"]["values"]), 2)
        self.assertTrue(summary["ruleVersions"]["consistent"])
        self.assertEqual([item["id"] for item in summary["clients"]["bySession"]], ["sess-001", "sess-002"])

    def test_markdown_export_contains_all_sections(self):
        summary = summary_for((0, 1))
        markdown = summary["markdown"]
        self.assertIn("# 调查摘要（批次 batch-x）", markdown)
        self.assertIn("共同攻击类型：sqli", markdown)
        self.assertIn("脱敏客户端一致：否", markdown)
        self.assertIn("全部一致（2026.08-baseline）", markdown)
        self.assertIn("## 会话时间线", markdown)
        self.assertIn("与下一段：重叠 20 秒", markdown)
        self.assertIn("## 仅部分会话出现的节点", markdown)
        self.assertIn("edge-02：sess-002（1/2）", markdown)
        self.assertIn("## 仅部分会话出现的证据行", markdown)
        self.assertIn("## 脱敏客户端", markdown)
        self.assertIn("## 规则版本", markdown)


if __name__ == "__main__":
    unittest.main()
