import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from backend.analyzer import analyze
from backend.compare import build_comparison


def two_attack_sessions():
    text = "\n".join([
        'edge-01 10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] "GET /a?x=<script> HTTP/1.1" 403 12 "-" "Mozilla/5.0"',
        'edge-01 10.0.0.2 - - [01/Aug/2026:10:05:00 +0800] "GET /b?id=1%20union%20select HTTP/1.1" 200 12 "-" "sqlmap"',
    ])
    result = analyze(text)
    return result["sessions"][0], result["sessions"][1]


class CompareTests(unittest.TestCase):
    def test_dimensions_cover_shared_and_differences(self):
        first, second = two_attack_sessions()
        comparison = build_comparison("batch-1", first, second)
        dims = {dim["key"]: dim for dim in comparison["dimensions"]}
        self.assertEqual(dims["kinds"]["onlyA"], ["auth-failure", "xss"])
        self.assertEqual(dims["kinds"]["onlyB"], ["scanner", "sqli"])
        self.assertEqual(dims["kinds"]["shared"], [])
        self.assertEqual(dims["nodes"]["shared"], ["edge-01"])
        self.assertEqual(dims["ruleVersions"]["shared"], [first["ruleVersion"]])
        self.assertEqual(dims["lines"]["onlyA"], [1])
        self.assertEqual(dims["lines"]["onlyB"], [2])
        self.assertEqual(dims["clients"]["onlyA"], [first["client"]])
        self.assertEqual(dims["clients"]["onlyB"], [second["client"]])
        self.assertEqual(comparison["analysisId"], "batch-1")

    def test_time_range_reports_gap_when_no_overlap(self):
        first, second = two_attack_sessions()
        dims = {dim["key"]: dim for dim in build_comparison("b", first, second)["dimensions"]}
        self.assertFalse(dims["timeRange"]["overlap"])
        self.assertEqual(dims["timeRange"]["gapSeconds"], 300)

    def test_time_range_reports_overlap(self):
        text = "\n".join([
            'edge-01 10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] "GET /a?x=<script> HTTP/1.1" 403 12 "-" "Mozilla/5.0"',
            'edge-01 10.0.0.1 - - [01/Aug/2026:10:01:00 +0800] "GET /c HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
            'edge-02 10.0.0.2 - - [01/Aug/2026:10:00:30 +0800] "GET /b?id=1%20union%20select HTTP/1.1" 200 12 "-" "sqlmap"',
            'edge-02 10.0.0.2 - - [01/Aug/2026:10:00:50 +0800] "GET /b?id=2%20union%20select HTTP/1.1" 200 12 "-" "sqlmap"',
        ])
        sessions = analyze(text)["sessions"]
        dims = {dim["key"]: dim for dim in build_comparison("b", sessions[0], sessions[1])["dimensions"]}
        self.assertTrue(dims["timeRange"]["overlap"])
        self.assertEqual(dims["timeRange"]["overlapSeconds"], 20)


if __name__ == "__main__":
    unittest.main()
