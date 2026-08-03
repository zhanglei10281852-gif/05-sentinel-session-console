import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from backend.analyzer import analyze
from backend.comparison import CompareError, compare_sessions
from backend.store import STORE


def _two_session_text():
    return "\n".join([
        '10.0.0.8 - - [01/Aug/2026:10:00:00 +0000] "GET /a?x=union%20select HTTP/1.1" 403 12 "-" "sqlmap"',
        '10.0.0.8 - - [01/Aug/2026:10:00:30 +0000] "GET /b?x=<script HTTP/1.1" 403 12 "-" "Mozilla/5.0"',
        '10.0.0.9 - - [01/Aug/2026:11:00:00 +0000] "GET /c?x=../etc/passwd HTTP/1.1" 403 12 "-" "nikto"',
        '10.0.0.9 - - [01/Aug/2026:11:00:40 +0000] "GET /d HTTP/1.1" 401 12 "-" "Mozilla/5.0"',
    ])


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.result = analyze(_two_session_text())
        self.analysis_id = STORE.put(self.result)
        self.sessions = sorted(session["id"] for session in self.result["sessions"])

    def test_compare_identifies_same_and_different_parts(self):
        left_id, right_id = self.sessions
        report = compare_sessions(self.analysis_id, left_id, right_id)
        self.assertEqual(report["analysisId"], self.analysis_id)
        self.assertEqual(report["left"]["id"], left_id)
        self.assertEqual(report["right"]["id"], right_id)
        self.assertIn("auth-failure", report["same"]["attackTypes"])
        self.assertIn("scanner", report["same"]["attackTypes"])
        self.assertIn("sqli", report["diff"]["attackTypes"]["leftOnly"])
        self.assertIn("xss", report["diff"]["attackTypes"]["leftOnly"])
        self.assertIn("traversal", report["diff"]["attackTypes"]["rightOnly"])
        self.assertFalse(report["diff"]["timeRange"]["overlap"])
        self.assertEqual(report["same"]["ruleVersion"], self.result["ruleVersion"])
        self.assertIsNone(report["same"]["client"])
        self.assertGreaterEqual(len(report["summary"]), 4)

    def test_same_session_rejected(self):
        with self.assertRaises(CompareError) as ctx:
            compare_sessions(self.analysis_id, self.sessions[0], self.sessions[0])
        self.assertEqual(ctx.exception.code, "same_session")

    def test_missing_analysis_id(self):
        with self.assertRaises(CompareError) as ctx:
            compare_sessions("", self.sessions[0], self.sessions[1])
        self.assertEqual(ctx.exception.code, "missing_analysis")

    def test_unknown_analysis_id_rejected(self):
        with self.assertRaises(CompareError) as ctx:
            compare_sessions("deadbeef", self.sessions[0], self.sessions[1])
        self.assertEqual(ctx.exception.code, "analysis_not_found")

    def test_unknown_session_id_rejected(self):
        with self.assertRaises(CompareError) as ctx:
            compare_sessions(self.analysis_id, self.sessions[0], "S9999")
        self.assertEqual(ctx.exception.code, "session_not_found")

    def test_client_same_when_same_ip(self):
        text = "\n".join([
            '10.0.0.8 - - [01/Aug/2026:10:00:00 +0000] "GET /a?x=union%20select HTTP/1.1" 403 12 "-" "M"',
            '10.0.0.8 - - [01/Aug/2026:12:00:00 +0000] "GET /b?x=<script HTTP/1.1" 403 12 "-" "M"',
        ])
        result = analyze(text)
        analysis_id = STORE.put(result)
        ids = sorted(session["id"] for session in result["sessions"])
        report = compare_sessions(analysis_id, ids[0], ids[1])
        self.assertEqual(report["same"]["client"], report["left"]["client"])
        self.assertTrue(report["diff"]["client"]["same"])

    def test_shared_evidence_counted_when_same_request(self):
        text = "\n".join([
            '10.0.0.8 - - [01/Aug/2026:10:00:00 +0000] "GET /a?x=union%20select HTTP/1.1" 403 12 "-" "M"',
            '10.0.0.8 - - [01/Aug/2026:12:00:00 +0000] "GET /a?x=union%20select HTTP/1.1" 403 12 "-" "M"',
        ])
        result = analyze(text)
        analysis_id = STORE.put(result)
        ids = sorted(session["id"] for session in result["sessions"])
        self.assertEqual(len(ids), 2)
        report = compare_sessions(analysis_id, ids[0], ids[1])
        self.assertEqual(report["diff"]["evidence"]["sharedCount"], 1)
        self.assertEqual(report["diff"]["evidence"]["leftOnlyCount"], 0)
        self.assertEqual(report["diff"]["evidence"]["rightOnlyCount"], 0)


if __name__ == "__main__":
    unittest.main()
