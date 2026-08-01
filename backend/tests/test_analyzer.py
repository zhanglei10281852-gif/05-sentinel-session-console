import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from backend.analyzer import analyze


class AnalyzerTests(unittest.TestCase):
    def test_flags_encoded_sqli_and_keeps_invalid_line(self):
        text = '10.0.0.8 - - [01/Aug/2026:10:00:00 +0800] "GET /q?id=1%20UNION%20SELECT HTTP/1.1" 403 12 "-" "sqlmap"\nnot a log'
        result = analyze(text)
        self.assertEqual(result["summary"]["parsed"], 1)
        self.assertIn("sqli", result["events"][0]["kinds"])
        self.assertEqual(result["invalidLines"][0]["line"], 2)

    def test_output_contains_rule_version(self):
        self.assertTrue(analyze("")["ruleVersion"].startswith("2026.08"))


if __name__ == "__main__":
    unittest.main()
