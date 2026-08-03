import json
import pathlib
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from backend.server import Handler


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _post(self, path, payload, raw=None):
        body = raw if raw is not None else json.dumps(payload).encode()
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=body,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(request) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def test_health(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/health") as response:
            self.assertEqual(json.loads(response.read())["status"], "ok")

    def test_analyze_returns_sessions_and_masked_events(self):
        text = (
            'edge-01 10.0.0.8 - - [01/Aug/2026:10:00:00 +0800] "GET /login?password=x HTTP/1.1" 401 12 "-" "sqlmap"\n'
            "oops\n"
            'edge-02 10.0.0.8 - - [01/Aug/2026:10:00:00 +0800] "GET /login?password=x HTTP/1.1" 401 12 "-" "sqlmap"'
        )
        status, body = self._post("/api/analyze", {"text": text})
        self.assertEqual(status, 200)
        self.assertEqual(len(body["events"]), 1)
        self.assertEqual(body["events"][0]["nodes"], ["edge-01", "edge-02"])
        self.assertNotIn("10.0.0.8", json.dumps(body))
        self.assertNotIn('"password=x"', json.dumps(body))
        self.assertEqual(len(body["sessions"]), 1)
        self.assertEqual(body["sessions"][0]["ruleVersion"], body["ruleVersion"])
        self.assertEqual(body["invalidLines"][0]["line"], 2)

    def test_analyze_rejects_invalid_json(self):
        status, body = self._post("/api/analyze", None, raw=b"{not json")
        self.assertEqual(status, 422)
        self.assertIn("error", body)

    def test_analyze_rejects_non_object_body(self):
        status, _ = self._post("/api/analyze", None, raw=b"[1, 2]")
        self.assertEqual(status, 422)

    def test_unknown_path_returns_404(self):
        status, _ = self._post("/api/other", {"text": ""})
        self.assertEqual(status, 404)

    COMPARE_LOG = (
        'edge-01 10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] "GET /a?x=<script> HTTP/1.1" 403 12 "-" "Mozilla/5.0"\n'
        'edge-01 10.0.0.2 - - [01/Aug/2026:10:05:00 +0800] "GET /b?id=1%20union%20select HTTP/1.1" 200 12 "-" "sqlmap"'
    )

    def _analyze(self, text):
        status, body = self._post("/api/analyze", {"text": text})
        self.assertEqual(status, 200)
        return body

    def test_compare_returns_dimensions_generated_by_backend(self):
        result = self._analyze(self.COMPARE_LOG)
        self.assertIn("analysisId", result)
        first, second = result["sessions"]
        refs = [{"analysisId": result["analysisId"], "id": first["id"]},
                {"analysisId": result["analysisId"], "id": second["id"]}]
        status, body = self._post("/api/compare", {"sessions": refs})
        self.assertEqual(status, 200)
        dims = {dim["key"]: dim for dim in body["dimensions"]}
        self.assertEqual(dims["kinds"]["onlyA"], ["auth-failure", "xss"])
        self.assertEqual(dims["kinds"]["onlyB"], ["scanner", "sqli"])
        self.assertEqual(dims["nodes"]["shared"], ["edge-01"])
        self.assertEqual(dims["ruleVersions"]["shared"], [result["ruleVersion"]])
        self.assertEqual(dims["lines"]["onlyA"], first["lines"])
        self.assertNotEqual(dims["clients"]["a"], dims["clients"]["b"])
        self.assertEqual(dims["timeRange"]["gapSeconds"], 300)

    def test_compare_rejects_unknown_analysis(self):
        status, body = self._post("/api/compare", {"sessions": [
            {"analysisId": "missing-batch", "id": "sess-001"},
            {"analysisId": "missing-batch", "id": "sess-002"},
        ]})
        self.assertEqual(status, 404)
        self.assertIn("不存在或已过期", body["error"])

    def test_compare_rejects_unknown_session(self):
        result = self._analyze(self.COMPARE_LOG)
        status, body = self._post("/api/compare", {"sessions": [
            {"analysisId": result["analysisId"], "id": "sess-001"},
            {"analysisId": result["analysisId"], "id": "sess-999"},
        ]})
        self.assertEqual(status, 404)
        self.assertIn("sess-999", body["error"])

    def test_compare_rejects_cross_batch_sessions(self):
        first_batch = self._analyze(self.COMPARE_LOG)
        second_batch = self._analyze(self.COMPARE_LOG)
        status, body = self._post("/api/compare", {"sessions": [
            {"analysisId": first_batch["analysisId"], "id": "sess-001"},
            {"analysisId": second_batch["analysisId"], "id": "sess-001"},
        ]})
        self.assertEqual(status, 422)
        self.assertIn("不同的分析批次", body["error"])

    def test_compare_rejects_same_session_twice(self):
        result = self._analyze(self.COMPARE_LOG)
        ref = {"analysisId": result["analysisId"], "id": "sess-001"}
        status, body = self._post("/api/compare", {"sessions": [ref, ref]})
        self.assertEqual(status, 422)
        self.assertIn("不能相同", body["error"])

    SUMMARY_LOG = (
        'edge-01 10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] "GET /a?x=<script> HTTP/1.1" 403 12 "-" "Mozilla/5.0"\n'
        'edge-02 10.0.0.2 - - [01/Aug/2026:10:05:00 +0800] "GET /b?id=1%20union%20select HTTP/1.1" 200 12 "-" "sqlmap"\n'
        'edge-03 10.0.0.3 - - [01/Aug/2026:10:09:00 +0800] "GET /d/../../etc/passwd HTTP/1.1" 200 12 "-" "Mozilla/5.0"'
    )

    def _refs(self, analysis_id, session_ids):
        return [{"analysisId": analysis_id, "id": session_id} for session_id in session_ids]

    def test_summary_returns_backend_generated_content_and_markdown(self):
        result = self._analyze(self.SUMMARY_LOG)
        status, body = self._post("/api/summary", {"sessions": self._refs(result["analysisId"], ["sess-001", "sess-002", "sess-003"])})
        self.assertEqual(status, 200)
        self.assertEqual(body["sessionCount"], 3)
        self.assertEqual(body["commonKinds"], [])
        self.assertFalse(body["clients"]["consistent"])
        self.assertTrue(body["ruleVersions"]["consistent"])
        self.assertEqual([entry["id"] for entry in body["timeline"]], ["sess-001", "sess-002", "sess-003"])
        self.assertEqual(body["timeline"][0]["relationToNext"], {"type": "gap", "seconds": 300})
        coverages = {item["value"]: item["coverage"] for item in body["partialNodes"]}
        self.assertEqual(coverages, {"edge-01": "1/3", "edge-02": "1/3", "edge-03": "1/3"})
        markdown = body["markdown"]
        self.assertIn(f"# 调查摘要（批次 {result['analysisId']}）", markdown)
        self.assertIn("会话数量：3", markdown)
        self.assertIn("## 会话时间线", markdown)
        self.assertIn("## 仅部分会话出现的证据行", markdown)
        self.assertIn("## 规则版本", markdown)

    def test_summary_supports_two_sessions(self):
        result = self._analyze(self.SUMMARY_LOG)
        status, body = self._post("/api/summary", {"sessions": self._refs(result["analysisId"], ["sess-002", "sess-003"])})
        self.assertEqual(status, 200)
        self.assertEqual(body["sessionCount"], 2)

    def test_summary_rejects_fewer_than_two_sessions(self):
        result = self._analyze(self.SUMMARY_LOG)
        status, body = self._post("/api/summary", {"sessions": self._refs(result["analysisId"], ["sess-001"])})
        self.assertEqual(status, 422)
        self.assertIn("至少需要两段", body["error"])

    def test_summary_rejects_more_than_four_sessions(self):
        result = self._analyze(self.SUMMARY_LOG)
        refs = self._refs(result["analysisId"], ["sess-001", "sess-002", "sess-003", "sess-001", "sess-002"])
        status, body = self._post("/api/summary", {"sessions": refs})
        self.assertEqual(status, 422)
        self.assertIn("最多支持四段", body["error"])

    def test_summary_rejects_duplicate_sessions(self):
        result = self._analyze(self.SUMMARY_LOG)
        status, body = self._post("/api/summary", {"sessions": self._refs(result["analysisId"], ["sess-001", "sess-001"])})
        self.assertEqual(status, 422)
        self.assertIn("重复会话", body["error"])

    def test_summary_rejects_cross_batch_and_expired(self):
        first_batch = self._analyze(self.SUMMARY_LOG)
        second_batch = self._analyze(self.SUMMARY_LOG)
        refs = self._refs(first_batch["analysisId"], ["sess-001"]) + self._refs(second_batch["analysisId"], ["sess-002"])
        status, body = self._post("/api/summary", {"sessions": refs})
        self.assertEqual(status, 422)
        self.assertIn("不同的分析批次", body["error"])
        status, body = self._post("/api/summary", {"sessions": self._refs("expired-batch", ["sess-001", "sess-002"])})
        self.assertEqual(status, 404)
        self.assertIn("不存在或已过期", body["error"])
        status, body = self._post("/api/summary", {"sessions": self._refs(first_batch["analysisId"], ["sess-001", "sess-404"])})
        self.assertEqual(status, 404)
        self.assertIn("sess-404", body["error"])


if __name__ == "__main__":
    unittest.main()
