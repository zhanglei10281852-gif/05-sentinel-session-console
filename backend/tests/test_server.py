import json
import pathlib
import sys
import threading
import unittest
from http.client import HTTPConnection

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from http.server import ThreadingHTTPServer

from backend.server import Handler


class _HttpServerBase:
    """在随机端口启动真实 HTTP 服务的共用基类（不含测试用例）。"""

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
        cls.thread.join(timeout=5)

    def _post(self, path, raw_body):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("POST", path, body=raw_body, headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        payload = response.read().decode("utf-8")
        conn.close()
        return response.status, payload

    def _get(self, path):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", path)
        response = conn.getresponse()
        payload = response.read().decode("utf-8")
        conn.close()
        return response.status, payload


class ServerTestCase(_HttpServerBase, unittest.TestCase):
    """验证 /health 与 /api/analyze 接口契约。"""

    def test_health(self):
        status, body = self._get("/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

    def test_unknown_route(self):
        status, _ = self._get("/nope")
        self.assertEqual(status, 404)

    def test_analyze_returns_sessions(self):
        log = ('node-1 10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] '
               '"GET /s?q=%3Cscript%3E HTTP/1.1" 403 42 "-" "Mozilla/5.0"')
        status, body = self._post("/api/analyze", json.dumps({"text": log}))
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["summary"]["sessions"], 1)
        self.assertIn("xss", data["sessions"][0]["attackTypes"])
        self.assertEqual(data["windowSeconds"], 90)

    def test_analyze_masks_ip(self):
        log = ('10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] '
               '"GET /login?token=secret123 HTTP/1.1" 401 42 "-" "Mozilla/5.0"')
        status, body = self._post("/api/analyze", json.dumps({"text": log}))
        self.assertEqual(status, 200)
        self.assertNotIn("secret123", body)
        self.assertNotIn("10.0.0.1", body)

    def test_invalid_json_returns_422(self):
        status, _ = self._post("/api/analyze", "{not json")
        self.assertEqual(status, 422)

    def test_empty_body_ok(self):
        status, body = self._post("/api/analyze", "")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["summary"]["parsed"], 0)

    def test_post_unknown_route_404(self):
        status, _ = self._post("/api/other", json.dumps({"text": ""}))
        self.assertEqual(status, 404)

    def test_analyze_stamps_analysis_id(self):
        log = ('10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] '
               '"GET /s?q=%3Cscript%3E HTTP/1.1" 403 42 "-" "Mozilla/5.0"')
        _, body = self._post("/api/analyze", json.dumps({"text": log}))
        data = json.loads(body)
        self.assertIn("analysisId", data)
        self.assertEqual(data["sessions"][0]["analysisId"], data["analysisId"])


class CompareEndpointTests(_HttpServerBase, unittest.TestCase):
    MULTI = (
        'node-1 10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] "POST /login HTTP/1.1" 401 42 "-" "Mozilla/5.0"\n'
        'node-1 10.0.0.1 - - [01/Aug/2026:10:00:30 +0800] "GET /s?q=%3Cscript%3E HTTP/1.1" 403 42 "-" "Mozilla/5.0"\n'
        '10.0.0.9 - - [01/Aug/2026:10:10:00 +0800] "GET /p?id=1%20UNION%20SELECT HTTP/1.1" 200 42 "-" "sqlmap"'
    )

    def _analyze(self, text):
        _, body = self._post("/api/analyze", json.dumps({"text": text}))
        return json.loads(body)

    def test_compare_success(self):
        report = self._analyze(self.MULTI)
        payload = {"sessions": report["sessions"], "a": "S1", "b": "S2"}
        status, body = self._post("/api/compare", json.dumps(payload))
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertIn("attackTypes", data)
        self.assertIn("shared", data["attackTypes"])
        self.assertIn("evidenceLines", data)
        self.assertFalse(data["client"]["same"])

    def test_compare_shared_attack_types(self):
        report = self._analyze(self.MULTI)
        # S1 auth-failure+xss shares nothing with S2 scanner+sqli
        _, body = self._post("/api/compare", json.dumps({"sessions": report["sessions"], "a": "S1", "b": "S2"}))
        data = json.loads(body)
        self.assertEqual(data["attackTypes"]["shared"], [])
        self.assertEqual(data["nodes"]["shared"], [])

    def test_compare_missing_session_404(self):
        report = self._analyze(self.MULTI)
        status, body = self._post("/api/compare", json.dumps({"sessions": report["sessions"], "a": "S1", "b": "S99"}))
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body)["code"], "session-not-found")

    def test_compare_same_session_409(self):
        report = self._analyze(self.MULTI)
        status, body = self._post("/api/compare", json.dumps({"sessions": report["sessions"], "a": "S1", "b": "S1"}))
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(body)["code"], "same-session")

    def test_compare_missing_selection_409(self):
        report = self._analyze(self.MULTI)
        status, body = self._post("/api/compare", json.dumps({"sessions": report["sessions"], "a": "", "b": ""}))
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(body)["code"], "missing-selection")

    def test_compare_cross_batch_409(self):
        first = self._analyze(self.MULTI)
        second = self._analyze(self.MULTI)
        # Mix a session from each batch -> different analysisId.
        mixed = [first["sessions"][0], second["sessions"][1]]
        status, body = self._post("/api/compare", json.dumps({"sessions": mixed, "a": "S1", "b": "S2"}))
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(body)["code"], "batch-mismatch")

    def test_compare_missing_sessions_list_422(self):
        status, body = self._post("/api/compare", json.dumps({"a": "S1", "b": "S2"}))
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(body)["code"], "missing-sessions")


class SummaryEndpointTests(_HttpServerBase, unittest.TestCase):
    MULTI3 = (
        'node-1 10.0.0.1 - - [01/Aug/2026:10:00:00 +0800] "POST /login HTTP/1.1" 401 42 "-" "Mozilla/5.0"\n'
        'node-1 10.0.0.1 - - [01/Aug/2026:10:00:30 +0800] "GET /s?q=%3Cscript%3E HTTP/1.1" 403 42 "-" "Mozilla/5.0"\n'
        'node-2 10.0.0.9 - - [01/Aug/2026:10:10:00 +0800] "GET /p?id=1%20UNION%20SELECT HTTP/1.1" 200 42 "-" "sqlmap"\n'
        'node-2 10.0.0.9 - - [01/Aug/2026:10:20:00 +0800] "GET /a?x=../../etc/passwd HTTP/1.1" 403 42 "-" "curl"'
    )

    def _analyze(self, text):
        _, body = self._post("/api/analyze", json.dumps({"text": text}))
        return json.loads(body)

    def test_summary_success_with_markdown(self):
        report = self._analyze(self.MULTI3)
        payload = {"sessions": report["sessions"], "ids": ["S1", "S2", "S3"], "analysisId": report["analysisId"]}
        status, body = self._post("/api/summary", json.dumps(payload))
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertIn("markdown", data)
        self.assertIn("# 多会话调查摘要", data["markdown"])
        self.assertIn("attackTypes", data)
        self.assertEqual(len(data["timeline"]), 3)

    def test_summary_invalid_count_409(self):
        report = self._analyze(self.MULTI3)
        status, body = self._post("/api/summary", json.dumps({"sessions": report["sessions"], "ids": ["S1"], "analysisId": report["analysisId"]}))
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(body)["code"], "invalid-count")

    def test_summary_duplicate_409(self):
        report = self._analyze(self.MULTI3)
        status, body = self._post("/api/summary", json.dumps({"sessions": report["sessions"], "ids": ["S1", "S1"], "analysisId": report["analysisId"]}))
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(body)["code"], "duplicate-session")

    def test_summary_missing_session_404(self):
        report = self._analyze(self.MULTI3)
        status, body = self._post("/api/summary", json.dumps({"sessions": report["sessions"], "ids": ["S1", "S99"], "analysisId": report["analysisId"]}))
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body)["code"], "session-not-found")

    def test_summary_cross_batch_409(self):
        first = self._analyze(self.MULTI3)
        second = self._analyze(self.MULTI3)
        mixed = [first["sessions"][0], second["sessions"][1]]
        status, body = self._post("/api/summary", json.dumps({"sessions": mixed, "ids": ["S1", "S2"], "analysisId": first["analysisId"]}))
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(body)["code"], "batch-mismatch")

    def test_summary_stale_analysis_409(self):
        report = self._analyze(self.MULTI3)
        status, body = self._post("/api/summary", json.dumps({"sessions": report["sessions"], "ids": ["S1", "S2"], "analysisId": "stale-id"}))
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(body)["code"], "stale-analysis")

    def test_summary_missing_ids_422(self):
        report = self._analyze(self.MULTI3)
        status, body = self._post("/api/summary", json.dumps({"sessions": report["sessions"], "analysisId": report["analysisId"]}))
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(body)["code"], "missing-ids")

    def test_summary_missing_sessions_422(self):
        status, body = self._post("/api/summary", json.dumps({"ids": ["S1", "S2"]}))
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(body)["code"], "missing-sessions")


if __name__ == "__main__":
    unittest.main()
