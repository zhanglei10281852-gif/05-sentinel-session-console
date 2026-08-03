import http.client
import json
import pathlib
import socket
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from backend.server import Handler

SAMPLE = (
    'node1 10.0.0.5 - - [01/Aug/2026:10:00:00 +0000] '
    '"GET /search?q=%3Cscript%3E HTTP/1.1" 403 12 "-" "Mozilla/5.0"'
)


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
        cls.thread.join(timeout=2)

    def _request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        payload = response.read()
        conn.close()
        return response.status, json.loads(payload.decode("utf-8")) if payload else None

    def test_health_endpoint(self):
        status, body = self._request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")

    def test_analyze_endpoint_returns_sessions(self):
        status, body = self._request(
            "POST",
            "/api/analyze",
            json.dumps({"text": SAMPLE}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertIn("ruleVersion", body)
        self.assertEqual(body["summary"]["parsed"], 1)
        self.assertEqual(body["summary"]["sessions"], 1)
        self.assertEqual(body["sessions"][0]["nodes"], ["node1"])
        self.assertTrue(body["events"][0]["ip"].startswith("IP-"))
        self.assertNotIn("10.0.0.5", json.dumps(body))

    def test_invalid_json_returns_422(self):
        status, body = self._request(
            "POST", "/api/analyze", "{not-json", {"Content-Type": "application/json"}
        )
        self.assertEqual(status, 422)
        self.assertIn("error", body)

    def test_non_object_json_returns_422(self):
        status, body = self._request(
            "POST", "/api/analyze", json.dumps([1, 2, 3]), {"Content-Type": "application/json"}
        )
        self.assertEqual(status, 422)

    def test_unknown_route_returns_404(self):
        status, body = self._request("GET", "/missing")
        self.assertEqual(status, 404)
        self.assertIn("error", body)

    def test_oversized_body_returns_413(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(
                b"POST /api/analyze HTTP/1.0\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 5000001\r\n\r\n"
            )
            raw = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
        self.assertIn(b"413", raw.split(b"\r\n", 1)[0])
        self.assertIn("error".encode(), raw)

    def test_malformed_lines_do_not_crash_batch(self):
        text = SAMPLE + "\nbroken line\nalso broken"
        status, body = self._request(
            "POST",
            "/api/analyze",
            json.dumps({"text": text}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["summary"]["parsed"], 1)
        self.assertEqual(body["summary"]["invalid"], 2)
        self.assertEqual(body["summary"]["sessions"], 1)

    def test_compare_endpoint_returns_diff(self):
        two_sessions = (
            'node1 10.0.0.1 - - [01/Aug/2026:10:00:00 +0000] '
            '"GET /a?x=1%20UNION%20SELECT HTTP/1.1" 403 1 "-" "sqlmap"\n'
            'node1 10.0.0.2 - - [01/Aug/2026:10:05:00 +0000] '
            '"GET /b?q=%3Cscript%3E HTTP/1.1" 403 1 "-" "Mozilla"'
        )
        status, body = self._request(
            "POST",
            "/api/compare",
            json.dumps({"text": two_sessions, "sessionA": "S1", "sessionB": "S2"}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertIn("comparison", body)
        self.assertFalse(body["comparison"]["clientId"]["same"])
        self.assertEqual(body["comparison"]["kinds"]["aOnly"], ["scanner", "sqli"])
        self.assertEqual(body["comparison"]["kinds"]["bOnly"], ["xss"])
        self.assertIn("auth-failure", body["comparison"]["kinds"]["same"])

    def test_compare_missing_session_returns_404_with_detail(self):
        status, body = self._request(
            "POST",
            "/api/compare",
            json.dumps({"text": SAMPLE, "sessionA": "S1", "sessionB": "S9"}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 404)
        self.assertIn("error", body)
        self.assertEqual(body["sessionId"], "S9")
        self.assertIn("S1", body["available"])
        self.assertIn("S9", body["error"])

    def test_compare_same_session_returns_422(self):
        status, body = self._request(
            "POST",
            "/api/compare",
            json.dumps({"text": SAMPLE, "sessionA": "S1", "sessionB": "S1"}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 422)
        self.assertIn("error", body)

    def test_compare_missing_params_returns_422(self):
        status, body = self._request(
            "POST",
            "/api/compare",
            json.dumps({"text": SAMPLE, "sessionA": "S1"}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 422)
        self.assertIn("error", body)

    def test_compare_empty_session_id_returns_422(self):
        status, body = self._request(
            "POST",
            "/api/compare",
            json.dumps({"text": SAMPLE, "sessionA": "  ", "sessionB": "S1"}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 422)

    def test_investigate_endpoint_returns_summary_and_markdown(self):
        two_sessions = (
            'node1 10.0.0.1 - - [01/Aug/2026:10:00:00 +0000] '
            '"GET /a?x=1%20UNION%20SELECT HTTP/1.1" 403 1 "-" "sqlmap"\n'
            'node1 10.0.0.2 - - [01/Aug/2026:10:05:00 +0000] '
            '"GET /b?q=%3Cscript%3E HTTP/1.1" 403 1 "-" "Mozilla"'
        )
        analyze_status, analyze_body = self._request(
            "POST", "/api/analyze",
            json.dumps({"text": two_sessions}),
            {"Content-Type": "application/json"},
        )
        aid = analyze_body["analysisId"]

        status, body = self._request(
            "POST", "/api/investigate",
            json.dumps({"text": two_sessions, "analysisId": aid, "sessionIds": ["S1", "S2"]}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["sessionCount"], 2)
        self.assertIn("findings", body)
        self.assertIn("markdown", body)
        self.assertIn("# 哨兵会话调查摘要", body["markdown"])
        self.assertIn(aid, body["markdown"])
        self.assertFalse(body["findings"]["clients"]["consistent"])

    def test_investigate_analysis_mismatch_returns_409(self):
        status, body = self._request(
            "POST", "/api/investigate",
            json.dumps({"text": SAMPLE, "analysisId": "staleid", "sessionIds": ["S1", "S2"]}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 409)
        self.assertEqual(body["code"], "ANALYSIS_MISMATCH")
        self.assertIn("已过期", body["error"])

    def test_investigate_session_not_found_returns_404(self):
        analyze_status, analyze_body = self._request(
            "POST", "/api/analyze",
            json.dumps({"text": SAMPLE}),
            {"Content-Type": "application/json"},
        )
        aid = analyze_body["analysisId"]
        status, body = self._request(
            "POST", "/api/investigate",
            json.dumps({"text": SAMPLE, "analysisId": aid, "sessionIds": ["S1", "S9"]}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 404)
        self.assertEqual(body["code"], "SESSION_NOT_FOUND")
        self.assertIn("S9", body["error"])

    def test_investigate_too_few_sessions_returns_422(self):
        analyze_status, analyze_body = self._request(
            "POST", "/api/analyze",
            json.dumps({"text": SAMPLE}),
            {"Content-Type": "application/json"},
        )
        aid = analyze_body["analysisId"]
        status, body = self._request(
            "POST", "/api/investigate",
            json.dumps({"text": SAMPLE, "analysisId": aid, "sessionIds": ["S1"]}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 422)
        self.assertIn("至少", body["error"])

    def test_investigate_duplicate_sessions_returns_422(self):
        two_sessions = (
            'node1 10.0.0.1 - - [01/Aug/2026:10:00:00 +0000] '
            '"GET /a?x=1%20UNION%20SELECT HTTP/1.1" 403 1 "-" "sqlmap"\n'
            'node1 10.0.0.2 - - [01/Aug/2026:10:05:00 +0000] '
            '"GET /b?q=%3Cscript%3E HTTP/1.1" 403 1 "-" "Mozilla"'
        )
        analyze_status, analyze_body = self._request(
            "POST", "/api/analyze",
            json.dumps({"text": two_sessions}),
            {"Content-Type": "application/json"},
        )
        aid = analyze_body["analysisId"]
        status, body = self._request(
            "POST", "/api/investigate",
            json.dumps({"text": two_sessions, "analysisId": aid, "sessionIds": ["S1", "S1"]}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 422)
        self.assertIn("重复", body["error"])

    def test_investigate_missing_analysis_id_returns_422(self):
        status, body = self._request(
            "POST", "/api/investigate",
            json.dumps({"text": SAMPLE, "sessionIds": ["S1", "S2"]}),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 422)


if __name__ == "__main__":
    unittest.main()
