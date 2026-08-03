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


def _start_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.thread = _start_server()
        host, port = cls.server.server_address
        cls.base = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def _post_json(self, path, payload):
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read().decode("utf-8"))

    def _post_raw(self, path, raw):
        request = urllib.request.Request(
            f"{self.base}{path}",
            data=raw,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read().decode("utf-8"))

    def test_health_endpoint(self):
        with urllib.request.urlopen(f"{self.base}/health", timeout=5) as response:
            self.assertEqual(response.status, 200)
            body = json.loads(response.read().decode("utf-8"))
            self.assertEqual(body["status"], "ok")

    def test_analyze_endpoint_returns_analysis_id_and_sessions(self):
        text = (
            '10.0.0.8 - - [01/Aug/2026:10:00:00 +0000] '
            '"GET /q?x=union%20select HTTP/1.1" 403 12 "-" "sqlmap"'
        )
        status, body = self._post_json("/api/analyze", {"text": text})
        self.assertEqual(status, 200)
        self.assertIn("analysisId", body)
        self.assertTrue(body["analysisId"])
        self.assertEqual(len(body["sessions"]), 1)

    def test_unknown_route_returns_404(self):
        request = urllib.request.Request(f"{self.base}/nope")
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(context.exception.code, 404)

    def test_invalid_json_returns_422(self):
        status, body = self._post_raw("/api/analyze", b"{not-json")
        self.assertEqual(status, 422)
        self.assertIn("error", body)

    def test_node_prefixed_log_analyzed(self):
        text = (
            '[edge-a] 10.0.0.8 - - [01/Aug/2026:10:00:00 +0000] '
            '"GET /q?x=<script HTTP/1.1" 403 12 "-" "Mozilla/5.0"'
        )
        status, body = self._post_json("/api/analyze", {"text": text})
        self.assertEqual(status, 200)
        self.assertEqual(body["summary"]["parsed"], 1)
        self.assertIn("xss", body["events"][0]["kinds"])

    def test_compare_endpoint_happy_path(self):
        text = "\n".join([
            '10.0.0.8 - - [01/Aug/2026:10:00:00 +0000] "GET /a?x=union%20select HTTP/1.1" 403 12 "-" "M"',
            '10.0.0.8 - - [01/Aug/2026:10:00:30 +0000] "GET /b?x=<script HTTP/1.1" 403 12 "-" "M"',
            '10.0.0.9 - - [01/Aug/2026:11:00:00 +0000] "GET /c?x=../etc/passwd HTTP/1.1" 403 12 "-" "M"',
        ])
        _, analyzed = self._post_json("/api/analyze", {"text": text})
        ids = sorted(session["id"] for session in analyzed["sessions"])
        self.assertEqual(len(ids), 2)
        status, body = self._post_json(
            "/api/compare",
            {"analysisId": analyzed["analysisId"], "leftId": ids[0], "rightId": ids[1]},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["left"]["id"], ids[0])
        self.assertEqual(body["right"]["id"], ids[1])
        self.assertIn("same", body)
        self.assertIn("diff", body)

    def test_compare_unknown_analysis_returns_404(self):
        status, body = self._post_json(
            "/api/compare",
            {"analysisId": "does-not-exist", "leftId": "S0001", "rightId": "S0002"},
        )
        self.assertEqual(status, 404)
        self.assertEqual(body["code"], "analysis_not_found")

    def test_compare_same_session_returns_400(self):
        text = '10.0.0.8 - - [01/Aug/2026:10:00:00 +0000] "GET /a?x=union%20select HTTP/1.1" 403 12 "-" "M"'
        _, analyzed = self._post_json("/api/analyze", {"text": text})
        sid = analyzed["sessions"][0]["id"]
        status, body = self._post_json(
            "/api/compare",
            {"analysisId": analyzed["analysisId"], "leftId": sid, "rightId": sid},
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "same_session")

    def _analyze_multi(self):
        text = "\n".join([
            '[edge-a] 10.0.0.8 - - [01/Aug/2026:10:00:00 +0000] "GET /a?x=union%20select HTTP/1.1" 403 12 "-" "sqlmap"',
            '[edge-a] 10.0.0.8 - - [01/Aug/2026:12:00:00 +0000] "GET /b?x=<script HTTP/1.1" 403 12 "-" "M"',
            '[edge-b] 10.0.0.8 - - [01/Aug/2026:13:00:00 +0000] "GET /c?x=../etc/passwd HTTP/1.1" 403 12 "-" "nikto"',
        ])
        _, analyzed = self._post_json("/api/analyze", {"text": text})
        return analyzed

    def test_investigate_returns_summary_for_two_to_four_sessions(self):
        analyzed = self._analyze_multi()
        ids = [s["id"] for s in analyzed["sessions"]]
        self.assertEqual(len(ids), 3)
        status, body = self._post_json(
            "/api/investigate",
            {"analysisId": analyzed["analysisId"], "sessionIds": ids},
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(body["sessions"]), 3)
        self.assertIn("common", body)
        self.assertIn("partial", body)
        self.assertIn("timeline", body)
        self.assertIn("markdown", body)
        self.assertTrue(body["clientConsistent"])

    def test_investigate_too_few_sessions_returns_400(self):
        analyzed = self._analyze_multi()
        sid = analyzed["sessions"][0]["id"]
        status, body = self._post_json(
            "/api/investigate",
            {"analysisId": analyzed["analysisId"], "sessionIds": [sid]},
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "too_few_sessions")

    def test_investigate_duplicate_session_returns_400(self):
        analyzed = self._analyze_multi()
        ids = [s["id"] for s in analyzed["sessions"]]
        status, body = self._post_json(
            "/api/investigate",
            {"analysisId": analyzed["analysisId"], "sessionIds": [ids[0], ids[0]]},
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "duplicate_session")

    def test_investigate_unknown_analysis_returns_404(self):
        status, body = self._post_json(
            "/api/investigate",
            {"analysisId": "nope", "sessionIds": ["S0001", "S0002"]},
        )
        self.assertEqual(status, 404)
        self.assertEqual(body["code"], "analysis_not_found")

    def test_investigate_export_returns_markdown_file(self):
        analyzed = self._analyze_multi()
        ids = [s["id"] for s in analyzed["sessions"]]
        data = json.dumps({"analysisId": analyzed["analysisId"], "sessionIds": ids}).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base}/api/investigate/export",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            self.assertEqual(response.status, 200)
            self.assertIn("text/markdown", response.headers.get("Content-Type", ""))
            self.assertIn("attachment", response.headers.get("Content-Disposition", ""))
            text = response.read().decode("utf-8")
            self.assertIn("# 哨兵多会话调查摘要", text)
            self.assertIn(analyzed["analysisId"], text)


if __name__ == "__main__":
    unittest.main()
