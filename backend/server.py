import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .analyzer import analyze, compare_sessions, summarize_sessions, CompareError


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, body: dict) -> None:
        payload = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        self._send(200, {"status": "ok"}) if self.path == "/health" else self._send(404, {"error": "未找到资源"})

    def do_POST(self) -> None:
        if self.path not in ("/api/analyze", "/api/compare", "/api/summary"):
            return self._send(404, {"error": "未找到资源"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size > 5_000_000:
                return self._send(413, {"error": "请求内容过大"})
            body = json.loads(self.rfile.read(size) or b"{}")
        except (ValueError, json.JSONDecodeError) as error:
            return self._send(422, {"error": str(error)})
        if self.path == "/api/analyze":
            return self._send(200, analyze(str(body.get("text", ""))))
        if self.path == "/api/compare":
            return self._compare(body)
        return self._summary(body)

    def _compare(self, body: dict) -> None:
        sessions = body.get("sessions")
        if not isinstance(sessions, list):
            return self._send(422, {"error": "缺少会话列表", "code": "missing-sessions"})
        try:
            result = compare_sessions(sessions, str(body.get("a", "")), str(body.get("b", "")))
        except CompareError as error:
            return self._send(self._error_status(error.code), {"error": error.message, "code": error.code})
        self._send(200, result)

    def _summary(self, body: dict) -> None:
        sessions = body.get("sessions")
        ids = body.get("ids")
        if not isinstance(sessions, list):
            return self._send(422, {"error": "缺少会话列表", "code": "missing-sessions"})
        if not isinstance(ids, list):
            return self._send(422, {"error": "缺少会话编号列表", "code": "missing-ids"})
        try:
            result = summarize_sessions(sessions, [str(i) for i in ids], str(body.get("analysisId", "")))
        except CompareError as error:
            return self._send(self._error_status(error.code), {"error": error.message, "code": error.code})
        self._send(200, result)

    @staticmethod
    def _error_status(code: str) -> int:
        return 404 if code == "session-not-found" else 409

    def log_message(self, *_args) -> None:
        return


def main() -> None:
    port = int(os.environ.get("PORT", "4105"))
    print(f"哨兵分析 API 已启动：http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
