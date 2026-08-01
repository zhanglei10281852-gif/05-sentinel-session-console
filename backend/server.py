import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .analyzer import analyze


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
        if self.path != "/api/analyze":
            return self._send(404, {"error": "未找到资源"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size > 5_000_000:
                return self._send(413, {"error": "请求内容过大"})
            body = json.loads(self.rfile.read(size) or b"{}")
            self._send(200, analyze(str(body.get("text", ""))))
        except (ValueError, json.JSONDecodeError) as error:
            self._send(422, {"error": str(error)})

    def log_message(self, *_args) -> None:
        return


def main() -> None:
    port = int(os.environ.get("PORT", "4105"))
    print(f"哨兵分析 API 已启动：http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
