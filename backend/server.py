import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .analyzer import (
    AnalysisMismatchError,
    SessionNotFoundError,
    analyze,
    compare_sessions,
    investigate_sessions,
)


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, body: dict) -> None:
        payload = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_json_body(self):
        size = int(self.headers.get("Content-Length", "0"))
        if size > 5_000_000:
            self._send(413, {"error": "请求内容过大"})
            return None
        body = json.loads(self.rfile.read(size) or b"{}")
        if not isinstance(body, dict):
            self._send(422, {"error": "请求体必须是 JSON 对象"})
            return None
        return body

    def do_GET(self) -> None:
        self._send(200, {"status": "ok"}) if self.path == "/health" else self._send(404, {"error": "未找到资源"})

    def do_POST(self) -> None:
        if self.path == "/api/analyze":
            return self._handle_analyze()
        if self.path == "/api/compare":
            return self._handle_compare()
        if self.path == "/api/investigate":
            return self._handle_investigate()
        self._send(404, {"error": "未找到资源"})

    def _handle_analyze(self) -> None:
        try:
            body = self._read_json_body()
            if body is None:
                return
            self._send(200, analyze(str(body.get("text", ""))))
        except (ValueError, json.JSONDecodeError) as error:
            self._send(422, {"error": str(error)})

    def _handle_compare(self) -> None:
        try:
            body = self._read_json_body()
            if body is None:
                return
            session_a = body.get("sessionA")
            session_b = body.get("sessionB")
            if not isinstance(session_a, str) or not isinstance(session_b, str):
                self._send(422, {"error": "必须提供 sessionA 与 sessionB 两个会话标识"})
                return
            if not session_a.strip() or not session_b.strip():
                self._send(422, {"error": "会话标识不能为空"})
                return
            self._send(200, compare_sessions(str(body.get("text", "")), session_a.strip(), session_b.strip()))
        except SessionNotFoundError as error:
            self._send(404, {"error": str(error), "sessionId": error.session_id, "available": error.available})
        except ValueError as error:
            self._send(422, {"error": str(error)})
        except json.JSONDecodeError as error:
            self._send(422, {"error": str(error)})

    def _handle_investigate(self) -> None:
        try:
            body = self._read_json_body()
            if body is None:
                return
            analysis_id = body.get("analysisId")
            session_ids = body.get("sessionIds")
            if not isinstance(analysis_id, str) or not analysis_id.strip():
                self._send(422, {"error": "必须提供 analysisId（分析编号）"})
                return
            if not isinstance(session_ids, list):
                self._send(422, {"error": "必须提供 sessionIds 数组，包含 2 到 4 个会话标识"})
                return
            self._send(
                200,
                investigate_sessions(
                    str(body.get("text", "")),
                    analysis_id.strip(),
                    [str(s).strip() for s in session_ids if isinstance(s, str)],
                ),
            )
        except AnalysisMismatchError as error:
            self._send(
                409,
                {
                    "error": str(error),
                    "code": "ANALYSIS_MISMATCH",
                    "provided": error.provided,
                    "actual": error.actual,
                },
            )
        except SessionNotFoundError as error:
            self._send(
                404,
                {"error": str(error), "code": "SESSION_NOT_FOUND", "sessionId": error.session_id, "available": error.available},
            )
        except ValueError as error:
            self._send(422, {"error": str(error)})
        except json.JSONDecodeError as error:
            self._send(422, {"error": str(error)})

    def log_message(self, *_args) -> None:
        return


def main() -> None:
    port = int(os.environ.get("PORT", "4105"))
    print(f"哨兵分析 API 已启动：http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
