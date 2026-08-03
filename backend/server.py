from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .analyzer import analyze
from .comparison import CompareError, compare_sessions
from .investigation import InvestigationError, investigate
from .store import STORE


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, body: dict) -> None:
        payload = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _send_text(self, status: int, text: str, content_type: str = "text/markdown; charset=utf-8", download_name: str | None = None) -> None:
        payload = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(payload)))
        if download_name:
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"error": "未找到资源"})

    def do_POST(self) -> None:
        if self.path == "/api/analyze":
            self._handle_analyze()
        elif self.path == "/api/compare":
            self._handle_compare()
        elif self.path == "/api/investigate":
            self._handle_investigate(download=False)
        elif self.path == "/api/investigate/export":
            self._handle_investigate(download=True)
        else:
            self._send(404, {"error": "未找到资源"})

    def _read_json(self) -> tuple[dict | None, str | None]:
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None, "Content-Length 非法"
        if size > 5_000_000:
            return None, "请求内容过大"
        try:
            return json.loads(self.rfile.read(size) or b"{}"), None
        except (json.JSONDecodeError, ValueError) as error:
            return None, f"JSON 解析失败：{error}"

    def _handle_analyze(self) -> None:
        body, error = self._read_json()
        if error is not None:
            self._send(422, {"error": error})
            return
        try:
            result = analyze(str((body or {}).get("text", "")))
            analysis_id = STORE.put(result)
            result["analysisId"] = analysis_id
            self._send(200, result)
        except Exception as error:
            self._send(500, {"error": f"内部错误：{type(error).__name__}"})

    def _handle_compare(self) -> None:
        body, error = self._read_json()
        if error is not None:
            self._send(422, {"error": error})
            return
        payload = body or {}
        try:
            result = compare_sessions(
                str(payload.get("analysisId", "")),
                str(payload.get("leftId", "")),
                str(payload.get("rightId", "")),
            )
            self._send(200, result)
        except CompareError as error:
            status = 404 if error.code in {"analysis_not_found", "session_not_found"} else 400
            self._send(status, {"error": error.message, "code": error.code})
        except Exception as error:
            self._send(500, {"error": f"内部错误：{type(error).__name__}"})

    def _handle_investigate(self, download: bool) -> None:
        body, error = self._read_json()
        if error is not None:
            self._send(422, {"error": error})
            return
        payload = body or {}
        raw_ids = payload.get("sessionIds", [])
        if not isinstance(raw_ids, list):
            self._send(400, {"error": "sessionIds 必须是数组", "code": "invalid_session_ids"})
            return
        session_ids = [str(item) for item in raw_ids]
        try:
            result = investigate(str(payload.get("analysisId", "")), session_ids)
        except InvestigationError as error:
            status = 404 if error.code in {"analysis_not_found", "session_not_found"} else 400
            self._send(status, {"error": error.message, "code": error.code})
            return
        except Exception as error:
            self._send(500, {"error": f"内部错误：{type(error).__name__}"})
            return

        if download:
            filename = f"sentinel-investigation-{result['analysisId']}.md"
            self._send_text(200, result["markdown"], download_name=filename)
        else:
            self._send(200, result)

    def log_message(self, *_args) -> None:
        return


def main() -> None:
    port = int(os.environ.get("PORT", "4105"))
    print(f"哨兵分析 API 已启动：http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
