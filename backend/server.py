import json
import os
import threading
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

from .analyzer import analyze
from .compare import build_comparison
from .summary import build_summary


class CompareError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class AnalysisStore:
    """内存中的分析批次缓存：对比接口按 analysisId 找回会话，容量有限，先进先出。"""

    def __init__(self, capacity: int = 32) -> None:
        self._items = OrderedDict()
        self._lock = threading.Lock()
        self._capacity = capacity

    def put(self, result: dict) -> str:
        analysis_id = uuid4().hex
        result["analysisId"] = analysis_id
        for session in result["sessions"]:
            session["analysisId"] = analysis_id
        with self._lock:
            self._items[analysis_id] = result
            while len(self._items) > self._capacity:
                self._items.popitem(last=False)
        return analysis_id

    def get(self, analysis_id: str):
        with self._lock:
            return self._items.get(analysis_id)


RESULTS = AnalysisStore()


def _parse_refs(body: dict) -> list:
    if not isinstance(body, dict):
        raise CompareError(422, "请求体必须是 JSON 对象")
    refs = body.get("sessions")
    if not isinstance(refs, list):
        raise CompareError(422, "sessions 必须是会话引用数组")
    parsed = []
    for ref in refs:
        if not isinstance(ref, dict) or not ref.get("analysisId") or not ref.get("id"):
            raise CompareError(422, "每段会话引用都必须包含 analysisId 与 id")
        parsed.append((str(ref["analysisId"]), str(ref["id"])))
    return parsed


def _fetch_sessions(parsed: list, action: str):
    analysis_ids = {analysis_id for analysis_id, _ in parsed}
    if len(analysis_ids) != 1:
        raise CompareError(422, f"所选会话来自不同的分析批次，无法{action}")
    analysis_id = parsed[0][0]
    result = RESULTS.get(analysis_id)
    if result is None:
        raise CompareError(404, f"分析批次 {analysis_id} 不存在或已过期，请重新分析后再{action}")
    by_id = {session["id"]: session for session in result["sessions"]}
    sessions = []
    for _, session_id in parsed:
        if session_id not in by_id:
            raise CompareError(404, f"会话 {session_id} 不存在于分析批次 {analysis_id}（可能来自另一批分析）")
        sessions.append(by_id[session_id])
    return analysis_id, sessions


def compare_sessions(body: dict) -> dict:
    parsed = _parse_refs(body)
    if len(parsed) != 2:
        raise CompareError(422, "需要选择恰好两段会话进行对比")
    if parsed[0] == parsed[1]:
        raise CompareError(422, "两段会话不能相同")
    analysis_id, sessions = _fetch_sessions(parsed, "对比")
    return build_comparison(analysis_id, sessions[0], sessions[1])


def summarize_sessions(body: dict) -> dict:
    parsed = _parse_refs(body)
    if len(parsed) < 2:
        raise CompareError(422, "调查摘要至少需要两段会话")
    if len(parsed) > 4:
        raise CompareError(422, "调查摘要最多支持四段会话")
    session_ids = [session_id for _, session_id in parsed]
    if len(set(session_ids)) != len(session_ids):
        raise CompareError(422, "存在重复会话，无法生成摘要")
    analysis_id, sessions = _fetch_sessions(parsed, "生成摘要")
    return build_summary(analysis_id, sessions)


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
        if self.path not in {"/api/analyze", "/api/compare", "/api/summary"}:
            return self._send(404, {"error": "未找到资源"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size > 5_000_000:
                return self._send(413, {"error": "请求内容过大"})
            body = json.loads(self.rfile.read(size) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("请求体必须是 JSON 对象")
            if self.path == "/api/analyze":
                result = analyze(str(body.get("text", "")))
                RESULTS.put(result)
                self._send(200, result)
            elif self.path == "/api/compare":
                self._send(200, compare_sessions(body))
            else:
                self._send(200, summarize_sessions(body))
        except CompareError as error:
            self._send(error.status, {"error": str(error)})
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
