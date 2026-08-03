from __future__ import annotations

import secrets
import threading
import time
from typing import Optional

_MAX_ENTRIES = 128
_TTL_SECONDS = 60 * 60


class _AnalysisStore:
    """进程内、线程安全的分析结果缓存，用于会话对比。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[str, tuple[float, dict]] = {}

    def put(self, result: dict) -> str:
        analysis_id = secrets.token_hex(8)
        with self._lock:
            self._data[analysis_id] = (time.time(), result)
            if len(self._data) > _MAX_ENTRIES:
                oldest = sorted(self._data.items(), key=lambda item: item[1][0])[: len(self._data) - _MAX_ENTRIES]
                for key, _ in oldest:
                    self._data.pop(key, None)
        return analysis_id

    def get(self, analysis_id: str) -> Optional[dict]:
        with self._lock:
            item = self._data.get(analysis_id)
            if item is None:
                return None
            created, result = item
            if time.time() - created > _TTL_SECONDS:
                self._data.pop(analysis_id, None)
                return None
            return result


STORE = _AnalysisStore()
