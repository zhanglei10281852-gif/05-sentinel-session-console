from html import unescape as html_unescape
from urllib.parse import unquote

RULE_VERSION = "2026.08-session"

RULES = (
    ("sqli", ("union%20select", "union select", "or%201=1", "or 1=1")),
    ("xss", ("<script", "%3cscript", "onerror=", "javascript:")),
    ("traversal", ("../", "..%2f", "/etc/passwd", "c:%5cwindows")),
    ("scanner", ("sqlmap", "nikto", "nmap", "burp", "owasp zap")),
)


def fully_decode(value: str) -> str:
    """交替执行 URL 解码与 HTML 实体解码，直到结果稳定。"""
    current = value
    for _ in range(6):
        updated = unquote(current)
        updated = html_unescape(updated)
        if updated == current:
            return updated
        current = updated
    return current


def normalized_rules() -> tuple:
    """返回经过统一解码、转小写后的规则元组。"""
    return tuple(
        (kind, tuple(sorted({fully_decode(needle).lower() for needle in needles})))
        for kind, needles in RULES
    )
