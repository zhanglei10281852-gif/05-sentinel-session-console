RULE_VERSION = "2026.08-session"

RULES = (
    ("sqli", ("union%20select", "union select", "or%201=1", "or 1=1", "' or '", "select%20from")),
    ("xss", ("<script", "%3cscript", "onerror=", "javascript:", "<svg", "onload=")),
    ("traversal", ("../", "..%2f", "/etc/passwd", "c:%5cwindows", "..\\")),
    ("scanner", ("sqlmap", "nikto", "nmap", "burp", "owasp zap", "acunetix", "nessus")),
)

KIND_LABELS = {
    "sqli": "SQL 注入",
    "xss": "跨站脚本",
    "traversal": "路径穿越",
    "scanner": "扫描器指纹",
    "auth-failure": "认证失败",
}

SENSITIVE_PARAMS = frozenset({
    "password", "passwd", "pwd", "pass",
    "token", "access_token", "refresh_token", "jwt",
    "secret", "api_key", "apikey", "key", "signature", "sig",
    "session", "sessionid", "sid",
    "auth", "credential", "credentials",
    "code", "otp",
})

SESSION_GAP_SECONDS = 90
