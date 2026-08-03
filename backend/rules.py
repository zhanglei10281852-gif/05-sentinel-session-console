RULE_VERSION = "2026.08-baseline"

# 匹配前已完成网址编码与 HTML 编码归一化，因此规则只需明文形式。
RULES = (
    ("sqli", ("union select", "or 1=1", "drop table", "' or '")),
    ("xss", ("<script", "onerror=", "javascript:", "<img")),
    ("traversal", ("../", "/etc/passwd", "c:\\windows")),
    ("scanner", ("sqlmap", "nikto", "nmap", "burp", "owasp zap")),
)

# 命中这些片段的查询参数键会被视为敏感参数，取值需脱敏。
SENSITIVE_PARAM_TOKENS = ("password", "passwd", "pwd", "token", "secret", "apikey", "api_key", "session", "auth", "credential")
