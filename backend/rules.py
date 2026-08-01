RULE_VERSION = "2026.08-baseline"

RULES = (
    ("sqli", ("union%20select", "union select", "or%201=1", "or 1=1")),
    ("xss", ("<script", "%3cscript", "onerror=", "javascript:")),
    ("traversal", ("../", "..%2f", "/etc/passwd", "c:%5cwindows")),
    ("scanner", ("sqlmap", "nikto", "nmap", "burp", "owasp zap")),
)
