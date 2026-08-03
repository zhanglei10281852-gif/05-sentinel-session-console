RULE_VERSION = "2026.08-baseline"

# 匹配在“统一解码（URL + HTML）并转小写”之后进行，因此特征均以解码后的形式给出。
RULES = (
    ("sqli", ("union select", "or 1=1", "' or '", "; drop table", "sleep(")),
    ("xss", ("<script", "onerror=", "javascript:", "<img", "onload=")),
    ("traversal", ("../", "/etc/passwd", "c:\\windows", "..\\")),
    ("scanner", ("sqlmap", "nikto", "nmap", "burp", "owasp zap", "masscan")),
)
