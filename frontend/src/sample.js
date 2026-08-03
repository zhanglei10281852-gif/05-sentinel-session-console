export const sampleLog = `edge-01 10.24.8.14 - - [01/Aug/2026:08:41:03 +0800] "POST /login?user=ops&password=orbit-42 HTTP/1.1" 401 88 "-" "Mozilla/5.0"
edge-02 10.24.8.14 - - [01/Aug/2026:08:41:03 +0800] "POST /login?user=ops&password=orbit-42 HTTP/1.1" 401 88 "-" "Mozilla/5.0"
edge-01 10.24.8.14 - - [01/Aug/2026:08:41:50 +0800] "GET /search?q=%3Cscript%3Ealert(1) HTTP/1.1" 403 72 "-" "Mozilla/5.0"
edge-02 172.18.0.5 - - [01/Aug/2026:08:43:00 +0800] "GET /admin?id=1%27%20or%20%271%27=%271 HTTP/1.1" 200 512 "-" "sqlmap"
这不是一行合法日志`;

export const seedResult = {
  analysisId: "seed-analysis",
  ruleVersion: "2026.08-baseline",
  summary: { parsed: 4, flagged: 3, sessions: 2, alerts: 2, byType: { "auth-failure": 2, scanner: 1, sqli: 1, xss: 1 } },
  events: [
    { id: "ev-001", lines: [1, 2], nodes: ["edge-01", "edge-02"], ip: "ip_seed00a01", timestamp: "2026-08-01T00:41:03Z", method: "POST", uri: "/login?user=ops&password=param_seed00b02", status: 401, kinds: ["auth-failure"] },
    { id: "ev-002", lines: [3], nodes: ["edge-01"], ip: "ip_seed00a01", timestamp: "2026-08-01T00:41:50Z", method: "GET", uri: "/search?q=%3Cscript%3Ealert(1)", status: 403, kinds: ["auth-failure", "xss"] },
    { id: "ev-003", lines: [4], nodes: ["edge-02"], ip: "ip_seed00c03", timestamp: "2026-08-01T00:43:00Z", method: "GET", uri: "/admin?id=1%27%20or%20%271%27=%271", status: 200, kinds: ["scanner", "sqli"] },
  ],
  sessions: [
    {
      id: "sess-001", analysisId: "seed-analysis", client: "ip_seed00a01", start: "2026-08-01T00:41:03Z", end: "2026-08-01T00:41:50Z",
      durationSeconds: 47, nodes: ["edge-01", "edge-02"], kinds: ["auth-failure", "xss"],
      rationale: ["命中规则 auth-failure：第 1、2 行；第 3 行", "命中规则 xss：第 3 行"],
      ruleVersion: "2026.08-baseline", eventIds: ["ev-001", "ev-002"], eventCount: 2, lines: [1, 2, 3],
    },
    {
      id: "sess-002", analysisId: "seed-analysis", client: "ip_seed00c03", start: "2026-08-01T00:43:00Z", end: "2026-08-01T00:43:00Z",
      durationSeconds: 0, nodes: ["edge-02"], kinds: ["scanner", "sqli"],
      rationale: ["命中规则 scanner：第 4 行", "命中规则 sqli：第 4 行"],
      ruleVersion: "2026.08-baseline", eventIds: ["ev-003"], eventCount: 1, lines: [4],
    },
  ],
  invalidLines: [{ line: 5, reason: "无法识别的日志格式", raw: "这不是一行合法日志" }],
};
