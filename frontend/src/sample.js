export const sampleLog = `[edge-a] 10.24.8.14 - - [01/Aug/2026:08:41:03 +0800] "POST /login HTTP/1.1" 401 88 "-" "Mozilla/5.0"
[edge-a] 10.24.8.14 - - [01/Aug/2026:08:41:17 +0800] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 403 72 "-" "Mozilla/5.0"
[edge-b] 10.24.8.14 - - [01/Aug/2026:08:41:17 +0800] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 403 72 "-" "Mozilla/5.0"
[edge-a] 172.18.0.5 - - [01/Aug/2026:08:41:51 +0800] "GET /docs HTTP/1.1" 200 912 "-" "Mozilla/5.0"
[edge-a] 10.24.8.14 - - [01/Aug/2026:08:42:30 +0800] "GET /api/user?id=1%20UNION%20SELECT%20*%20FROM%20users HTTP/1.1" 403 55 "-" "sqlmap/1.7"`;

export const seedResult = {
  analysisId: null,
  ruleVersion: "2026.08-session",
  summary: { parsed: 5, flagged: 3, sessions: 1, duplicates: 1, invalid: 0, byType: { "auth-failure": 1, xss: 1, sqli: 1, scanner: 1 } },
  events: [
    { sessionId: "S0001", timestamp: "2026-08-01T00:41:03Z", client: "anon-d8e1f2c0a3b40516", node: "edge-a", nodes: ["edge-a"], lines: [1], method: "POST", uri: "/login", status: 401, kinds: ["auth-failure"], duplicates: 1 },
    { sessionId: "S0001", timestamp: "2026-08-01T00:41:17Z", client: "anon-d8e1f2c0a3b40516", node: "edge-a / edge-b", nodes: ["edge-a", "edge-b"], lines: [2, 3], method: "GET", uri: "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", status: 403, kinds: ["xss"], duplicates: 2 },
    { sessionId: null, timestamp: "2026-08-01T00:41:51Z", client: "anon-0b2e7a9f14c8d603", node: "edge-a", nodes: ["edge-a"], lines: [4], method: "GET", uri: "/docs", status: 200, kinds: [], duplicates: 1 },
    { sessionId: "S0001", timestamp: "2026-08-01T00:42:30Z", client: "anon-d8e1f2c0a3b40516", node: "edge-a", nodes: ["edge-a"], lines: [5], method: "GET", uri: "/api/user?id=1%20UNION%20SELECT%20*%20FROM%20users", status: 403, kinds: ["sqli", "scanner"], duplicates: 1 },
  ],
  sessions: [
    {
      id: "S0001",
      client: "anon-d8e1f2c0a3b40516",
      attackTypes: ["auth-failure", "scanner", "sqli", "xss"],
      reason: "在 90 秒窗口内命中 4 类规则（认证失败响应, 扫描器指纹, SQL 注入特征, 跨站脚本特征），共 3 条去重请求。",
      start: "2026-08-01T00:41:03Z",
      end: "2026-08-01T00:42:30Z",
      startEpoch: 1785554463,
      endEpoch: 1785554550,
      nodes: ["edge-a", "edge-b"],
      ruleVersion: "2026.08-session",
      evidence: [
        { timestamp: "2026-08-01T00:41:03Z", method: "POST", uri: "/login", status: 401, kinds: ["auth-failure"], basis: [{ kind: "auth-failure", matched: ["HTTP 401"] }], nodes: ["edge-a"], lines: [1] },
        { timestamp: "2026-08-01T00:41:17Z", method: "GET", uri: "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", status: 403, kinds: ["xss"], basis: [{ kind: "xss", matched: ["<script"] }], nodes: ["edge-a", "edge-b"], lines: [2, 3] },
        { timestamp: "2026-08-01T00:42:30Z", method: "GET", uri: "/api/user?id=1%20UNION%20SELECT%20*%20FROM%20users", status: 403, kinds: ["sqli", "scanner"], basis: [{ kind: "sqli", matched: ["union select"] }, { kind: "scanner", matched: ["sqlmap"] }], nodes: ["edge-a"], lines: [5] },
      ],
    },
  ],
  invalidLines: [],
};
