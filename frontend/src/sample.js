// 本地样例：含节点编号、跨节点重复采集、HTML/URL 编码与敏感参数。
export const sampleLog = `node-1 10.24.8.14 - - [01/Aug/2026:08:41:03 +0800] "POST /login?password=hunter2 HTTP/1.1" 401 88 "-" "Mozilla/5.0"
node-2 10.24.8.14 - - [01/Aug/2026:08:41:03 +0800] "POST /login?password=hunter2 HTTP/1.1" 401 88 "-" "Mozilla/5.0"
node-1 10.24.8.14 - - [01/Aug/2026:08:42:33 +0800] "GET /search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E HTTP/1.1" 403 72 "-" "Mozilla/5.0"
172.18.0.5 - - [01/Aug/2026:08:45:10 +0800] "GET /products?id=1%20UNION%20SELECT%20name,pass%20FROM%20users HTTP/1.1" 200 512 "-" "sqlmap/1.7"
this line is not a valid log entry`;

export const seedResult = {
  analysisId: "seed000000000000",
  ruleVersion: "2026.08-baseline",
  windowSeconds: 90,
  summary: { parsed: 4, flagged: 4, sessions: 2, nodes: 3, byType: { "auth-failure": 2, sqli: 1, scanner: 1, xss: 1 } },
  events: [
    { line: 1, node: "node-1", ip: "ip-a1b2c3d4", timestamp: "2026-08-01T00:41:03+00:00", method: "POST", uri: "/login?password=redacted-9f8e7d6c", status: 401, kinds: ["auth-failure"] },
    { line: 2, node: "node-2", ip: "ip-a1b2c3d4", timestamp: "2026-08-01T00:41:03+00:00", method: "POST", uri: "/login?password=redacted-9f8e7d6c", status: 401, kinds: ["auth-failure"] },
    { line: 3, node: "node-1", ip: "ip-a1b2c3d4", timestamp: "2026-08-01T00:42:33+00:00", method: "GET", uri: "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", status: 403, kinds: ["auth-failure", "xss"] },
    { line: 4, node: "unknown", ip: "ip-5e6f7a8b", timestamp: "2026-08-01T00:45:10+00:00", method: "GET", uri: "/products?id=1%20UNION%20SELECT%20name,pass%20FROM%20users", status: 200, kinds: ["scanner", "sqli"] },
  ],
  sessions: [
    {
      id: "S1",
      client: "ip-a1b2c3d4",
      analysisId: "seed000000000000",
      attackTypes: ["auth-failure", "xss"],
      basis: [
        { kind: "auth-failure", indicators: ["HTTP 401", "HTTP 403"] },
        { kind: "xss", indicators: ["<script"] },
      ],
      start: "2026-08-01T00:41:03+00:00",
      end: "2026-08-01T00:42:33+00:00",
      nodes: ["node-1", "node-2"],
      ruleVersion: "2026.08-baseline",
      evidence: [
        { timestamp: "2026-08-01T00:41:03+00:00", client: "ip-a1b2c3d4", method: "POST", uri: "/login?password=redacted-9f8e7d6c", status: 401, kinds: ["auth-failure"], sources: [{ node: "node-1", line: 1 }, { node: "node-2", line: 2 }] },
        { timestamp: "2026-08-01T00:42:33+00:00", client: "ip-a1b2c3d4", method: "GET", uri: "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", status: 403, kinds: ["auth-failure", "xss"], sources: [{ node: "node-1", line: 3 }] },
      ],
    },
    {
      id: "S2",
      client: "ip-5e6f7a8b",
      analysisId: "seed000000000000",
      attackTypes: ["scanner", "sqli"],
      basis: [
        { kind: "scanner", indicators: ["sqlmap"] },
        { kind: "sqli", indicators: ["union select"] },
      ],
      start: "2026-08-01T00:45:10+00:00",
      end: "2026-08-01T00:45:10+00:00",
      nodes: ["unknown"],
      ruleVersion: "2026.08-baseline",
      evidence: [
        { timestamp: "2026-08-01T00:45:10+00:00", client: "ip-5e6f7a8b", method: "GET", uri: "/products?id=1%20UNION%20SELECT%20name,pass%20FROM%20users", status: 200, kinds: ["scanner", "sqli"], sources: [{ node: "unknown", line: 4 }] },
      ],
    },
  ],
  invalidLines: [{ line: 5, reason: "无法识别的日志格式", content: "this line is not a valid log entry" }],
};
