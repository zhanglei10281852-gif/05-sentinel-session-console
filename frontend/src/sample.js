export const sampleLog = `10.24.8.14 - - [01/Aug/2026:08:41:03 +0800] "POST /login HTTP/1.1" 401 88 "-" "Mozilla/5.0"
10.24.8.14 - - [01/Aug/2026:08:41:17 +0800] "GET /search?q=%3Cscript%3E HTTP/1.1" 403 72 "-" "Mozilla/5.0"
172.18.0.5 - - [01/Aug/2026:08:41:51 +0800] "GET /docs HTTP/1.1" 200 912 "-" "Mozilla/5.0"`;

export const seedResult = {
  ruleVersion: "2026.08-baseline",
  summary: { parsed: 3, flagged: 2, byType: { "auth-failure": 1, xss: 1 } },
  events: [
    { line: 1, ip: "10.24.8.14", timestamp: "2026-08-01T08:41:03+08:00", method: "POST", uri: "/login", status: 401, kinds: ["auth-failure"] },
    { line: 2, ip: "10.24.8.14", timestamp: "2026-08-01T08:41:17+08:00", method: "GET", uri: "/search?q=%3Cscript%3E", status: 403, kinds: ["xss"] },
    { line: 3, ip: "172.18.0.5", timestamp: "2026-08-01T08:41:51+08:00", method: "GET", uri: "/docs", status: 200, kinds: [] },
  ],
  invalidLines: [],
};
