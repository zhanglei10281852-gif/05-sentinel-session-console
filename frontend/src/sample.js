export const sampleLog = "node1 10.24.8.14 - - [01/Aug/2026:08:41:03 +0800] \"POST /login?token=abc123 HTTP/1.1\" 401 88 \"-\" \"Mozilla/5.0\"\nnode2 10.24.8.14 - - [01/Aug/2026:08:41:03 +0800] \"POST /login?token=abc123 HTTP/1.1\" 401 88 \"-\" \"Mozilla/5.0\"\nnode1 10.24.8.14 - - [01/Aug/2026:08:41:17 +0800] \"GET /search?q=%3Cscript%3E HTTP/1.1\" 403 72 \"-\" \"Mozilla/5.0\"\n172.18.0.5 - - [01/Aug/2026:08:41:51 +0800] \"GET /docs HTTP/1.1\" 200 912 \"-\" \"Mozilla/5.0\"\nthis line is broken\nnode3 10.24.8.14 - - [01/Aug/2026:08:42:40 +0800] \"GET /admin?sql=1%20UNION%20SELECT HTTP/1.1\" 403 12 \"-\" \"sqlmap/1.7\"\nnode1 192.168.4.22 - - [01/Aug/2026:09:05:11 +0800] \"GET /api?f=../etc/passwd HTTP/1.1\" 403 33 \"-\" \"nikto/2.5\"\nnode2 192.168.4.22 - - [01/Aug/2026:09:05:11 +0800] \"GET /api?f=../etc/passwd HTTP/1.1\" 403 33 \"-\" \"nikto/2.5\"\nnode2 192.168.4.22 - - [01/Aug/2026:09:05:48 +0800] \"GET /login HTTP/1.1\" 401 20 \"-\" \"nikto/2.5\"\nnode4 172.20.0.7 - - [01/Aug/2026:09:30:00 +0800] \"GET /probe?cmd=;cat%20/etc/passwd HTTP/1.1\" 403 5 \"-\" \"acunetix\"\nnode4 172.20.0.7 - - [01/Aug/2026:09:31:45 +0800] \"GET /admin/login HTTP/1.1\" 401 8 \"-\" \"acunetix\" ";

export const seedResult = {
  "analysisId": "492471842c62970c",
  "ruleVersion": "2026.08-session",
  "summary": {
    "parsed": 10,
    "flagged": 9,
    "sessions": 4,
    "invalid": 1,
    "byType": {
      "auth-failure": 9,
      "scanner": 6,
      "sqli": 1,
      "traversal": 3,
      "xss": 1
    }
  },
  "sessions": [
    {
      "id": "S1",
      "clientId": "IP-1",
      "kinds": [
        "auth-failure",
        "scanner",
        "sqli",
        "xss"
      ],
      "reasons": [
        "认证失败：HTTP 401, 403 响应",
        "命中扫描器指纹特征：sqlmap",
        "命中SQL 注入特征：union select",
        "命中跨站脚本特征：<script"
      ],
      "startTime": "2026-08-01T00:41:03Z",
      "endTime": "2026-08-01T00:42:40Z",
      "nodes": [
        "node1",
        "node2",
        "node3"
      ],
      "ruleVersion": "2026.08-session",
      "eventCount": 4,
      "requestCount": 3,
      "evidence": [
        {
          "lines": [
            1,
            2
          ],
          "nodes": [
            "node1",
            "node2"
          ],
          "timestamp": "2026-08-01T00:41:03Z",
          "method": "POST",
          "uri": "/login?token=HIDDEN-1",
          "status": 401,
          "kinds": [
            "auth-failure"
          ]
        },
        {
          "lines": [
            3
          ],
          "nodes": [
            "node1"
          ],
          "timestamp": "2026-08-01T00:41:17Z",
          "method": "GET",
          "uri": "/search?q=<script>",
          "status": 403,
          "kinds": [
            "auth-failure",
            "xss"
          ]
        },
        {
          "lines": [
            6
          ],
          "nodes": [
            "node3"
          ],
          "timestamp": "2026-08-01T00:42:40Z",
          "method": "GET",
          "uri": "/admin?sql=1 UNION SELECT",
          "status": 403,
          "kinds": [
            "auth-failure",
            "scanner",
            "sqli"
          ]
        }
      ]
    },
    {
      "id": "S2",
      "clientId": "IP-3",
      "kinds": [
        "auth-failure",
        "scanner",
        "traversal"
      ],
      "reasons": [
        "认证失败：HTTP 401, 403 响应",
        "命中扫描器指纹特征：nikto",
        "命中路径穿越特征：../, /etc/passwd"
      ],
      "startTime": "2026-08-01T01:05:11Z",
      "endTime": "2026-08-01T01:05:48Z",
      "nodes": [
        "node1",
        "node2"
      ],
      "ruleVersion": "2026.08-session",
      "eventCount": 3,
      "requestCount": 2,
      "evidence": [
        {
          "lines": [
            7,
            8
          ],
          "nodes": [
            "node1",
            "node2"
          ],
          "timestamp": "2026-08-01T01:05:11Z",
          "method": "GET",
          "uri": "/api?f=../etc/passwd",
          "status": 403,
          "kinds": [
            "auth-failure",
            "scanner",
            "traversal"
          ]
        },
        {
          "lines": [
            9
          ],
          "nodes": [
            "node2"
          ],
          "timestamp": "2026-08-01T01:05:48Z",
          "method": "GET",
          "uri": "/login",
          "status": 401,
          "kinds": [
            "auth-failure",
            "scanner"
          ]
        }
      ]
    },
    {
      "id": "S3",
      "clientId": "IP-4",
      "kinds": [
        "auth-failure",
        "scanner",
        "traversal"
      ],
      "reasons": [
        "认证失败：HTTP 403 响应",
        "命中扫描器指纹特征：acunetix",
        "命中路径穿越特征：/etc/passwd"
      ],
      "startTime": "2026-08-01T01:30:00Z",
      "endTime": "2026-08-01T01:30:00Z",
      "nodes": [
        "node4"
      ],
      "ruleVersion": "2026.08-session",
      "eventCount": 1,
      "requestCount": 1,
      "evidence": [
        {
          "lines": [
            10
          ],
          "nodes": [
            "node4"
          ],
          "timestamp": "2026-08-01T01:30:00Z",
          "method": "GET",
          "uri": "/probe?cmd=;cat /etc/passwd",
          "status": 403,
          "kinds": [
            "auth-failure",
            "scanner",
            "traversal"
          ]
        }
      ]
    },
    {
      "id": "S4",
      "clientId": "IP-4",
      "kinds": [
        "auth-failure",
        "scanner"
      ],
      "reasons": [
        "认证失败：HTTP 401 响应",
        "命中扫描器指纹特征：acunetix"
      ],
      "startTime": "2026-08-01T01:31:45Z",
      "endTime": "2026-08-01T01:31:45Z",
      "nodes": [
        "node4"
      ],
      "ruleVersion": "2026.08-session",
      "eventCount": 1,
      "requestCount": 1,
      "evidence": [
        {
          "lines": [
            11
          ],
          "nodes": [
            "node4"
          ],
          "timestamp": "2026-08-01T01:31:45Z",
          "method": "GET",
          "uri": "/admin/login",
          "status": 401,
          "kinds": [
            "auth-failure",
            "scanner"
          ]
        }
      ]
    }
  ],
  "events": [
    {
      "line": 1,
      "node": "node1",
      "ip": "IP-1",
      "timestamp": "2026-08-01T00:41:03Z",
      "method": "POST",
      "uri": "/login?token=HIDDEN-1",
      "status": 401,
      "kinds": [
        "auth-failure"
      ]
    },
    {
      "line": 2,
      "node": "node2",
      "ip": "IP-1",
      "timestamp": "2026-08-01T00:41:03Z",
      "method": "POST",
      "uri": "/login?token=HIDDEN-1",
      "status": 401,
      "kinds": [
        "auth-failure"
      ]
    },
    {
      "line": 3,
      "node": "node1",
      "ip": "IP-1",
      "timestamp": "2026-08-01T00:41:17Z",
      "method": "GET",
      "uri": "/search?q=<script>",
      "status": 403,
      "kinds": [
        "auth-failure",
        "xss"
      ]
    },
    {
      "line": 4,
      "node": null,
      "ip": "IP-2",
      "timestamp": "2026-08-01T00:41:51Z",
      "method": "GET",
      "uri": "/docs",
      "status": 200,
      "kinds": []
    },
    {
      "line": 6,
      "node": "node3",
      "ip": "IP-1",
      "timestamp": "2026-08-01T00:42:40Z",
      "method": "GET",
      "uri": "/admin?sql=1 UNION SELECT",
      "status": 403,
      "kinds": [
        "auth-failure",
        "scanner",
        "sqli"
      ]
    },
    {
      "line": 7,
      "node": "node1",
      "ip": "IP-3",
      "timestamp": "2026-08-01T01:05:11Z",
      "method": "GET",
      "uri": "/api?f=../etc/passwd",
      "status": 403,
      "kinds": [
        "auth-failure",
        "scanner",
        "traversal"
      ]
    },
    {
      "line": 8,
      "node": "node2",
      "ip": "IP-3",
      "timestamp": "2026-08-01T01:05:11Z",
      "method": "GET",
      "uri": "/api?f=../etc/passwd",
      "status": 403,
      "kinds": [
        "auth-failure",
        "scanner",
        "traversal"
      ]
    },
    {
      "line": 9,
      "node": "node2",
      "ip": "IP-3",
      "timestamp": "2026-08-01T01:05:48Z",
      "method": "GET",
      "uri": "/login",
      "status": 401,
      "kinds": [
        "auth-failure",
        "scanner"
      ]
    },
    {
      "line": 10,
      "node": "node4",
      "ip": "IP-4",
      "timestamp": "2026-08-01T01:30:00Z",
      "method": "GET",
      "uri": "/probe?cmd=;cat /etc/passwd",
      "status": 403,
      "kinds": [
        "auth-failure",
        "scanner",
        "traversal"
      ]
    },
    {
      "line": 11,
      "node": "node4",
      "ip": "IP-4",
      "timestamp": "2026-08-01T01:31:45Z",
      "method": "GET",
      "uri": "/admin/login",
      "status": 401,
      "kinds": [
        "auth-failure",
        "scanner"
      ]
    }
  ],
  "invalidLines": [
    {
      "line": 5,
      "reason": "无法识别的日志格式",
      "content": "this line is broken"
    }
  ]
};
