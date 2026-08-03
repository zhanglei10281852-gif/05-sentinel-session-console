import test from "node:test";
import assert from "node:assert/strict";
import {
  buildInvalidIndex,
  canCompare,
  canInvestigate,
  compareErrorText,
  downloadMarkdown,
  emptyResult,
  flattenEvidence,
  formatClock,
  investigationErrorText,
  investigationHint,
  labelForKind,
  selectEventsForSession,
  summarizeSessions,
  toggleCompareSelection,
  toggleInvestigationSelection,
  INVESTIGATE_MAX,
  INVESTIGATE_MIN,
} from "../src/helpers.js";

const sampleSession = {
  id: "S0001",
  attackTypes: ["sqli", "xss"],
  nodes: ["edge-a", "edge-b"],
  evidence: [
    {
      timestamp: "2026-08-01T10:00:00Z",
      method: "GET",
      uri: "/q?x=union select",
      status: 403,
      kinds: ["sqli"],
      basis: [{ kind: "sqli", matched: ["union select"] }],
      nodes: ["edge-a", "edge-b"],
      lines: [2, 5],
    },
    {
      timestamp: "2026-08-01T10:00:30Z",
      method: "POST",
      uri: "/login",
      status: 401,
      kinds: ["auth-failure"],
      basis: [{ kind: "auth-failure", matched: ["HTTP 401"] }],
      nodes: ["edge-a"],
      lines: [1],
    },
  ],
};

test("formatClock 从 UTC ISO 字符串中截取时间", () => {
  assert.equal(formatClock("2026-08-01T10:00:45Z"), "10:00:45");
  assert.equal(formatClock(""), "--:--:--");
});

test("labelForKind 返回中文标签，未知类型回退", () => {
  assert.equal(labelForKind("sqli"), "SQL 注入");
  assert.equal(labelForKind("unknown-kind"), "unknown-kind");
});

test("flattenEvidence 合并节点与行号展示文本", () => {
  const rows = flattenEvidence(sampleSession);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].clock, "10:00:00");
  assert.equal(rows[0].nodeText, "edge-a / edge-b");
  assert.equal(rows[0].lineText, "#2, #5");
  assert.equal(rows[0].kindText, "SQL 注入");
});

test("flattenEvidence 对非法输入返回空数组", () => {
  assert.deepEqual(flattenEvidence(null), []);
  assert.deepEqual(flattenEvidence({}), []);
});

test("summarizeSessions 统计会话数和规则分类", () => {
  const summary = summarizeSessions([sampleSession, { attackTypes: ["sqli"] }]);
  assert.equal(summary.count, 2);
  assert.equal(summary.byKind.sqli, 2);
  assert.equal(summary.byKind.xss, 1);
});

test("selectEventsForSession 按 sessionId 过滤", () => {
  const events = [
    { sessionId: "S0001", uri: "/a" },
    { sessionId: "S0002", uri: "/b" },
    { sessionId: null, uri: "/c" },
  ];
  const filtered = selectEventsForSession(events, "S0001");
  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].uri, "/a");
});

test("buildInvalidIndex 使用行号作为键", () => {
  const index = buildInvalidIndex([{ line: 3, reason: "bad" }]);
  assert.equal(index.get(3).reason, "bad");
  assert.equal(index.size, 1);
});

test("emptyResult 提供稳定的空状态结构并包含 analysisId", () => {
  const state = emptyResult();
  assert.equal(state.summary.parsed, 0);
  assert.equal(state.analysisId, null);
  assert.deepEqual(state.events, []);
  assert.deepEqual(state.sessions, []);
  assert.deepEqual(state.invalidLines, []);
});

test("toggleCompareSelection 支持勾选、取消以及超过两段时的滚动替换", () => {
  assert.deepEqual(toggleCompareSelection([], "S0001"), ["S0001"]);
  assert.deepEqual(toggleCompareSelection(["S0001"], "S0002"), ["S0001", "S0002"]);
  assert.deepEqual(toggleCompareSelection(["S0001", "S0002"], "S0001"), ["S0002"]);
  assert.deepEqual(toggleCompareSelection(["S0001", "S0002"], "S0003"), ["S0002", "S0003"]);
  assert.deepEqual(toggleCompareSelection(["S0001"], ""), ["S0001"]);
});

test("canCompare 要求同一批次且选择两段不同会话", () => {
  assert.equal(canCompare([], "abc"), false);
  assert.equal(canCompare(["S0001"], "abc"), false);
  assert.equal(canCompare(["S0001", "S0001"], "abc"), false);
  assert.equal(canCompare(["S0001", "S0002"], ""), false);
  assert.equal(canCompare(["S0001", "S0002"], "abc"), true);
});

test("compareErrorText 兼容字符串、Error 与后端错误对象", () => {
  assert.equal(compareErrorText("boom"), "boom");
  assert.equal(compareErrorText(new Error("oops")), "oops");
  assert.equal(compareErrorText({ error: "server error" }), "server error");
  assert.equal(compareErrorText(null), "");
});

test("toggleInvestigationSelection 在 2-4 范围内切换并阻止超过上限", () => {
  assert.deepEqual(toggleInvestigationSelection([], "S0001"), ["S0001"]);
  assert.deepEqual(toggleInvestigationSelection(["S0001"], "S0002"), ["S0001", "S0002"]);
  assert.deepEqual(toggleInvestigationSelection(["S0001", "S0002"], "S0001"), ["S0002"]);
  const four = ["S0001", "S0002", "S0003", "S0004"];
  assert.deepEqual(toggleInvestigationSelection(four, "S0005"), four);
  assert.deepEqual(toggleInvestigationSelection([...four], "S0003"), ["S0001", "S0002", "S0004"]);
});

test("canInvestigate 仅在同批次、2-4 段且无重复时允许", () => {
  assert.equal(canInvestigate([], "abc"), false);
  assert.equal(canInvestigate(["S1"], "abc"), false);
  assert.equal(canInvestigate(["S1", "S2"], ""), false);
  assert.equal(canInvestigate(["S1", "S2"], "abc"), true);
  assert.equal(canInvestigate(["S1", "S2", "S3", "S4"], "abc"), true);
  assert.equal(canInvestigate(["S1", "S2", "S3", "S4", "S5"], "abc"), false);
});

test("investigationHint 反映选择数量与上限", () => {
  assert.match(investigationHint([]), /2-4/);
  assert.match(investigationHint(["S1"]), /还需选择 1 段/);
  assert.match(investigationHint(["S1", "S2"]), /可生成摘要/);
  assert.equal(INVESTIGATE_MIN, 2);
  assert.equal(INVESTIGATE_MAX, 4);
});

test("investigationErrorText 兼容字符串、Error 与后端错误对象", () => {
  assert.equal(investigationErrorText("boom"), "boom");
  assert.equal(investigationErrorText(new Error("oops")), "oops");
  assert.equal(investigationErrorText({ error: "server" }), "server");
  assert.equal(investigationErrorText(null), "");
});

test("downloadMarkdown 在无 DOM 环境下安全降级", () => {
  assert.equal(typeof downloadMarkdown, "function");
  assert.doesNotThrow(() => downloadMarkdown("test.md", "# hi"));
});
