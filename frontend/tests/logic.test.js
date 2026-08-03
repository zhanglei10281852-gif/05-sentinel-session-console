import test from "node:test";
import assert from "node:assert/strict";

import {
  labelKind,
  labelKinds,
  clockTime,
  sessionSpanSeconds,
  sessionLineNumbers,
  sourceSummary,
  normalizeResult,
  emptyResult,
  canCompare,
  selectionError,
  describeShared,
  describeLines,
  toggleSelection,
  canSummarize,
  summarySelectionError,
  summaryFilename,
  describeMembership,
} from "../src/logic.js";

test("labelKind maps known kinds and falls back", () => {
  assert.equal(labelKind("sqli"), "SQL 注入");
  assert.equal(labelKind("unknown-kind"), "unknown-kind");
});

test("labelKinds joins labels and shows normal when empty", () => {
  assert.equal(labelKinds(["sqli", "xss"]), "SQL 注入 / 跨站脚本");
  assert.equal(labelKinds([]), "正常");
  assert.equal(labelKinds(undefined), "正常");
});

test("clockTime extracts HH:MM:SS from ISO string", () => {
  assert.equal(clockTime("2026-08-01T02:00:00+00:00"), "02:00:00");
  assert.equal(clockTime("bad"), "bad");
});

test("sessionSpanSeconds computes inclusive duration", () => {
  assert.equal(
    sessionSpanSeconds({ start: "2026-08-01T00:00:00+00:00", end: "2026-08-01T00:01:30+00:00" }),
    90,
  );
  assert.equal(
    sessionSpanSeconds({ start: "2026-08-01T00:00:00+00:00", end: "2026-08-01T00:00:00+00:00" }),
    0,
  );
});

test("sessionLineNumbers dedupes and sorts across evidence", () => {
  const session = {
    evidence: [
      { sources: [{ node: "node-2", line: 2 }, { node: "node-1", line: 1 }] },
      { sources: [{ node: "node-1", line: 1 }, { node: "node-3", line: 5 }] },
    ],
  };
  assert.deepEqual(sessionLineNumbers(session), [1, 2, 5]);
});

test("sourceSummary renders node and line references", () => {
  const summary = sourceSummary([{ node: "node-1", line: 1 }, { node: "node-2", line: 2 }]);
  assert.equal(summary, "node-1 #1 · node-2 #2");
});

test("normalizeResult fills defaults for partial payloads", () => {
  const normalized = normalizeResult({ sessions: [{ id: "S1" }] });
  assert.equal(normalized.ruleVersion, "-");
  assert.equal(normalized.windowSeconds, 90);
  assert.equal(normalized.summary.sessions, 1);
  assert.deepEqual(normalized.events, []);
});

test("normalizeResult returns emptyResult for invalid input", () => {
  assert.deepEqual(normalizeResult(null), emptyResult);
  assert.deepEqual(normalizeResult("nope"), emptyResult);
});

test("normalizeResult preserves a full backend payload", () => {
  const payload = {
    ruleVersion: "2026.08-baseline",
    windowSeconds: 90,
    events: [{ line: 1 }],
    sessions: [{ id: "S1" }],
    invalidLines: [{ line: 9 }],
    summary: { parsed: 1, flagged: 1, sessions: 1, nodes: 2, byType: { xss: 1 } },
  };
  const normalized = normalizeResult(payload);
  assert.equal(normalized.summary.nodes, 2);
  assert.equal(normalized.invalidLines.length, 1);
  assert.equal(normalized.events.length, 1);
});

test("normalizeResult carries analysisId through", () => {
  assert.equal(normalizeResult({ analysisId: "batch-1" }).analysisId, "batch-1");
  assert.equal(normalizeResult({}).analysisId, null);
});

test("canCompare requires two distinct selections", () => {
  assert.equal(canCompare("", ""), false);
  assert.equal(canCompare("S1", ""), false);
  assert.equal(canCompare("S1", "S1"), false);
  assert.equal(canCompare("S1", "S2"), true);
});

test("selectionError explains invalid selections", () => {
  assert.equal(selectionError("", "S2"), "请选择两段会话进行对比");
  assert.equal(selectionError("S1", "S1"), "请选择两段不同的会话");
  assert.equal(selectionError("S1", "S2"), "");
});

test("describeShared labels kinds and marks empty groups", () => {
  const diff = { shared: ["xss"], onlyA: ["sqli"], onlyB: [] };
  const rendered = describeShared(diff, labelKind);
  assert.equal(rendered.shared, "跨站脚本");
  assert.equal(rendered.onlyA, "SQL 注入");
  assert.equal(rendered.onlyB, "—");
});

test("describeShared works without a labeler", () => {
  const rendered = describeShared({ shared: ["node-1"], onlyA: [], onlyB: ["node-2"] });
  assert.equal(rendered.shared, "node-1");
  assert.equal(rendered.onlyA, "—");
  assert.equal(rendered.onlyB, "node-2");
});

test("describeShared tolerates undefined diff", () => {
  const rendered = describeShared(undefined);
  assert.deepEqual(rendered, { shared: "—", onlyA: "—", onlyB: "—" });
});

test("describeLines formats line numbers with # prefix", () => {
  const rendered = describeLines({ shared: [1, 2], onlyA: [], onlyB: [5] });
  assert.equal(rendered.shared, "#1 #2");
  assert.equal(rendered.onlyA, "—");
  assert.equal(rendered.onlyB, "#5");
});

test("toggleSelection adds, removes, and respects the max", () => {
  assert.deepEqual(toggleSelection([], "S1"), ["S1"]);
  assert.deepEqual(toggleSelection(["S1", "S2"], "S1"), ["S2"]);
  // at max (4) adding a new one is ignored
  assert.deepEqual(toggleSelection(["S1", "S2", "S3", "S4"], "S5"), ["S1", "S2", "S3", "S4"]);
  // but removing still works at max
  assert.deepEqual(toggleSelection(["S1", "S2", "S3", "S4"], "S2"), ["S1", "S3", "S4"]);
});

test("canSummarize enforces 2-4 unique selections", () => {
  assert.equal(canSummarize([]), false);
  assert.equal(canSummarize(["S1"]), false);
  assert.equal(canSummarize(["S1", "S2"]), true);
  assert.equal(canSummarize(["S1", "S2", "S3", "S4"]), true);
  assert.equal(canSummarize(["S1", "S2", "S3", "S4", "S5"]), false);
  assert.equal(canSummarize(["S1", "S1"]), false);
});

test("summarySelectionError explains invalid selections", () => {
  assert.equal(summarySelectionError(["S1", "S1"]), "请勿重复选择同一段会话");
  assert.equal(summarySelectionError(["S1"]), "请选择 2 到 4 段会话生成摘要");
  assert.equal(summarySelectionError(["S1", "S2"]), "");
});

test("summaryFilename includes truncated analysis id", () => {
  assert.equal(summaryFilename("abcdef0123456789"), "sentinel-summary-abcdef012345.md");
  assert.equal(summaryFilename(null), "sentinel-summary-session.md");
});

test("describeMembership renders common and partial with labels", () => {
  const section = {
    common: ["xss"],
    partial: [
      { value: "sqli", sessions: ["S2", "S3"] },
      { value: "scanner", sessions: ["S2"] },
    ],
  };
  const rendered = describeMembership(section, labelKind);
  assert.equal(rendered.common, "跨站脚本");
  assert.deepEqual(rendered.partial[0], { label: "SQL 注入", sessions: "S2、S3" });
  assert.equal(rendered.partial[1].label, "扫描器");
});

test("describeMembership marks empty common and tolerates missing fields", () => {
  const rendered = describeMembership({ common: [], partial: [] });
  assert.equal(rendered.common, "—");
  assert.deepEqual(rendered.partial, []);
  const undef = describeMembership(undefined);
  assert.equal(undef.common, "—");
  assert.deepEqual(undef.partial, []);
});
