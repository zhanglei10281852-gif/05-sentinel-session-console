export const kindLabels = {
  "auth-failure": "认证失败",
  sqli: "SQL 注入",
  xss: "跨站脚本",
  traversal: "路径穿越",
  scanner: "扫描器",
};

export function formatClock(timestamp) {
  if (!timestamp) return "--:--:--";
  return timestamp.slice(11, 19);
}

export function labelForKind(kind) {
  return kindLabels[kind] || kind;
}

export function flattenEvidence(session) {
  if (!session || !Array.isArray(session.evidence)) return [];
  return session.evidence.map((item) => ({
    timestamp: item.timestamp,
    clock: formatClock(item.timestamp),
    method: item.method,
    uri: item.uri,
    status: item.status,
    kinds: item.kinds || [],
    kindText: (item.kinds || []).map(labelForKind).join(" / ") || "正常",
    nodes: item.nodes || [],
    lines: item.lines || [],
    lineText: (item.lines || []).map((line) => `#${line}`).join(", "),
    nodeText: (item.nodes || []).join(" / ") || "default",
  }));
}

export function summarizeSessions(sessions) {
  if (!Array.isArray(sessions)) return { count: 0, byKind: {} };
  const byKind = {};
  for (const session of sessions) {
    for (const kind of session.attackTypes || []) {
      byKind[kind] = (byKind[kind] || 0) + 1;
    }
  }
  return { count: sessions.length, byKind };
}

export function selectEventsForSession(events, sessionId) {
  if (!Array.isArray(events)) return [];
  return events.filter((event) => event.sessionId === sessionId);
}

export function buildInvalidIndex(invalidLines) {
  if (!Array.isArray(invalidLines)) return new Map();
  return new Map(invalidLines.map((item) => [item.line, item]));
}

export function emptyResult() {
  return {
    analysisId: null,
    ruleVersion: "—",
    summary: { parsed: 0, flagged: 0, sessions: 0, duplicates: 0, invalid: 0, byType: {} },
    events: [],
    sessions: [],
    invalidLines: [],
  };
}

export function toggleCompareSelection(selected, id) {
  if (!id) return selected;
  if (selected.includes(id)) {
    return selected.filter((item) => item !== id);
  }
  if (selected.length >= 2) {
    return [selected[1], id];
  }
  return [...selected, id];
}

export function canCompare(selected, analysisId) {
  return Boolean(analysisId) && selected.length === 2 && selected[0] !== selected[1];
}

export function describeCompareRow(report, key) {
  const labels = {
    attackTypes: "攻击类型",
    nodes: "涉及节点",
    ruleVersion: "规则版本",
    client: "脱敏客户端",
    timeRange: "时间范围",
    evidence: "证据行",
  };
  return labels[key] || key;
}

export function compareErrorText(error) {
  if (!error) return "";
  if (typeof error === "string") return error;
  return error.message || error.error || "对比失败，请稍后再试。";
}

export const INVESTIGATE_MIN = 2;
export const INVESTIGATE_MAX = 4;

export function toggleInvestigationSelection(selected, id) {
  if (!id) return selected;
  if (selected.includes(id)) {
    return selected.filter((item) => item !== id);
  }
  if (selected.length >= INVESTIGATE_MAX) {
    return selected;
  }
  return [...selected, id];
}

export function canInvestigate(selected, analysisId) {
  return (
    Boolean(analysisId) &&
    selected.length >= INVESTIGATE_MIN &&
    selected.length <= INVESTIGATE_MAX &&
    new Set(selected).size === selected.length
  );
}

export function investigationHint(selected) {
  const count = selected.length;
  if (count === 0) return `请选择 ${INVESTIGATE_MIN}-${INVESTIGATE_MAX} 段会话`;
  if (count < INVESTIGATE_MIN) return `还需选择 ${INVESTIGATE_MIN - count} 段`;
  if (count > INVESTIGATE_MAX) return `最多选择 ${INVESTIGATE_MAX} 段`;
  return `已选择 ${count} 段，可生成摘要`;
}

export function investigationErrorText(error) {
  if (!error) return "";
  if (typeof error === "string") return error;
  return error.message || error.error || "调查摘要生成失败，请稍后再试。";
}

export function downloadMarkdown(filename, markdown) {
  if (typeof document === "undefined" || typeof URL === "undefined" || typeof URL.createObjectURL !== "function") {
    return false;
  }
  const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return true;
}
