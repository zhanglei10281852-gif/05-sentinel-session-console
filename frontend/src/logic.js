// 纯函数状态助手：与 React 解耦，便于单元测试关键状态计算。

export const kindLabels = {
  "auth-failure": "认证失败",
  sqli: "SQL 注入",
  xss: "跨站脚本",
  traversal: "路径穿越",
  scanner: "扫描器",
};

export function labelKind(kind) {
  return kindLabels[kind] || kind;
}

export function labelKinds(kinds) {
  if (!kinds || kinds.length === 0) return "正常";
  return kinds.map(labelKind).join(" / ");
}

// 从 ISO-8601 时间取出 HH:MM:SS，供时间线展示。
export function clockTime(iso) {
  if (typeof iso !== "string" || iso.length < 19) return iso || "";
  return iso.slice(11, 19);
}

// 会话时长（秒），起止相同则为 0。
export function sessionSpanSeconds(session) {
  if (!session || !session.start || !session.end) return 0;
  const start = Date.parse(session.start);
  const end = Date.parse(session.end);
  if (Number.isNaN(start) || Number.isNaN(end)) return 0;
  return Math.round((end - start) / 1000);
}

// 会话涉及的原始行号（去重升序），用于把合并证据定位回原始日志。
export function sessionLineNumbers(session) {
  const lines = new Set();
  for (const alert of session.evidence || []) {
    for (const source of alert.sources || []) lines.add(source.line);
  }
  return [...lines].sort((a, b) => a - b);
}

// 单条合并告警的来源摘要，例如 "node-1 #1 · node-2 #2"。
export function sourceSummary(sources) {
  return (sources || [])
    .map((source) => `${source.node} #${source.line}`)
    .join(" · ");
}

// 兜底空结果，保证组件在无数据时仍可渲染。
export const emptyResult = {
  ruleVersion: "-",
  windowSeconds: 90,
  events: [],
  sessions: [],
  invalidLines: [],
  summary: { parsed: 0, flagged: 0, sessions: 0, nodes: 0, byType: {} },
  analysisId: null,
};

// 规范化后端结果，缺字段时回退，避免渲染崩溃。
export function normalizeResult(result) {
  if (!result || typeof result !== "object") return emptyResult;
  const summary = result.summary || {};
  return {
    ruleVersion: result.ruleVersion || "-",
    windowSeconds: result.windowSeconds ?? 90,
    events: Array.isArray(result.events) ? result.events : [],
    sessions: Array.isArray(result.sessions) ? result.sessions : [],
    invalidLines: Array.isArray(result.invalidLines) ? result.invalidLines : [],
    summary: {
      parsed: summary.parsed ?? 0,
      flagged: summary.flagged ?? 0,
      sessions: summary.sessions ?? (result.sessions ? result.sessions.length : 0),
      nodes: summary.nodes ?? 0,
      byType: summary.byType || {},
    },
    analysisId: result.analysisId ?? null,
  };
}

// 判断当前的两个选择是否可以发起对比：都已选且不相同。
export function canCompare(idA, idB) {
  return Boolean(idA) && Boolean(idB) && idA !== idB;
}

// 校验用户选择，返回本地错误信息（为空表示可提交）。避免明显无效的请求打到后端。
export function selectionError(idA, idB) {
  if (!idA || !idB) return "请选择两段会话进行对比";
  if (idA === idB) return "请选择两段不同的会话";
  return "";
}

// 把 attackTypes / nodes 的 shared/onlyA/onlyB 转成带标签的展示行。
export function describeShared(diff, labeler) {
  const label = typeof labeler === "function" ? labeler : (value) => value;
  const render = (items) => (items && items.length ? items.map(label).join("、") : "—");
  return {
    shared: render(diff?.shared),
    onlyA: render(diff?.onlyA),
    onlyB: render(diff?.onlyB),
  };
}

// 证据行号差异格式化为 #n 形式。
export function describeLines(diff) {
  const render = (items) => (items && items.length ? items.map((n) => `#${n}`).join(" ") : "—");
  return {
    shared: render(diff?.shared),
    onlyA: render(diff?.onlyA),
    onlyB: render(diff?.onlyB),
  };
}

// 多会话摘要允许的会话数量范围（与后端保持一致）。
export const SUMMARY_MIN = 2;
export const SUMMARY_MAX = 4;

// 在多选集合里切换某个会话编号；已选则移除，未选且未超上限则加入。
export function toggleSelection(selected, id, max = SUMMARY_MAX) {
  const current = Array.isArray(selected) ? selected : [];
  if (current.includes(id)) return current.filter((item) => item !== id);
  if (current.length >= max) return current;
  return [...current, id];
}

// 是否可以生成摘要：数量在 [min, max] 且无重复。
export function canSummarize(selected, min = SUMMARY_MIN, max = SUMMARY_MAX) {
  const ids = Array.isArray(selected) ? selected : [];
  const unique = new Set(ids);
  return unique.size === ids.length && ids.length >= min && ids.length <= max;
}

// 生成摘要前的本地校验信息（为空表示可提交）。
export function summarySelectionError(selected, min = SUMMARY_MIN, max = SUMMARY_MAX) {
  const ids = Array.isArray(selected) ? selected : [];
  if (new Set(ids).size !== ids.length) return "请勿重复选择同一段会话";
  if (ids.length < min || ids.length > max) return `请选择 ${min} 到 ${max} 段会话生成摘要`;
  return "";
}

// 摘要导出使用的文件名，包含批次编号，便于归档区分。
export function summaryFilename(analysisId) {
  const suffix = analysisId ? String(analysisId).slice(0, 12) : "session";
  return `sentinel-summary-${suffix}.md`;
}

// 把后端集合运算的 partial 项渲染为 “值（S1、S2）” 文本行。
export function describeMembership(section, labeler) {
  const label = typeof labeler === "function" ? labeler : (value) => value;
  const common = section?.common?.length ? section.common.map(label).join("、") : "—";
  const partial = (section?.partial || []).map((item) => ({
    label: label(item.value),
    sessions: (item.sessions || []).join("、"),
  }));
  return { common, partial };
}
