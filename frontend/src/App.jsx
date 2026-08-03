import { useRef, useState } from "react";
import { sampleLog, seedResult } from "./sample.js";

const kindLabels = { "auth-failure": "认证失败", sqli: "SQL 注入", xss: "跨站脚本", traversal: "路径穿越", scanner: "扫描器" };
const LINE_HEIGHT = 19.25; // 与 textarea 的 11px/1.75 行高保持一致

function KindChips({ kinds }) {
  if (!kinds.length) return <span className="chip muted">正常</span>;
  return kinds.map((kind) => <span key={kind} className="chip">{kindLabels[kind] || kind}</span>);
}

function DimValues({ title, values, tone }) {
  return (
    <div className={`dim-values ${tone || ""}`}>
      <small>{title}</small>
      {values.length ? values.map((value) => <code key={String(value)}>{kindLabels[value] || String(value)}</code>) : <em>无</em>}
    </div>
  );
}

function CompareDimension({ dimension }) {
  if (dimension.key === "timeRange") {
    return (
      <div className="compare-row">
        <span className="dim-label">{dimension.label}</span>
        <div className="dim-values"><small>会话 A</small><code>{dimension.a.start.slice(11, 19)}Z → {dimension.a.end.slice(11, 19)}Z（{dimension.a.durationSeconds}s）</code></div>
        <div className="dim-values shared"><small>{dimension.overlap ? "时间重叠" : "时间间隔"}</small><code>{dimension.overlap ? `重叠 ${dimension.overlapSeconds} 秒` : `相隔 ${dimension.gapSeconds} 秒`}</code></div>
        <div className="dim-values"><small>会话 B</small><code>{dimension.b.start.slice(11, 19)}Z → {dimension.b.end.slice(11, 19)}Z（{dimension.b.durationSeconds}s）</code></div>
      </div>
    );
  }
  return (
    <div className="compare-row">
      <span className="dim-label">{dimension.label}</span>
      <DimValues title="仅会话 A" values={dimension.onlyA} />
      <DimValues title="共有" values={dimension.shared} tone="shared" />
      <DimValues title="仅会话 B" values={dimension.onlyB} />
    </div>
  );
}

export function App() {
  const [text, setText] = useState(sampleLog);
  const [result, setResult] = useState(seedResult);
  const [status, setStatus] = useState("就绪 / 本地样例");
  const [selected, setSelected] = useState([]);
  const [comparison, setComparison] = useState(null);
  const [compareError, setCompareError] = useState(null);
  const [summary, setSummary] = useState(null);
  const [summaryError, setSummaryError] = useState(null);
  const [showExport, setShowExport] = useState(false);
  const textareaRef = useRef(null);

  const run = async () => {
    setStatus("正在分析");
    try {
      const response = await fetch("/api/analyze", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ text }) });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      setResult(await response.json());
      setSelected([]);
      setComparison(null);
      setCompareError(null);
      setStatus("完成 / 接口响应");
    } catch (error) {
      setStatus(`离线 / ${error.message}`);
    }
  };

  const locateLine = (lineNumber) => {
    const area = textareaRef.current;
    if (!area) return;
    const lines = area.value.split("\n");
    const start = lines.slice(0, lineNumber - 1).reduce((sum, row) => sum + row.length + 1, 0);
    area.focus();
    area.setSelectionRange(start, start + (lines[lineNumber - 1] || "").length);
    area.scrollTop = Math.max(0, (lineNumber - 3) * LINE_HEIGHT);
  };

  const toggleSelect = (sessionId) => {
    setComparison(null);
    setCompareError(null);
    setSummary(null);
    setSummaryError(null);
    setShowExport(false);
    setSelected((current) => {
      if (current.includes(sessionId)) return current.filter((id) => id !== sessionId);
      return current.length < 4 ? [...current, sessionId] : [...current.slice(1), sessionId];
    });
  };

  const postSessions = async (path) => {
    const response = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ sessions: selected.map((id) => ({ analysisId: result.analysisId, id })) }),
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
    return payload;
  };

  const runCompare = async () => {
    setCompareError(null);
    try {
      setComparison(await postSessions("/api/compare"));
    } catch (error) {
      setComparison(null);
      setCompareError(error.message);
    }
  };

  const runSummary = async () => {
    setSummaryError(null);
    setShowExport(false);
    try {
      setSummary(await postSessions("/api/summary"));
    } catch (error) {
      setSummary(null);
      setSummaryError(error.message);
    }
  };

  const exportMarkdown = () => {
    setShowExport(true);
    if (summary && typeof URL.createObjectURL === "function") {
      const url = URL.createObjectURL(new Blob([summary.markdown], { type: "text/markdown;charset=utf-8" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = `investigation-summary-${String(summary.analysisId).slice(0, 8)}.md`;
      link.click();
      URL.revokeObjectURL(url);
    }
  };

  return <main className="console-shell">
    <header className="topbar">
      <div className="brand"><span>哨</span><div><h1>哨兵会话控制台</h1><small>本地访问日志取证</small></div></div>
      <div className="live"><i /> {status}</div>
      <div className="version" data-testid="rule-version">规则集 {result.ruleVersion}</div>
    </header>

    <section className="summary-strip">
      <div className="summary-copy"><span>当前分析会话</span><strong>边缘流量访问日志</strong><small>数据仅在本机处理，IP 与敏感参数已脱敏</small></div>
      <div className="metric"><span>已解析</span><b>{result.summary.parsed}</b><small>有效日志行</small></div>
      <div className="metric alert"><span>风险事件</span><b>{result.summary.flagged}</b><small>合并后规则命中</small></div>
      <div className="metric alert"><span>攻击会话</span><b>{result.summary.alerts}</b><small>共 {result.summary.sessions} 段会话</small></div>
      <div className="metric"><span>无效输入</span><b>{result.invalidLines.length}</b><small>待检查行</small></div>
    </section>

    <section className="workspace">
      <section className="input-panel">
        <div className="panel-title"><span>原始访问日志</span><small>支持 Common / Combined，可带节点编号前缀</small></div>
        <textarea ref={textareaRef} aria-label="原始访问日志" value={text} onChange={(event) => setText(event.target.value)} spellCheck="false" />
        <button onClick={run}>运行本地分析 <span>→</span></button>
      </section>

      <div className="right-col">
        <section className="event-panel">
          <div className="panel-title"><span>事件证据流</span><small>{result.events.length} 条合并证据</small></div>
          <div className="event-head"><span>时间 UTC</span><span>来源</span><span>请求</span><span>判定</span></div>
          <div className="event-list">
            {result.events.map((event) => (
              <article key={event.id} className={event.kinds.length ? "flag" : ""}>
                <time title={event.timestamp}>{event.timestamp.slice(11, 19)}Z</time>
                <code>{event.ip}</code>
                <strong>{event.method} {event.uri}</strong>
                <span><KindChips kinds={event.kinds} /></span>
                <button type="button" className="evidence" onClick={() => locateLine(event.lines[0])}>
                  第 {event.lines.join("、")} 行 · {event.nodes.join(" / ")}
                </button>
              </article>
            ))}
          </div>
        </section>

        <section className="session-panel">
          <div className="panel-title"><span>会话时间线</span><small>90 秒滑动窗口 · 规则集 {result.ruleVersion} · 勾选两段攻击会话可对比</small></div>
          <ol className="timeline">
            {result.sessions.map((session) => (
              <li key={session.id} className={session.kinds.length ? "attack" : ""}>
                <div className="session-head">
                  <strong>{session.start.slice(11, 19)}Z → {session.end.slice(11, 19)}Z</strong>
                  <span className="duration">{session.durationSeconds}s</span>
                  <KindChips kinds={session.kinds} />
                  {session.kinds.length > 0 && (
                    <label className="compare-pick">
                      <input
                        type="checkbox"
                        aria-label={`选择 ${session.id} 加入对比`}
                        checked={selected.includes(session.id)}
                        onChange={() => toggleSelect(session.id)}
                      />
                      加入对比
                    </label>
                  )}
                </div>
                <div className="session-meta">
                  <code>{session.client}</code>
                  <span>节点：{session.nodes.join(" / ")}</span>
                  <span>{session.eventCount} 条事件 · 规则 {session.ruleVersion}</span>
                </div>
                {session.rationale.length > 0 && (
                  <ul className="rationale">{session.rationale.map((reason) => <li key={reason}>{reason}</li>)}</ul>
                )}
              </li>
            ))}
          </ol>
          {selected.length > 0 && (
            <div className="compare-bar">
              <span>已选 {selected.join("、")}（{selected.length}/4）</span>
              <button type="button" onClick={runCompare} disabled={selected.length !== 2}>对比所选会话</button>
              <button type="button" onClick={runSummary} disabled={selected.length < 2}>调查摘要</button>
              <button type="button" className="ghost" onClick={() => { setSelected([]); setComparison(null); setCompareError(null); setSummary(null); setSummaryError(null); setShowExport(false); }}>清除</button>
            </div>
          )}
          {compareError && <div className="compare-error" role="alert">对比失败：{compareError}</div>}
          {comparison && (
            <div className="compare-panel">
              <div className="panel-title"><span>会话对比</span><small>由后端按会话标识生成 · 批次 {String(comparison.analysisId).slice(0, 8)}</small></div>
              <div className="compare-legend">
                <span>会话 A：<code>{comparison.sessions[0].id}</code> {comparison.sessions[0].client}</span>
                <span>会话 B：<code>{comparison.sessions[1].id}</code> {comparison.sessions[1].client}</span>
              </div>
              {comparison.dimensions.map((dimension) => <CompareDimension key={dimension.key} dimension={dimension} />)}
            </div>
          )}
          {summaryError && <div className="compare-error" role="alert">摘要失败：{summaryError}</div>}
          {summary && (
            <div className="compare-panel summary-panel">
              <div className="panel-title"><span>调查摘要</span><small>{summary.sessionCount} 段会话 · 由后端生成 · 批次 {String(summary.analysisId).slice(0, 8)}</small></div>
              <div className="compare-row">
                <span className="dim-label">共同攻击类型</span>
                <div className="dim-values shared">
                  {summary.commonKinds.length ? summary.commonKinds.map((kind) => <code key={kind}>{kindLabels[kind] || kind}</code>) : <em>无共同类型</em>}
                </div>
              </div>
              <div className="compare-row">
                <span className="dim-label">脱敏客户端</span>
                <div className="dim-values">
                  <code>{summary.clients.consistent ? `一致：${summary.clients.values[0]}` : `不一致（${summary.clients.values.length} 个不同客户端）`}</code>
                </div>
              </div>
              <div className="compare-row">
                <span className="dim-label">规则版本</span>
                <div className="dim-values">
                  <code>{summary.ruleVersions.consistent ? `全部一致：${summary.ruleVersions.values[0]}` : `存在差异：${summary.ruleVersions.values.join("、")}`}</code>
                </div>
              </div>
              <div className="compare-row">
                <span className="dim-label">时间先后</span>
                <div className="dim-values timeline-values">
                  {summary.timeline.map((entry) => (
                    <code key={entry.id}>
                      {entry.id} {entry.start.slice(11, 19)}Z → {entry.end.slice(11, 19)}Z
                      {entry.relationToNext && `　↓ ${entry.relationToNext.type === "overlap" ? "重叠" : "间隔"} ${entry.relationToNext.seconds} 秒`}
                    </code>
                  ))}
                </div>
              </div>
              {[["仅部分节点", summary.partialNodes], ["仅部分证据行", summary.partialLines]].map(([label, items]) => (
                <div className="compare-row" key={label}>
                  <span className="dim-label">{label}</span>
                  <div className="dim-values">
                    {items.length ? items.map((item) => (
                      <code key={String(item.value)}>{label === "仅部分证据行" ? `第 ${item.value} 行` : item.value}：{item.sessions.join("、")}（{item.coverage}）</code>
                    )) : <em>无</em>}
                  </div>
                </div>
              ))}
              <div className="summary-actions">
                <button type="button" onClick={exportMarkdown}>导出 Markdown</button>
              </div>
              {showExport && <pre className="markdown-export" data-testid="markdown-export">{summary.markdown}</pre>}
            </div>
          )}
        </section>

        {result.invalidLines.length > 0 && (
          <section className="invalid-panel">
            <div className="panel-title"><span>无效行明细</span><small>{result.invalidLines.length} 行未纳入分析，点击定位原文</small></div>
            <ul className="invalid-list">
              {result.invalidLines.map((entry) => (
                <li key={entry.line}>
                  <button type="button" onClick={() => locateLine(entry.line)}>第 {entry.line} 行</button>
                  <span className="reason">{entry.reason}</span>
                  <code>{entry.raw}</code>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </section>
  </main>;
}
