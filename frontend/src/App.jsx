import { useMemo, useState } from "react";
import { sampleLog, seedResult } from "./sample.js";
import {
  labelKind,
  labelKinds,
  clockTime,
  sessionSpanSeconds,
  sessionLineNumbers,
  sourceSummary,
  normalizeResult,
  canCompare,
  selectionError,
  describeShared,
  describeLines,
  toggleSelection,
  canSummarize,
  summarySelectionError,
  summaryFilename,
  describeMembership,
  SUMMARY_MIN,
  SUMMARY_MAX,
} from "./logic.js";

export function App() {
  const [text, setText] = useState(sampleLog);
  const [raw, setRaw] = useState(seedResult);
  const [status, setStatus] = useState("就绪 / 本地样例");
  const [selA, setSelA] = useState("");
  const [selB, setSelB] = useState("");
  const [comparison, setComparison] = useState(null);
  const [compareError, setCompareError] = useState("");
  const [picks, setPicks] = useState([]);
  const [summary, setSummary] = useState(null);
  const [summaryError, setSummaryError] = useState("");
  const result = useMemo(() => normalizeResult(raw), [raw]);

  const resetCompare = () => {
    setSelA("");
    setSelB("");
    setComparison(null);
    setCompareError("");
    setPicks([]);
    setSummary(null);
    setSummaryError("");
  };

  const run = async () => {
    setStatus("正在分析");
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text }),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      setRaw(await response.json());
      resetCompare();
      setStatus("完成 / 接口响应");
    } catch (error) {
      setStatus(`离线 / ${error.message}`);
    }
  };

  const compare = async () => {
    const localError = selectionError(selA, selB);
    if (localError) {
      setComparison(null);
      setCompareError(localError);
      return;
    }
    setCompareError("");
    try {
      const response = await fetch("/api/compare", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ sessions: result.sessions, a: selA, b: selB }),
      });
      const data = await response.json();
      if (!response.ok) {
        setComparison(null);
        setCompareError(data.error || `对比失败 (HTTP ${response.status})`);
        return;
      }
      setComparison(data);
    } catch (error) {
      setComparison(null);
      setCompareError(`离线 / ${error.message}`);
    }
  };

  const togglePick = (id) => {
    setPicks((current) => toggleSelection(current, id));
    setSummary(null);
    setSummaryError("");
  };

  const summarize = async () => {
    const localError = summarySelectionError(picks);
    if (localError) {
      setSummary(null);
      setSummaryError(localError);
      return;
    }
    setSummaryError("");
    try {
      const response = await fetch("/api/summary", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ sessions: result.sessions, ids: picks, analysisId: result.analysisId }),
      });
      const data = await response.json();
      if (!response.ok) {
        setSummary(null);
        setSummaryError(data.error || `生成摘要失败 (HTTP ${response.status})`);
        return;
      }
      setSummary(data);
    } catch (error) {
      setSummary(null);
      setSummaryError(`离线 / ${error.message}`);
    }
  };

  const exportMarkdown = () => {
    if (!summary || !summary.markdown) return;
    const blob = new Blob([summary.markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = summaryFilename(summary.analysisId);
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return <main className="console-shell">
    <header className="topbar">
      <div className="brand"><span>哨</span><div><h1>哨兵会话控制台</h1><small>本地访问日志取证</small></div></div>
      <div className="live"><i /> {status}</div>
      <div className="version">规则集 {result.ruleVersion} · 窗口 {result.windowSeconds}s</div>
    </header>

    <section className="summary-strip">
      <div className="summary-copy"><span>当前分析会话</span><strong>边缘流量访问日志</strong><small>数据仅在本机处理，不会上传</small></div>
      <div className="metric"><span>已解析</span><b>{result.summary.parsed}</b><small>有效日志行</small></div>
      <div className="metric alert"><span>风险事件</span><b>{result.summary.flagged}</b><small>规则命中</small></div>
      <div className="metric"><span>关联会话</span><b>{result.summary.sessions}</b><small>{result.summary.nodes} 个节点</small></div>
      <div className="metric"><span>无效输入</span><b>{result.invalidLines.length}</b><small>待检查行</small></div>
    </section>

    <section className="workspace">
      <section className="input-panel">
        <div className="panel-title"><span>原始访问日志</span><small>支持 Common / Combined · 可含节点编号</small></div>
        <textarea aria-label="原始访问日志" value={text} onChange={(event) => setText(event.target.value)} spellCheck="false" />
        <button onClick={run}>运行本地分析 <span>→</span></button>
      </section>

      <section className="output-column">
        <section className="session-panel">
          <div className="panel-title"><span>会话时间线</span><small>{result.sessions.length} 段可审计会话</small></div>
          <div className="session-list">
            {result.sessions.length === 0 && <p className="empty">未关联到攻击会话</p>}
            {result.sessions.map((session) => <article key={session.id} className="session-card">
              <div className="session-head">
                <strong>{session.id}</strong>
                <code>{session.client}</code>
                <span className="types">{labelKinds(session.attackTypes)}</span>
              </div>
              <div className="session-meta">
                <span>{clockTime(session.start)} → {clockTime(session.end)}</span>
                <span>{sessionSpanSeconds(session)}s</span>
                <span>节点 {session.nodes.join("、")}</span>
                <span>规则 {session.ruleVersion}</span>
              </div>
              <ul className="basis">
                {session.basis.map((item) => <li key={item.kind}>
                  <em>{labelKind(item.kind)}</em>：{item.indicators.join("、")}
                </li>)}
              </ul>
              <div className="merged-evidence">
                {session.evidence.map((alert, index) => <div key={index} className={`merged-row${alert.kinds.length ? " flag" : ""}`}>
                  <time>{clockTime(alert.timestamp)}</time>
                  <strong>{alert.method} {alert.uri}</strong>
                  <span className="verdict">{labelKinds(alert.kinds)}</span>
                  <small className="sources">{sourceSummary(alert.sources)}</small>
                </div>)}
              </div>
              <div className="session-lines">证据行号：{sessionLineNumbers(session).map((line) => `#${line}`).join(" ")}</div>
            </article>)}
          </div>
        </section>

        <section className="compare-panel">
          <div className="panel-title"><span>会话对比</span><small>选择两段会话查看异同</small></div>
          <div className="compare-controls">
            <label>
              会话 A
              <select aria-label="会话 A" value={selA} onChange={(event) => setSelA(event.target.value)}>
                <option value="">未选择</option>
                {result.sessions.map((session) => <option key={session.id} value={session.id}>{session.id} · {session.client}</option>)}
              </select>
            </label>
            <label>
              会话 B
              <select aria-label="会话 B" value={selB} onChange={(event) => setSelB(event.target.value)}>
                <option value="">未选择</option>
                {result.sessions.map((session) => <option key={session.id} value={session.id}>{session.id} · {session.client}</option>)}
              </select>
            </label>
            <button className="compare-run" onClick={compare} disabled={!canCompare(selA, selB)}>对比</button>
          </div>

          {compareError && <p className="compare-error" role="alert">{compareError}</p>}

          {comparison && !compareError && <div className="compare-result">
            <div className="compare-caption">
              <strong>{comparison.a.id}</strong> {comparison.a.client}
              <span>vs</span>
              <strong>{comparison.b.id}</strong> {comparison.b.client}
            </div>
            {(() => {
              const types = describeShared(comparison.attackTypes, labelKind);
              const nodes = describeShared(comparison.nodes);
              const lines = describeLines(comparison.evidenceLines);
              return <div className="compare-grid">
                <div className="compare-row head"><span>维度</span><span>相同</span><span>仅 A</span><span>仅 B</span></div>
                <div className="compare-row"><span>攻击类型</span><em className="same">{types.shared}</em><em>{types.onlyA}</em><em>{types.onlyB}</em></div>
                <div className="compare-row"><span>涉及节点</span><em className="same">{nodes.shared}</em><em>{nodes.onlyA}</em><em>{nodes.onlyB}</em></div>
                <div className="compare-row"><span>证据行</span><em className="same">{lines.shared}</em><em>{lines.onlyA}</em><em>{lines.onlyB}</em></div>
              </div>;
            })()}
            <ul className="compare-facts">
              <li className={comparison.client.same ? "match" : "diff"}>脱敏客户端：{comparison.client.same ? `一致（${comparison.client.a}）` : `不同（A ${comparison.client.a} / B ${comparison.client.b}）`}</li>
              <li className={comparison.ruleVersion.same ? "match" : "diff"}>规则版本：{comparison.ruleVersion.same ? `一致（${comparison.ruleVersion.a}）` : `不同（A ${comparison.ruleVersion.a} / B ${comparison.ruleVersion.b}）`}</li>
              <li className={comparison.timeRange.overlaps ? "match" : "diff"}>时间范围：{comparison.timeRange.overlaps ? `重叠 ${comparison.timeRange.overlapSeconds}s` : "无重叠"}（A {clockTime(comparison.a.start)}–{clockTime(comparison.a.end)} / B {clockTime(comparison.b.start)}–{clockTime(comparison.b.end)}）</li>
            </ul>
          </div>}
        </section>

        <section className="summary-panel">
          <div className="panel-title"><span>多会话调查摘要</span><small>勾选 {SUMMARY_MIN}–{SUMMARY_MAX} 段会话</small></div>
          <div className="summary-picks">
            {result.sessions.length === 0 && <p className="empty">暂无可选会话</p>}
            {result.sessions.map((session) => {
              const active = picks.includes(session.id);
              const full = !active && picks.length >= SUMMARY_MAX;
              return <button
                key={session.id}
                type="button"
                className={`pick${active ? " active" : ""}`}
                aria-pressed={active}
                disabled={full}
                onClick={() => togglePick(session.id)}
              >{session.id} · {session.client}</button>;
            })}
          </div>
          <div className="summary-actions">
            <button className="summary-run" onClick={summarize} disabled={!canSummarize(picks)}>生成摘要（已选 {picks.length}）</button>
            <button className="summary-export" onClick={exportMarkdown} disabled={!summary}>导出 Markdown</button>
          </div>

          {summaryError && <p className="compare-error" role="alert">{summaryError}</p>}

          {summary && !summaryError && <div className="summary-result">
            <ul className="compare-facts">
              <li className={summary.ruleVersion.same ? "match" : "diff"}>规则版本：{summary.ruleVersion.same ? `一致（${summary.ruleVersion.versions.join("、")}）` : `存在差异（${summary.ruleVersion.versions.join("、")}）`}</li>
              <li className={summary.client.same ? "match" : "diff"}>脱敏客户端：{summary.client.same ? `一致（${summary.client.clients.join("、")}）` : `不一致（${summary.client.clients.join("、")}）`}</li>
            </ul>
            {(() => {
              const types = describeMembership(summary.attackTypes, labelKind);
              const nodes = describeMembership(summary.nodes);
              const lines = describeMembership(summary.evidenceLines, (n) => `#${n}`);
              const block = (title, data) => <div className="summary-set">
                <div className="summary-set-title">{title}</div>
                <div className="summary-common">共同：{data.common}</div>
                {data.partial.length > 0 && <ul className="summary-partial">
                  {data.partial.map((item, index) => <li key={index}>{item.label}<span>（{item.sessions}）</span></li>)}
                </ul>}
              </div>;
              return <div className="summary-sets">
                {block("共同攻击类型", types)}
                {block("涉及节点", nodes)}
                {block("证据行", lines)}
              </div>;
            })()}
            <div className="summary-timeline">
              <div className="summary-set-title">时间先后关系</div>
              {summary.timeline.map((step) => <div key={step.id} className="timeline-step">
                <time>{clockTime(step.start)}</time>
                <strong>{step.id}</strong>
                <code>{step.client}</code>
                <span>{step.relation === "start" ? "起点" : step.relation === "overlap" ? `重叠 ${step.overlapSeconds}s` : `距前 ${step.gapSeconds}s`}</span>
              </div>)}
            </div>
          </div>}
        </section>

        <section className="event-panel">
          <div className="panel-title"><span>逐行证据流</span><small>{result.events.length} 条记录</small></div>
          <div className="event-head"><span>时间</span><span>节点</span><span>来源 IP</span><span>请求</span><span>判定</span></div>
          <div className="event-list">
            {result.events.map((event) => <article key={`${event.node}-${event.line}`} className={event.kinds.length ? "flag" : ""}>
              <time>{clockTime(event.timestamp)}</time>
              <em className="node">{event.node}</em>
              <code>{event.ip}</code>
              <strong>{event.method} {event.uri}</strong>
              <span>{labelKinds(event.kinds)}</span>
            </article>)}
          </div>
        </section>

        <section className="invalid-panel">
          <div className="panel-title"><span>无效行明细</span><small>{result.invalidLines.length} 行需人工核对</small></div>
          <div className="invalid-list">
            {result.invalidLines.length === 0 && <p className="empty">全部日志行均已识别</p>}
            {result.invalidLines.map((item) => <div key={item.line} className="invalid-row">
              <b>#{item.line}</b>
              <span className="reason">{item.reason}</span>
              <code className="content">{item.content}</code>
            </div>)}
          </div>
        </section>
      </section>
    </section>
  </main>;
}
