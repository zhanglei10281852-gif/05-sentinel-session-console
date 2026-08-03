import { useMemo, useRef, useState } from "react";
import { sampleLog, seedResult } from "./sample.js";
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
  summarizeSessions,
  toggleCompareSelection,
  toggleInvestigationSelection,
} from "./helpers.js";

export function App() {
  const [text, setText] = useState(sampleLog);
  const [result, setResult] = useState(seedResult);
  const [status, setStatus] = useState("就绪 / 本地样例");
  const [activeSession, setActiveSession] = useState(seedResult.sessions?.[0]?.id || null);
  const [highlightLine, setHighlightLine] = useState(null);
  const [mode, setMode] = useState("compare");
  const [compareIds, setCompareIds] = useState([]);
  const [compareReport, setCompareReport] = useState(null);
  const [compareStatus, setCompareStatus] = useState({ state: "idle", error: "" });
  const [investigateIds, setInvestigateIds] = useState([]);
  const [investigateReport, setInvestigateReport] = useState(null);
  const [investigateStatus, setInvestigateStatus] = useState({ state: "idle", error: "" });
  const textareaRef = useRef(null);

  const safeResult = result || emptyResult();
  const summary = safeResult.summary || emptyResult().summary;
  const sessionMeta = useMemo(() => summarizeSessions(safeResult.sessions), [safeResult]);
  const invalidIndex = useMemo(() => buildInvalidIndex(safeResult.invalidLines), [safeResult]);

  const selectedIds = mode === "compare" ? compareIds : investigateIds;

  const run = async () => {
    setStatus("正在分析");
    setCompareIds([]);
    setCompareReport(null);
    setCompareStatus({ state: "idle", error: "" });
    setInvestigateIds([]);
    setInvestigateReport(null);
    setInvestigateStatus({ state: "idle", error: "" });
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text }),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      setResult(data);
      setActiveSession(data.sessions?.[0]?.id || null);
      setHighlightLine(null);
      setStatus("完成 / 接口响应");
    } catch (error) {
      setStatus(`离线 / ${error.message}`);
    }
  };

  const locateLine = (line) => {
    setHighlightLine(line);
    if (textareaRef.current) {
      const lines = text.split("\n");
      const approx = lines.slice(0, Math.max(0, line - 1)).reduce((acc, value) => acc + value.length + 1, 0);
      textareaRef.current.focus();
      textareaRef.current.setSelectionRange(approx, approx + (lines[line - 1]?.length || 0));
    }
  };

  const active = (safeResult.sessions || []).find((session) => session.id === activeSession) || null;
  const activeEvidence = active ? flattenEvidence(active) : [];

  const onToggleSelect = (id) => {
    if (mode === "compare") {
      const next = toggleCompareSelection(compareIds, id);
      setCompareIds(next);
      if (next.length < 2) {
        setCompareReport(null);
        setCompareStatus({ state: "idle", error: "" });
      }
    } else {
      const next = toggleInvestigationSelection(investigateIds, id);
      setInvestigateIds(next);
      setInvestigateReport(null);
      setInvestigateStatus({ state: "idle", error: "" });
    }
  };

  const switchMode = (nextMode) => {
    setMode(nextMode);
    setCompareReport(null);
    setCompareStatus({ state: "idle", error: "" });
    setInvestigateReport(null);
    setInvestigateStatus({ state: "idle", error: "" });
  };

  const runCompare = async () => {
    if (!canCompare(compareIds, safeResult.analysisId)) return;
    setCompareStatus({ state: "loading", error: "" });
    setCompareReport(null);
    try {
      const response = await fetch("/api/compare", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          analysisId: safeResult.analysisId,
          leftId: compareIds[0],
          rightId: compareIds[1],
        }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
      setCompareReport(data);
      setCompareStatus({ state: "done", error: "" });
    } catch (error) {
      setCompareStatus({ state: "error", error: compareErrorText(error) });
    }
  };

  const runInvestigate = async () => {
    if (!canInvestigate(investigateIds, safeResult.analysisId)) return;
    setInvestigateStatus({ state: "loading", error: "" });
    setInvestigateReport(null);
    try {
      const response = await fetch("/api/investigate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          analysisId: safeResult.analysisId,
          sessionIds: investigateIds,
        }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
      setInvestigateReport(data);
      setInvestigateStatus({ state: "done", error: "" });
    } catch (error) {
      setInvestigateStatus({ state: "error", error: investigationErrorText(error) });
    }
  };

  const exportInvestigation = () => {
    if (!investigateReport?.markdown) return;
    const filename = `sentinel-investigation-${safeResult.analysisId}.md`;
    downloadMarkdown(filename, investigateReport.markdown);
  };

  return (
    <main className="console-shell">
      <header className="topbar">
        <div className="brand">
          <span>哨</span>
          <div>
            <h1>哨兵会话控制台</h1>
            <small>本地访问日志取证 · 多节点会话还原 · 会话对比与调查</small>
          </div>
        </div>
        <div className="live"><i /> {status}</div>
        <div className="version">规则集 {safeResult.ruleVersion}</div>
      </header>

      <section className="summary-strip">
        <div className="summary-copy">
          <span>当前分析会话</span>
          <strong>边缘流量访问日志</strong>
          <small>数据仅在本机处理，不会上传</small>
        </div>
        <div className="metric"><span>已解析</span><b>{summary.parsed}</b><small>有效行</small></div>
        <div className="metric alert"><span>风险请求</span><b>{summary.flagged}</b><small>去重后命中</small></div>
        <div className="metric"><span>攻击会话</span><b>{sessionMeta.count}</b><small>90 秒窗口</small></div>
        <div className="metric"><span>跨节点重复</span><b>{summary.duplicates || 0}</b><small>已合并</small></div>
        <div className="metric warn"><span>无效行</span><b>{summary.invalid || 0}</b><small>格式错误</small></div>
      </section>

      <section className="workspace">
        <section className="input-panel">
          <div className="panel-title"><span>原始访问日志</span><small>支持 Common / Combined，可选行首 [节点] 或 节点| 前缀</small></div>
          <textarea
            ref={textareaRef}
            aria-label="原始访问日志"
            value={text}
            onChange={(event) => setText(event.target.value)}
            spellCheck={false}
          />
          <button onClick={run}>运行本地分析 <span>→</span></button>
        </section>

        <section className="timeline-panel">
          <div className="panel-title">
            <span>会话时间线</span>
            <small>{sessionMeta.count} 段可审计会话 · UTC ISO-8601</small>
          </div>
          <div className="mode-switch" role="tablist" aria-label="会话分析模式">
            <button type="button" role="tab" aria-selected={mode === "compare"} className={mode === "compare" ? "active" : ""} onClick={() => switchMode("compare")}>两会话对比</button>
            <button type="button" role="tab" aria-selected={mode === "investigate"} className={mode === "investigate" ? "active" : ""} onClick={() => switchMode("investigate")}>多会话调查 (2-4)</button>
          </div>
          <div className="compare-bar">
            {mode === "compare" ? (
              <>
                <span className="compare-pick">
                  已选择 <b>{compareIds.length}</b>/2
                  {compareIds.length > 0 && <em>：{compareIds.join(" , ")}</em>}
                </span>
                <button type="button" className="compare-run" disabled={!canCompare(compareIds, safeResult.analysisId)} onClick={runCompare}>对比选中会话</button>
                {compareIds.length > 0 && (
                  <button type="button" className="compare-clear" onClick={() => { setCompareIds([]); setCompareReport(null); setCompareStatus({ state: "idle", error: "" }); }}>清空选择</button>
                )}
              </>
            ) : (
              <>
                <span className="compare-pick">{investigationHint(investigateIds)}<em>{investigateIds.length > 0 ? `：${investigateIds.join(" , ")}` : ""}</em></span>
                <button type="button" className="compare-run" disabled={!canInvestigate(investigateIds, safeResult.analysisId)} onClick={runInvestigate}>生成调查摘要</button>
                {investigateIds.length > 0 && (
                  <button type="button" className="compare-clear" onClick={() => { setInvestigateIds([]); setInvestigateReport(null); setInvestigateStatus({ state: "idle", error: "" }); }}>清空选择</button>
                )}
              </>
            )}
          </div>
          <div className="timeline-list">
            {(safeResult.sessions || []).length === 0 && <div className="empty">暂未发现构成攻击会话的事件</div>}
            {(safeResult.sessions || []).map((session) => {
              const picked = selectedIds.includes(session.id);
              return (
                <div key={session.id} className={`timeline-card ${activeSession === session.id ? "active" : ""} ${picked ? "picked" : ""}`}>
                  <label className="pick-box">
                    <input type="checkbox" checked={picked} onChange={() => onToggleSelect(session.id)} aria-label={`选择会话 ${session.id}`} />
                    <button type="button" className="timeline-main" onClick={() => setActiveSession(session.id)}>
                      <div className="timeline-head">
                        <b>{session.id}</b>
                        <code>{session.client}</code>
                        <span className="timeline-window">{session.start} → {session.end}</span>
                      </div>
                      <div className="timeline-tags">
                        {session.attackTypes.map((kind) => (
                          <span key={kind} className={`tag tag-${kind}`}>{labelForKind(kind)}</span>
                        ))}
                      </div>
                      <div className="timeline-meta">
                        <span>节点 {session.nodes.join(" / ")}</span>
                        <span>证据 {session.evidence.length} 条</span>
                        <span>规则 {session.ruleVersion}</span>
                      </div>
                      <p className="timeline-reason">{session.reason}</p>
                    </button>
                  </label>
                </div>
              );
            })}
          </div>
        </section>
      </section>

      {mode === "compare" ? (
        <section className="compare-panel">
          <div className="panel-title">
            <span>两会话对比</span>
            <small>对比结果由后端根据 analysisId 与会话标识生成，前端不重算规则</small>
          </div>
          {compareStatus.state === "error" && <div className="compare-error">{compareStatus.error}</div>}
          {compareStatus.state === "loading" && <div className="empty">正在生成对比结果…</div>}
          {compareStatus.state === "idle" && !compareReport && <div className="empty">请在上方时间线中勾选两段会话，然后点击「对比选中会话」。</div>}
          {compareReport && <CompareReport report={compareReport} />}
        </section>
      ) : (
        <section className="compare-panel">
          <div className="panel-title">
            <span>多会话调查摘要</span>
            <small>由后端根据 analysisId 与 2-4 个会话标识生成，可导出 Markdown</small>
          </div>
          {investigateStatus.state === "error" && <div className="compare-error">{investigateStatus.error}</div>}
          {investigateStatus.state === "loading" && <div className="empty">正在生成调查摘要…</div>}
          {investigateStatus.state === "idle" && !investigateReport && <div className="empty">请选择 2 到 4 段会话，然后点击「生成调查摘要」。</div>}
          {investigateReport && (
            <InvestigationReport report={investigateReport} onExport={exportInvestigation} />
          )}
        </section>
      )}

      <section className="detail-grid">
        <section className="evidence-panel">
          <div className="panel-title">
            <span>合并证据 · {active ? active.id : "未选择"}</span>
            <small>{active ? `${active.start} 至 ${active.end}` : "选择左侧会话查看明细"}</small>
          </div>
          {active ? (
            <>
              <div className="evidence-head"><span>时间 (UTC)</span><span>请求</span><span>节点 / 行号</span><span>判定依据</span></div>
              <div className="evidence-list">
                {activeEvidence.map((item, index) => (
                  <article key={`${item.timestamp}-${index}`} className={item.kinds.length ? "flag" : ""}>
                    <time>{item.clock}</time>
                    <div className="evidence-request">
                      <strong>{item.method} {item.uri}</strong>
                      <small>HTTP {item.status}</small>
                    </div>
                    <div className="evidence-origin">
                      <span>{item.nodeText}</span>
                      <button type="button" onClick={() => item.lines.forEach(locateLine)}>原始行 {item.lineText}</button>
                    </div>
                    <span className="evidence-kinds">{item.kindText}</span>
                  </article>
                ))}
              </div>
            </>
          ) : <div className="empty">没有可展示的会话证据</div>}
        </section>

        <section className="event-panel">
          <div className="panel-title"><span>逐行证据流</span><small>{(safeResult.events || []).length} 条去重记录</small></div>
          <div className="event-head"><span>时间</span><span>脱敏客户端</span><span>请求</span><span>判定</span></div>
          <div className="event-list">
            {(safeResult.events || []).map((event) => (
              <article key={`${event.timestamp}-${event.lines.join("-")}`} className={event.kinds.length ? "flag" : ""} data-session={event.sessionId || ""}>
                <time>{formatClock(event.timestamp)}</time>
                <code>{event.client}</code>
                <strong>{event.method} {event.uri}<small> · 行 {event.lines.join(", ")} · {event.node}</small></strong>
                <span>{event.kinds.map(labelForKind).join(" / ") || "正常"}</span>
              </article>
            ))}
          </div>
        </section>
      </section>

      <section className="invalid-panel">
        <div className="panel-title"><span>无效行明细定位</span><small>{(safeResult.invalidLines || []).length} 行未能解析</small></div>
        {(safeResult.invalidLines || []).length === 0 ? (
          <div className="empty">本批次没有格式错误的行。</div>
        ) : (
          <div className="invalid-list">
            {safeResult.invalidLines.map((item) => (
              <div key={item.line} className={`invalid-row ${highlightLine === item.line ? "flash" : ""}`}>
                <button type="button" onClick={() => locateLine(item.line)}>定位第 {item.line} 行</button>
                <span className="invalid-node">{item.node ? `节点 ${item.node}` : "未标注节点"}</span>
                <code>{invalidIndex.get(item.line)?.reason || item.reason}</code>
              </div>
            ))}
          </div>
        )}
      </section>
    </main>
  );
}

function InvestigationReport({ report, onExport }) {
  return (
    <div className="compare-wrap">
      <div className="investigate-actions">
        <button type="button" className="compare-run" onClick={onExport}>导出 Markdown 摘要</button>
      </div>
      <ul className="compare-summary">
        {(report.findings || []).map((line, index) => <li key={index}>{line}</li>)}
      </ul>
      <div className="compare-table">
        <CompareRow label="参与会话">
          <div className="investigate-list">
            {report.sessions.map((session) => (
              <span key={session.id} className="compare-same">{session.id} · {session.client}</span>
            ))}
          </div>
        </CompareRow>
        <CompareRow label="共同攻击类型">
          {report.common.attackTypes.length ? (
            <span className="compare-same">相同：{report.common.attackTypes.map(labelForKind).join("、")}</span>
          ) : <span className="compare-none">无共同攻击类型</span>}
        </CompareRow>
        <CompareRow label="共同证据条数">
          <span className="compare-same">{report.common.sharedEvidenceCount} 条请求在所有会话中重复出现</span>
        </CompareRow>
        <CompareRow label="脱敏客户端">
          {report.clientConsistent ? (
            <span className="compare-same">所有会话来自同一客户端 {report.clients[0]}</span>
          ) : (
            <span className="compare-diff-inline">不同：{report.clients.join(" , ")}</span>
          )}
        </CompareRow>
        <CompareRow label="规则版本">
          {report.ruleVersions.length === 1 ? (
            <span className="compare-same">全部使用 {report.ruleVersions[0]}</span>
          ) : (
            <span className="compare-diff-inline">存在 {report.ruleVersions.length} 个版本：{report.ruleVersions.join(" , ")}</span>
          )}
        </CompareRow>
        <CompareRow label="时间先后关系">
          <div className="investigate-timeline">
            {report.timeline.map((item, index) => (
              <div key={item.id}>
                <b>{index + 1}. {item.id}</b>：{item.start} → {item.end}
              </div>
            ))}
            {report.overlaps.map((pair) => (
              <div key={`${pair.left}-${pair.right}`} className={pair.overlap ? "overlap-yes" : "overlap-no"}>
                {pair.left} ↔ {pair.right}：{pair.overlap ? "时间交叠" : `间隔 ${pair.gapSeconds}s`}
              </div>
            ))}
          </div>
        </CompareRow>
        <CompareRow label="仅部分会话出现的节点">
          {report.partial.nodes.length === 0 ? <span className="compare-none">所有节点都覆盖全部会话</span> : (
            <div className="compare-diff">
              {report.partial.nodes.map((item) => (
                <span key={item.node}><b>{item.node}</b>：仅见于 {item.sessions.join(" , ")}</span>
              ))}
            </div>
          )}
        </CompareRow>
        <CompareRow label="仅部分会话出现的证据">
          {report.partial.evidence.length === 0 ? <span className="compare-none">所有证据都在全部会话中重复</span> : (
            <div className="compare-diff">
              {report.partial.evidence.map((item, idx) => (
                <span key={idx}><b>{item.method} {item.uri}</b> → HTTP {item.status}；仅见于 {item.sessions.join(" , ")}</span>
              ))}
            </div>
          )}
        </CompareRow>
      </div>
    </div>
  );
}

function CompareReport({ report }) {
  const { left, right, same, diff, summary: bullets } = report;
  return (
    <div className="compare-wrap">
      <div className="compare-cols">
        <CompareSide title="左侧" side={left} />
        <CompareSide title="右侧" side={right} />
      </div>
      <ul className="compare-summary">
        {(bullets || []).map((line, index) => <li key={index}>{line}</li>)}
      </ul>
      <div className="compare-table">
        <CompareRow label="攻击类型">
          <SameCell values={same.attackTypes.map(labelForKind)} />
          <DiffCell left={diff.attackTypes.leftOnly.map(labelForKind)} right={diff.attackTypes.rightOnly.map(labelForKind)} />
        </CompareRow>
        <CompareRow label="涉及节点">
          <SameCell values={same.nodes} />
          <DiffCell left={diff.nodes.leftOnly} right={diff.nodes.rightOnly} />
        </CompareRow>
        <CompareRow label="规则版本">
          {same.ruleVersion ? <SameCell values={[same.ruleVersion]} /> : <DiffCell left={[diff.ruleVersion.left]} right={[diff.ruleVersion.right]} />}
        </CompareRow>
        <CompareRow label="脱敏客户端">
          {same.client ? <SameCell values={[same.client]} /> : <DiffCell left={[diff.client.left]} right={[diff.client.right]} />}
        </CompareRow>
        <CompareRow label="时间范围">
          <div className="compare-time">
            <div><b>左：</b>{diff.timeRange.left.start} → {diff.timeRange.left.end}（{diff.timeRange.durationSeconds.left}s）</div>
            <div><b>右：</b>{diff.timeRange.right.start} → {diff.timeRange.right.end}（{diff.timeRange.durationSeconds.right}s）</div>
            <div className={diff.timeRange.overlap ? "overlap-yes" : "overlap-no"}>
              {diff.timeRange.overlap ? "时间范围存在交叠" : "时间范围无交叠"}
            </div>
          </div>
        </CompareRow>
        <CompareRow label="证据行">
          <div className="compare-evidence">
            <span>左 {diff.evidence.leftCount} 条 / 右 {diff.evidence.rightCount} 条</span>
            <span>共同 {diff.evidence.sharedCount} 条</span>
            <span>仅左 {diff.evidence.leftOnlyCount} 条 · 仅右 {diff.evidence.rightOnlyCount} 条</span>
          </div>
        </CompareRow>
      </div>
    </div>
  );
}

function CompareSide({ title, side }) {
  return (
    <div className="compare-side">
      <h4>{title} <b>{side.id}</b></h4>
      <div className="compare-side-row"><span>客户端</span><code>{side.client}</code></div>
      <div className="compare-side-row"><span>时间</span><code>{side.start} → {side.end}</code></div>
      <div className="compare-side-row"><span>节点</span><code>{(side.nodes || []).join(" / ") || "—"}</code></div>
      <div className="compare-side-row"><span>规则版本</span><code>{side.ruleVersion}</code></div>
      <div className="compare-side-row"><span>攻击类型</span><code>{(side.attackTypes || []).map(labelForKind).join(" / ") || "—"}</code></div>
      <div className="compare-side-row"><span>证据</span><code>{side.evidenceCount} 条</code></div>
    </div>
  );
}

function CompareRow({ label, children }) {
  return (
    <div className="compare-row">
      <div className="compare-row-label">{label}</div>
      <div className="compare-row-body">{children}</div>
    </div>
  );
}

function SameCell({ values }) {
  if (!values || values.length === 0) return <span className="compare-none">无相同项</span>;
  return <span className="compare-same">相同：{values.join("、")}</span>;
}

function DiffCell({ left, right }) {
  return (
    <div className="compare-diff">
      <span><b>仅左：</b>{left.length ? left.join("、") : "—"}</span>
      <span><b>仅右：</b>{right.length ? right.join("、") : "—"}</span>
    </div>
  );
}
