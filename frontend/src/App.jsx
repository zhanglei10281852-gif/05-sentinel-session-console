import { useMemo, useRef, useState } from "react";
import { sampleLog, seedResult } from "./sample.js";

const kindLabels = {
  "auth-failure": "认证失败",
  sqli: "SQL 注入",
  xss: "跨站脚本",
  traversal: "路径穿越",
  scanner: "扫描器",
};

function formatClock(iso) {
  return iso.slice(11, 19);
}

function formatDuration(start, end) {
  const seconds = Math.round((new Date(end) - new Date(start)) / 1000);
  if (seconds === 0) return "瞬间";
  if (seconds < 60) return `${seconds} 秒`;
  const minutes = Math.floor(seconds / 60);
  const remain = seconds % 60;
  return remain ? `${minutes} 分 ${remain} 秒` : `${minutes} 分`;
}

function KindBadges({ kinds }) {
  if (!kinds || kinds.length === 0) return <span className="kind normal">正常</span>;
  return (
    <span className="badges">
      {kinds.map((kind) => (
        <span key={kind} className={`badge kind-${kind}`}>
          {kindLabels[kind] || kind}
        </span>
      ))}
    </span>
  );
}

function CompareView({ data, error, onClose }) {
  if (error) {
    return (
      <div className="compare-panel">
        <div className="compare-error">
          <strong>无法生成对比</strong>
          <p>{error}</p>
          <button onClick={onClose}>返回会话时间线</button>
        </div>
      </div>
    );
  }
  if (!data) return null;

  const { a, b, comparison: c } = data;

  const renderKinds = (label, kinds, tone) =>
    kinds.length > 0 ? (
      <li className={`compare-line ${tone}`}>
        <span>{label}</span>
        <span>{kinds.map((k) => kindLabels[k] || k).join("、")}</span>
      </li>
    ) : null;

  const renderNodes = (label, nodes, tone) =>
    nodes.length > 0 ? (
      <li className={`compare-line ${tone}`}>
        <span>{label}</span>
        <span>{nodes.join("、")}</span>
      </li>
    ) : null;

  const renderLines = (label, lines, tone) =>
    lines.length > 0 ? (
      <li className={`compare-line ${tone}`}>
        <span>{label}</span>
        <span>第 {lines.join("、")} 行</span>
      </li>
    ) : null;

  return (
    <div className="compare-panel">
      <div className="compare-head">
        <div className="compare-col">
          <span className="session-id">{a.id}</span>
          <strong>客户端 {a.clientId}</strong>
          <small>{formatClock(a.startTime)} – {formatClock(a.endTime)}</small>
        </div>
        <div className="compare-vs">VS</div>
        <div className="compare-col">
          <span className="session-id">{b.id}</span>
          <strong>客户端 {b.clientId}</strong>
          <small>{formatClock(b.startTime)} – {formatClock(b.endTime)}</small>
        </div>
      </div>

      <div className="compare-section">
        <h4>脱敏客户端标识</h4>
        <ul>
          <li className={`compare-line ${c.clientId.same ? "same" : "diff"}`}>
            <span>{a.id}</span><span>{c.clientId.a}</span>
          </li>
          <li className={`compare-line ${c.clientId.same ? "same" : "diff"}`}>
            <span>{b.id}</span><span>{c.clientId.b}</span>
          </li>
          <li className="compare-note">
            {c.clientId.same ? "两段会话来自同一脱敏客户端" : "两段会话来自不同客户端"}
          </li>
        </ul>
      </div>

      <div className="compare-section">
        <h4>攻击类型</h4>
        <ul>
          {renderKinds("相同类型", c.kinds.same, "same")}
          {renderKinds(`仅 ${a.id} 具有`, c.kinds.aOnly, "a-only")}
          {renderKinds(`仅 ${b.id} 具有`, c.kinds.bOnly, "b-only")}
          {c.kinds.same.length === 0 && c.kinds.aOnly.length === 0 && c.kinds.bOnly.length === 0 && (
            <li className="compare-note">无攻击类型数据</li>
          )}
        </ul>
      </div>

      <div className="compare-section">
        <h4>时间范围</h4>
        <ul>
          <li className="compare-line"><span>{a.id} 起</span><span>{a.startTime}</span></li>
          <li className="compare-line"><span>{a.id} 止</span><span>{a.endTime}</span></li>
          <li className="compare-line"><span>{b.id} 起</span><span>{b.startTime}</span></li>
          <li className="compare-line"><span>{b.id} 止</span><span>{b.endTime}</span></li>
          <li className={`compare-note ${c.timeRange.overlap ? "same" : "diff"}`}>
            {c.timeRange.overlap ? "两段会话时间范围存在重叠" : "两段会话时间范围不重叠"}
          </li>
        </ul>
      </div>

      <div className="compare-section">
        <h4>涉及节点</h4>
        <ul>
          {renderNodes("共同节点", c.nodes.same, "same")}
          {renderNodes(`仅 ${a.id}`, c.nodes.aOnly, "a-only")}
          {renderNodes(`仅 ${b.id}`, c.nodes.bOnly, "b-only")}
          {c.nodes.same.length === 0 && c.nodes.aOnly.length === 0 && c.nodes.bOnly.length === 0 && (
            <li className="compare-note">两段会话均未标注节点</li>
          )}
        </ul>
      </div>

      <div className="compare-section">
        <h4>规则版本</h4>
        <ul>
          <li className={`compare-line ${c.ruleVersion.same ? "same" : "diff"}`}>
            <span>{a.id}</span><span>{c.ruleVersion.a}</span>
          </li>
          <li className={`compare-line ${c.ruleVersion.same ? "same" : "diff"}`}>
            <span>{b.id}</span><span>{c.ruleVersion.b}</span>
          </li>
          <li className="compare-note">
            {c.ruleVersion.same ? "使用相同规则版本" : "规则版本不一致"}
          </li>
        </ul>
      </div>

      <div className="compare-section">
        <h4>证据行</h4>
        <ul>
          {renderLines("共同原始行", c.evidenceLines.same, "same")}
          {renderLines(`仅 ${a.id}`, c.evidenceLines.aOnly, "a-only")}
          {renderLines(`仅 ${b.id}`, c.evidenceLines.bOnly, "b-only")}
        </ul>
      </div>

      <button className="compare-close" onClick={onClose}>关闭对比</button>
    </div>
  );
}

function InvestigationView({ data, error, onClose, onExport }) {
  if (error) {
    return (
      <div className="compare-panel">
        <div className="compare-error">
          <strong>无法生成调查摘要</strong>
          <p>{error}</p>
          <button onClick={onClose}>返回会话时间线</button>
        </div>
      </div>
    );
  }
  if (!data) return null;

  const { findings: f, sessions } = data;

  return (
    <div className="compare-panel investigation-panel">
      <div className="investigation-head">
        <div>
          <h3>多会话调查摘要</h3>
          <small>分析编号 {data.analysisId} · 生成于 {data.generatedAt.slice(11, 19)} UTC · {data.sessionCount} 段会话</small>
        </div>
        <div className="investigation-actions">
          <button className="export-btn" onClick={onExport}>导出 Markdown</button>
          <button className="compare-close" onClick={onClose}>关闭</button>
        </div>
      </div>

      <div className="inv-section">
        <h4>会话概览</h4>
        <div className="inv-table-wrap">
          <table className="inv-table">
            <thead>
              <tr><th>会话</th><th>客户端</th><th>攻击类型</th><th>时间范围 (UTC)</th><th>节点</th><th>证据行</th></tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.id}>
                  <td><span className="session-id">{s.id}</span></td>
                  <td>{s.clientId}</td>
                  <td><KindBadges kinds={s.kinds} /></td>
                  <td className="inv-time">{s.startTime.slice(11, 19)} – {s.endTime.slice(11, 19)}</td>
                  <td>{s.nodes.length ? s.nodes.join("、") : "—"}</td>
                  <td>{s.evidenceLines.join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="inv-grid">
        <div className="inv-section">
          <h4>共同攻击类型</h4>
          {f.commonKinds.length > 0 ? (
            <ul className="inv-list">{f.commonKinds.map((k) => <li key={k} className="same">{kindLabels[k] || k}</li>)}</ul>
          ) : <p className="inv-empty">无共同类型</p>}
          {f.partialKinds.length > 0 && (
            <>
              <h5>仅部分会话出现</h5>
              <ul className="inv-list">
                {f.partialKinds.map((item) => (
                  <li key={item.kind} className="partial">
                    {item.label} <span className="inv-refs">{item.sessions.join("、")}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>

        <div className="inv-section">
          <h4>脱敏客户端一致性</h4>
          <p className={f.clients.consistent ? "inv-same" : "inv-diff"}>
            {f.clients.consistent ? "所有会话来自同一客户端" : "涉及多个不同客户端"}
          </p>
          <ul className="inv-list">
            {f.clients.groups.map((g) => (
              <li key={g.clientId} className="partial">
                {g.clientId} <span className="inv-refs">{g.sessions.join("、")}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="inv-section">
          <h4>节点分布</h4>
          {f.commonNodes.length > 0 ? (
            <ul className="inv-list">{f.commonNodes.map((n) => <li key={n} className="same">{n}（所有会话）</li>)}</ul>
          ) : <p className="inv-empty">无共同节点</p>}
          {f.partialNodes.length > 0 && (
            <ul className="inv-list">
              {f.partialNodes.map((item) => (
                <li key={item.node} className="partial">
                  {item.node} <span className="inv-refs">{item.sessions.join("、")}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="inv-section">
          <h4>规则版本</h4>
          <p className={f.versionsConsistent ? "inv-same" : "inv-diff"}>
            {f.versionsConsistent ? "所有会话使用相同规则版本" : "规则版本不一致"}
          </p>
          <ul className="inv-list">
            {f.ruleVersions.map((v) => (
              <li key={v.version} className="partial">
                {v.version} <span className="inv-refs">{v.sessions.join("、")}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      <div className="inv-section">
        <h4>时间先后关系</h4>
        <ol className="inv-timeline">
          {f.temporalOrder.map((item, i) => (
            <li key={item.id} className={item.overlapsWithNext ? "overlap" : ""}>
              <span className="session-id">{item.id}</span>
              <span className="inv-client">{item.clientId}</span>
              <time>{item.startTime} → {item.endTime}</time>
              <span className="inv-duration">{item.durationSeconds}s</span>
              {item.overlapsWithNext && <span className="inv-overlap-tag">与下一段重叠</span>}
            </li>
          ))}
        </ol>
      </div>

      {(f.commonEvidenceLines.length > 0 || f.partialEvidenceLines.length > 0) && (
        <div className="inv-section">
          <h4>证据行分布</h4>
          {f.commonEvidenceLines.length > 0 && (
            <p className="inv-same">共同证据行：{f.commonEvidenceLines.join(", ")}</p>
          )}
          {f.partialEvidenceLines.length > 0 && (
            <ul className="inv-list compact">
              {f.partialEvidenceLines.map((item) => (
                <li key={item.line} className="partial">
                  第 {item.line} 行 <span className="inv-refs">{item.sessions.join("、")}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

const MAX_SELECT = 4;

export function App() {
  const [text, setText] = useState(sampleLog);
  const [result, setResult] = useState(seedResult);
  const [status, setStatus] = useState("就绪 / 本地样例");
  const [tab, setTab] = useState("sessions");
  const [selected, setSelected] = useState(() => new Set());
  const [comparison, setComparison] = useState(null);
  const [compareError, setCompareError] = useState(null);
  const [comparing, setComparing] = useState(false);
  const [investigation, setInvestigation] = useState(null);
  const [investigateError, setInvestigateError] = useState(null);
  const [investigating, setInvestigating] = useState(false);
  const textareaRef = useRef(null);

  const typeBreakdown = useMemo(
    () => Object.entries(result.summary.byType || {}).sort((a, b) => b[1] - a[1]),
    [result]
  );

  const run = async () => {
    setStatus("正在分析");
    setSelected(new Set());
    setComparison(null);
    setCompareError(null);
    setInvestigation(null);
    setInvestigateError(null);
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text }),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      setResult(data);
      setTab(data.sessions && data.sessions.length ? "sessions" : "events");
      setStatus("完成 / 接口响应");
    } catch (error) {
      setStatus(`离线 / ${error.message}`);
    }
  };

  const toggleSelect = (id) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        if (next.size >= MAX_SELECT) {
          const first = next.values().next().value;
          next.delete(first);
        }
        next.add(id);
      }
      return next;
    });
    setComparison(null);
    setCompareError(null);
    setInvestigation(null);
    setInvestigateError(null);
  };

  const runCompare = async () => {
    if (selected.size !== 2) return;
    const [idA, idB] = Array.from(selected);
    setComparing(true);
    setCompareError(null);
    setComparison(null);
    setStatus("正在对比会话");
    try {
      const response = await fetch("/api/compare", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text, sessionA: idA, sessionB: idB }),
      });
      const data = await response.json();
      if (!response.ok) {
        setCompareError(data.error || `HTTP ${response.status}`);
      } else {
        setComparison(data);
      }
      setTab("compare");
      setStatus("完成 / 接口响应");
    } catch (error) {
      setCompareError(`对比请求失败：${error.message}`);
      setTab("compare");
      setStatus(`离线 / ${error.message}`);
    } finally {
      setComparing(false);
    }
  };

  const locateLine = (lineNumber) => {
    const textarea = textareaRef.current;
    if (!textarea) return;
    const lines = text.split("\n");
    let start = 0;
    for (let i = 0; i < lineNumber - 1; i += 1) {
      start += (lines[i] || "").length + 1;
    }
    const end = start + ((lines[lineNumber - 1] || "").length);
    textarea.focus();
    textarea.setSelectionRange(start, end);
    const lineHeight = 20;
    textarea.scrollTop = Math.max(0, (lineNumber - 1) * lineHeight - textarea.clientHeight / 2);
  };

  const closeCompare = () => {
    setTab("sessions");
    setComparison(null);
    setCompareError(null);
  };

  const runInvestigate = async () => {
    if (selected.size < 2 || selected.size > MAX_SELECT) return;
    const ids = Array.from(selected);
    setInvestigating(true);
    setInvestigateError(null);
    setInvestigation(null);
    setStatus("正在生成调查摘要");
    try {
      const response = await fetch("/api/investigate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text, analysisId: result.analysisId, sessionIds: ids }),
      });
      const data = await response.json();
      if (!response.ok) {
        setInvestigateError(data.error || `HTTP ${response.status}`);
      } else {
        setInvestigation(data);
      }
      setTab("investigate");
      setStatus("完成 / 接口响应");
    } catch (error) {
      setInvestigateError(`调查请求失败：${error.message}`);
      setTab("investigate");
      setStatus(`离线 / ${error.message}`);
    } finally {
      setInvestigating(false);
    }
  };

  const closeInvestigate = () => {
    setTab("sessions");
    setInvestigation(null);
    setInvestigateError(null);
  };

  const exportMarkdown = () => {
    if (!investigation || !investigation.markdown) return;
    const blob = new Blob([investigation.markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `sentinel-investigation-${investigation.analysisId}.md`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const canCompare = selected.size === 2 && !comparing;
  const canInvestigate = selected.size >= 2 && selected.size <= MAX_SELECT && !investigating;
  const tabs = [
    { key: "sessions", label: "会话时间线", count: result.sessions.length },
    { key: "events", label: "逐行证据流", count: result.events.length },
    { key: "invalid", label: "无效行", count: result.invalidLines.length },
  ];
  if (comparison || compareError) {
    tabs.push({ key: "compare", label: "会话对比", count: 2 });
  }
  if (investigation || investigateError) {
    tabs.push({ key: "investigate", label: "调查摘要", count: selected.size || 0 });
  }

  return (
    <main className="console-shell">
      <header className="topbar">
        <div className="brand">
          <span>哨</span>
          <div>
            <h1>哨兵会话控制台</h1>
            <small>会话化访问日志取证 · 本机脱敏</small>
          </div>
        </div>
        <div className="live"><i /> {status}</div>
        <div className="version">规则集 {result.ruleVersion}</div>
      </header>

      <section className="summary-strip">
        <div className="summary-copy">
          <span>当前分析会话</span>
          <strong>边缘流量访问日志</strong>
          <small>按 90 秒滑动窗口还原攻击会话 · 同批脱敏</small>
        </div>
        <div className="metric"><span>已解析</span><b>{result.summary.parsed}</b><small>有效日志行</small></div>
        <div className="metric alert"><span>风险会话</span><b>{result.summary.sessions}</b><small>关联攻击段</small></div>
        <div className="metric"><span>命中事件</span><b>{result.summary.flagged}</b><small>规则命中行</small></div>
        <div className="metric warn"><span>无效输入</span><b>{result.summary.invalid}</b><small>待检查行</small></div>
      </section>

      {typeBreakdown.length > 0 && (
        <section className="type-bar" aria-label="规则版本概览">
          <span className="type-bar-title">规则命中分布</span>
          {typeBreakdown.map(([kind, count]) => (
            <span key={kind} className="type-chip">
              <em className={`dot kind-${kind}`} />
              {kindLabels[kind] || kind} <b>{count}</b>
            </span>
          ))}
          <span className="type-bar-version">规则版本 {result.ruleVersion}</span>
        </section>
      )}

      <section className="workspace">
        <section className="input-panel">
          <div className="panel-title">
            <span>原始访问日志</span>
            <small>支持 Common / Combined · 可选 node 前缀</small>
          </div>
          <textarea
            ref={textareaRef}
            aria-label="原始访问日志"
            value={text}
            onChange={(event) => setText(event.target.value)}
            spellCheck="false"
          />
          <button onClick={run}>运行本地分析 <span>→</span></button>
        </section>

        <section className="result-panel">
          <nav className="tabs" aria-label="结果视图">
            {tabs.map((item) => (
              <button
                key={item.key}
                className={tab === item.key ? "active" : ""}
                onClick={() => setTab(item.key)}
                aria-current={tab === item.key}
              >
                {item.label}
                <em>{item.count}</em>
              </button>
            ))}
          </nav>

          {tab === "sessions" && (
            <div className="session-list">
              {result.sessions.length === 0 && (
                <div className="empty">未关联到攻击会话。切换到「逐行证据流」查看全部记录。</div>
              )}
              {result.sessions.length >= 2 && (
                <div className="compare-bar">
                  <span>
                    {selected.size === 0 && `勾选 2–${MAX_SELECT} 段会话进行对比或调查`}
                    {selected.size === 1 && `已选 1 段，再选 1–${MAX_SELECT - 1} 段`}
                    {selected.size >= 2 && `已选 ${Array.from(selected).join("、")}（${selected.size}/${MAX_SELECT}）`}
                  </span>
                  <div className="action-btns">
                    <button
                      className="compare-btn"
                      disabled={!canCompare}
                      onClick={runCompare}
                    >
                      {comparing ? "对比中…" : "两两对比"}
                    </button>
                    <button
                      className="investigate-btn"
                      disabled={!canInvestigate}
                      onClick={runInvestigate}
                    >
                      {investigating ? "生成中…" : "调查摘要"}
                    </button>
                  </div>
                </div>
              )}
              {result.sessions.map((session) => {
                const isSelected = selected.has(session.id);
                const disabled = !isSelected && selected.size >= MAX_SELECT;
                return (
                  <article
                    key={session.id}
                    className={`session-card${isSelected ? " selected" : ""}${disabled ? " dimmed" : ""}`}
                  >
                    <label className="session-select">
                      <input
                        type="checkbox"
                        checked={isSelected}
                        disabled={disabled}
                        onChange={() => toggleSelect(session.id)}
                        aria-label={`选择会话 ${session.id}`}
                      />
                      <span className="checkbox-mark" />
                    </label>
                    <header className="session-head">
                      <div className="session-title">
                        <span className="session-id">{session.id}</span>
                        <div>
                          <strong>客户端 {session.clientId}</strong>
                          <small>
                            <time>{formatClock(session.startTime)}</time> – <time>{formatClock(session.endTime)}</time>
                            <span> · 持续 {formatDuration(session.startTime, session.endTime)}</span>
                          </small>
                        </div>
                      </div>
                      <KindBadges kinds={session.kinds} />
                    </header>

                    <dl className="session-meta">
                      <div><dt>涉及节点</dt><dd>{session.nodes.length ? session.nodes.join("、") : "未标注节点"}</dd></div>
                      <div><dt>证据请求</dt><dd>{session.requestCount} 条（合并 {session.eventCount} 行原始日志）</dd></div>
                      <div><dt>规则版本</dt><dd>{session.ruleVersion}</dd></div>
                    </dl>

                    <div className="reasons">
                      <span className="reasons-title">判断依据</span>
                      <ul>
                        {session.reasons.map((reason) => <li key={reason}>{reason}</li>)}
                      </ul>
                    </div>

                    <div className="evidence-head">
                      <span>时间</span><span>请求</span><span>判定</span><span>合并证据</span>
                    </div>
                    <div className="evidence-list">
                      {session.evidence.map((item, index) => (
                        <div key={index} className="evidence-row">
                          <time>{formatClock(item.timestamp)}</time>
                          <div className="evidence-req">
                            <strong>{item.method} {item.uri}</strong>
                            <small>HTTP {item.status}</small>
                          </div>
                          <KindBadges kinds={item.kinds} />
                          <div className="evidence-refs">
                            <span className="ref-lines">原始行 {item.lines.join(", ")}</span>
                            <span className="ref-nodes">{item.nodes.length ? item.nodes.join("、") : "无节点标识"}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </article>
                );
              })}
            </div>
          )}

          {tab === "events" && (
            <div className="event-panel">
              <div className="event-head">
                <span>行</span><span>时间</span><span>节点</span><span>来源</span><span>请求</span><span>判定</span>
              </div>
              <div className="event-list">
                {result.events.map((event) => (
                  <article key={event.line} className={event.kinds.length ? "flag" : ""}>
                    <code className="line-no">#{event.line}</code>
                    <time>{formatClock(event.timestamp)}</time>
                    <span className="node-tag">{event.node || "—"}</span>
                    <code>{event.ip}</code>
                    <strong>{event.method} {event.uri}</strong>
                    <KindBadges kinds={event.kinds} />
                  </article>
                ))}
              </div>
            </div>
          )}

          {tab === "invalid" && (
            <div className="invalid-panel">
              {result.invalidLines.length === 0 && (
                <div className="empty">没有格式错误的行，整批解析完整。</div>
              )}
              {result.invalidLines.map((item) => (
                <article key={item.line} className="invalid-card">
                  <div className="invalid-head">
                    <button className="locate" onClick={() => locateLine(item.line)}>定位 #{item.line}</button>
                    <span className="invalid-reason">{item.reason}</span>
                  </div>
                  <code className="invalid-content">{item.content}</code>
                </article>
              ))}
            </div>
          )}

          {tab === "compare" && (
            <CompareView data={comparison} error={compareError} onClose={closeCompare} />
          )}

          {tab === "investigate" && (
            <InvestigationView
              data={investigation}
              error={investigateError}
              onClose={closeInvestigate}
              onExport={exportMarkdown}
            />
          )}
        </section>
      </section>
    </main>
  );
}
