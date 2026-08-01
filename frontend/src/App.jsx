import { useState } from "react";
import { sampleLog, seedResult } from "./sample.js";

const kindLabels = { "auth-failure": "认证失败", sqli: "SQL 注入", xss: "跨站脚本", traversal: "路径穿越", scanner: "扫描器" };

export function App() {
  const [text, setText] = useState(sampleLog);
  const [result, setResult] = useState(seedResult);
  const [status, setStatus] = useState("就绪 / 本地样例");
  const run = async () => {
    setStatus("正在分析");
    try {
      const response = await fetch("/api/analyze", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ text }) });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      setResult(await response.json());
      setStatus("完成 / 接口响应");
    } catch (error) {
      setStatus(`离线 / ${error.message}`);
    }
  };

  return <main className="console-shell">
    <header className="topbar"><div className="brand"><span>哨</span><div><h1>哨兵会话控制台</h1><small>本地访问日志取证</small></div></div><div className="live"><i /> {status}</div><div className="version">规则集 {result.ruleVersion}</div></header>
    <section className="summary-strip">
      <div className="summary-copy"><span>当前分析会话</span><strong>边缘流量访问日志</strong><small>数据仅在本机处理，不会上传</small></div>
      <div className="metric"><span>已解析</span><b>{result.summary.parsed}</b><small>有效日志行</small></div>
      <div className="metric alert"><span>风险事件</span><b>{result.summary.flagged}</b><small>规则命中</small></div>
      <div className="metric"><span>无效输入</span><b>{result.invalidLines.length}</b><small>待检查行</small></div>
    </section>
    <section className="workspace">
      <section className="input-panel"><div className="panel-title"><span>原始访问日志</span><small>支持 Common / Combined 格式</small></div><textarea aria-label="原始访问日志" value={text} onChange={(event) => setText(event.target.value)} spellCheck="false"/><button onClick={run}>运行本地分析 <span>→</span></button></section>
      <section className="event-panel"><div className="panel-title"><span>事件证据流</span><small>{result.events.length} 条记录</small></div><div className="event-head"><span>时间</span><span>来源 IP</span><span>请求</span><span>判定</span></div><div className="event-list">{result.events.map((event) => <article key={event.line} className={event.kinds.length ? "flag" : ""}><time>{event.timestamp.slice(11, 19)}</time><code>{event.ip}</code><strong>{event.method} {event.uri}</strong><span>{event.kinds.map((kind) => kindLabels[kind] || kind).join(" / ") || "正常"}</span></article>)}</div></section>
    </section>
  </main>;
}
