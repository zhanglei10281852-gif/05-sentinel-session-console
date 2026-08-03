import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App.jsx";
import { sampleLog, seedResult } from "./sample.js";

afterEach(cleanup);
beforeEach(() => vi.restoreAllMocks());

describe("哨兵会话控制台", () => {
  it("初始渲染保留规则版本概览、逐行证据流并展示会话时间线与无效行明细", () => {
    render(<App />);
    expect(screen.getByTestId("rule-version").textContent).toContain(seedResult.ruleVersion);
    expect(screen.getAllByText("会话时间线")).toHaveLength(1);
    expect(screen.getByText(/第 1、2 行 · edge-01 \/ edge-02/)).toBeTruthy();
    expect(screen.getByText("无效行明细")).toBeTruthy();
    expect(screen.getByText(/命中规则 xss/)).toBeTruthy();
  });

  it("点击无效行可定位并选中原文对应行", () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "第 5 行" }));
    const area = screen.getByLabelText("原始访问日志");
    const lines = sampleLog.split("\n");
    const start = lines.slice(0, 4).reduce((sum, row) => sum + row.length + 1, 0);
    expect(document.activeElement).toBe(area);
    expect(area.selectionStart).toBe(start);
    expect(area.selectionEnd).toBe(start + lines[4].length);
    expect(area.scrollTop).toBeGreaterThan(0);
  });

  it("接口失败时进入离线状态且保留当前结果", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("连接被拒绝")));
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /运行本地分析/ }));
    await waitFor(() => expect(screen.getByText(/离线 \/ 连接被拒绝/)).toBeTruthy());
    expect(screen.getByText("会话时间线")).toBeTruthy();
  });

  it("接口成功时更新汇总指标与会话时间线", async () => {
    const payload = {
      ...seedResult,
      summary: { parsed: 1, flagged: 1, sessions: 1, alerts: 1, byType: { sqli: 1 } },
      sessions: [seedResult.sessions[0]],
      invalidLines: [],
    };
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => payload }));
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /运行本地分析/ }));
    await waitFor(() => expect(screen.getByText("完成 / 接口响应")).toBeTruthy());
    expect(screen.queryByText("无效行明细")).toBeNull();
    expect(screen.getByText(/共 1 段会话/)).toBeTruthy();
  });

  const comparisonPayload = {
    analysisId: "seed-analysis",
    sessions: [seedResult.sessions[0], seedResult.sessions[1]],
    dimensions: [
      { key: "kinds", label: "攻击类型", a: ["auth-failure", "xss"], b: ["scanner", "sqli"], shared: [], onlyA: ["auth-failure", "xss"], onlyB: ["scanner", "sqli"] },
      { key: "timeRange", label: "时间范围", a: { start: "2026-08-01T00:41:03Z", end: "2026-08-01T00:41:50Z", durationSeconds: 47 }, b: { start: "2026-08-01T00:43:00Z", end: "2026-08-01T00:43:00Z", durationSeconds: 0 }, overlap: false, overlapSeconds: 0, gapSeconds: 70 },
      { key: "nodes", label: "涉及节点", a: ["edge-01", "edge-02"], b: ["edge-02"], shared: ["edge-02"], onlyA: ["edge-01"], onlyB: [] },
      { key: "ruleVersions", label: "规则版本", a: ["2026.08-baseline"], b: ["2026.08-baseline"], shared: ["2026.08-baseline"], onlyA: [], onlyB: [] },
      { key: "lines", label: "证据行", a: [1, 2, 3], b: [4], shared: [], onlyA: [1, 2, 3], onlyB: [4] },
      { key: "clients", label: "脱敏客户端", a: ["ip_seed00a01"], b: ["ip_seed00c03"], shared: [], onlyA: ["ip_seed00a01"], onlyB: ["ip_seed00c03"] },
    ],
  };

  const selectBothSessions = () => {
    fireEvent.click(screen.getByLabelText("选择 sess-001 加入对比"));
    fireEvent.click(screen.getByLabelText("选择 sess-002 加入对比"));
  };

  it("仅攻击会话可勾选，且对比按钮需选满两段才可用", () => {
    render(<App />);
    expect(screen.getAllByRole("checkbox")).toHaveLength(2); // 样例中两段攻击会话可选，无其他勾选框
    expect(screen.queryByRole("button", { name: "对比所选会话" })).toBeNull();
    fireEvent.click(screen.getByLabelText("选择 sess-001 加入对比"));
    const button = screen.getByRole("button", { name: "对比所选会话" });
    expect(button.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText("选择 sess-002 加入对比"));
    expect(button.disabled).toBe(false);
  });

  it("选中两段攻击会话后展示后端生成的对比维度", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => comparisonPayload }));
    render(<App />);
    selectBothSessions();
    fireEvent.click(screen.getByRole("button", { name: "对比所选会话" }));
    await waitFor(() => expect(screen.getByText("会话对比")).toBeTruthy());
    expect(fetch).toHaveBeenCalledWith("/api/compare", expect.objectContaining({
      body: JSON.stringify({ sessions: [{ analysisId: "seed-analysis", id: "sess-001" }, { analysisId: "seed-analysis", id: "sess-002" }] }),
    }));
    expect(screen.getAllByText("仅会话 A")).toHaveLength(5);
    expect(screen.getAllByText("共有")).toHaveLength(5);
    expect(screen.getAllByText("SQL 注入").length).toBeGreaterThan(0);
    expect(screen.getByText("相隔 70 秒")).toBeTruthy();
    expect(screen.getAllByText("edge-01").length).toBeGreaterThan(0);
  });

  it("会话不存在或跨批次时显示后端返回的错误而不是空对比", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({
      ok: false, status: 404,
      json: async () => ({ error: "会话 sess-009 不存在于分析批次 seed-analysis（可能来自另一批分析）" }),
    }));
    render(<App />);
    selectBothSessions();
    fireEvent.click(screen.getByRole("button", { name: "对比所选会话" }));
    await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
    expect(screen.getByRole("alert").textContent).toContain("sess-009 不存在");
    expect(screen.queryByText("会话对比")).toBeNull();
  });

  it("重新分析后清空选择与对比结果", async () => {
    vi.stubGlobal("fetch", vi.fn()
      .mockResolvedValueOnce({ ok: true, json: async () => comparisonPayload })
      .mockResolvedValueOnce({ ok: true, json: async () => seedResult }));
    render(<App />);
    selectBothSessions();
    fireEvent.click(screen.getByRole("button", { name: "对比所选会话" }));
    await waitFor(() => expect(screen.getByText("会话对比")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: /运行本地分析/ }));
    await waitFor(() => expect(screen.queryByText("会话对比")).toBeNull());
    expect(screen.getAllByRole("checkbox")).toHaveLength(2);
    expect(screen.getByLabelText("选择 sess-001 加入对比").checked).toBe(false);
  });

  const summaryPayload = {
    analysisId: "seed-analysis",
    sessionIds: ["sess-001", "sess-002"],
    sessionCount: 2,
    commonKinds: [],
    partialNodes: [{ value: "edge-01", sessions: ["sess-001"], coverage: "1/2" }],
    partialLines: [{ value: 4, sessions: ["sess-002"], coverage: "1/2" }],
    timeline: [
      { id: "sess-001", start: "2026-08-01T00:41:03Z", end: "2026-08-01T00:41:50Z", durationSeconds: 47, relationToNext: { type: "gap", seconds: 70 } },
      { id: "sess-002", start: "2026-08-01T00:43:00Z", end: "2026-08-01T00:43:00Z", durationSeconds: 0 },
    ],
    ruleVersions: { consistent: true, values: ["2026.08-baseline"], bySession: [] },
    clients: { consistent: false, values: ["ip_seed00a01", "ip_seed00c03"], bySession: [] },
    sessions: [seedResult.sessions[0], seedResult.sessions[1]],
    markdown: "# 调查摘要（批次 seed-analysis）\n- 会话数量：2\n## 会话时间线\n",
  };

  it("选中两段会话后可查看后端生成的调查摘要", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => summaryPayload }));
    render(<App />);
    fireEvent.click(screen.getByLabelText("选择 sess-001 加入对比"));
    expect(screen.getByRole("button", { name: "调查摘要" }).disabled).toBe(true);
    fireEvent.click(screen.getByLabelText("选择 sess-002 加入对比"));
    fireEvent.click(screen.getByRole("button", { name: "调查摘要" }));
    await waitFor(() => expect(screen.getByText("共同攻击类型")).toBeTruthy());
    expect(fetch).toHaveBeenCalledWith("/api/summary", expect.objectContaining({
      body: JSON.stringify({ sessions: [{ analysisId: "seed-analysis", id: "sess-001" }, { analysisId: "seed-analysis", id: "sess-002" }] }),
    }));
    expect(screen.getByText("无共同类型")).toBeTruthy();
    expect(screen.getByText("不一致（2 个不同客户端）")).toBeTruthy();
    expect(screen.getByText("全部一致：2026.08-baseline")).toBeTruthy();
    expect(screen.getByText(/间隔 70 秒/)).toBeTruthy();
    expect(screen.getByText("edge-01：sess-001（1/2）")).toBeTruthy();
    expect(screen.getByText("第 4 行：sess-002（1/2）")).toBeTruthy();
  });

  it("导出按钮展示后端生成的 Markdown 原文", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => summaryPayload }));
    render(<App />);
    selectBothSessions();
    fireEvent.click(screen.getByRole("button", { name: "调查摘要" }));
    await waitFor(() => expect(screen.getByText("共同攻击类型")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "导出 Markdown" }));
    expect(screen.getByTestId("markdown-export").textContent).toContain("# 调查摘要（批次 seed-analysis）");
  });

  it("摘要接口报错时显示错误而不是空摘要", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({
      ok: false, status: 422,
      json: async () => ({ error: "所选会话来自不同的分析批次，无法生成摘要" }),
    }));
    render(<App />);
    selectBothSessions();
    fireEvent.click(screen.getByRole("button", { name: "调查摘要" }));
    await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
    expect(screen.getByRole("alert").textContent).toContain("不同的分析批次");
    expect(screen.queryByText("共同攻击类型")).toBeNull();
  });
});
