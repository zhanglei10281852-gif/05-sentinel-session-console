import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App.jsx";

describe("App 关键状态", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("渲染会话时间线、合并证据、节点与判断依据", () => {
    render(<App />);

    expect(screen.getByText("会话时间线")).toBeInTheDocument();
    expect(screen.getByText("S1")).toBeInTheDocument();
    expect(screen.getByText(/客户端 IP-1/)).toBeInTheDocument();
    expect(screen.getAllByText("SQL 注入").length).toBeGreaterThan(0);
    expect(screen.getAllByText("扫描器").length).toBeGreaterThan(0);

    expect(screen.getByText("原始行 1, 2")).toBeInTheDocument();
    expect(screen.getAllByText("node1、node2").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/持续/).length).toBeGreaterThan(0);

    expect(screen.getByText(/union select/)).toBeInTheDocument();
    expect(screen.getAllByText(/sqlmap/).length).toBeGreaterThan(0);
  });

  it("顶栏与概览展示规则版本和脱敏后的指标", () => {
    render(<App />);
    expect(screen.getByText("规则集 2026.08-session")).toBeInTheDocument();
    expect(screen.getAllByText("2026.08-session").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/IP-1/).length).toBeGreaterThan(0);
  });

  it("切换到逐行证据流显示节点与行号", () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /逐行证据流/ }));

    expect(screen.getByText("#4")).toBeInTheDocument();
    expect(screen.getAllByText("node1").length).toBeGreaterThan(0);
    expect(screen.getByText("IP-2")).toBeInTheDocument();
  });

  it("无效行可定位到原始日志对应行", () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /无效行/ }));

    const locateButton = screen.getByRole("button", { name: "定位 #5" });
    expect(locateButton).toBeInTheDocument();
    expect(screen.getByText("无法识别的日志格式")).toBeInTheDocument();

    fireEvent.click(locateButton);
    const textarea = screen.getByLabelText("原始访问日志");
    expect(textarea).toHaveFocus();
    const selected = textarea.value.substring(textarea.selectionStart, textarea.selectionEnd);
    expect(selected).toBe("this line is broken");
  });

  it("选择两段会话后可发起对比，后端返回差异并渲染", async () => {
    const fakeCompare = {
      ruleVersion: "2026.08-session",
      a: {
        id: "S1", clientId: "IP-1", kinds: ["sqli", "auth-failure"],
        nodes: ["node1"], ruleVersion: "2026.08-session",
        startTime: "2026-08-01T00:41:03Z", endTime: "2026-08-01T00:42:40Z",
        reasons: [], evidenceLines: [1, 2, 3, 6], requestCount: 3, eventCount: 4,
      },
      b: {
        id: "S2", clientId: "IP-3", kinds: ["traversal", "auth-failure"],
        nodes: ["node1", "node2"], ruleVersion: "2026.08-session",
        startTime: "2026-08-01T01:05:11Z", endTime: "2026-08-01T01:05:48Z",
        reasons: [], evidenceLines: [7, 8, 9], requestCount: 2, eventCount: 3,
      },
      comparison: {
        clientId: { same: false, a: "IP-1", b: "IP-3" },
        kinds: { same: ["auth-failure"], aOnly: ["sqli"], bOnly: ["traversal"] },
        nodes: { same: ["node1"], aOnly: [], bOnly: ["node2"] },
        ruleVersion: { same: true, a: "2026.08-session", b: "2026.08-session" },
        timeRange: {
          aStart: "2026-08-01T00:41:03Z", aEnd: "2026-08-01T00:42:40Z",
          bStart: "2026-08-01T01:05:11Z", bEnd: "2026-08-01T01:05:48Z", overlap: false,
        },
        evidenceLines: { same: [], aOnly: [1, 2, 3, 6], bOnly: [7, 8, 9] },
      },
    };

    const fetchMock = vi.spyOn(global, "fetch").mockResolvedValue({
      ok: true,
      json: async () => fakeCompare,
    });

    render(<App />);

    const checkboxes = screen.getAllByRole("checkbox");
    expect(checkboxes.length).toBe(4);

    fireEvent.click(checkboxes[0]);
    fireEvent.click(checkboxes[1]);

    const compareBtn = screen.getByRole("button", { name: "两两对比" });
    expect(compareBtn).not.toBeDisabled();
    fireEvent.click(compareBtn);

    await waitFor(() => {
      expect(screen.getByText("会话对比")).toBeInTheDocument();
    });

    expect(fetchMock).toHaveBeenCalledWith(
      "/api/compare",
      expect.objectContaining({ method: "POST" })
    );
    expect(screen.getByText("两段会话来自不同客户端")).toBeInTheDocument();
    expect(screen.getAllByText("SQL 注入").length).toBeGreaterThan(0);
    expect(screen.getAllByText("路径穿越").length).toBeGreaterThan(0);
    expect(screen.getByText(/第 1、2、3、6 行/)).toBeInTheDocument();
    expect(screen.getByText(/第 7、8、9 行/)).toBeInTheDocument();
  });

  it("对比后端返回会话不存在时显示清楚错误", async () => {
    const fetchMock = vi.spyOn(global, "fetch").mockResolvedValue({
      ok: false,
      json: async () => ({
        error: "会话 S9 不存在于当前分析批次中。当前批次可用会话：S1, S2",
        sessionId: "S9",
        available: ["S1", "S2"],
      }),
    });

    render(<App />);
    const checkboxes = screen.getAllByRole("checkbox");
    fireEvent.click(checkboxes[0]);
    fireEvent.click(checkboxes[1]);
    fireEvent.click(screen.getByRole("button", { name: "两两对比" }));

    await waitFor(() => {
      expect(screen.getByText("无法生成对比")).toBeInTheDocument();
    });
    expect(screen.getByText(/S9 不存在/)).toBeInTheDocument();
    expect(screen.getByText(/S1, S2/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "返回会话时间线" })).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalled();
  });

  it("选中两段会话前对比按钮禁用，选中后启用，调查按钮 2-4 段可用", () => {
    render(<App />);
    const checkboxes = screen.getAllByRole("checkbox");
    expect(checkboxes.length).toBe(4);

    expect(screen.getByRole("button", { name: "两两对比" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "调查摘要" })).toBeDisabled();

    fireEvent.click(checkboxes[0]);
    expect(screen.getByRole("button", { name: "两两对比" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "调查摘要" })).toBeDisabled();

    fireEvent.click(checkboxes[1]);
    expect(checkboxes[0]).toBeChecked();
    expect(checkboxes[1]).toBeChecked();
    expect(screen.getByRole("button", { name: "两两对比" })).not.toBeDisabled();
    expect(screen.getByRole("button", { name: "调查摘要" })).not.toBeDisabled();

    fireEvent.click(checkboxes[2]);
    fireEvent.click(checkboxes[3]);
    expect(screen.getByRole("button", { name: "两两对比" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "调查摘要" })).not.toBeDisabled();
  });

  it("点击运行后调用接口并渲染返回的会话", async () => {
    const fakeResult = {
      analysisId: "testabc123",
      ruleVersion: "2026.08-test",
      summary: { parsed: 1, flagged: 1, sessions: 1, invalid: 0, byType: { sqli: 1 } },
      sessions: [
        {
          id: "S9",
          clientId: "IP-9",
          kinds: ["sqli"],
          reasons: ["命中SQL 注入特征：union select"],
          startTime: "2026-08-01T00:00:00Z",
          endTime: "2026-08-01T00:00:00Z",
          nodes: ["node9"],
          ruleVersion: "2026.08-test",
          eventCount: 1,
          requestCount: 1,
          evidence: [
            {
              lines: [7],
              nodes: ["node9"],
              timestamp: "2026-08-01T00:00:00Z",
              method: "GET",
              uri: "/pwn?x=1",
              status: 403,
              kinds: ["sqli"],
            },
          ],
        },
      ],
      events: [
        { line: 7, node: "node9", ip: "IP-9", timestamp: "2026-08-01T00:00:00Z", method: "GET", uri: "/pwn?x=1", status: 403, kinds: ["sqli"] },
      ],
      invalidLines: [],
    };

    const fetchMock = vi.spyOn(global, "fetch").mockResolvedValue({
      ok: true,
      json: async () => fakeResult,
    });

    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /运行本地分析/ }));

    await waitFor(() => {
      expect(screen.getByText("S9")).toBeInTheDocument();
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/\/pwn\?x=1/)).toBeInTheDocument();
    expect(screen.getAllByText("node9").length).toBeGreaterThan(0);
  });

  it("选择三段会话后点击调查摘要，调用后端并渲染共同/部分发现", async () => {
    const fakeInvestigation = {
      analysisId: "abc123456789",
      ruleVersion: "2026.08-session",
      generatedAt: "2026-08-03T06:00:00Z",
      sessionCount: 3,
      sessions: [
        { id: "S1", clientId: "IP-1", kinds: ["auth-failure", "sqli"], nodes: ["node1"], ruleVersion: "2026.08-session", startTime: "2026-08-01T00:41:03Z", endTime: "2026-08-01T00:42:40Z", reasons: [], evidenceLines: [1, 2, 3], requestCount: 3, eventCount: 4 },
        { id: "S2", clientId: "IP-2", kinds: ["auth-failure", "xss"], nodes: ["node1", "node2"], ruleVersion: "2026.08-session", startTime: "2026-08-01T01:05:11Z", endTime: "2026-08-01T01:05:48Z", reasons: [], evidenceLines: [7, 8], requestCount: 2, eventCount: 2 },
        { id: "S3", clientId: "IP-3", kinds: ["auth-failure", "scanner"], nodes: ["node4"], ruleVersion: "2026.08-session", startTime: "2026-08-01T01:30:00Z", endTime: "2026-08-01T01:31:45Z", reasons: [], evidenceLines: [10, 11], requestCount: 2, eventCount: 2 },
      ],
      findings: {
        commonKinds: ["auth-failure"],
        partialKinds: [
          { kind: "sqli", label: "SQL 注入", sessions: ["S1"] },
          { kind: "xss", label: "跨站脚本", sessions: ["S2"] },
          { kind: "scanner", label: "扫描器", sessions: ["S3"] },
        ],
        commonNodes: [],
        partialNodes: [
          { node: "node1", sessions: ["S1", "S2"] },
          { node: "node2", sessions: ["S2"] },
          { node: "node4", sessions: ["S3"] },
        ],
        commonEvidenceLines: [],
        partialEvidenceLines: [
          { line: 1, sessions: ["S1"] },
          { line: 7, sessions: ["S2"] },
        ],
        temporalOrder: [
          { id: "S1", clientId: "IP-1", startTime: "2026-08-01T00:41:03Z", endTime: "2026-08-01T00:42:40Z", durationSeconds: 97, overlapsWithNext: false },
          { id: "S2", clientId: "IP-2", startTime: "2026-08-01T01:05:11Z", endTime: "2026-08-01T01:05:48Z", durationSeconds: 37, overlapsWithNext: false },
          { id: "S3", clientId: "IP-3", startTime: "2026-08-01T01:30:00Z", endTime: "2026-08-01T01:31:45Z", durationSeconds: 105, overlapsWithNext: false },
        ],
        ruleVersions: [{ version: "2026.08-session", sessions: ["S1", "S2", "S3"] }],
        versionsConsistent: true,
        clients: { consistent: false, groups: [
          { clientId: "IP-1", sessions: ["S1"] },
          { clientId: "IP-2", sessions: ["S2"] },
          { clientId: "IP-3", sessions: ["S3"] },
        ]},
      },
      markdown: "# 哨兵会话调查摘要\n\n- 分析编号：`abc123456789`",
    };

    const fetchMock = vi.spyOn(global, "fetch").mockResolvedValue({
      ok: true,
      json: async () => fakeInvestigation,
    });

    render(<App />);
    const checkboxes = screen.getAllByRole("checkbox");
    fireEvent.click(checkboxes[0]);
    fireEvent.click(checkboxes[1]);
    fireEvent.click(checkboxes[2]);

    fireEvent.click(screen.getByRole("button", { name: "调查摘要" }));

    await waitFor(() => {
      expect(screen.getByText("多会话调查摘要")).toBeInTheDocument();
    });

    expect(screen.getByText(/abc123456789/)).toBeInTheDocument();
    expect(screen.getAllByText("认证失败").length).toBeGreaterThan(0);
    expect(screen.getByText(/涉及多个不同客户端/)).toBeInTheDocument();
    expect(screen.getByText("所有会话使用相同规则版本")).toBeInTheDocument();
    expect(screen.getAllByText("node1").length).toBeGreaterThan(0);
    expect(screen.getByText("导出 Markdown")).toBeInTheDocument();
    expect(screen.getByText(/3 段会话/)).toBeInTheDocument();

    const [, callOptions] = fetchMock.mock.calls[0];
    const body = JSON.parse(callOptions.body);
    expect(body.analysisId).toBeTruthy();
    expect(body.sessionIds).toEqual(expect.arrayContaining(["S1", "S2", "S3"]));
    expect(body.sessionIds).toHaveLength(3);
  });

  it("调查摘要后端返回批次过期错误时显示清楚错误", async () => {
    const fetchMock = vi.spyOn(global, "fetch").mockResolvedValue({
      ok: false,
      json: async () => ({
        error: "分析编号不匹配：提供的 oldid 已过期或文本已被修改，当前批次编号为 newid。",
        code: "ANALYSIS_MISMATCH",
      }),
    });

    render(<App />);
    const checkboxes = screen.getAllByRole("checkbox");
    fireEvent.click(checkboxes[0]);
    fireEvent.click(checkboxes[1]);
    fireEvent.click(screen.getByRole("button", { name: "调查摘要" }));

    await waitFor(() => {
      expect(screen.getByText("无法生成调查摘要")).toBeInTheDocument();
    });
    expect(screen.getByText(/已过期/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "返回会话时间线" })).toBeInTheDocument();
  });
});
