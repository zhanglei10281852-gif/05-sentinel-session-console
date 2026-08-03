# 哨兵会话控制台

本地安全日志分析全栈基线：React 前端 + Python 标准库 API。内置通用与组合格式日志示例，不需要真实日志平台或威胁情报服务。除单行标记外，还会把交错上报的日志按客户端与 90 秒滑动窗口关联为可审计的攻击会话，支持行首节点编号，并对 IP 与敏感查询参数脱敏。还可从同一批分析中选择两段会话进行对比，或勾选二到四段会话生成调查摘要并导出 Markdown；所有集合运算、时间关系与导出内容均由后端依据分析编号与会话编号生成。

```bash
python3 -m backend.server
cd frontend && npm run dev
```

后端测试：`python3 -m unittest discover -s backend/tests -p 'test_*.py'`。

前端测试：`cd frontend && npm test`（Node 内置测试运行器，无需额外依赖）。
