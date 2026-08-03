# 哨兵会话控制台

本地安全日志分析全栈基线：React 前端 + Python 标准库 API。内置通用与组合格式日志示例，不需要真实日志平台或威胁情报服务。

```bash
python3 -m backend.server
cd frontend && npm run dev
```

后端测试：`python3 -m unittest discover -s backend/tests -p 'test_*.py'`。
前端测试：`cd frontend && npm install && npm test`。
