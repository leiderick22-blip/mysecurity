# sechunter MCP Server — 安全左移服务

> 独立可移植的 MCP Server，为 IDE 客户端（Kiro/Cursor/Claude Code）提供安全知识 API。
> 覆盖三个角色：架构师（威胁建模）、开发者（代码审计）、测试（安全狩猎）。

## 设计原则

1. **MCP Server = 安全知识 API + 结果存储 + 覆盖率统计**（确定性、无需大模型）
2. **客户端 LLM = 执行大脑**（推理、分析、交互由终端 Kiro 承担）
3. **知识库唯一真相源**：三个角色调同一份规则，一处更新三处生效
4. **双向同步通过 MCP 调用完成**：上行 report_*() / 下行 get_*()，无需额外推送机制
5. **独立可移植**：不依赖 sechunter engine 其他模块，可独立部署

## 架构

```
┌─────────────────────────────────────────────────────┐
│ Kiro IDE (客户端)                                    │
│                                                     │
│ Hook 触发 → Kiro LLM 调 MCP 工具 → 展示结果给用户    │
└──────────────────────┬──────────────────────────────┘
                       │ MCP (stdio)
                       ▼
┌──────────────────────────────────────────────────────┐
│ sechunter MCP Server                                 │
│                                                      │
│ ┌──────────────────────────────────────────────────┐│
│ │ 工具层 (确定性，不用大模型)                        ││
│ │                                                  ││
│ │ 【下行-取规则】                                   ││
│ │  get_review_rules()     代码审计规则              ││
│ │  get_threat_checklist() 威胁建模清单              ││
│ │  get_baseline()         安全基线                  ││
│ │                                                  ││
│ │ 【上行-交结果】                                   ││
│ │  report_finding()       上报漏洞发现              ││
│ │  report_threat_model()  上报威胁建模结果          ││
│ │                                                  ││
│ │ 【查询-看覆盖率】                                 ││
│ │  get_coverage()         覆盖率矩阵               ││
│ │  get_gaps()             未消减风险               ││
│ └──────────────────────────────────────────────────┘│
│                                                      │
│ ┌──────────────────────────────────────────────────┐│
│ │ 知识库 (../knowledge/)                            ││
│ │ detection-strategy/ sink-dictionary/ trust-models/ ││
│ │ patterns/ compliance/ hunt-playbooks/             ││
│ └──────────────────────────────────────────────────┘│
│                                                      │
│ ┌──────────────────────────────────────────────────┐│
│ │ 结果存储 (findings.jsonl + coverage.json)         ││
│ └──────────────────────────────────────────────────┘│
└──────────────────────────────────────────────────────┘
```

## 快速启动

```bash
cd sechunter/mcp-server
uv sync
uv run sechunter-mcp          # stdio 模式（Kiro 连接用）
uv run sechunter-mcp --sse    # SSE 模式（远程连接用）
```

## Kiro 配置

`.kiro/settings/mcp.json`：
```json
{
  "mcpServers": {
    "sechunter": {
      "command": "uv",
      "args": ["run", "--project", "/Users/lei/Desktop/kwork/code/sechunter/mcp-server", "sechunter-mcp"],
      "autoApprove": ["get_review_rules", "get_threat_checklist", "get_baseline", "get_coverage"]
    }
  }
}
```

## 目录结构

```
mcp-server/
├── README.md           ← 本文件
├── pyproject.toml      ← 依赖管理（mcp[cli], pydantic）
├── src/
│   └── sechunter_mcp/
│       ├── __init__.py
│       ├── server.py       ← MCP Server 主入口
│       ├── tools/
│       │   ├── __init__.py
│       │   ├── code_review.py    ← 代码审计工具
│       │   ├── threat_model.py   ← 威胁建模工具
│       │   └── baseline.py       ← 安全基线+覆盖率工具
│       ├── knowledge.py    ← 知识库读取层
│       └── store.py        ← 结果存储层
└── data/
    └── findings.jsonl  ← 上报结果持久化
```
