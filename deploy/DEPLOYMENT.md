# sechunter MCP Server — 生产部署方案

## 架构

```
                    ┌─────────────────────────────────────┐
                    │         Kubernetes / Docker          │
                    │                                     │
开发者 Kiro A ─┐   │  ┌───────────────────────────────┐  │
开发者 Kiro B ─┼───┼──│  Nginx (TLS + Auth)           │  │
架构师 Kiro C ─┘   │  │  :443 → :8080                 │  │
                    │  └───────────┬───────────────────┘  │
                    │              │                       │
                    │  ┌───────────▼───────────────────┐  │
                    │  │  sechunter-mcp (SSE mode)     │  │
                    │  │  Port 8080                     │  │
                    │  │  Replicas: 2                   │  │
                    │  └───────────┬───────────────────┘  │
                    │              │                       │
                    │  ┌───────────▼───────────────────┐  │
                    │  │  Knowledge Volume (RO)         │  │
                    │  │  /data/knowledge/              │  │
                    │  │  (git-sync sidecar 定期拉取)   │  │
                    │  └───────────────────────────────┘  │
                    │                                     │
                    │  ┌───────────────────────────────┐  │
                    │  │  Findings Volume (RW)          │  │
                    │  │  /data/findings/               │  │
                    │  │  (持久化存储)                   │  │
                    │  └───────────────────────────────┘  │
                    └─────────────────────────────────────┘
```

## 关键设计

### 1. SSE 传输模式

生产用 SSE（Server-Sent Events）替代 stdio：
- 支持多客户端并发连接
- 支持网络传输（跨机器）
- 支持负载均衡和健康检查

### 2. 知识库更新机制

```
你(安全部门)本地 sechunter 狩猎
  → 更新 knowledge/ 目录
  → git push 到知识库仓库
  → git-sync sidecar 自动拉取（1分钟间隔）
  → MCP Server 下次被调用时读到最新知识
  → 所有连接的用户自动获得新规则
```

### 3. 认证

- Nginx 层做 API Key 认证（Bearer token）
- 每个团队/项目分配独立 API Key
- 未认证请求返回 401

### 4. 高可用

- 2 个 Pod 副本
- 无状态（findings 写共享存储）
- 健康检查 `/health`
- 滚动更新零停机

## 部署步骤

### Docker 方式（单机/测试）

```bash
cd sechunter/mcp-server
docker build -t sechunter-mcp:latest -f deploy/Dockerfile .
docker run -d \
  --name sechunter-mcp \
  -p 8080:8080 \
  -v /path/to/sechunter/knowledge:/data/knowledge:ro \
  -v /path/to/findings:/data/findings \
  -e SECHUNTER_KNOWLEDGE_DIR=/data/knowledge \
  -e SECHUNTER_DATA_DIR=/data/findings \
  -e SECHUNTER_AUTH_TOKEN=your-secret-token \
  sechunter-mcp:latest
```

### Kubernetes 方式（生产）

```bash
kubectl apply -f deploy/k8s/
```

## 用户侧配置（连接生产服务）

用户 `.kiro/settings/mcp.json`：
```json
{
  "mcpServers": {
    "sechunter": {
      "url": "https://sechunter-mcp.internal.kingdee.com/sse",
      "headers": {
        "Authorization": "Bearer <team-api-key>"
      },
      "autoApprove": ["get_review_rules", "get_threat_checklist", "get_baseline", "get_coverage", "get_gaps"]
    }
  }
}
```

**用户本地零安装** — 只需这段配置即可连接生产 MCP Server。

## 监控

- `/health` — 健康检查
- `/metrics` — Prometheus 指标（工具调用次数/延迟/错误率）
- findings.jsonl — 审计日志（所有上报的安全发现）
