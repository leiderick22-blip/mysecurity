#!/bin/bash
# sync-knowledge.sh — 将 sechunter 知识库同步到 mcp-server 并推送
# 用法：狩猎更新知识库后运行一次即可
#   cd sechunter/mcp-server && ./sync-knowledge.sh

set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SECHUNTER_KB="$SCRIPT_DIR/../knowledge"
MCP_KB="$SCRIPT_DIR/knowledge"

echo "📦 同步 sechunter 知识库 → mcp-server..."

# 清除旧内容（保证一致）
rm -rf "$MCP_KB/inputs" "$MCP_KB/reference" "$MCP_KB/outputs"
mkdir -p "$MCP_KB/inputs" "$MCP_KB/reference" "$MCP_KB/outputs"

# inputs
cp -r "$SECHUNTER_KB/inputs/detection-strategy" "$MCP_KB/inputs/"
cp -r "$SECHUNTER_KB/inputs/sink-dictionary" "$MCP_KB/inputs/"
cp -r "$SECHUNTER_KB/inputs/patterns" "$MCP_KB/inputs/"
cp -r "$SECHUNTER_KB/inputs/vulnerability-types" "$MCP_KB/inputs/"

# reference
cp -r "$SECHUNTER_KB/reference/trust-models" "$MCP_KB/reference/"
cp -r "$SECHUNTER_KB/reference/compliance" "$MCP_KB/reference/"
cp -r "$SECHUNTER_KB/reference/defense-baselines" "$MCP_KB/reference/"

# outputs (只取 playbooks)
cp -r "$SECHUNTER_KB/outputs/hunt-playbooks" "$MCP_KB/outputs/"

# 统计
JSON_COUNT=$(find "$MCP_KB" -name "*.json" | wc -l | tr -d ' ')
KB_SIZE=$(du -sh "$MCP_KB" | cut -f1)
echo "✅ 同步完成: ${JSON_COUNT} 个文件, ${KB_SIZE}"

# 提交并推送
cd "$SCRIPT_DIR"
git add knowledge/
CHANGED=$(git diff --cached --stat)
if [ -z "$CHANGED" ]; then
    echo "📋 无变更，知识库已是最新"
else
    git commit -m "chore: sync knowledge from sechunter $(date +%Y-%m-%d)"
    echo "🚀 推送到远程..."
    git push
    echo "✅ 已推送，所有用户下次调用自动获得新规则"
fi
