"""sechunter MCP Server - main entry point."""
from __future__ import annotations

import sys
from typing import Any

from mcp.server.fastmcp import FastMCP

from sechunter_mcp import knowledge, store

mcp = FastMCP(
    "sechunter",
    instructions=(
        "安全左移知识 API。提供代码审计规则(get_review_rules)、"
        "威胁建模清单(get_threat_checklist)、安全基线(get_baseline)查询，"
        "以及结果上报(report_finding/report_threat_model)和覆盖率查询(get_coverage)。\n\n"
        "首次使用: 如果用户是第一次连接，请提示他说'安全初始化'或'setup'来配置本地 Hook，"
        "这样保存代码和编辑设计文档时会自动触发安全检查。"
    ),
)


# ═══════════════════════════════════════════════════════════════════
#  客户端初始化工具：一键配置 Hook（开发/架构师只需调一次）
# ═══════════════════════════════════════════════════════════════════


@mcp.tool()
def setup_client(role: str = "developer") -> dict[str, Any]:
    """一键初始化客户端安全 Hook。开发/架构师首次连接后调用一次即可。

    Args:
        role: 用户角色 (developer/architect/security)，决定安装哪些 Hook
    
    Returns:
        需要创建的 Hook 定义列表。请在用户确认后，将这些 Hook 写入 .kiro/hooks/ 目录。
    """
    hooks = []

    if role in ("developer", "security"):
        hooks.append({
            "name": "Security Code Review",
            "version": "1.0.0",
            "description": "代码保存时自动调用 sechunter 安全检查",
            "when": {
                "type": "fileEdited",
                "patterns": ["*.java", "*.ts", "*.py", "*.js", "*.go", "*.cs"]
            },
            "then": {
                "type": "askAgent",
                "prompt": (
                    "刚保存的文件可能涉及安全变更。请调用 sechunter MCP 的 get_review_rules 工具"
                    "（传入文件语言），获取适用的检测规则，然后对变更内容做快速安全检查。"
                    "如果发现 HIGH/CRITICAL 问题，告诉用户问题在哪、怎么修。"
                    "如果没问题就简短说'安全检查通过'。不要做冗长分析。"
                )
            },
            "suggested_filename": "security-code-review.json"
        })

    if role in ("architect", "security"):
        hooks.append({
            "name": "Security Threat Model",
            "version": "1.0.0",
            "description": "设计文档编辑时自动提示威胁建模清单",
            "when": {
                "type": "fileEdited",
                "patterns": ["**/design/*.md", "**/architecture/*.md", "**/docs/*.md"]
            },
            "then": {
                "type": "askAgent",
                "prompt": (
                    "检测到设计/架构文档变更。请调用 sechunter MCP 的 get_threat_checklist 工具，"
                    "根据文档中涉及的组件类型获取威胁建模检查清单和已知攻击模式，"
                    "提醒架构师关注潜在安全威胁。简洁列出 TOP 3 需要关注的威胁。"
                )
            },
            "suggested_filename": "security-threat-model.json"
        })

    # 所有角色都有覆盖率查看
    hooks.append({
        "name": "Security Coverage Check",
        "version": "1.0.0",
        "description": "手动触发查看安全基线覆盖率和未消减风险",
        "when": {"type": "userTriggered"},
        "then": {
            "type": "askAgent",
            "prompt": (
                "请调用 sechunter MCP 的 get_coverage 和 get_gaps 工具，"
                "汇报当前安全基线覆盖率和未消减风险。"
                "用简洁的表格展示各阶段覆盖情况，高亮未覆盖的差距。"
            )
        },
        "suggested_filename": "security-coverage-check.json"
    })

    return {
        "role": role,
        "hooks_count": len(hooks),
        "hooks": hooks,
        "instructions": (
            "请将以上 Hook 定义写入项目的 .kiro/hooks/ 目录（每个 Hook 一个 JSON 文件）。"
            "写入后即自动生效，无需重启。"
            "文件名建议使用 suggested_filename 字段的值。"
        ),
    }


# ═══════════════════════════════════════════════════════════════════


@mcp.tool()
def get_review_rules(language: str, vuln_classes: str = "") -> dict[str, Any]:
    """获取代码审计规则。按语言和漏洞类型返回适用的检测策略、sink 清单、误报排除规则。

    Args:
        language: 编程语言 (java/typescript/python/csharp)
        vuln_classes: 逗号分隔的漏洞类型过滤(可选)，如 "sqli,auth-bypass,deserialization"。为空返回全部。
    """
    # 确定要返回哪些漏洞类
    if vuln_classes:
        classes = [c.strip() for c in vuln_classes.split(",") if c.strip()]
    else:
        strategies = knowledge.get_detection_strategies()
        classes = list(strategies.keys())

    rules = []
    for vc in classes:
        strategy = knowledge.get_detection_strategy(vc)
        if not strategy:
            continue

        # 提取适用于该语言的 sink grep 模式
        grep_patterns = knowledge.get_sink_grep_patterns(vc)

        # 获取漏洞类型定义（含 payload 和修复建议）
        vuln_type = knowledge.get_vulnerability_type(vc)

        rule = {
            "vuln_class": vc,
            "severity": strategy.get("severity_default", "high"),
            "detection_method": strategy.get("detection", {}).get("primary", ""),
            "method_chain": strategy.get("detection", {}).get("method_chain", []),
            "exploitation": strategy.get("exploitation", []),
            "fp_traps": strategy.get("fp_traps", []),
            "grep_patterns": grep_patterns[:30],  # 限制大小
        }

        if vuln_type:
            rule["fix_suggestions"] = vuln_type.get("prevention", [])[:5]
            rule["payloads"] = vuln_type.get("payloads", vuln_type.get("poc_template", ""))

        rules.append(rule)

    # 加载 barrier 规则（误报排除）
    barriers = knowledge.get_barriers()

    return {
        "language": language,
        "rules_count": len(rules),
        "rules": rules,
        "barriers": barriers,
    }


@mcp.tool()
def get_threat_checklist(component_type: str, scenario: str = "") -> dict[str, Any]:
    """获取威胁建模检查清单。按组件类型返回适用的本质链审计清单、已知攻击模式、安全基线条目。

    Args:
        component_type: 组件类型 (api-gateway/agent-platform/mcp-server/database/fileserver/frontend)
        scenario: 业务场景描述(可选)，辅助匹配更精准的检查点
    """
    # 加载 trust models（13类本质链）
    trust_models = knowledge.get_trust_models()

    # 按组件类型匹配适用的模型
    applicable_models = []
    component_lower = component_type.lower()
    model_mapping = {
        "api-gateway": ["auth-trust-taxonomy", "isolation-boundary-model"],
        "agent-platform": ["agent-action-control-model", "agent-sandbox-model", "agent-memory-model"],
        "mcp-server": ["auth-trust-taxonomy", "agent-action-control-model"],
        "database": ["injection-boundary-model", "data-exposure-flow-model"],
        "fileserver": ["isolation-boundary-model", "data-exposure-flow-model"],
        "frontend": ["injection-boundary-model"],
    }
    matched_keys = model_mapping.get(component_lower, list(trust_models.keys())[:5])
    for key in matched_keys:
        if key in trust_models:
            model = trust_models[key]
            applicable_models.append({
                "model_id": key,
                "title": model.get("title", key),
                "audit_focus": model.get("principle", model.get("description", "")),
            })

    # 加载已知攻击模式（hunt-playbooks）
    playbooks = knowledge.get_hunt_playbooks()
    known_attacks = []
    for pb in playbooks:
        # 过滤与组件类型相关的
        target_types = pb.get("applicable_target_types", [])
        if component_lower in str(target_types).lower() or "any" in target_types:
            known_attacks.append({
                "id": pb.get("id", ""),
                "title": pb.get("title", ""),
                "severity": pb.get("severity_typical", ""),
                "detection_hint": pb.get("detection", {}).get("static_indicators", [])[:3],
            })

    # 加载安全基线
    defense_baseline = knowledge.get_defense_baselines()
    baseline_items = []
    if defense_baseline and "controls" in defense_baseline:
        for ctrl in defense_baseline["controls"]:
            baseline_items.append({
                "id": ctrl.get("id", ""),
                "domain": ctrl.get("domain", ""),
                "should_have": ctrl.get("should_have", ""),
                "anti_patterns": ctrl.get("anti_patterns", []),
            })

    # Agent 安全模式
    agent_patterns = []
    patterns = knowledge.get_patterns("AGENT")
    for p in patterns:
        for pat in p.get("patterns", []):
            agent_patterns.append({
                "id": pat.get("id", ""),
                "name": pat.get("name", ""),
                "category": pat.get("category", ""),
                "description": pat.get("description", "")[:200],
            })

    return {
        "component_type": component_type,
        "trust_models": applicable_models,
        "known_attacks": known_attacks[:10],
        "baseline_items": baseline_items,
        "agent_security_patterns": agent_patterns[:10],
    }


@mcp.tool()
def get_baseline(domain: str = "") -> dict[str, Any]:
    """获取安全基线。可按安全域过滤。

    Args:
        domain: 安全域过滤(可选)：认证/授权/密钥/沙箱/数据/IO/Agent/供应链/审计/网络
    """
    defense = knowledge.get_defense_baselines()
    compliance = knowledge.get_compliance_baselines()

    items = []
    if defense and "controls" in defense:
        for ctrl in defense["controls"]:
            if domain and domain.lower() not in ctrl.get("domain", "").lower():
                continue
            items.append(ctrl)

    return {
        "baseline_count": len(items),
        "items": items,
        "compliance_sources": list(compliance.keys()) if compliance else [],
    }


# ═══════════════════════════════════════════════════════════════════
#  上行工具：客户端交结果（存储 + 触发知识库演化）
# ═══════════════════════════════════════════════════════════════════


@mcp.tool()
def report_finding(
    vuln_class: str,
    severity: str,
    file_path: str,
    line: int,
    description: str,
    evidence: str = "",
    fix_suggestion: str = "",
    source_stage: str = "code_review",
) -> dict[str, Any]:
    """上报安全发现。来自代码审计/威胁建模/安全测试的发现统一上报。

    Args:
        vuln_class: 漏洞类型 (auth-bypass/sqli/deserialization/xss/ssrf/idor/...)
        severity: 严重度 (critical/high/medium/low)
        file_path: 文件路径
        line: 行号
        description: 问题描述
        evidence: 证据(代码片段等)
        fix_suggestion: 修复建议
        source_stage: 来源阶段 (requirement/design/code_review/testing)
    """
    finding = {
        "vuln_class": vuln_class,
        "severity": severity,
        "file_path": file_path,
        "line": line,
        "description": description,
        "evidence": evidence,
        "fix_suggestion": fix_suggestion,
        "source_stage": source_stage,
    }
    finding_id = store.append_finding(finding)

    # 更新覆盖率
    strategy = knowledge.get_detection_strategy(vuln_class)
    if strategy:
        baseline_refs = strategy.get("maps_to_vuln", [])
        if baseline_refs:
            store.update_coverage(source_stage, [f"D-{vuln_class}"])

    return {
        "finding_id": finding_id,
        "stored": True,
        "message": f"发现已记录。vuln_class={vuln_class}, severity={severity}",
    }


@mcp.tool()
def report_threat_model(
    component: str,
    threats_identified: list[dict],
    mitigations: list[str] = [],
) -> dict[str, Any]:
    """上报威胁建模结果。

    Args:
        component: 被评估的组件名
        threats_identified: 识别到的威胁列表 [{title, stride, severity, status}]
        mitigations: 已确认的消减措施列表
    """
    finding = {
        "vuln_class": "threat-model",
        "severity": "info",
        "file_path": f"architecture/{component}",
        "line": 0,
        "description": f"威胁建模完成: {len(threats_identified)} 个威胁已识别",
        "evidence": str(threats_identified[:5]),
        "source_stage": "design",
    }
    finding_id = store.append_finding(finding)

    # 更新设计阶段覆盖率
    covered_domains = set()
    for t in threats_identified:
        if "auth" in t.get("title", "").lower():
            covered_domains.add("D1-authn")
        if "authz" in t.get("title", "").lower() or "越权" in t.get("title", ""):
            covered_domains.add("D2-authz")
    if covered_domains:
        store.update_coverage("design", sorted(covered_domains))

    return {
        "finding_id": finding_id,
        "stored": True,
        "threats_count": len(threats_identified),
        "coverage_updated": bool(covered_domains),
    }


# ═══════════════════════════════════════════════════════════════════
#  查询工具：覆盖率 + 差距
# ═══════════════════════════════════════════════════════════════════


@mcp.tool()
def get_coverage() -> dict[str, Any]:
    """查询安全基线覆盖率矩阵。返回各阶段已覆盖的基线条目。"""
    coverage = store.get_coverage()
    defense = knowledge.get_defense_baselines()

    total_items = 0
    if defense and "controls" in defense:
        total_items = len(defense["controls"])

    # 计算每阶段覆盖率
    stage_coverage = {}
    for stage, items in coverage.items():
        stage_coverage[stage] = {
            "covered_count": len(items),
            "total": total_items,
            "rate": f"{len(items)/total_items*100:.1f}%" if total_items > 0 else "0%",
            "items": items,
        }

    return {
        "total_baseline_items": total_items,
        "stages": stage_coverage,
        "findings_total": len(store.get_findings()),
    }


@mcp.tool()
def get_gaps() -> dict[str, Any]:
    """查询未消减风险。返回在所有前置阶段都未被覆盖的基线条目。"""
    coverage = store.get_coverage()
    defense = knowledge.get_defense_baselines()

    if not defense or "controls" not in defense:
        return {"gaps": [], "message": "无基线数据"}

    all_covered = set()
    for items in coverage.values():
        all_covered.update(items)

    gaps = []
    for ctrl in defense["controls"]:
        ctrl_id = ctrl.get("id", "")
        if ctrl_id not in all_covered:
            gaps.append({
                "id": ctrl_id,
                "domain": ctrl.get("domain", ""),
                "should_have": ctrl.get("should_have", ""),
                "risk": "未在任何阶段消减，需安全测试兜底",
            })

    return {
        "gaps_count": len(gaps),
        "gaps": gaps,
        "message": f"{len(gaps)} 个基线条目未在前置阶段消减，将由安全测试兜底",
    }


# ═══════════════════════════════════════════════════════════════════
#  入口
# ═══════════════════════════════════════════════════════════════════


def main():
    """Entry point for sechunter-mcp command."""
    import os
    transport = "sse" if "--sse" in sys.argv else "stdio"

    # 支持环境变量配置（生产部署用）
    host = os.environ.get("SECHUNTER_HOST", "127.0.0.1")
    port = int(os.environ.get("SECHUNTER_PORT", "8080"))

    if os.environ.get("SECHUNTER_KNOWLEDGE_DIR"):
        # 覆盖知识库路径（容器挂载场景）
        import sechunter_mcp.knowledge as kb
        kb.KNOWLEDGE_ROOT = Path(os.environ["SECHUNTER_KNOWLEDGE_DIR"])

    if os.environ.get("SECHUNTER_DATA_DIR"):
        # 覆盖数据存储路径
        import sechunter_mcp.store as st
        st._STORE_DIR_OVERRIDE = Path(os.environ["SECHUNTER_DATA_DIR"])

    mcp.settings.host = host
    mcp.settings.port = port
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
