"""Knowledge layer - reads sechunter knowledge base files."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _find_knowledge_root() -> Path:
    """Locate knowledge directory. Priority: internal > sibling sechunter."""
    here = Path(__file__).resolve().parent
    # 优先：mcp-server/knowledge/（打包在仓库内的）
    internal = here.parent.parent / "knowledge"
    if internal.is_dir() and any(internal.iterdir()):
        return internal
    # 备选：../../knowledge/（本地开发时，sechunter 同级）
    sechunter_root = here.parent.parent.parent
    sibling = sechunter_root / "knowledge"
    if sibling.is_dir():
        return sibling
    raise FileNotFoundError(f"Knowledge directory not found (tried {internal} and {sibling})")


KNOWLEDGE_ROOT = _find_knowledge_root()


def _load_json(path: Path) -> Any:
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return None


def get_detection_strategies() -> dict[str, Any]:
    """Load all detection strategy files."""
    strategy_dir = KNOWLEDGE_ROOT / "inputs" / "detection-strategy"
    result = {}
    for f in strategy_dir.glob("*.json"):
        if f.stem.startswith("_"):
            continue
        data = _load_json(f)
        if data:
            result[f.stem] = data
    return result


def get_detection_strategy(vuln_class: str) -> dict[str, Any] | None:
    """Load a specific detection strategy."""
    path = KNOWLEDGE_ROOT / "inputs" / "detection-strategy" / f"{vuln_class}.json"
    return _load_json(path)


def get_sink_dictionary(vuln_class: str) -> dict[str, Any] | None:
    """Load sink dictionary for a vuln class."""
    path = KNOWLEDGE_ROOT / "inputs" / "sink-dictionary" / f"{vuln_class}.json"
    return _load_json(path)


def get_sink_grep_patterns(vuln_class: str) -> list[str]:
    """Extract grep-able method names from sink dictionary."""
    data = get_sink_dictionary(vuln_class)
    if not data or "sinks" not in data:
        return []
    patterns = set()
    for sink in data["sinks"]:
        method = sink.get("method", "")
        if method:
            patterns.add(method)
    return sorted(patterns)


def get_barriers() -> dict[str, Any] | None:
    """Load barrier/sanitizer rules for FP exclusion."""
    path = KNOWLEDGE_ROOT / "inputs" / "sink-dictionary" / "_barriers.json"
    return _load_json(path)


def get_trust_models() -> dict[str, Any]:
    """Load all trust model files."""
    models_dir = KNOWLEDGE_ROOT / "reference" / "trust-models"
    result = {}
    for f in models_dir.glob("*.json"):
        data = _load_json(f)
        if data:
            result[f.stem] = data
    return result


def get_compliance_baselines() -> dict[str, Any]:
    """Load compliance baseline files."""
    compliance_dir = KNOWLEDGE_ROOT / "reference" / "compliance"
    result = {}
    for f in compliance_dir.glob("*.json"):
        data = _load_json(f)
        if data:
            result[f.stem] = data
    return result


def get_defense_baselines() -> dict[str, Any] | None:
    """Load defense baseline controls."""
    path = KNOWLEDGE_ROOT / "reference" / "defense-baselines" / "baseline-controls.json"
    return _load_json(path)


def get_hunt_playbooks() -> list[dict[str, Any]]:
    """Load all active hunt playbooks."""
    playbooks_dir = KNOWLEDGE_ROOT / "outputs" / "hunt-playbooks"
    result = []
    for f in playbooks_dir.glob("*.json"):
        if f.stem.startswith("_") or f.stem.startswith("history-"):
            continue
        data = _load_json(f)
        if data:
            result.append(data)
    return result


def get_patterns(domain: str = "") -> list[dict[str, Any]]:
    """Load security patterns (agent-security, product-defects, etc.)."""
    patterns_dir = KNOWLEDGE_ROOT / "inputs" / "patterns"
    result = []
    for f in patterns_dir.glob("*.json"):
        data = _load_json(f)
        if data:
            if domain and data.get("domain", "").lower() != domain.lower():
                continue
            result.append(data)
    return result


def get_vulnerability_type(vuln_class: str) -> dict[str, Any] | None:
    """Load vulnerability type definition."""
    path = KNOWLEDGE_ROOT / "inputs" / "vulnerability-types" / f"{vuln_class}.json"
    return _load_json(path)
