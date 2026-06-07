"""Result store - persists findings and coverage data."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any


_STORE_DIR_OVERRIDE: Path | None = None


def _store_dir() -> Path:
    if _STORE_DIR_OVERRIDE and _STORE_DIR_OVERRIDE.is_dir():
        return _STORE_DIR_OVERRIDE
    here = Path(__file__).resolve().parent
    data_dir = here.parent.parent.parent / "mcp-server" / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


def append_finding(finding: dict[str, Any]) -> str:
    """Append a finding to findings.jsonl, return finding_id."""
    finding_id = f"mcp-find-{int(time.time()*1000)}"
    record = {
        "id": finding_id,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        **finding,
    }
    path = _store_dir() / "findings.jsonl"
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return finding_id


def get_findings(vuln_class: str = "", severity: str = "") -> list[dict]:
    """Read findings, optionally filtered."""
    path = _store_dir() / "findings.jsonl"
    if not path.is_file():
        return []
    results = []
    for line in path.read_text(encoding="utf-8").strip().split("\n"):
        if not line:
            continue
        record = json.loads(line)
        if vuln_class and record.get("vuln_class") != vuln_class:
            continue
        if severity and record.get("severity") != severity:
            continue
        results.append(record)
    return results


def update_coverage(stage: str, baseline_ids: list[str]) -> None:
    """Mark baseline items as covered in a given stage."""
    path = _store_dir() / "coverage.json"
    coverage = {}
    if path.is_file():
        coverage = json.loads(path.read_text(encoding="utf-8"))

    if stage not in coverage:
        coverage[stage] = []
    existing = set(coverage[stage])
    existing.update(baseline_ids)
    coverage[stage] = sorted(existing)

    path.write_text(json.dumps(coverage, indent=2, ensure_ascii=False), encoding="utf-8")


def get_coverage() -> dict[str, list[str]]:
    """Get current coverage matrix."""
    path = _store_dir() / "coverage.json"
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))
