from __future__ import annotations

import json
from typing import Any

from .model import Finding, WorkflowModel


def render_text(workflows: list[WorkflowModel], findings: list[Finding], *, target: str) -> str:
    lines: list[str] = []
    lines.append("baysoz-ghaperms — GitHub Actions least-privilege permissions oracle")
    lines.append("Baysöz Labs <baysozlabs@proton.me>")
    lines.append(f"Target: {target}")
    lines.append(f"Workflows scanned: {len(workflows)}")
    lines.append(f"Findings: {len(findings)}")
    counts = {"error": 0, "warning": 0, "note": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    lines.append(
        "Severity: "
        f"error={counts.get('error', 0)} "
        f"warning={counts.get('warning', 0)} "
        f"note={counts.get('note', 0)}"
    )
    if not findings:
        lines.append("Result: PASS (no findings)")
        return "\n".join(lines) + "\n"
    lines.append("Result: FINDINGS")
    for f in findings:
        lines.append("-")
        lines.append(f"[{f.severity.upper()}] {f.rule_id} {f.location.label()}")
        lines.append(f"  Message: {f.message}")
        if f.evidence:
            lines.append(f"  Evidence: {f.evidence}")
        if f.remediation:
            lines.append(f"  Remediation: {f.remediation}")
    return "\n".join(lines) + "\n"


def render_json(workflows: list[WorkflowModel], findings: list[Finding], *, target: str) -> str:
    counts = {"error": 0, "warning": 0, "note": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    payload: dict[str, Any] = {
        "tool": {
            "name": "baysoz-ghaperms",
            "version": "0.1.0",
            "vendor": "Baysöz Labs",
            "email": "baysozlabs@proton.me",
        },
        "target": target,
        "summary": {
            "workflows_scanned": len(workflows),
            "findings": len(findings),
            "errors": counts.get("error", 0),
            "warnings": counts.get("warning", 0),
            "notes": counts.get("note", 0),
            "status": "pass" if not findings else "fail",
        },
        "workflows": [
            {
                "path": wf.path,
                "name": wf.name,
                "triggers": sorted(wf.triggers),
                "jobs": sorted(wf.jobs.keys()),
            }
            for wf in workflows
        ],
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
