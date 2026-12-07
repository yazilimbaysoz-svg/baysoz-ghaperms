from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .model import Finding, Location, WorkflowModel, KNOWN_SCOPES, VALID_LEVELS
from .parser import discover_workflows, parse_workflow, WorkflowParseError

# Conservative action -> minimum permissions inference.
# Only infer when we can be confident; absence means "unknown".
ACTION_PERMISSION_HINTS: list[tuple[re.Pattern[str], dict[str, str], str]] = [
    (
        re.compile(r"^actions/checkout(@|$)"),
        {"contents": "read"},
        "actions/checkout reads repository contents",
    ),
    (
        re.compile(r"^actions/upload-pages-artifact(@|$)"),
        {"pages": "write"},
        "upload-pages-artifact uploads a Pages artifact",
    ),
    (
        re.compile(r"^actions/deploy-pages(@|$)"),
        {"pages": "write", "id-token": "write"},
        "deploy-pages deploys to GitHub Pages via OIDC",
    ),
    (
        re.compile(r"^actions/configure-pages(@|$)"),
        {"pages": "write"},
        "configure-pages configures GitHub Pages",
    ),
    (
        re.compile(r"^actions/upload-artifact(@|$)"),
        {"actions": "write"},
        "upload-artifact writes workflow artifacts",
    ),
    (
        re.compile(r"^actions/download-artifact(@|$)"),
        {"actions": "read"},
        "download-artifact reads workflow artifacts",
    ),
    (
        re.compile(r"^actions/cache(@|$)"),
        {"actions": "write"},
        "actions/cache reads/writes cache entries",
    ),
    (
        re.compile(r"^peter-evans/create-pull-request(@|$)"),
        {"contents": "write", "pull-requests": "write"},
        "create-pull-request pushes commits and opens PRs",
    ),
    (
        re.compile(r"^peter-evans/create-or-update-comment(@|$)"),
        {"issues": "write", "pull-requests": "write"},
        "create-or-update-comment writes issue/PR comments",
    ),
    (
        re.compile(r"^actions/labeler(@|$)"),
        {"contents": "read", "pull-requests": "write"},
        "labeler reads config and labels PRs",
    ),
    (
        re.compile(r"^actions/stale(@|$)"),
        {"issues": "write", "pull-requests": "write"},
        "stale labels/closes issues and PRs",
    ),
    (
        re.compile(r"^github/codeql-action/"),
        {"security-events": "write", "contents": "read"},
        "codeql-action uploads SARIF/security events and reads code",
    ),
    (
        re.compile(r"^softprops/action-gh-release(@|$)"),
        {"contents": "write"},
        "action-gh-release creates releases and uploads assets",
    ),
    (
        re.compile(r"^docker/login-action(@|$)"),
        {},
        "docker/login-action authenticates to registry; no GITHUB_TOKEN scope by itself",
    ),
]


def _uses_name(step: dict[str, Any]) -> str | None:
    uses = step.get("uses")
    if isinstance(uses, str):
        return uses.strip()
    return None


def _run_text(step: dict[str, Any]) -> str | None:
    run = step.get("run")
    if isinstance(run, str):
        return run
    return None


def _normalize_perm_map(perms: dict[str, str] | str | None) -> dict[str, str] | str | None:
    return perms


def _perm_get(perms: dict[str, str] | str | None, scope: str) -> str | None:
    if perms is None:
        return None
    if isinstance(perms, str):
        if perms == "write-all":
            return "write"
        if perms == "read-all":
            return "read"
        return None
    return perms.get(scope)


def _effective_permissions(
    wf: WorkflowModel, job_perms: dict[str, str] | str | None
) -> dict[str, str] | str | None:
    # Job-level permissions override workflow-level entirely when present.
    if job_perms is not None:
        return job_perms
    return wf.permissions


def _iter_actions(steps: list[dict[str, Any]]) -> list[tuple[int, str, dict[str, Any]]]:
    out: list[tuple[int, str, dict[str, Any]]] = []
    for i, step in enumerate(steps, start=1):
        uses = _uses_name(step)
        if uses:
            out.append((i, uses, step))
    return out


def _infer_required_permissions(steps: list[dict[str, Any]]) -> tuple[dict[str, str], list[str]]:
    required: dict[str, str] = {}
    reasons: list[str] = []
    for _, uses, _ in _iter_actions(steps):
        for pattern, perms, reason in ACTION_PERMISSION_HINTS:
            if pattern.match(uses):
                reasons.append(f"{uses}: {reason}")
                for scope, level in perms.items():
                    # escalate read->write if needed
                    if required.get(scope) == "write" or level == "write":
                        required[scope] = "write"
                    else:
                        required.setdefault(scope, level)
                break
    # Heuristic: gh/git commands in run scripts imply scopes.
    for step in steps:
        run = _run_text(step)
        if not run:
            continue
        lowered = run.lower()
        if re.search(r"\bgh\s+pr\s+(create|merge|comment|edit|review)\b", lowered):
            required["pull-requests"] = "write"
            required.setdefault("contents", "read")
            reasons.append("gh pr mutating command detected in run step")
        if re.search(r"\bgh\s+issue\s+(create|comment|edit|close|reopen)\b", lowered):
            required["issues"] = "write"
            reasons.append("gh issue mutating command detected in run step")
        if re.search(r"\bgh\s+release\s+(create|upload|edit|delete)\b", lowered):
            required["contents"] = "write"
            reasons.append("gh release mutating command detected in run step")
        if re.search(r"\bgit\s+push\b", lowered):
            required["contents"] = "write"
            reasons.append("git push detected in run step")
    return required, reasons


def _has_checkout(steps: list[dict[str, Any]]) -> bool:
    for _, uses, _ in _iter_actions(steps):
        if re.match(r"^actions/checkout(@|$)", uses):
            return True
    return False


def _is_reusable_call(job: Any) -> bool:
    return bool(getattr(job, "uses", None))


def analyze_workflow(wf: WorkflowModel) -> list[Finding]:
    findings: list[Finding] = []

    # Rule GHP001: top-level write-all
    if wf.permissions == "write-all":
        findings.append(
            Finding(
                rule_id="GHP001",
                severity="error",
                message="Workflow grants write-all GITHUB_TOKEN permissions at top level.",
                location=Location(path=wf.path),
                evidence="permissions: write-all",
                remediation="Replace with minimal explicit scopes or 'permissions: {}'.",
            )
        )

    # Rule GHP002: missing top-level permissions (and no job-level coverage)
    if wf.permissions is None:
        # if every job defines permissions, it's acceptable; else flag
        missing_jobs = [
            j for j in wf.jobs.values() if j.permissions is None and not _is_reusable_call(j)
        ]
        if missing_jobs:
            findings.append(
                Finding(
                    rule_id="GHP002",
                    severity="warning",
                    message=(
                        "Workflow has no top-level permissions block; jobs without explicit "
                        "permissions inherit defaults."
                    ),
                    location=Location(path=wf.path),
                    evidence=(
                        "jobs missing permissions: "
                        + ", ".join(sorted(j.name for j in missing_jobs))
                    ),
                    remediation=(
                        "Add top-level 'permissions: {}' or least-privilege per-job permissions."
                    ),
                )
            )

    # Rule GHP003: unknown scope names / invalid levels
    def check_perm_map(perms: dict[str, str] | str | None, loc: Location) -> None:
        if not isinstance(perms, dict):
            return
        for scope, level in sorted(perms.items()):
            if scope not in KNOWN_SCOPES:
                findings.append(
                    Finding(
                        rule_id="GHP003",
                        severity="error",
                        message=f"Unknown GITHUB_TOKEN permission scope '{scope}'.",
                        location=loc,
                        evidence=f"{scope}: {level}",
                        remediation=(
                            "Use a valid scope name. Known scopes: "
                            + ", ".join(sorted(KNOWN_SCOPES))
                        ),
                    )
                )
            if level not in VALID_LEVELS:
                findings.append(
                    Finding(
                        rule_id="GHP003",
                        severity="error",
                        message=f"Invalid permission level '{level}' for scope '{scope}'.",
                        location=loc,
                        evidence=f"{scope}: {level}",
                        remediation="Use one of: read, write, none.",
                    )
                )

    check_perm_map(wf.permissions if isinstance(wf.permissions, dict) else None, Location(wf.path))
    for job in wf.jobs.values():
        check_perm_map(
            job.permissions if isinstance(job.permissions, dict) else None,
            Location(wf.path, job=job.name),
        )

    # Rule GHP004: write-all at job level
    for job in wf.jobs.values():
        if job.permissions == "write-all":
            findings.append(
                Finding(
                    rule_id="GHP004",
                    severity="error",
                    message="Job grants write-all GITHUB_TOKEN permissions.",
                    location=Location(wf.path, job=job.name),
                    evidence=f"job {job.name} permissions: write-all",
                    remediation="Declare only the scopes this job needs.",
                )
            )

    # Rule GHP005: reusable workflow call with secrets: inherit
    for job in wf.jobs.values():
        if _is_reusable_call(job) and job.secrets == "inherit":
            findings.append(
                Finding(
                    rule_id="GHP005",
                    severity="warning",
                    message="Reusable workflow call forwards all secrets via 'secrets: inherit'.",
                    location=Location(wf.path, job=job.name),
                    evidence=f"job {job.name} uses {job.uses} with secrets: inherit",
                    remediation="Forward only required secrets explicitly to limit blast radius.",
                )
            )

    # Rule GHP006: reusable workflow call without explicit permissions
    for job in wf.jobs.values():
        if not _is_reusable_call(job):
            continue
        # Caller permissions constrain reusable workflow; missing means defaults.
        if job.permissions is None and wf.permissions is None:
            findings.append(
                Finding(
                    rule_id="GHP006",
                    severity="warning",
                    message="Reusable workflow call relies on default inherited permissions.",
                    location=Location(wf.path, job=job.name),
                    evidence=f"job {job.name} uses {job.uses}",
                    remediation=(
                        "Set explicit job-level permissions for the reusable workflow call."
                    ),
                )
            )

    # Rule GHP007: dangerous triggers + broad permissions
    dangerous_triggers = {"pull_request_target", "workflow_run"}
    if wf.triggers & dangerous_triggers:
        eff = wf.permissions
        if eff == "write-all" or (
            isinstance(eff, dict) and any(v == "write" for v in eff.values())
        ):
            findings.append(
                Finding(
                    rule_id="GHP007",
                    severity="error",
                    message="Privileged trigger combined with write permissions at workflow level.",
                    location=Location(wf.path),
                    evidence=(
                        f"triggers={sorted(wf.triggers & dangerous_triggers)} "
                        f"permissions={eff!r}"
                    ),
                    remediation=(
                        "Use least-privilege permissions and isolate untrusted PR code; "
                        "avoid write scopes on pull_request_target/workflow_run."
                    ),
                )
            )
        for job in wf.jobs.values():
            jeff = job.permissions
            if jeff == "write-all" or (
                isinstance(jeff, dict) and any(v == "write" for v in jeff.values())
            ):
                findings.append(
                    Finding(
                        rule_id="GHP007",
                        severity="error",
                        message="Privileged trigger combined with write permissions at job level.",
                        location=Location(wf.path, job=job.name),
                        evidence=(
                            f"triggers={sorted(wf.triggers & dangerous_triggers)} "
                            f"job_permissions={jeff!r}"
                        ),
                        remediation=(
                            "Minimize job permissions; split untrusted build from privileged steps."
                        ),
                    )
                )

    # Rule GHP008: checkout of PR head in pull_request_target
    if "pull_request_target" in wf.triggers:
        for job in wf.jobs.values():
            for i, uses, step in _iter_actions(job.steps):
                if not re.match(r"^actions/checkout(@|$)", uses):
                    continue
                with_block = step.get("with")
                ref = ""
                if isinstance(with_block, dict):
                    ref_val = with_block.get("ref")
                    if isinstance(ref_val, str):
                        ref = ref_val
                if re.search(
                    r"pull_request\.(head\.(sha|ref)|number)|github\.event\.pull_request",
                    ref,
                ):
                    findings.append(
                        Finding(
                            rule_id="GHP008",
                            severity="error",
                            message="pull_request_target checks out untrusted pull request code.",
                            location=Location(wf.path, job=job.name, step=i),
                            evidence=f"actions/checkout ref={ref!r}",
                            remediation=(
                                "Do not checkout untrusted PR code in pull_request_target; "
                                "use pull_request or a two-workflow pattern."
                            ),
                        )
                    )

    # Rule GHP009: inferred required permissions exceed declared
    for job in wf.jobs.values():
        if _is_reusable_call(job):
            continue
        required, reasons = _infer_required_permissions(job.steps)
        if not required:
            continue
        effective = _effective_permissions(wf, job.permissions)
        if effective is None:
            # Already flagged by GHP002; also flag missing explicit perms for known-needs job.
            findings.append(
                Finding(
                    rule_id="GHP009",
                    severity="warning",
                    message=(
                        "Job uses actions/commands that need GITHUB_TOKEN scopes but no "
                        "permissions are declared."
                    ),
                    location=Location(wf.path, job=job.name),
                    evidence="; ".join(sorted(set(reasons))),
                    remediation="Declare explicit least-privilege permissions: "
                    + ", ".join(f"{k}: {v}" for k, v in sorted(required.items())),
                )
            )
            continue
        if effective in ("read-all", "write-all"):
            continue
        if not isinstance(effective, dict):
            continue
        missing: dict[str, str] = {}
        underpowered: dict[str, str] = {}
        for scope, need in sorted(required.items()):
            have = effective.get(scope)
            if have is None or have == "none":
                missing[scope] = need
            elif need == "write" and have == "read":
                underpowered[scope] = "need write, have read"
        if missing or underpowered:
            details = []
            if missing:
                details.append("missing=" + ",".join(f"{k}:{v}" for k, v in missing.items()))
            if underpowered:
                details.append(
                    "underpowered=" + ",".join(f"{k}({v})" for k, v in underpowered.items())
                )
            findings.append(
                Finding(
                    rule_id="GHP009",
                    severity="warning",
                    message=(
                        "Declared permissions may be insufficient for actions/commands used in job."
                    ),
                    location=Location(wf.path, job=job.name),
                    evidence="; ".join(details)
                    + " | reasons: "
                    + "; ".join(sorted(set(reasons))),
                    remediation="Add required scopes: "
                    + ", ".join(
                        f"{k}: {v}"
                        for k, v in sorted(
                            {**missing, **{k: "write" for k in underpowered}}.items()
                        )
                    ),
                )
            )

    # Rule GHP010: overly broad write scopes not justified by known actions
    sensitive_write_scopes = {
        "actions",
        "attestations",
        "checks",
        "contents",
        "deployments",
        "discussions",
        "id-token",
        "issues",
        "models",
        "packages",
        "pages",
        "pull-requests",
        "repository-projects",
        "security-events",
        "statuses",
    }
    for job in wf.jobs.values():
        if _is_reusable_call(job):
            continue
        effective = _effective_permissions(wf, job.permissions)
        if not isinstance(effective, dict):
            continue
        required, _ = _infer_required_permissions(job.steps)
        # Don't flag if we couldn't infer anything (avoid noisy false positives).
        if not required and not _has_checkout(job.steps):
            # But still flag obviously dangerous standalone scopes.
            required = {}
        for scope, level in sorted(effective.items()):
            if level != "write" or scope not in sensitive_write_scopes:
                continue
            if required.get(scope) == "write":
                continue
            # contents:write is allowed only when a mutating need was inferred.
            # id-token:write is flagged when no recognized OIDC consumer is present.
            if scope == "id-token" and required.get("id-token") != "write":
                # common but risky when unnecessary; flag as warning
                findings.append(
                    Finding(
                        rule_id="GHP010",
                        severity="warning",
                        message=(
                    "Job grants id-token: write without a recognized OIDC consumer action."
                ),
                        location=Location(wf.path, job=job.name),
                        evidence=(
                            "id-token: write; recognized needs="
                            f"{sorted(required) or ['none']}"
                        ),
                        remediation=(
                            "Remove id-token: write unless an OIDC federation step requires it."
                        ),
                    )
                )
                continue
            if scope in required and required[scope] == "read":
                findings.append(
                    Finding(
                        rule_id="GHP010",
                        severity="warning",
                        message=(
                            f"Job grants {scope}: write but inferred need is read."
                        ),
                        location=Location(wf.path, job=job.name),
                        evidence=f"{scope}: write inferred={required.get(scope)}",
                        remediation=(
                            f"Downgrade to '{scope}: read' if write is not required."
                        ),
                    )
                )
                continue
            # For contents:write with no recognized need, flag.
            if scope == "contents" and "contents" not in required:
                findings.append(
                    Finding(
                        rule_id="GHP010",
                        severity="warning",
                        message=(
                            "Job grants contents: write without a recognized mutating "
                            "action/command."
                        ),
                        location=Location(wf.path, job=job.name),
                        evidence=(
                            f"contents: write; recognized needs={sorted(required) or ['none']}"
                        ),
                        remediation=(
                            "Use 'contents: read' unless the job pushes commits/releases."
                        ),
                    )
                )

    # Rule GHP011: top-level read-all (note)
    # Rule GHP011: top-level read-all can be narrowed (note)
    if wf.permissions == "read-all":
        findings.append(
            Finding(
                rule_id="GHP011",
                severity="note",
                message="Workflow uses read-all permissions; prefer minimal explicit scopes.",
                location=Location(wf.path),
                evidence="permissions: read-all",
                remediation="Declare only the specific read scopes required.",
            )
        )

    # Rule GHP012: job-level read-all
    for job in wf.jobs.values():
        if job.permissions == "read-all":
            findings.append(
                Finding(
                    rule_id="GHP012",
                    severity="note",
                    message="Job uses read-all permissions; prefer minimal explicit scopes.",
                    location=Location(wf.path, job=job.name),
                    evidence=f"job {job.name} permissions: read-all",
                    remediation="Declare only the specific read scopes required.",
                )
            )

    return sorted(findings, key=lambda f: f.sort_key())


def analyze_path(target: Path) -> tuple[list[WorkflowModel], list[Finding], list[str]]:
    workflows: list[WorkflowModel] = []
    findings: list[Finding] = []
    errors: list[str] = []
    try:
        paths = discover_workflows(target)
    except WorkflowParseError as exc:
        return [], [], [str(exc)]
    for p in paths:
        try:
            wf = parse_workflow(p)
        except WorkflowParseError as exc:
            errors.append(str(exc))
            findings.append(
                Finding(
                    rule_id="GHP000",
                    severity="error",
                    message="Workflow could not be parsed.",
                    location=Location(path=str(p)),
                    evidence=str(exc),
                    remediation="Fix YAML structure and permissions schema.",
                )
            )
            continue
        workflows.append(wf)
        findings.extend(analyze_workflow(wf))
    return workflows, sorted(findings, key=lambda f: f.sort_key()), errors
