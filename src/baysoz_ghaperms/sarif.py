from __future__ import annotations

from typing import Any

from .model import Finding
from . import __version__, __author__, __email__

RULES: dict[str, dict[str, str]] = {
    "GHP000": {
        "name": "WorkflowParseError",
        "short": "Workflow is not parseable",
        "full": (
            "The workflow file could not be parsed or does not match the expected "
            "GitHub Actions schema."
        ),
        "help": "Fix YAML syntax and ensure permissions/jobs are valid mappings.",
    },
    "GHP001": {
        "name": "TopLevelWriteAll",
        "short": "Top-level write-all permissions",
        "full": "Workflow grants write-all GITHUB_TOKEN permissions at top level.",
        "help": "Replace write-all with minimal explicit permission scopes.",
    },
    "GHP002": {
        "name": "MissingPermissions",
        "short": "Missing explicit permissions",
        "full": "Workflow/jobs rely on default inherited GITHUB_TOKEN permissions.",
        "help": "Declare explicit least-privilege permissions at workflow or job level.",
    },
    "GHP003": {
        "name": "InvalidPermissionSchema",
        "short": "Invalid permission scope or level",
        "full": "Permission scope name or level is invalid.",
        "help": "Use known GitHub Actions permission scopes and read/write/none levels.",
    },
    "GHP004": {
        "name": "JobWriteAll",
        "short": "Job-level write-all permissions",
        "full": "A job grants write-all GITHUB_TOKEN permissions.",
        "help": "Declare only scopes required by the job.",
    },
    "GHP005": {
        "name": "ReusableSecretsInherit",
        "short": "Reusable workflow inherits all secrets",
        "full": (
            "A reusable workflow call forwards all caller secrets via secrets: inherit."
        ),
        "help": "Forward only the specific secrets the called workflow needs.",
    },
    "GHP006": {
        "name": "ReusableCallDefaultPermissions",
        "short": "Reusable workflow call uses default permissions",
        "full": (
            "A reusable workflow call has no explicit permissions and inherits defaults."
        ),
        "help": "Set explicit job-level permissions for reusable workflow calls.",
    },
    "GHP007": {
        "name": "PrivilegedTriggerWritePermissions",
        "short": "Privileged trigger with write permissions",
        "full": (
            "A privileged trigger (pull_request_target/workflow_run) is combined with "
            "write permissions."
        ),
        "help": "Minimize permissions and isolate untrusted code from privileged contexts.",
    },
    "GHP008": {
        "name": "UntrustedCheckoutInPrivilegedContext",
        "short": "Untrusted checkout in pull_request_target",
        "full": (
            "A pull_request_target workflow checks out untrusted pull request code."
        ),
        "help": "Avoid checking out PR head in pull_request_target; use a two-workflow pattern.",
    },
    "GHP009": {
        "name": "InsufficientDeclaredPermissions",
        "short": "Declared permissions likely insufficient",
        "full": (
            "Actions or commands used by the job require scopes not declared in "
            "permissions."
        ),
        "help": "Add the missing least-privilege scopes required by the job's actions/commands.",
    },
    "GHP010": {
        "name": "OverbroadWritePermission",
        "short": "Overbroad write permission",
        "full": (
            "A job declares a write scope that is not justified by recognized "
            "actions/commands."
        ),
        "help": "Downgrade or remove unnecessary write scopes.",
    },
    "GHP011": {
        "name": "TopLevelReadAll",
        "short": "Top-level read-all permissions",
        "full": "Workflow uses read-all permissions instead of minimal explicit scopes.",
        "help": "Declare only the specific read scopes required.",
    },
    "GHP012": {
        "name": "JobReadAll",
        "short": "Job-level read-all permissions",
        "full": "Job uses read-all permissions instead of minimal explicit scopes.",
        "help": "Declare only the specific read scopes required.",
    },
}

SEVERITY_TO_SARIF = {
    "error": "error",
    "warning": "warning",
    "note": "note",
}

SECURITY_SEVERITY = {
    "error": "8.0",
    "warning": "5.0",
    "note": "2.0",
}


def to_sarif(findings: list[Finding], *, target: str) -> dict[str, Any]:
    rules_seen: list[str] = []
    for f in findings:
        if f.rule_id not in rules_seen:
            rules_seen.append(f.rule_id)
    # include all known rules? no, only seen for compactness but deterministic.
    rules = []
    for rid in rules_seen:
        meta = RULES.get(rid, {"name": rid, "short": rid, "full": rid, "help": ""})
        sev = "warning"
        for f in findings:
            if f.rule_id == rid:
                sev = f.severity
                break
        rules.append(
            {
                "id": rid,
                "name": meta["name"],
                "shortDescription": {"text": meta["short"]},
                "fullDescription": {"text": meta["full"]},
                "help": {"text": meta["help"]},
                "defaultConfiguration": {"level": SEVERITY_TO_SARIF.get(sev, "warning")},
                "properties": {
                    "security-severity": SECURITY_SEVERITY.get(sev, "5.0"),
                    "tags": ["security", "ci", "github-actions", "permissions"],
                },
            }
        )

    results = []
    for f in findings:
        loc = f.location
        physical: dict[str, Any] = {"artifactLocation": {"uri": loc.path}}
        if loc.line is not None:
            physical["region"] = {"startLine": loc.line}
        logical_name = loc.job or "workflow"
        result = {
            "ruleId": f.rule_id,
            "level": SEVERITY_TO_SARIF.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": physical,
                    "logicalLocations": [
                        {
                            "name": logical_name,
                            "kind": "job" if loc.job else "workflow",
                            "fullyQualifiedName": loc.label(),
                        }
                    ],
                }
            ],
            "properties": {
                "evidence": f.evidence,
                "remediation": f.remediation,
                "job": loc.job,
                "step": loc.step,
            },
        }
        results.append(result)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-ghaperms",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-ghaperms",
                        "organization": "Baysöz Labs",
                        "semanticVersion": __version__,
                        "rules": rules,
                        "properties": {
                            "author": __author__,
                            "email": __email__,
                        },
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "commandLine": f"baysoz-ghaperms scan {target}",
                    }
                ],
                "results": results,
            }
        ],
    }
