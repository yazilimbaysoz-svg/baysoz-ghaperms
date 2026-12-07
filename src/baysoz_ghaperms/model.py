from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER = {"error": 0, "warning": 1, "note": 2}

# GitHub Actions GITHUB_TOKEN permission scopes.
KNOWN_SCOPES = {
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

VALID_LEVELS = {"read", "write", "none"}


@dataclass(frozen=True)
class Location:
    path: str
    job: str | None = None
    step: int | None = None
    line: int | None = None

    def label(self) -> str:
        parts = [self.path]
        if self.job:
            parts.append(f"job:{self.job}")
        if self.step is not None:
            parts.append(f"step:{self.step}")
        if self.line is not None:
            parts.append(f"line:{self.line}")
        return " ".join(parts)


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    location: Location
    evidence: str = ""
    remediation: str = ""

    def sort_key(self) -> tuple[Any, ...]:
        return (
            SEVERITY_ORDER.get(self.severity, 9),
            self.location.path,
            self.location.job or "",
            self.location.step if self.location.step is not None else -1,
            self.rule_id,
            self.message,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "location": {
                "path": self.location.path,
                "job": self.location.job,
                "step": self.location.step,
                "line": self.location.line,
            },
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class JobModel:
    name: str
    permissions: dict[str, str] | str | None
    uses: str | None = None
    secrets: Any = None
    steps: list[dict[str, Any]] = field(default_factory=list)
    triggers: set[str] = field(default_factory=set)
    line: int | None = None


@dataclass
class WorkflowModel:
    path: str
    name: str | None
    permissions: dict[str, str] | str | None
    triggers: set[str]
    jobs: dict[str, JobModel]
    raw: dict[str, Any]
