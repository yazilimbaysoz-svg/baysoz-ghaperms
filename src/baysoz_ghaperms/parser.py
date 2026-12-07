from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .model import WorkflowModel, JobModel


class WorkflowParseError(ValueError):
    pass


def _normalize_permissions(value: Any, *, ctx: str) -> dict[str, str] | str | None:
    if value is None:
        return None
    if isinstance(value, str):
        token = value.strip().lower()
        if token not in {"read-all", "write-all"}:
            raise WorkflowParseError(f"{ctx}: invalid permissions shorthand {value!r}")
        return token
    if isinstance(value, dict):
        out: dict[str, str] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise WorkflowParseError(f"{ctx}: permission key must be string")
            if not isinstance(v, str):
                raise WorkflowParseError(f"{ctx}: permission value for {k!r} must be string")
            out[k.strip().lower()] = v.strip().lower()
        return out
    raise WorkflowParseError(f"{ctx}: permissions must be mapping or 'read-all'/'write-all'")


def _normalize_triggers(on_value: Any) -> set[str]:
    if on_value is None:
        return set()
    if isinstance(on_value, str):
        return {on_value}
    if isinstance(on_value, list):
        out: set[str] = set()
        for item in on_value:
            if isinstance(item, str):
                out.add(item)
        return out
    if isinstance(on_value, dict):
        return {str(k) for k in on_value.keys()}
    return set()


def _safe_line(node: Any) -> int | None:
    mark = getattr(node, "_start_mark", None) if False else None
    # PyYAML safe_load loses marks; keep None for deterministic model.
    return mark


def parse_workflow(path: Path) -> WorkflowModel:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise WorkflowParseError(f"{path}: cannot read file: {exc}") from exc
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise WorkflowParseError(f"{path}: invalid YAML: {exc}") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise WorkflowParseError(f"{path}: workflow root must be a mapping")

    name = raw.get("name")
    if name is not None and not isinstance(name, str):
        raise WorkflowParseError(f"{path}: name must be a string")

    permissions = _normalize_permissions(raw.get("permissions"), ctx=f"{path} top-level")
    # PyYAML (YAML 1.1) parses bare 'on' as boolean True.
    on_value = raw.get("on")
    if on_value is None and True in raw:
        on_value = raw.get(True)
    triggers = _normalize_triggers(on_value)

    jobs_raw = raw.get("jobs")
    if jobs_raw is None:
        jobs_raw = {}
    if not isinstance(jobs_raw, dict):
        raise WorkflowParseError(f"{path}: jobs must be a mapping")

    jobs: dict[str, JobModel] = {}
    for job_id, job_val in jobs_raw.items():
        if not isinstance(job_id, str):
            raise WorkflowParseError(f"{path}: job id must be string")
        if not isinstance(job_val, dict):
            raise WorkflowParseError(f"{path}: job '{job_id}' must be a mapping")
        job_perms = _normalize_permissions(job_val.get("permissions"), ctx=f"{path} job '{job_id}'")
        uses = job_val.get("uses")
        if uses is not None and not isinstance(uses, str):
            raise WorkflowParseError(f"{path}: job '{job_id}' uses must be string")
        steps = job_val.get("steps")
        if steps is None:
            steps_list: list[dict[str, Any]] = []
        elif isinstance(steps, list):
            steps_list = []
            for i, s in enumerate(steps):
                if not isinstance(s, dict):
                    raise WorkflowParseError(f"{path}: job '{job_id}' step {i} must be a mapping")
                steps_list.append(s)
        else:
            raise WorkflowParseError(f"{path}: job '{job_id}' steps must be a list")
        jobs[job_id] = JobModel(
            name=job_id,
            permissions=job_perms,
            uses=uses,
            secrets=job_val.get("secrets"),
            steps=steps_list,
            triggers=triggers,
            line=None,
        )

    return WorkflowModel(
        path=str(path),
        name=name,
        permissions=permissions,
        triggers=triggers,
        jobs=jobs,
        raw=raw,
    )


def discover_workflows(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if not target.exists():
        raise WorkflowParseError(f"{target}: path does not exist")
    wf_dir = target / ".github" / "workflows"
    search_root = wf_dir if wf_dir.is_dir() else target
    files: list[Path] = []
    for ext in ("*.yml", "*.yaml"):
        files.extend(search_root.rglob(ext))
    # deterministic ordering
    uniq = sorted({p.resolve() for p in files if p.is_file()})
    return uniq
