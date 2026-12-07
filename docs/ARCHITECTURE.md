# Architecture — baysoz-ghaperms

**Baysöz Labs** (`baysozlabs@proton.me`)

## Overview

`baysoz-ghaperms` is a deterministic offline CLI/library that scans GitHub Actions workflow YAML and reports least-privilege GITHUB_TOKEN permission risks.

```
workflow.yml / .github/workflows/
        |
        v
  parser.discover_workflows()  -> paths
        |
        v
  parser.parse_workflow()      -> WorkflowModel/JobModel
        |
        v
  analyzer.analyze_workflow()  -> Finding[]
        |          |
        |          +-- permission schema checks
        |          +-- privileged trigger checks
        |          +-- reusable workflow checks
        |          +-- action/command permission inference
        |          +-- overbreadth checks
        v
  report/render_text|json      -> human/JSON
  sarif.to_sarif               -> SARIF 2.1.0
        |
        v
  cli.main() exit code gate
```

## Modules

- `model.py` — immutable/dataclass models: `WorkflowModel`, `JobModel`, `Finding`, `Location`, permission constants.
- `parser.py` — YAML loading, schema normalization, workflow discovery. Produces `WorkflowParseError` for invalid inputs.
- `analyzer.py` — rule engine. Conservative inference maps known actions to minimum scopes and detects dangerous patterns.
- `report.py` — deterministic text/JSON rendering.
- `sarif.py` — SARIF 2.1.0 builder with rule catalog and locations.
- `cli.py` — argparse CLI (`scan`), format selection, fail-on gating, file output.

## Data Model

- Workflow: path, name, top-level permissions, triggers, jobs.
- Job: id, permissions, uses (reusable call), secrets, steps.
- Finding: rule_id, severity, message, location(path/job/step), evidence, remediation.

## Rule Philosophy

- **Deterministic:** same input => same findings/order.
- **Conservative inference:** only infer when action/command strongly implies a scope. Unknown actions do not create false "missing" claims except when no permissions are declared at all for a job with recognized needs.
- **Defense-in-depth:** privileged contexts (`pull_request_target`, `workflow_run`) elevate risk.
- **Explainable:** every finding includes evidence and remediation.

## Security / Trust Boundaries

- Input is untrusted YAML. Parser uses `yaml.safe_load` only.
- No network access. No command execution. No temp shelling out.
- No secrets collected; reports contain only workflow metadata/evidence.
- SARIF/text/JSON outputs are derived from local files.

## Extensibility

Add rules by:
1. adding rule metadata to `sarif.RULES`;
2. emitting `Finding` in `analyzer.analyze_workflow()`;
3. adding fixture + tests.

Add action inference by extending `ACTION_PERMISSION_HINTS`.

## Quality Gates

- `pytest` unit/CLI/SARIF tests.
- `ruff` lint (E,F,W,S,B).
- `semgrep --config p/default --error` security/static scan.
- GitHub Actions CI runs all gates on push/PR.
