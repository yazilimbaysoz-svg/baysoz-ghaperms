# baysoz-ghaperms

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-ghaperms/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-ghaperms/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-orange)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Offline GitHub Actions least-privilege `GITHUB_TOKEN` permissions oracle with deterministic SARIF CI gates.

Built by **Baysöz Labs** (`baysozlabs@proton.me`).

## Why

GitHub Actions workflows often ship with `write-all`, missing `permissions:`, or privileged `pull_request_target` patterns that silently over-grant the `GITHUB_TOKEN`. `baysoz-ghaperms` scans workflow YAML locally (no GitHub API, no token, no network) and fails CI when permissions are unsafe or inconsistent.

## Features

- Detects `write-all` / missing permissions / invalid scopes.
- Flags privileged triggers (`pull_request_target`, `workflow_run`) with write permissions.
- Catches untrusted PR head checkout in `pull_request_target`.
- Detects reusable workflow `secrets: inherit` and default-permission calls.
- Infers required scopes from common actions (`checkout`, Pages, artifact/cache, CodeQL, PR/release actions) and risky `gh`/`git push` commands.
- Reports overbroad write/id-token grants not justified by recognized needs.
- Outputs: `text`, `json`, `sarif` (SARIF 2.1.0).
- Deterministic ordering for stable CI baselines.

## Install

```bash
uv venv
uv pip install -e .
```

For development:

```bash
uv venv
uv pip install -e ".[dev]"
```

## Usage

```bash
# Scan current repo (.github/workflows auto-detected)
baysoz-ghaperms scan .

# Scan a single workflow
baysoz-ghaperms scan .github/workflows/ci.yml

# JSON
baysoz-ghaperms scan . --format json

# SARIF 2.1.0 for code scanning / CI gates
baysoz-ghaperms scan . --format sarif --output baysoz-ghaperms.sarif.json

# Fail only on errors (warnings/notes allowed)
baysoz-ghaperms scan . --fail-on error
```

## Real CLI output

### `--version`

```text
$ baysoz-ghaperms --version
baysoz-ghaperms 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>
```

### `--help`

```text
$ baysoz-ghaperms --help
usage: baysoz-ghaperms [-h] [--version] {scan} ...

Offline GitHub Actions least-privilege permissions oracle. Built by Baysöz Labs <baysozlabs@proton.me>.

positional arguments:
  {scan}
    scan         Scan workflows for permission and privilege risks

options:
  -h, --help     show this help message and exit
  --version      show program's version number and exit

Built by Baysöz Labs <baysozlabs@proton.me>. https://github.com/yazilimbaysoz-svg/baysoz-ghaperms
```

### Adversarial scan (real)

```text
$ baysoz-ghaperms scan /tmp/adversarial --format text --fail-on warning
baysoz-ghaperms — GitHub Actions least-privilege permissions oracle
Baysöz Labs <baysozlabs@proton.me>
Target: /tmp/adv
Workflows scanned: 3
Findings: 7
Severity: error=5 warning=2 note=0
Result: FINDINGS
-
[ERROR] GHP003 /tmp/adv/bad-schema.yml
  Message: Invalid permission level 'reed' for scope 'contents'.
  Evidence: contents: reed
  Remediation: Use one of: read, write, none.
-
[ERROR] GHP003 /tmp/adv/bad-schema.yml
  Message: Unknown GITHUB_TOKEN permission scope 'content'.
  Evidence: content: read
  Remediation: Use a valid scope name. Known scopes: actions, attestations, checks, contents, deployments, discussions, id-token, issues, models, packages, pages, pull-requests, repository-projects, security-events, statuses
-
[ERROR] GHP007 /tmp/adv/pr-target.yml
  Message: Privileged trigger combined with write permissions at workflow level.
  Evidence: triggers=['pull_request_target'] permissions={'contents': 'write', 'pull-requests': 'write'}
  Remediation: Use least-privilege permissions and isolate untrusted PR code; avoid write scopes on pull_request_target/workflow_run.
-
[ERROR] GHP008 /tmp/adv/pr-target.yml job:dangerous step:1
  Message: pull_request_target checks out untrusted pull request code.
  Evidence: actions/checkout ref='${{ github.event.pull_request.head.sha }}'
  Remediation: Do not checkout untrusted PR code in pull_request_target; use pull_request or a two-workflow pattern.
-
[ERROR] GHP001 /tmp/adv/write-all.yml
  Message: Workflow grants write-all GITHUB_TOKEN permissions at top level.
  Evidence: permissions: write-all
  Remediation: Replace with minimal explicit scopes or 'permissions: {}'.
-
[WARNING] GHP005 /tmp/adv/pr-target.yml job:call
  Message: Reusable workflow call forwards all secrets via 'secrets: inherit'.
  Evidence: job call uses org/repo/.github/workflows/reuse.yml@main with secrets: inherit
  Remediation: Forward only required secrets explicitly to limit blast radius.
-
[WARNING] GHP010 /tmp/adv/pr-target.yml job:dangerous
  Message: Job grants contents: write but inferred need is read.
  Evidence: contents: write inferred=read
  Remediation: Downgrade to 'contents: read' if write is not required.
```

## Architecture

```mermaid
flowchart TD
    A[Workflow YAML / .github/workflows] --> B[parser.discover_workflows]
    B --> C[parser.parse_workflow]
    C --> D[WorkflowModel]
    D --> E[analyzer rule engine]
    E --> F[Findings]
    F --> G[text/json reporter]
    F --> H[SARIF 2.1.0 builder]
    G --> I[CLI stdout/file]
    H --> I
    I --> J[CI gate exit code]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Rule IDs

| Rule | Severity | Meaning |
|---|---|---|
| GHP000 | error | Workflow parse/schema error |
| GHP001 | error | Top-level `write-all` permissions |
| GHP002 | warning | Missing explicit permissions |
| GHP003 | error | Invalid permission scope/level |
| GHP004 | error | Job-level `write-all` permissions |
| GHP005 | warning | Reusable workflow call uses `secrets: inherit` |
| GHP006 | warning | Reusable workflow call inherits default permissions |
| GHP007 | error | Privileged trigger + write permissions |
| GHP008 | error | Untrusted PR checkout in `pull_request_target` |
| GHP009 | warning | Declared permissions likely insufficient for used actions/commands |
| GHP010 | warning | Overbroad write/id-token scope |
| GHP011 | note | Top-level `read-all` can be narrowed |
| GHP012 | note | Job-level `read-all` can be narrowed |

## Development

```bash
uv venv
uv pip install -e ".[dev]"
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities to **Baysöz Labs** at `baysozlabs@proton.me`.

## License

MIT — Copyright (c) 2026 Baysöz Labs (`baysozlabs@proton.me`).
