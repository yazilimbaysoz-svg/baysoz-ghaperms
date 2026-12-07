# Security Policy — baysoz-ghaperms

**Maintainer:** Baysöz Labs (`baysozlabs@proton.me`)

## Scope

`baysoz-ghaperms` is an offline static analyzer for GitHub Actions workflow YAML. It does not execute workflows, does not contact GitHub APIs, and does not require credentials.

## Threat Model

### Inputs considered untrusted
- Workflow YAML files.
- CLI arguments (`target`, `--output`, `--format`).

### Protections
- YAML parsed with `yaml.safe_load` (no arbitrary object deserialization).
- No `shell=True`, no subprocess execution, no workflow command evaluation.
- No network I/O.
- Output paths are created explicitly only when `--output` is requested; report content is derived from findings.
- Deterministic rule evaluation avoids hidden state.

### Known limitations
- Permission inference is conservative and pattern-based; unknown custom actions may require manual review.
- The tool does not resolve remote reusable workflow contents.
- It does not evaluate GitHub org/repo default permission settings; it analyzes YAML as declared.
- A clean report does not prove a workflow is safe from all supply-chain attacks.

## Reporting a Vulnerability

Report security issues privately to **Baysöz Labs** at `baysozlabs@proton.me`.

Please include:
- affected version
- reproduction workflow YAML
- expected vs actual behavior
- impact assessment

We will acknowledge reports and publish a fix in the changelog.

## Secure Development

- Tests cover safe and adversarial fixtures.
- CI enforces `pytest`, `ruff` (including Bandit-derived `S` rules), and `semgrep --config p/default --error`.
- No secrets are stored in the repository.
