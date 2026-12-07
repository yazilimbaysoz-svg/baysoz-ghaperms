# Plan — baysoz-ghaperms

## Goal
Deliver a production-grade, offline GitHub Actions least-privilege permissions oracle with SARIF CI gates, built by Baysöz Labs.

## Delivered
- [x] Market research and ecosystem gap analysis.
- [x] Python 3.13+ package with `uv`/setuptools packaging.
- [x] Workflow parser + deterministic rule engine.
- [x] CLI (`scan`) with text/JSON/SARIF output and `--fail-on`.
- [x] Tests for analyzer, CLI, SARIF.
- [x] Docs: README, market research, architecture, security, changelog.
- [x] CI workflow for lint/test/security.
- [x] Local quality gates: pytest, ruff, semgrep.
- [x] Live adversarial CLI execution.
- [x] Publish to GitHub as public repo.

## Future (non-blocking)
- Optional rule config/allowlist file.
- More action-permission mappings.
- GitHub Actions reusable-workflow graph resolution (local only).
- Auto-fix suggestions as patch output.
