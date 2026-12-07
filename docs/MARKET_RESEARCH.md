# Market Research — baysoz-ghaperms

**Product:** `baysoz-ghaperms`  
**Division:** devops-platform  
**Owner:** Baysöz Labs (`baysozlabs@proton.me`)  
**Date:** 2026-12-07

## Problem

GitHub Actions workflows default to overly permissive `GITHUB_TOKEN` behavior in many legacy repositories, and real-world workflow YAML frequently drifts into dangerous patterns:

- `permissions: write-all` at workflow or job scope.
- Missing explicit permissions blocks, causing implicit/default inheritance.
- Privileged triggers (`pull_request_target`, `workflow_run`) combined with write scopes.
- Untrusted PR head checkout inside `pull_request_target`.
- Reusable workflow calls that silently inherit all secrets (`secrets: inherit`) or rely on default permissions.
- Actions that require specific scopes (Pages deploy, PR creation, SARIF upload) being granted broader scopes than needed, or missing required scopes.

These issues are a common source of CI supply-chain escalation and repo compromise. Existing tools are either broad policy engines, SaaS scanners, or shallow linters with no deterministic SARIF CI gate focused specifically on least-privilege permission conformance.

## Ecosystem Scan (live GitHub, 2026-12-07)

Searched GitHub for:
- `github actions workflow linter`, `github actions permissions audit`, `least privilege permissions analyzer`, `gha permissions lint sarif`, `reusable workflow permissions lint`.

Observed landscape:
- **actionlint** (popular) lints workflow syntax/expressions but is not a dedicated least-privilege permission oracle and does not model permission-to-action inference as a SARIF policy gate.
- **zizmor/scorecard/ghas** ecosystem covers broad security; useful but heavyweight, not a tiny offline single-purpose permission oracle.
- Small repos found (`permissio`, `gha-audit`, `actions-audit`, `ci-doctor`) have 0 stars and narrow/immature rule coverage (no reusable-workflow permission semantics, no PR-target checkout witness, no SARIF-first CI contract).
- No existing Baysöz Labs project covers GHA permission least-privilege conformance (`baysoz-oidclattice` covers OIDC trust policy; `baysoz-actionlock` covers action pin/lock drift). This is an adjacent but distinct gap.

## Why this is needed

DevOps/platform teams need a **deterministic, offline, zero-config CI gate** that answers:

1. Is this workflow least-privilege?
2. Does it grant dangerous write scopes in privileged contexts?
3. Do declared permissions match what the used actions/commands actually need?
4. Is it safe to call reusable workflows without leaking secrets/permissions?

The tool must run in CI with no network, no GitHub API token, and produce SARIF 2.1.0 for code scanning ingestion.

## Product Decision

Build `baysoz-ghaperms`: an offline GitHub Actions least-privilege permissions oracle.

### Core capabilities
- Parses workflow YAML (`.github/workflows/*.yml|yaml` or explicit file).
- Normalizes workflow/job permissions (including `read-all`/`write-all`).
- Rule engine with deterministic IDs and severities:
  - `GHP001` top-level `write-all`
  - `GHP002` missing explicit permissions
  - `GHP003` invalid scope/level
  - `GHP004` job-level `write-all`
  - `GHP005` reusable workflow `secrets: inherit`
  - `GHP006` reusable workflow call with default inherited permissions
  - `GHP007` privileged trigger + write permissions
  - `GHP008` untrusted PR checkout in `pull_request_target`
  - `GHP009` inferred required permissions missing/insufficient
  - `GHP010` overbroad write/id-token permissions not justified by recognized actions
  - `GHP011/012` read-all narrowing notes
- Conservative action-to-permission inference for common actions (checkout, pages, artifacts, cache, codeql, PR/comment/release actions) and risky `gh`/`git push` command heuristics.
- Outputs: human text, JSON, SARIF 2.1.0.
- CI gate exit codes (`--fail-on`).

## Non-goals

- No GitHub API calls, no remote action metadata resolution.
- No auto-fix/rewrite of YAML (reporting/oracle only).
- No shell execution of workflows.
- No LLM inference.

## Target users

- Platform engineers hardening org-wide Actions.
- Security engineers adding CI policy gates.
- Maintainers of reusable workflow libraries.
- OSS projects wanting a lightweight SARIF permission audit.

## Differentiation

- Offline/deterministic/no token.
- Focused least-privilege permission model (not generic lint).
- Reusable-workflow and privileged-trigger semantics included.
- SARIF 2.1.0 output with rule metadata.
- Small dependency surface (`PyYAML` only).
- Built and maintained by Baysöz Labs.
