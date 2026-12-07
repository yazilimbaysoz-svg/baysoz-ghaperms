# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-07

### Added
- Initial release of `baysoz-ghaperms` by Baysöz Labs (`baysozlabs@proton.me`).
- Offline GitHub Actions workflow permission scanner with deterministic rules (GHP000-GHP012).
- Detection for write-all/missing/invalid permissions, privileged trigger abuse, untrusted PR checkout, reusable workflow secret inheritance, and inferred overbroad/missing scopes.
- CLI with `text`, `json`, and SARIF 2.1.0 outputs and CI fail-on gating.
- Test suite, docs, MIT license, and CI workflow.
