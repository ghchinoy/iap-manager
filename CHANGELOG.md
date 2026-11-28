# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Common Changelog](https://common-changelog.org/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-11-28

### Changed
- Adopted strict Google & modern Python readability standards across `backend/`: absolute package imports (`TID252`), Google-style docstrings (`D`), `http.HTTPStatus` constants, 4-space `ruff format`, and `mypy --strict` enforcement in `Makefile` and CI.
- Updated `README.md` with CI/release/license badges, copy-pasteable `git clone` and local Super Admin dev env vars, `/api/health` example, and contribution workflow.

### Removed
- Removed unused `IapPolicyError` class in `backend/gcp.py`.

## [0.1.0] - 2026-11-28

_Initial public release._

### Added
- FastAPI + React/Vite web control plane for delegated Cloud Run Identity-Aware Proxy (`roles/iap.httpsResourceAccessor`) user and group management.
- Three-tier delegation model (Super Admin, per-service Delegated Service Manager, and end-user Accessor) with live Cloud Run v2 catalog discovery, custom domain resolution, and Super Admin **View As** preview mode.
- Automatic two-way self-IAP sync granting and revoking `iap-manager` login access as Service Managers are promoted or demoted.
- Anti-lockout guardrails preventing revocation of Super Admins, active Service Managers, and the signed-in caller, alongside optimistic concurrency (`etag`) preservation on IAP IAM policies.
- Collapsible Internal vs. External domain grouping, bulk principal entry, human-readable guidance for unregistered external Google Accounts, and a persistent GCS/local audit trail.
- In-app IAP OAuth client diagnostics (`:iapSettings` inspection across service, region, and project scopes) and Super Admin custom OAuth attachment supporting both 1-click Secret Manager wiring and a write-only manual modal for outside-organization GCP projects.
- Generic multi-project [`deploy.sh`](deploy.sh) supporting idempotent service account/bucket/IAP provisioning, prebuilt GHCR container images (`--image`), and least-privilege Secret Manager OAuth wiring.
- GitHub Actions CI and tag-driven GHCR container release workflows (`ghcr.io/ghchinoy/iap-manager`), lockstep versioning, `Makefile` verification targets, and Graphviz-rendered WebP architecture diagrams.

### Security
- Enforced strict path containment (`is_relative_to`) in the SPA static file handler.
- Hardened multi-stage `Dockerfile` with OS package security upgrades (`apt-get upgrade -y`), deterministic `npm ci` builds, non-root runtime user, and separated development test dependencies (`requirements-dev.txt`).
- Excluded local agent and issue-tracker state directories from `.gitignore` and `.gcloudignore`.

[Unreleased]: https://github.com/ghchinoy/iap-manager/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/ghchinoy/iap-manager/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/ghchinoy/iap-manager/releases/tag/v0.1.0
