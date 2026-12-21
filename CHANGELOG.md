# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Common Changelog](https://common-changelog.org/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.2] - 2026-12-20

### Security
- Revoked stale `roles/iap.httpsResourceAccessor` login access on `iap-manager` during service unenrollment (`DELETE /api/services/{service_name}`) for managers who no longer manage any enrolled service, computing removed managers atomically under `_LOCK` and surfacing any partial IAM sync failures via `sync_warnings` (#29).
- Cleared write-only `oauthClientSecret` state on Custom OAuth modal close (backdrop, `X`, and `Cancel`) and in `finally` after failed submissions so client secrets are never retained in React state (#28).

### Added
- Shared accessible `FormField` and `IconButton` React primitives (`frontend/src/components/`) enforcing persistent `<label htmlFor>` pairing, compile-time non-empty `ariaLabel` props, and `:focus-visible` rings across all controls and dialogs for WCAG 2.2 Level A & AA compliance (#30).
- React `ErrorBoundary` wrapping `<App />` (`frontend/src/ErrorBoundary.tsx`) to catch unexpected UI render errors and present a recovery card with a `Reload` action (#28).

### Fixed
- Eliminated async loader race conditions and spurious HTTP 403 banners when switching services or `View As` impersonation by adding `AbortController` cancellation, per-loader sequence refs, `bootstrappedImpersonateEmail` gating, and stale-service mutation guards in `frontend/src/App.tsx` (#28).
- Fixed Custom OAuth modal styling (`.modal-panel` / `.card-header`), Redirect URI wrapping, and `apiFetch` error handling on invalid non-204 2xx JSON responses (#28).

## [0.2.1] - 2026-12-18

### Security
- Defaulted `IAP_MANAGER_REQUIRE_IAP` to `1` (fail-closed) and blocked local dev auth bypass (`IAP_MANAGER_REQUIRE_IAP=0`) automatically when running on Cloud Run (`K_SERVICE` set), unless explicitly overridden with `IAP_MANAGER_ALLOW_CLOUD_RUN_DEV_BYPASS=1` (#26).
- Restricted Super Admin `X-Impersonate-User` preview mode strictly to read-only HTTP methods (`GET`, `HEAD`, `OPTIONS`), returning HTTP `403` on all mutating endpoints, and anchored `_protected_iam_members` anti-lockout guards to `caller.real_email` (#26).
- Scoped `super_admins`, `known_managers`, and `protected_services` in `GET /api/me` to real Super Admins (returning `[]` for non-admin callers) and removed Super Admin email enumeration from HTTP `403` responses (#26).

### Changed
- Auto-derived `IAP_MANAGER_IAP_AUDIENCE` as `/projects/<PROJECT_NUMBER>/locations/<REGION>/services/<SERVICE>` when unset (preserving explicit overrides and fail-closed HTTP `401` behavior if metadata is missing), eliminating image-only upgrade breakage on Cloud Run (#26).
- Switched `Dockerfile` `CMD` to JSON-array form (`sh -c "exec uvicorn ..."`) to satisfy Docker Buildx `JSONArgsRecommended` while preserving `exec` signal forwarding and `${PORT}` expansion.

## [0.2.0] - 2026-12-17

_Upgrade notice: When `IAP_MANAGER_REQUIRE_IAP=1`, `IAP_MANAGER_IAP_AUDIENCE` is now required (set automatically by `deploy.sh`). Existing Cloud Run deployments upgraded by container image alone must set `IAP_MANAGER_IAP_AUDIENCE=/projects/<PROJECT_NUMBER>/locations/<REGION>/services/<SERVICE>` or requests will fail closed with HTTP 401._

### Security
- **Breaking:** Replaced trust in the unsigned `X-Goog-Authenticated-User-Email` header with cryptographic ES256 verification of `X-Goog-IAP-JWT-Assertion` against Google's IAP JWK keys (`https://www.gstatic.com/iap/verify/public_key-jwk`), enforcing signature, issuer (`https://cloud.google.com/iap`), expiration, `email` claim, and `IAP_MANAGER_IAP_AUDIENCE` with fail-closed HTTP 401 behavior (#22).
- Blocked broad public principals (`allAuthenticatedUsers`, `allUsers`) from being granted via IAP Manager and enforced case-insensitive anti-lockout matching so mixed-case protected admin/manager principals cannot bypass revocation guards (#24).

### Added
- Support for `domain:` and `serviceAccount:` IAM principals (preserving canonical `serviceAccount:` casing and enforcing `IAP_MANAGER_ALLOWED_DOMAINS` uniformly), plus a dedicated warning group and scope labels in the UI for special/public principals (`allUsers`, `allAuthenticatedUsers`) with safe revocation (#24).
- Automatic derivation of `INTERNAL_DOMAIN` from the first configured `SUPER_ADMINS` email in `deploy.sh` and `backend/config.py` (with explicit override support) and `internal_domain` exposure on `GET /api/me` (#21).
- `sync_warnings` response field on `POST /api/services` and `PUT /api/services/{service_name}/managers` with UI warning banners whenever partial target-service or self-app IAM sync steps fail (#23).
- GHCR release gate in `.github/workflows/release.yml` verifying anonymous pull access before creating GitHub Releases, plus `org.opencontainers.image.source` OCI metadata linkage (#20).
- Transport-level unit test suite (`backend/tests/test_gcp.py`) covering GCP REST helpers, `.dockerignore` for leaner container build contexts, Dependabot weekly automation, Issues-Only contribution policy, and `AGENTS.md` operational guide (#25).

### Changed
- **Performance:** Cached Google Application Default Credentials process-wide and reused thread-local `AuthorizedSession` instances for HTTP connection pooling across FastAPI worker threads (#25).
- Upgraded IAP IAM policy reads and writes to IAM policy version 3 (`requestedPolicyVersion: 3`), consolidating duplicate unconditional `roles/iap.httpsResourceAccessor` bindings while preserving conditional bindings, other roles, and `etag` (#25).
- Updated `remove_service_iap_access` to validate against live IAP members and return HTTP `404` with zero audit entries when no requested principal is present, and skipped no-op `setIamPolicy` writes on unchanged single-binding policies (#24).
- Replaced remaining hardcoded `google.com` UI copy and validation error examples with the live `internal_domain` from `/api/me` (#21), and updated Python/frontend dependencies (including `httpx2` for warning-free Starlette `TestClient` tests).

### Fixed
- Prevented `set_iap_oauth_client` from clobbering existing IAP settings when the pre-update `GET :iapSettings` call fails with a non-200/non-404 status (`403`, `429`, `5xx`), and added upfront validation for missing project ID, project number, and region before issuing HTTP requests (#25).
- Isolated target-service grant, self-app grant, and demoted-manager revocation steps in `_sync_manager_access_to_self_app` so a single IAM error no longer skips remaining sync operations, computed re-enrollment state atomically under `_LOCK` so dropped managers are revoked on re-enrollment, validated Cloud Run region format on enrollment, and switched audit log IDs to collision-free UUIDs (#23).
- Switched demoted-manager self-app revocation to `normalize_iam_member_for_removal` so tightening `IAP_MANAGER_ALLOWED_DOMAINS` cannot block revoking previously designated managers (#24).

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

[Unreleased]: https://github.com/ghchinoy/iap-manager/compare/v0.2.2...HEAD
[0.2.2]: https://github.com/ghchinoy/iap-manager/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/ghchinoy/iap-manager/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/ghchinoy/iap-manager/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/ghchinoy/iap-manager/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/ghchinoy/iap-manager/releases/tag/v0.1.0
