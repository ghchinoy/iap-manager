# Agent & Operational Guide (`AGENTS.md`)

Instructions, engineering conventions, and hard-won operational guardrails for coding agents and contributors working in `iap-manager`.

---

## 1. Repository Layout & Architecture

- **`backend/`**: Python 3.13 FastAPI control plane (`auth.py`, `config.py`, `gcp.py`, `main.py`, `store.py`) + unit tests (`backend/tests/test_app.py`).
- **`frontend/`**: React 19 + Vite 8 + TypeScript 7 SPA (`frontend/src/App.tsx`, `frontend/package-lock.json` committed for deterministic `npm ci` builds).
- **`Dockerfile`**: Multi-stage build (`node:24-slim` builder → `python:3.13-slim` non-root runtime with `apt-get upgrade -y` and prod-only `requirements.txt`).
- **`deploy.sh`**: Idempotent, project-generic Cloud Run + IAP provisioning and deployment script.
- **`docs/`**: User guide (`docs/USER_GUIDE.md`) and reproducible Graphviz `.dot` → 2× `.webp` diagrams (`docs/diagrams/`).

---

## 2. Mandatory Verification Gate

Before committing any change, run:

```bash
make verify
```

This enforces all CI gates in one pass:
1. Lockstep version parity (`VERSION` == `backend/__init__.py` == `frontend/package.json`).
2. `ruff check backend/` (Google docstrings `D`, banned relative imports `TID252`, `PLR2004`, `PLC/PLE/PLW`, `S`, `BLE`, `B`, `UP`, `I`).
3. `ruff format --check backend/` (4-space PEP 8 indentation).
4. `mypy backend/` (`strict = true`).
5. `pytest -v` (offline unit tests with mocked GCP APIs).
6. `npm --prefix frontend audit --audit-level=moderate` (`0` vulnerabilities).
7. `npm --prefix frontend run build` (`tsc -b && vite build`).

> **Note**: If running `uv run` locally creates an untracked `uv.lock`, remove it (`rm -f uv.lock`) — this repo intentionally tracks `requirements.txt` (runtime) and `requirements-dev.txt` (test/lint) separately so test dependencies stay out of the Cloud Run image.

---

## 3. Coding Standards & Guardrails

### Python (`backend/`)
- **Imports**: Absolute `backend.*` imports only (no relative imports; `TID252` is enforced). Keep third-party imports at module top level.
- **Typing**: Full `mypy --strict` compliance using Python 3.10+ syntax (`X | None`, `list[T]`, `Sequence[str]` for read-only collection inputs).
- **Docstrings**: Google-style docstrings on all public modules, classes, methods, and functions.
- **Exceptions & Logging**:
  - Chain wrapped exceptions with `from exc`.
  - Only use `# noqa: BLE001` on documented best-effort fallback boundaries (e.g., GCS → local fallback, optional DomainMappings enrichment), and always log the error.
  - Application logging is configured via `logging.basicConfig(level=logging.INFO, ...)` in `backend/main.py` so `backend.*` logs stream to Cloud Run / Cloud Logging. **Never log OAuth client secrets or tokens.**
- **Security**:
  - Keep the `.resolve().is_relative_to(settings.frontend_dir)` path-traversal guard in `serve_spa()`.
  - Keep `roles/iap.httpsResourceAccessor` role-pinning and IAM `etag` optimistic concurrency in `backend/gcp.py`.
  - Never persist OAuth client secrets in `state.json` or audit log entries.

### Frontend (`frontend/`)
- Keep `frontend/src/vite-env.d.ts` (`/// <reference types="vite/client" />`) so TypeScript 7 `noUncheckedSideEffectImports` accepts CSS imports during `tsc -b`.
- Keep `frontend/package-lock.json` committed and `engines.node >= 22.23.4` in `frontend/package.json`.
- Avoid hardcoded project names, user emails, or service names in UI copy — read live values from `/api/me` (`project`, `super_admins`, `protected_services`).

---

## 4. GCP, Cloud IAP v1 & Deployment Gotchas

1. **Cloud IAP `PATCH ...:iapSettings` quirk**:
   - The `IapSettings` JSON body **must** include `"name": "projects/<project_number>/iap_web/cloud_run-<region>/services/<service>"`.
   - **Do NOT pass `updateMask`** when updating `accessSettings.oauthSettings` on Cloud Run services — Cloud IAP v1 returns `400 INVALID_ARGUMENT`. Use a GET-merge-PATCH (stripping read-only `clientSecretSha256`) to preserve other settings cleanly, matching `gcloud iap settings set`.
2. **Outside-Organization GCP Projects**:
   - Projects outside a Google Cloud Organization require a custom Web OAuth client with Authorized Redirect URI `https://iap.googleapis.com/v1/oauth/clientIds/<CLIENT_ID>:handleRedirect`.
   - Pass `IAP_OAUTH_CLIENT_ID_SECRET` and `IAP_OAUTH_CLIENT_SECRET_SECRET` to `deploy.sh` so `deploy.sh` grants least-privilege `roles/secretmanager.secretAccessor` on **only those two secrets**, wires `iap-manager`'s own IAP settings, and enables the 1-click **Attach Project OAuth Client** button in the UI.
   - When redeploying with `--skip-setup`, keep passing those two env vars so Cloud Run retains `IAP_MANAGER_OAUTH_CLIENT_ID_SECRET` / `IAP_MANAGER_OAUTH_CLIENT_SECRET_SECRET`.
3. **`deploy.sh` Bash & IAM Resilience**:
   - Do **not** force `CLOUDSDK_PYTHON=/usr/bin/python3` — macOS ships Python 3.9, which `gcloud` rejects.
   - Keep `retry_cmd` around IAM policy bindings right after creating service accounts or IAP service identities to absorb 2–5s IAM propagation delays.
   - Always clear `trap - EXIT` before unsetting temp-file variables under `set -euo pipefail`.

---

## 5. Versioning, Releases & Documentation Hygiene

1. **Keep docs version-agnostic**:
   - Reference `ghcr.io/ghchinoy/iap-manager:latest` in `README.md` and `docs/USER_GUIDE.md` (with a note that users can pin any release tag) so patch releases do not require doc churn.
2. **Release checklist**:
   ```bash
   # 1. Bump lockstep version across VERSION, backend/__init__.py, frontend/package*.json
   make bump-version VER=0.1.2

   # 2. Curate CHANGELOG.md (Keep a Changelog v1.1.0 + Common Changelog)
   # 3. Verify all gates
   make verify

   # 4. Commit, tag, and push (triggers CI + GHCR publish + GitHub Release)
   git tag -a v0.1.2 -m "Release v0.1.2"
   git push origin main --tags
   ```
3. **Diagrams**:
   - Edit `.dot` sources in `docs/diagrams/` and regenerate 2× WebP images with `make diagrams` (requires `dot`, `rsvg-convert`, `cwebp`).
   - Use `splines=polyline` (not `splines=ortho`) when edges carry labels so Graphviz renders all edge labels without warnings.
4. **Public Repository & PII Hygiene**:
   - Never commit real personal, colleague, or customer email addresses, internal GCP project IDs/numbers, private Cloud Run URLs, or local workstation paths (`/Users/...`, `/usr/local/google/...`).
   - Always use RFC 2606 safe placeholders (`admin@example.com`, `manager@example.com`, `external.user@partner.example`, `your-gcp-project-id`, `123456789012`).
   - Keep `.serena/`, `.beads/`, and `.dolt/` in both `.gitignore` and `.gcloudignore`.

---

## 6. Governance & Dependency Automation

- **Issues-Only Contribution Policy**: Unsolicited external PRs are automatically closed by `.github/workflows/close-external-prs.yml` with a polite redirect to Issues and `CONTRIBUTING.md`. Allowlisted actors are `OWNER`, `MEMBER`, `COLLABORATOR`, and `dependabot[bot]`.
- **Dependabot (`.github/dependabot.yml`)**: Runs weekly across `pip`, `npm` (`/frontend`), `docker`, and `github-actions`, grouping minor/patch updates and holding `semver-major` jumps (aligning with the P0/P1/P2 triage rubric). Always run `make verify` before merging Dependabot PRs.
- **GitHub Security Protections**: Dependabot Vulnerability Alerts, Dependabot Security Updates, Secret Scanning, and Push Protection are enabled on the repository.
