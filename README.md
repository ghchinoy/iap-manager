# Cloud Run IAP Access Manager (`iap-manager`)

[![CI](https://github.com/ghchinoy/iap-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/ghchinoy/iap-manager/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ghchinoy/iap-manager)](https://github.com/ghchinoy/iap-manager/releases)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

A standalone, Identity-Aware Proxy (IAP) protected web control plane for delegating per-service Cloud Run IAP (`roles/iap.httpsResourceAccessor`) user and group management in Google Cloud without granting project-wide IAM admin permissions.

> **Full Step-by-Step Guide**: See [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) for detailed UI workflows, role elevation instructions, outside-organization OAuth setup, and `gcloud` operations commands.

---

## Table of Contents

- [Why `iap-manager`?](#why-iap-manager)
- [Quick Start & Deployment](#quick-start--deployment)
- [Usage & Core Workflows](#usage--core-workflows)
- [Access & Delegation Model](#access--delegation-model)
- [Built-in Security Guardrails](#built-in-security-guardrails)
- [Runtime IAM & Trust Boundary](#runtime-iam--trust-boundary)
- [Architecture](#architecture)
- [Local Development & Testing](#local-development--testing)
- [Configuration Reference](#configuration-reference)
- [Versioning & Releases (GHCR)](#versioning--releases-ghcr)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)

---

## Why `iap-manager`?

**Cloud Run + Native IAP** is the fastest way to put Google authentication in front of an internal app, demo, or partner prototype without writing auth code. The friction starts the moment you need to manage *who* gets in.

Out of the box, adding or removing IAP users (`roles/iap.httpsResourceAccessor`) requires either **Google Cloud Console IAM** or **`gcloud` CLI commands**. That leaves project owners with two bad options:

- **Be the human bottleneck** — every teammate or external partner who needs access has to ping a GCP project admin.
- **Over-privilege your team** — granting project-wide `roles/iap.admin` exposes *every* Cloud Run service in the project, not just the one app a colleague owns.

On **outside-organization GCP projects**, two extra paper cuts show up immediately: newly IAP-enabled services fail with `"Empty Google Account OAuth client ID(s)/secret(s)"` until a custom OAuth client is attached, and inviting external partners whose corporate email isn't linked to a Google Account returns a cryptic `400 User does not exist` IAM error.

**`iap-manager` solves this with a tiny, self-hosted control plane** (itself protected by IAP):

- **Per-service delegation without Console IAM**: Hand a colleague user-management for *one* Cloud Run service while keeping every other service in the project invisible and untouchable.
- **Guardrails built in**: Role-pinned to `roles/iap.httpsResourceAccessor` with IAM `etag` concurrency, anti-lockout protection, automatic two-way self-IAP sync, and a persistent audit trail.
- **Outside-org ready**: Detects missing custom OAuth clients with 1-click Secret Manager attachment, groups internal vs. external domains, and translates raw GCP IAM errors into actionable guidance.

---

## Quick Start & Deployment

### Prerequisites

- Google Cloud SDK (`gcloud`) authenticated (`gcloud auth login`) with Owner/Admin access to the target GCP project.
- Billing enabled on the target GCP project (`deploy.sh` automatically enables Cloud Run, IAP, Cloud Build, Artifact Registry, and Cloud Storage APIs).

### First-Time Deploy (Full Provisioning + Build)

Run [`deploy.sh`](deploy.sh) to idempotently create the dedicated runtime service account (`iap-manager-run`), provision scoped Cloud Run IAP custom roles (`iapManagerCloudRunAdmin` conditioned to Cloud Run services in `REGION` and read-only `iapManagerSettingsReader`) plus `roles/run.viewer`, create the versioned GCS state bucket (`gs://iap-manager-state-<PROJECT>`) with `roles/storage.objectUser` scoped to `state.json`, build the container, and deploy `iap-manager` behind native Cloud Run IAP (`--iap`). Re-running `deploy.sh` without `--skip-setup` on an existing deployment automatically migrates off legacy unconditional `roles/iap.admin` and `roles/storage.objectAdmin` bindings:

```bash
git clone https://github.com/ghchinoy/iap-manager.git
cd iap-manager
chmod +x deploy.sh
PROJECT=<your-gcp-project-id> ./deploy.sh
```

By default, `SUPER_ADMINS` and initial `IAP_MEMBERS` default to your active `gcloud` account, and `INTERNAL_DOMAIN` is automatically derived from the domain of the first `SUPER_ADMINS` email. You can override any setting via environment variables:

```bash
PROJECT=<your-gcp-project-id> \
REGION=us-central1 \
SUPER_ADMINS="admin@example.com" \
INTERNAL_DOMAIN="example.com" \
./deploy.sh
```

### Deploy a Prebuilt Image from GHCR (No Cloud Build Required)

```bash
PROJECT=<your-gcp-project-id> \
./deploy.sh --image ghcr.io/ghchinoy/iap-manager:latest
```

*(For reproducible production pins, replace `:latest` with any release tag from [Releases](https://github.com/ghchinoy/iap-manager/releases), e.g. `:v0.1.1`.)*

### Outside-Organization GCP Projects (Custom OAuth Client)

Projects outside a Google Cloud Organization require a custom OAuth client attached to Cloud Run IAP. If you store your OAuth client ID and secret in Secret Manager, `deploy.sh` can wire them automatically during setup:

```bash
PROJECT=<your-gcp-project-id> \
IAP_OAUTH_CLIENT_ID_SECRET="my-oauth-client-id" \
IAP_OAUTH_CLIENT_SECRET_SECRET="my-oauth-client-secret" \
./deploy.sh
```

### Redeploy After Code Changes (Fast Path)

Once the IAM roles and state bucket exist, skip infrastructure setup and deploy only the container revision:

```bash
PROJECT=<your-gcp-project-id> ./deploy.sh --skip-setup
```

---

## Usage & Core Workflows

Once deployed, open your Cloud Run service URL in your browser:

1. **Enroll a Cloud Run Service (`Super Admin` only)**:
   - Click **`+ Enroll Service`** in the left sidebar to browse all live Cloud Run services (and their mapped custom domains) in the project.
   - Select a service and click **Enroll Service**. Newly enrolled services are visible **only to Super Admins** until you assign a Service Manager.

2. **Delegate a Service Manager (`@<INTERNAL_DOMAIN>` only)**:
   - On any row in the **Internal** section of the users table, click **`Make Manager`** (or add their email in the **Delegated Service Managers** card).
   - `iap-manager` automatically grants `user:<colleague>` `roles/iap.httpsResourceAccessor` on **both** the target service and `iap-manager` itself so they can log in immediately and manage **only** their assigned service.

3. **Grant or Revoke End-User Access (`Super Admin` or `Service Manager`)**:
   - Paste one or more comma-separated emails (`alice@example.com, bob@gmail.com`) or Google Groups (`group:my-team@example.com`) and click **Grant IAP Access**.
   - Principals are automatically grouped into collapsible **Internal** and **Outside Org / External Domain** sections in the table.

To verify a running instance from the terminal (locally or via `gcloud run services proxy`):

```bash
curl -sS http://127.0.0.1:8080/api/health
# {"status":"ok","version":"..."}
```

For complete instructions, see [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md).

---

## Access & Delegation Model

![Three-Tier Access and Delegation Model](docs/diagrams/delegation-model.webp)

| Tier | Who | Capabilities |
| :--- | :--- | :--- |
| **Super Admin** | Configured via `IAP_MANAGER_SUPER_ADMINS` | • Browse all Cloud Run services in the project and enroll/unenroll them.<br>• Designate which `@<INTERNAL_DOMAIN>` colleagues (`managers`) can manage each enrolled service.<br>• Manage IAP access (`roles/iap.httpsResourceAccessor`) on any enrolled service.<br>• **View As** any Service Manager in the header bar to preview their exact scoped UI. |
| **Service Manager** | Designated per service (`@<INTERNAL_DOMAIN>` only) | • Sees **only** the specific Cloud Run service(s) assigned to them.<br>• Can add or revoke internal and external IAP accessors (`roles/iap.httpsResourceAccessor`) on their assigned service.<br>• Cannot see or manage any other Cloud Run service, and cannot enroll new services. |
| **Accessor** | Internal or External Google Accounts & Groups | • Can open and use the target Cloud Run service through IAP.<br>• Cannot log into `iap-manager` unless promoted to a Service Manager. |

---

## Built-in Security Guardrails

1. **Role Pinning & Optimistic Concurrency (`etag`)**: The backend only reads and mutates `roles/iap.httpsResourceAccessor` bindings via `iap.googleapis.com/v1`, preserving all other IAM roles (`roles/iap.admin`, etc.) and rejecting conflicting concurrent edits via IAM `etag` verification.
2. **Anti-Lockout Protection**: Super Admins, designated Service Managers for a service, and the currently signed-in user are marked **`Protected`** and cannot be revoked from IAP access.
3. **Two-Way Self-IAP Sync**: Promoting a user to Service Manager automatically grants them `roles/iap.httpsResourceAccessor` on `iap-manager` itself; demoting them automatically removes their `iap-manager` access if they no longer manage any enrolled service.
4. **Internal-Domain Service Manager Policy**: While external domain accounts (e.g., `@gmail.com`) can be granted end-user **`Accessor`** access on services configured for Outside Org users, **only `@<INTERNAL_DOMAIN>` accounts can be designated as Service Managers** (enforced via `HTTP 422` in [`backend/main.py`](backend/main.py)).
5. **Cryptographic IAP JWT Verification & Immutable Audit Trail**: When `IAP_MANAGER_REQUIRE_IAP=1`, every authenticated request must present a valid ES256-signed `X-Goog-IAP-JWT-Assertion` token verified against Google's IAP JWK keys, issuer (`https://cloud.google.com/iap`), expiration, and `IAP_MANAGER_IAP_AUDIENCE` (unsigned `X-Goog-Authenticated-User-Email` headers are ignored). Every `GRANT_ACCESS`, `REVOKE_ACCESS`, `ENROLL_SERVICE`, `REMOVE_SERVICE`, and `UPDATE_MANAGERS` action is logged with UTC timestamp, the verified IAP JWT `email` claim, and affected principals.

---

## Runtime IAM & Trust Boundary

`deploy.sh` does **not** grant project-wide `roles/iap.admin` or bucket-wide `roles/storage.objectAdmin` to the runtime service account (`iap-manager-run`). Instead, it provisions narrowly scoped custom roles and IAM conditions:

| Role | Scope & IAM Condition | Purpose |
| :--- | :--- | :--- |
| `projects/<PROJECT>/roles/iapManagerCloudRunAdmin` (`iap.webServices.getIamPolicy`, `iap.webServices.setIamPolicy`, `iap.web.updateSettings`) | Project binding with CEL condition:<br>`resource.service == "iap.googleapis.com" && resource.name.startsWith("projects/<PROJECT_NUMBER>/iap_web/cloud_run-<REGION>/services/")` | Read/write `roles/iap.httpsResourceAccessor` policies and attach custom OAuth settings on Cloud Run services in `REGION` only. Holds **zero** IAM write permissions on App Engine, Compute Engine backend services, IAP TCP tunnels, or Cloud Run services in other regions. |
| `projects/<PROJECT>/roles/iapManagerSettingsReader` (`iap.web.getSettings`) | Project binding (read-only, unconditional) | Inspect inherited IAP OAuth settings across service, region, and project scopes (`get_iap_oauth_status`) without holding project-wide write permissions. |
| `roles/run.viewer` | Project binding (read-only, unconditional) | List live Cloud Run services and read custom domain mappings when Super Admins browse services to enroll. |
| `roles/storage.objectUser` | Bucket `gs://<BUCKET>` with CEL condition:<br>`resource.name == "projects/_/buckets/<BUCKET>/objects/state.json"` | Read and overwrite `state.json` only (no bucket/object IAM changes and no access to other objects). Object Versioning is enabled on `gs://<BUCKET>` so previous `state.json` revisions are preserved on overwrite. |
| `roles/secretmanager.secretAccessor` *(optional)* | Per-secret bindings on `IAP_OAUTH_CLIENT_ID_SECRET` and `IAP_OAUTH_CLIENT_SECRET_SECRET` only | Read the configured OAuth client credentials when attaching custom OAuth on outside-org projects. |

### Remaining Trust Boundary

The `iapManagerCloudRunAdmin` conditional binding covers **all Cloud Run services in the configured `REGION`** (`projects/<PROJECT_NUMBER>/iap_web/cloud_run-<REGION>/services/`), including Cloud Run services in that region that have not yet been enrolled in `iap-manager`. This regional boundary is deliberate so Super Admins can enroll a new Cloud Run service from the web UI in 1 click without running additional `gcloud` IAM commands per service; per-service isolation within `REGION` is enforced by `iap-manager`'s application-layer enrollment and delegation controls.

### Upgrading Existing Deployments

If your project was previously deployed with unconditional `roles/iap.admin` or `roles/storage.objectAdmin`, re-run `./deploy.sh` **without** `--skip-setup`. The script creates the custom roles, enables Uniform Bucket-Level Access and GCS Object Versioning on the state bucket, applies the conditional bindings, and then automatically removes any legacy unconditional `roles/iap.admin` and `roles/storage.objectAdmin` bindings from `iap-manager-run`.

---

## Architecture

![Cloud Run IAP Access Manager Architecture](docs/diagrams/architecture.webp)

*(Diagram sources live in [`docs/diagrams/`](docs/diagrams/) and can be regenerated with `make diagrams`.)*

---

## Local Development & Testing

Requirements: **Python 3.13+** (3.11+ compatible) and **Node.js 22.23.4+** (or Node 24+).

### 1. Clone & Configure Environment

```bash
git clone https://github.com/ghchinoy/iap-manager.git
cd iap-manager
cp .env.example .env
```

### 2. Start the FastAPI Backend (`http://localhost:8080`)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

IAP_MANAGER_REQUIRE_IAP=0 \
IAP_MANAGER_DEV_EMAIL=you@example.com \
IAP_MANAGER_SUPER_ADMINS=you@example.com \
IAP_MANAGER_INTERNAL_DOMAIN=example.com \
  uvicorn backend.main:app --reload --port 8080
```

### 3. Start the React / Vite Frontend (`http://localhost:5173`)

In a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

### 4. Run Verification Gates & Automated Tests

[`backend/tests/test_app.py`](backend/tests/test_app.py) tests empty initial state, Super Admin vs. Service Manager isolation, anti-lockout rules, and `roles/iap.httpsResourceAccessor` role pinning using a mock GCP client (no live GCP credentials required):

```bash
make verify
```

---

## Configuration Reference

All environment variables are documented in [`.env.example`](.env.example):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `GOOGLE_CLOUD_PROJECT` | *(empty)* | Target GCP Project ID hosting the Cloud Run services (also accepts `GCP_PROJECT_ID`). |
| `GOOGLE_CLOUD_PROJECT_NUMBER` | *(empty)* | Target GCP Project Number (used for IAP resource paths). |
| `GOOGLE_CLOUD_REGION` | `us-central1` | Cloud Run region. |
| `IAP_MANAGER_SERVICE` | `iap-manager` | Cloud Run service name of `iap-manager` for automatic Service Manager IAP sync. |
| `IAP_MANAGER_SUPER_ADMINS` | *(empty)* | Comma-separated emails with full control over all services and enrollment (defaults to active `gcloud` account in `deploy.sh`). |
| `IAP_MANAGER_INTERNAL_DOMAIN` | Derived from first `SUPER_ADMINS` email (fallback: `example.com`) | Primary organization domain; **only** users in this domain can be made Service Managers. In `deploy.sh`, automatically derived from `SUPER_ADMINS` unless `INTERNAL_DOMAIN` is explicitly set. |
| `IAP_MANAGER_ALLOWED_DOMAINS` | *(empty — all allowed)* | Optional comma-separated allowlist for IAP Accessor domains. Leave empty to permit external domains (`@gmail.com`, etc.). |
| `IAP_MANAGER_PROTECTED_SERVICES` | *(empty)* | Optional comma-separated list of enrolled service names that cannot be unenrolled from the UI or API. |
| `IAP_MANAGER_BUCKET` | *(empty — local `./data/state.json`)* | GCS bucket storing `state.json` (set automatically to `iap-manager-state-<PROJECT>` by `deploy.sh`). |
| `IAP_MANAGER_REQUIRE_IAP` | `1` | Fail-closed by default: requires and cryptographically verifies `X-Goog-IAP-JWT-Assertion` (ignoring unsigned `X-Goog-Authenticated-User-Email` headers). Set to `0` **only** for local dev (blocked automatically on Cloud Run when `K_SERVICE` is set). |
| `IAP_MANAGER_IAP_AUDIENCE` | Derived from `GOOGLE_CLOUD_PROJECT_NUMBER`, `GOOGLE_CLOUD_REGION`, and `IAP_MANAGER_SERVICE` | Expected IAP JWT `aud` claim when `IAP_MANAGER_REQUIRE_IAP=1` (defaults to `/projects/<PROJECT_NUMBER>/locations/<REGION>/services/<SERVICE>`; explicit values override). Fails closed with HTTP 401 if neither explicit nor derivable. |
| `IAP_MANAGER_DEV_EMAIL` | `dev@example.com` | Fallback caller identity when `IAP_MANAGER_REQUIRE_IAP=0`. |
| `IAP_MANAGER_OAUTH_CLIENT_ID_SECRET` | *(empty)* | Optional Secret Manager secret name holding a custom Web OAuth Client ID (enables 1-click UI attachment on outside-org projects). |
| `IAP_MANAGER_OAUTH_CLIENT_SECRET_SECRET` | *(empty)* | Optional Secret Manager secret name holding the corresponding OAuth Client Secret. |

---

## Versioning & Releases (GHCR)

Versions are kept in lockstep across [`VERSION`](VERSION), [`backend/__init__.py`](backend/__init__.py), and [`frontend/package.json`](frontend/package.json), and documented in [`CHANGELOG.md`](CHANGELOG.md).

```bash
# 1. Bump lockstep version
make bump-version VER=0.2.0

# 2. Update CHANGELOG.md and run all checks
make verify

# 3. Commit, tag, and push — GitHub Actions builds & publishes ghcr.io/ghchinoy/iap-manager:v0.2.0
git tag -a v0.2.0 -m "Release v0.2.0"
git push origin main --tags
```

> **One-time GHCR visibility setup (maintainers & forks):** GitHub Container Registry creates new personal container packages as **private** by default. After pushing your first release tag, open the `iap-manager` package settings in GitHub Packages (**Package settings → Danger Zone → Change visibility → Public**) so unauthenticated `docker pull` and `./deploy.sh --image` commands succeed. The release workflow verifies anonymous pull access before creating the GitHub Release and will fail until the package is public.

---

## Troubleshooting

### Newly Added User Still Sees `"You don't have access"`

- **Expected IAP Propagation Window (`1–5 minutes`, up to `7 minutes` max)**: Google Cloud IAM bindings on IAP take 1–2 minutes on average (up to 7 minutes globally across Google Frontend edge caches) to take effect.
- **Sticky `403 DENY` Cookie Cache (`~5 minutes`)**: If the user visited the service URL *before* being granted access, their browser holds a cached negative IAP session cookie (`GCP_IAAP_AUTH_TOKEN_*`). Refreshing (`Cmd+R`) re-submits that cached cookie.
- **Force an Immediate Re-Check**: Append `?gcp-iap-mode=CLEAR_LOGIN_COOKIE` to the service URL in that browser, then return to the root URL:
  ```text
  https://<your-service-url>/?gcp-iap-mode=CLEAR_LOGIN_COOKIE
  ```

### `"Empty Google Account OAuth client ID(s)/secret(s)"` on Outside-Org Projects

Projects outside a Google Cloud Organization require a custom OAuth client attached to Cloud Run IAP. See [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md#3-outside-organization-custom-oauth-client-setup) for step-by-step Web OAuth creation, Secret Manager `deploy.sh` flags, and region-level `gcloud iap settings set` commands.

---

## Contributing

This repository follows an **Issues-Only contribution policy** and does not accept unsolicited external pull requests (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).

- **Bug Reports**: Open a [Bug Report](https://github.com/ghchinoy/iap-manager/issues/new?template=bug_report.yml) with your GCP environment type (in-org vs. outside-org), reproduction steps, and sanitized error output.
- **Feature Requests**: Open a [Feature Request](https://github.com/ghchinoy/iap-manager/issues/new?template=feature_request.yml) describing the problem and desired behavior.
- **Forking**: Licensed under Apache 2.0 — you are always welcome to fork and customize it for your own organization.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
