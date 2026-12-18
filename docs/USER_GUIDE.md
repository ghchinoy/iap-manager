# Cloud Run IAP Access Manager — User Guide & Operations Reference

This guide covers end-to-end UI workflows, delegated role management, outside-organization OAuth configuration, and `gcloud` operations for any Google Cloud project running `iap-manager`.

---

## 1. How Access & Delegation Works

`iap-manager` separates permissions into three distinct tiers so you can delegate user management for a single Cloud Run app without granting visibility or access to any other services in your GCP project.

![Three-Tier Access and Delegation Model](diagrams/delegation-model.webp)

| Role | Who | What They See & Can Do |
| :--- | :--- | :--- |
| **Super Admin (Owner)** | Configured via `IAP_MANAGER_SUPER_ADMINS` | • Sees **all** enrolled services.<br>• Only role that sees **+ Enroll Service** to enroll new Cloud Run services from the project catalog.<br>• Only role that can add or remove **Delegated Service Managers** on each service.<br>• Can use the **View as:** switcher in the header to preview what any Service Manager sees. |
| **Delegated Service Manager** | Assigned per service (`@<INTERNAL_DOMAIN>` only) | • Left sidebar **only lists the specific service(s) assigned to them**.<br>• Can view, grant, and revoke end-user IAP access (`roles/iap.httpsResourceAccessor`) on their assigned service(s).<br>• Cannot enroll new services, cannot see other services in the project, and cannot modify Service Managers. |
| **End-User Accessor** | Added per service (`user:<email>` or `group:<email>`) | • Can open and use the target Cloud Run web app through Google Identity-Aware Proxy.<br>• Does **not** have access to `iap-manager` unless also designated as a Service Manager. |

---

## 2. Common Workflows (Web UI)

### Workflow A: Enroll a Cloud Run Service
*(Super Admin only)*

1. Sign into your deployed `iap-manager` Cloud Run URL as a Super Admin.
2. In the left sidebar next to **Managed Services**, click **+ Enroll Service**.
3. The modal queries all live Cloud Run services in your configured project and region.
   * Services that already have Cloud Run IAP enabled show a green **`IAP Enabled`** badge.
4. Click **Enroll** next to the service you want to manage.
5. **Privacy by default**: Newly enrolled services are visible **only to Super Admins** until you explicitly add a Service Manager in that service's **Delegated Service Managers** card.

> **Note: Enabling IAP on a Cloud Run service that doesn't have it yet**
> Enrolling a service lets `iap-manager` manage its `roles/iap.httpsResourceAccessor` policy. If the target service was originally deployed with `--allow-unauthenticated` (IAP off), run this one-time `gcloud` command to turn on IAP at the Cloud Run edge:
> ```bash
> PROJECT="<your-gcp-project-id>"
> REGION="us-central1"
> SERVICE="<your-service-name>"
> PROJECT_NUMBER="$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')"
>
> gcloud beta run services update "$SERVICE" --project="$PROJECT" --region="$REGION" \
>   --no-allow-unauthenticated --iap
> gcloud run services add-iam-policy-binding "$SERVICE" --project="$PROJECT" --region="$REGION" \
>   --member="serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-iap.iam.gserviceaccount.com" \
>   --role="roles/run.invoker"
> ```

---

### Workflow B: Promote an Accessor to Service Manager (or Add a New Manager)
*(Super Admin only)*

> **Internal-Domain Policy**: Only accounts matching `IAP_MANAGER_INTERNAL_DOMAIN` (automatically derived from the domain of the first `SUPER_ADMINS` email in `deploy.sh` and local development with a fallback of `example.com`, or overridden explicitly via `INTERNAL_DOMAIN`) can be designated as **Service Managers**. External domain accounts (e.g., `@gmail.com`) can be granted end-user **`Accessor`** access, and appear under the **Outside Org / External Domain** section, while the backend enforces `HTTP 422` on non-internal Service Manager promotions.

#### Option 1: 1-Click Promotion in the Users Table
1. Select the service in the left sidebar.
2. Under the **Internal** group in the **Authorized IAP Users & Groups** table, find a user whose Service Role is **`Accessor`**.
3. Click **`Make Manager`** (or **`Demote to Accessor`** on an existing Service Manager to revert them to a regular end user).

#### Option 2: Add Directly in the Delegated Service Managers Card
1. Scroll to **Delegated Service Managers for `<service>`**.
2. Enter the colleague's email and click **+ Add Service Manager**.

#### Automatic Two-Way Self-IAP Sync
You do **not** need to manually manage `iap-manager`'s own IAP policy when promoting or demoting managers:
* **On Promotion**:
  1. Adds the user to the service's manager list in `gs://<IAP_MANAGER_BUCKET>/state.json`.
  2. Ensures `user:<email>` has `roles/iap.httpsResourceAccessor` on the target service.
  3. **Automatically adds `user:<email>` to `roles/iap.httpsResourceAccessor` on `iap-manager` itself** so they can log in immediately.
* **On Demotion**:
  1. Removes the user from that service's manager list (preserving their end-user **`Accessor`** access on the target service).
  2. If they no longer manage *any* service in `iap-manager`, **automatically revokes their access on `iap-manager` itself**.

---

### Workflow C: Grant or Revoke End-User IAP Access
*(Super Admin or Delegated Service Manager)*

1. Select the service in the left sidebar.
2. In **Authorized IAP Users & Groups (`roles/iap.httpsResourceAccessor`)**:
   * **Single user**: Enter `alice@example.com` and click **Grant IAP Access**.
   * **Bulk paste**: Paste comma- or space-separated emails (`alice@example.com, bob@gmail.com`) and click **Grant IAP Access**.
   * **Google Group**: Prefix with `group:` (`group:my-team@example.com`) and click **Grant IAP Access**.
3. **Revoking Access**:
   * Use the search filter to locate the principal and click **Revoke**.
   * *Anti-Lockout Protection*: Super Admins, active Service Managers for that service, and your own signed-in account show a **`Protected`** lock icon and cannot be revoked.

#### Troubleshooting: IAP Propagation & Sticky `"You don't have access"` Pages
* **Propagation Window (`1–5 minutes`, up to `7 minutes` max)**: IAM changes on IAP take 1–2 minutes on average to reach Google Frontend edge caches.
* **Negative Authz Caching (`~5 minutes`)**: If a user visited the URL before access was granted, their browser holds a cached deny cookie. Append `?gcp-iap-mode=CLEAR_LOGIN_COOKIE` to the service URL to force a fresh check:
  ```text
  https://<your-service-url>/?gcp-iap-mode=CLEAR_LOGIN_COOKIE
  ```

#### Troubleshooting: `"User <email> does not exist."` (`400 INVALID_ARGUMENT`)
Google Cloud IAM and IAP require every `user:<email>` principal to be backed by an existing **Google Account** (Google Workspace, Cloud Identity, Gmail, or a corporate email linked to a Google Account).
1. Ask the external user to link their corporate email to a free Google Account (no Gmail address required) at **[https://accounts.google.com/SignUpWithoutGmail](https://accounts.google.com/SignUpWithoutGmail)** and re-add them once verified.
2. Or grant access to an existing Google-linked email address.

---

### Workflow D: Reviewing the Audit Log

1. Click **Audit Trail** at the bottom of the left sidebar.
2. Every `GRANT_ACCESS`, `REVOKE_ACCESS`, `ENROLL_SERVICE`, `REMOVE_SERVICE`, and `UPDATE_MANAGERS` action is recorded with UTC timestamp, the real authenticated IAP caller, the target service, and affected principals.
3. Super Admins see all audit events; Service Managers only see events for services they manage.

---

## 3. Outside-Organization Custom OAuth Client Setup

If your GCP project does **not** belong to a Google Cloud Organization, Cloud Run IAP cannot auto-provision a Google-managed OAuth client and will return `"Empty Google Account OAuth client ID(s)/secret(s)"` until a custom OAuth client is attached.

### Step 1: Create a Web OAuth Client (First Time Only)
1. Open [Google Auth Platform → Branding](https://console.cloud.google.com/auth/branding) (or **APIs & Services → OAuth consent screen**) in your project, configure your app name & support email, and set the Audience to **External** (published to Production so tokens don't expire after 7 days).
2. Open [APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials) → **+ Create Credentials → OAuth client ID** → Application type **Web application**.
3. Save and copy the generated **Client ID** and **Client Secret**.
4. Edit the newly created Web OAuth Client and add the required IAP redirect URI under **Authorized redirect URIs**:
   ```text
   https://iap.googleapis.com/v1/oauth/clientIds/<CLIENT_ID>:handleRedirect
   ```
5. *(Recommended)* Store the Client ID and Client Secret in **Secret Manager** so both `deploy.sh` and `iap-manager`'s 1-click UI button can attach them without handling plaintext secrets.

### Step 2: Attach Automatically via `deploy.sh` + Secret Manager (Recommended)
Pass your Secret Manager secret names to `deploy.sh`. This configures `iap-manager`'s own IAP OAuth settings, grants `iap-manager-run` least-privilege `roles/secretmanager.secretAccessor` on **only those two secrets**, and enables the **1-click "Attach Project OAuth Client"** button in the UI for every other service you enroll:
```bash
PROJECT="<your-gcp-project-id>" \
IAP_OAUTH_CLIENT_ID_SECRET="<client-id-secret-name>" \
IAP_OAUTH_CLIENT_SECRET_SECRET="<client-secret-secret-name>" \
./deploy.sh
```

### Step 3: In-App Diagnostics & 1-Click Attach
Whenever you select an enrolled service in `iap-manager`, the backend checks `:iapSettings` across service, region, and project scopes:
- If an OAuth client is active, a green status bar displays the active `clientId` and inheritance scope (`service`, `region`, or `project`).
- If no OAuth client is configured, an amber warning banner alerts you immediately, and Super Admins can click **Attach Project OAuth Client** (via Secret Manager) or **Attach Custom OAuth…** (write-only pass-through; secrets are never logged or persisted in `state.json`).

### Alternative: Region-Level Inheritance via `gcloud iap settings set`
To configure a custom OAuth client **once for all Cloud Run IAP services in a region**, omit `--service`:
```bash
cat <<'EOF' > /tmp/iap-settings.yaml
accessSettings:
  oauthSettings:
    clientId: <CLIENT_ID>
    clientSecret: <CLIENT_SECRET>
EOF

# Region-wide (inherited by all Cloud Run IAP services in us-central1)
gcloud iap settings set /tmp/iap-settings.yaml \
  --project="<your-gcp-project-id>" \
  --resource-type=cloud-run \
  --region="us-central1"

# Or add --service="iap-manager" to scope to a single service
rm -f /tmp/iap-settings.yaml
```

---

## 4. CLI & Operations Reference (`gcloud`)

### Redeploy After Code Changes (Source Build)
```bash
PROJECT="<your-gcp-project-id>" ./deploy.sh --skip-setup
```

### Redeploy from a Prebuilt GHCR Release Image
```bash
PROJECT="<your-gcp-project-id>" \
./deploy.sh --skip-setup --image ghcr.io/ghchinoy/iap-manager:latest
```
*(Or pin a specific tag from [Releases](https://github.com/ghchinoy/iap-manager/releases), e.g. `:v0.1.1`.)*

### Inspect or Back Up the State JSON
All enrolled services, delegated managers, and audit logs live in a single JSON file in GCS (`deploy.sh` enables Object Versioning on the bucket so previous `state.json` revisions are preserved on overwrite):
```bash
# View current state
gcloud storage cat "gs://iap-manager-state-<your-gcp-project-id>/state.json" | python3 -m json.tool

# List archived versions of state.json
gcloud storage ls -a "gs://iap-manager-state-<your-gcp-project-id>/state.json"

# Back up locally
gcloud storage cp "gs://iap-manager-state-<your-gcp-project-id>/state.json" ./state.backup.json
```

### Add a Second Super Admin
```bash
PROJECT="<your-gcp-project-id>" \
SUPER_ADMINS="admin1@example.com,admin2@example.com" \
./deploy.sh --skip-setup
```

---

## 5. Runtime IAM Permissions, State Versioning & Trust Boundary

`deploy.sh` provisions dedicated project custom roles and IAM conditions for the `iap-manager-run` runtime service account rather than granting project-wide `roles/iap.admin` or bucket-wide `roles/storage.objectAdmin`:

- **Cloud Run IAP write role (`projects/<PROJECT>/roles/iapManagerCloudRunAdmin`)**:
  - Permissions: `iap.webServices.getIamPolicy`, `iap.webServices.setIamPolicy`, `iap.web.updateSettings`.
  - Bound with CEL condition:
    ```text
    resource.service == "iap.googleapis.com" && resource.name.startsWith("projects/<PROJECT_NUMBER>/iap_web/cloud_run-<REGION>/services/")
    ```
  - Prevents `iap-manager-run` from modifying IAP policies or settings on App Engine, Compute Engine backend services, IAP TCP tunnels, or Cloud Run services in other regions.
- **Read-only IAP settings role (`projects/<PROJECT>/roles/iapManagerSettingsReader`)**:
  - Permissions: `iap.web.getSettings` (unconditional project-level read-only binding).
  - Allows `iap-manager` to inspect inherited OAuth settings across service, region, and project scopes without project-wide write permissions.
- **Cloud Run service discovery (`roles/run.viewer`)**:
  - Project-level read-only binding used to list live Cloud Run services and custom domain mappings during enrollment.
- **Versioned GCS state bucket (`roles/storage.objectUser` on `state.json`)**:
  - `deploy.sh` enables Uniform Bucket-Level Access and Object Versioning on `gs://<BUCKET>` and binds `roles/storage.objectUser` with CEL condition:
    ```text
    resource.name == "projects/_/buckets/<BUCKET>/objects/state.json"
    ```
  - Restricts GCS access to `state.json` only and preserves historical versions on overwrite.
- **Optional Secret Manager access (`roles/secretmanager.secretAccessor`)**:
  - Bound per-secret only to `IAP_OAUTH_CLIENT_ID_SECRET` and `IAP_OAUTH_CLIENT_SECRET_SECRET` when configured.

### Remaining Trust Boundary

Because `iapManagerCloudRunAdmin` is conditioned on the regional Cloud Run prefix (`projects/<PROJECT_NUMBER>/iap_web/cloud_run-<REGION>/services/`), `iap-manager-run` holds IAM permission to modify IAP policies and settings on **any Cloud Run service in the configured `REGION`**, including services not yet enrolled in `iap-manager`. Per-service isolation within that region is enforced by `iap-manager`'s application-layer enrollment and delegation controls so Super Admins can enroll new services from the web UI without running per-service `gcloud` IAM commands.

### Migrating Existing Deployments

On projects deployed with earlier versions of `deploy.sh` that granted unconditional `roles/iap.admin` or `roles/storage.objectAdmin`, re-run `deploy.sh` **without** `--skip-setup`:
```bash
PROJECT="<your-gcp-project-id>" ./deploy.sh
```
The script enables Uniform Bucket-Level Access and bucket versioning, applies the scoped custom role and conditional bucket bindings first, and then idempotently removes any legacy unconditional `roles/iap.admin` and `roles/storage.objectAdmin` bindings from `iap-manager-run`.
