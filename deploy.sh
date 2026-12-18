#!/usr/bin/env bash
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Deploy Cloud Run IAP Access Manager (`iap-manager`) to Cloud Run behind IAP.
#
# Usage:
#   PROJECT=<gcp-project-id> ./deploy.sh                   provision infra + build + deploy
#   PROJECT=<gcp-project-id> ./deploy.sh --skip-setup      build + deploy only (fast path)
#   PROJECT=<gcp-project-id> ./deploy.sh --image <ref>     deploy a prebuilt image (e.g. GHCR)
#
# Environment overrides:
#   PROJECT             Target GCP project ID (defaults to active gcloud config project)
#   REGION              Cloud Run region (default: us-central1)
#   SERVICE             Cloud Run service name (default: iap-manager)
#   SERVICE_ACCOUNT     Runtime service account ID (default: iap-manager-run)
#   BUCKET              GCS state bucket name (default: <SERVICE>-state-<PROJECT>)
#   SUPER_ADMINS        Comma-separated Super Admin emails (defaults to active gcloud account)
#   IAP_MEMBERS         Initial IAP accessors on iap-manager (defaults to SUPER_ADMINS)
#   INTERNAL_DOMAIN     Org domain allowed to be Service Managers (defaults to domain of first SUPER_ADMINS email)
#   ALLOWED_DOMAINS     Optional comma-separated domain allowlist for IAP Accessors
#   PROTECTED_SERVICES  Optional comma-separated service names that cannot be unenrolled
#   IAP_OAUTH_CLIENT_ID_SECRET      Optional Secret Manager secret name for custom OAuth client ID (outside-org projects)
#   IAP_OAUTH_CLIENT_SECRET_SECRET  Optional Secret Manager secret name for custom OAuth client secret (outside-org projects)
#   IAP_AUDIENCE        Expected IAP JWT audience (default: /projects/<PROJECT_NUMBER>/locations/<REGION>/services/<SERVICE>)

set -euo pipefail

unset PYTHONPATH

usage() {
  sed -n '16,36p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

SETUP=1
PREBUILT_IMAGE="${IMAGE:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-setup) SETUP=0; shift ;;
    --image)
      [[ $# -ge 2 ]] || { echo "--image requires a container image reference" >&2; exit 2; }
      PREBUILT_IMAGE="$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown flag: $1" >&2; usage >&2; exit 2 ;;
  esac
done

PROJECT="${PROJECT:-$(gcloud config get-value project 2>/dev/null || true)}"
if [[ -z "$PROJECT" || "$PROJECT" == "(unset)" ]]; then
  echo "ERROR: PROJECT is not set and no default gcloud project is configured." >&2
  echo "Run: PROJECT=<gcp-project-id> ./deploy.sh" >&2
  exit 1
fi

REGION="${REGION:-us-central1}"
SERVICE="${SERVICE:-iap-manager}"
SERVICE_ACCOUNT="${SERVICE_ACCOUNT:-iap-manager-run}"
IAP_WRITE_ROLE_ID="${IAP_WRITE_ROLE_ID:-iapManagerCloudRunAdmin}"
IAP_SETTINGS_READ_ROLE_ID="${IAP_SETTINGS_READ_ROLE_ID:-iapManagerSettingsReader}"
BUCKET="${BUCKET:-${SERVICE}-state-${PROJECT}}"
INTERNAL_DOMAIN="${INTERNAL_DOMAIN:-}"
ALLOWED_DOMAINS="${ALLOWED_DOMAINS:-}"
PROTECTED_SERVICES="${PROTECTED_SERVICES:-}"
IAP_OAUTH_CLIENT_ID_SECRET="${IAP_OAUTH_CLIENT_ID_SECRET:-}"
IAP_OAUTH_CLIENT_SECRET_SECRET="${IAP_OAUTH_CLIENT_SECRET_SECRET:-}"

SUPER_ADMINS="${SUPER_ADMINS:-$(gcloud config get-value account 2>/dev/null || true)}"
if [[ -z "$SUPER_ADMINS" || "$SUPER_ADMINS" == "(unset)" ]]; then
  echo "ERROR: SUPER_ADMINS is not set and no active gcloud account was found." >&2
  echo "Run: PROJECT=${PROJECT} SUPER_ADMINS=you@example.com ./deploy.sh" >&2
  exit 1
fi

# Derive INTERNAL_DOMAIN from the first SUPER_ADMINS email when not explicitly set.
INTERNAL_DOMAIN="$(printf '%s' "$INTERNAL_DOMAIN" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
if [[ -z "$INTERNAL_DOMAIN" ]]; then
  _first_admin=""
  IFS=',' read -r -a _admin_list <<< "$SUPER_ADMINS"
  for _candidate in "${_admin_list[@]}"; do
    _candidate="$(printf '%s' "$_candidate" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [[ -z "$_candidate" ]] && continue
    _first_admin="$_candidate"
    break
  done
  _first_admin="${_first_admin#user:}"
  _first_admin="$(printf '%s' "$_first_admin" | tr '[:upper:]' '[:lower:]')"
  if [[ "$_first_admin" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]]; then
    INTERNAL_DOMAIN="${_first_admin#*@}"
  else
    echo "ERROR: Could not derive INTERNAL_DOMAIN from SUPER_ADMINS='${SUPER_ADMINS}'." >&2
    echo "Set a valid Super Admin email or specify INTERNAL_DOMAIN explicitly:" >&2
    echo "Run: PROJECT=${PROJECT} SUPER_ADMINS=you@example.com INTERNAL_DOMAIN=example.com ./deploy.sh" >&2
    exit 1
  fi
  unset _first_admin _admin_list _candidate
fi

# Default initial IAP users on iap-manager to SUPER_ADMINS unless explicitly overridden.
if [[ -z "${IAP_MEMBERS:-}" ]]; then
  IAP_MEMBERS=""
  for _admin in ${SUPER_ADMINS//,/ }; do
    [[ -z "$_admin" ]] && continue
    [[ "$_admin" == *:* ]] && _m="$_admin" || _m="user:${_admin}"
    IAP_MEMBERS="${IAP_MEMBERS:+${IAP_MEMBERS},}${_m}"
  done
  unset _admin _m
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SA_EMAIL="${SERVICE_ACCOUNT}@${PROJECT}.iam.gserviceaccount.com"
IAP_WRITE_ROLE="projects/${PROJECT}/roles/${IAP_WRITE_ROLE_ID}"
IAP_SETTINGS_READ_ROLE="projects/${PROJECT}/roles/${IAP_SETTINGS_READ_ROLE_ID}"
IMAGE_REPO="${REGION}-docker.pkg.dev/${PROJECT}/cloud-run-source-deploy/${SERVICE}"

step() { printf '\n\033[1;34m==>\033[0m %s\n' "$1"; }
note() { printf '    %s\n' "$1"; }
url_of() {
  gcloud run services describe "$1" --project "$PROJECT" --region "$REGION" \
    --format='value(status.url)' 2>/dev/null || true
}
retry_cmd() {
  local attempts=5 delay=3 i=1
  while ! "$@"; do
    if (( i >= attempts )); then
      return 1
    fi
    note "retrying in ${delay}s (attempt ${i}/${attempts})..."
    sleep "$delay"
    (( i++ ))
  done
}
ensure_custom_role() {
  local role_id="$1"
  local title="$2"
  local description="$3"
  local permissions="$4"
  local deleted_state=""
  if deleted_state="$(gcloud iam roles describe "$role_id" --project "$PROJECT" --format='value(deleted)' 2>/dev/null)"; then
    case "$deleted_state" in
      [Tt][Rr][Uu][Ee])
        note "undeleting custom role ${role_id}"
        retry_cmd gcloud iam roles undelete "$role_id" --project "$PROJECT" --quiet >/dev/null
        ;;
    esac
    retry_cmd gcloud iam roles update "$role_id" \
      --project "$PROJECT" \
      --title "$title" \
      --description "$description" \
      --permissions "$permissions" \
      --stage=GA --quiet >/dev/null
    note "updated custom role projects/${PROJECT}/roles/${role_id}"
  else
    retry_cmd gcloud iam roles create "$role_id" \
      --project "$PROJECT" \
      --title "$title" \
      --description "$description" \
      --permissions "$permissions" \
      --stage=GA --quiet >/dev/null
    note "created custom role projects/${PROJECT}/roles/${role_id}"
  fi
}

PROJECT_NUMBER="$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')"
IAP_AUDIENCE="${IAP_AUDIENCE:-${IAP_MANAGER_IAP_AUDIENCE:-/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${SERVICE}}}"
note "Target project: ${PROJECT} (#${PROJECT_NUMBER}), region: ${REGION}, service: ${SERVICE}"

if [[ "$SETUP" == 1 ]]; then
  step "Enabling APIs"
  gcloud services enable \
    iam.googleapis.com run.googleapis.com cloudbuild.googleapis.com \
    iap.googleapis.com storage.googleapis.com artifactregistry.googleapis.com \
    --project "$PROJECT"

  step "Service account: ${SA_EMAIL}"
  SA_CREATED=0
  if ! gcloud iam service-accounts describe "$SA_EMAIL" --project "$PROJECT" &>/dev/null; then
    gcloud iam service-accounts create "$SERVICE_ACCOUNT" \
      --project "$PROJECT" \
      --display-name "Cloud Run IAP Access Manager runtime"
    SA_CREATED=1
  else
    note "already exists"
  fi
  if [[ "$SA_CREATED" == 1 ]]; then
    note "waiting briefly for IAM service account propagation..."
    sleep 5
  fi

  step "Provisioning Cloud Run IAP custom IAM roles"
  ensure_custom_role \
    "$IAP_WRITE_ROLE_ID" \
    "IAP Manager Cloud Run Admin" \
    "Manage Cloud Run IAP IAM policies and IAP settings for iap-manager" \
    "iap.webServices.getIamPolicy,iap.webServices.setIamPolicy,iap.web.updateSettings"
  ensure_custom_role \
    "$IAP_SETTINGS_READ_ROLE_ID" \
    "IAP Manager Settings Reader" \
    "Read IAP settings across project, region, and service scopes for iap-manager" \
    "iap.web.getSettings"

  step "Granting scoped runtime IAM roles to ${SA_EMAIL}"
  retry_cmd gcloud projects add-iam-policy-binding "$PROJECT" \
    --member "serviceAccount:${SA_EMAIL}" \
    --role roles/run.viewer \
    --condition=None --quiet >/dev/null
  note "granted roles/run.viewer (project read-only)"

  retry_cmd gcloud projects add-iam-policy-binding "$PROJECT" \
    --member "serviceAccount:${SA_EMAIL}" \
    --role "$IAP_SETTINGS_READ_ROLE" \
    --condition=None --quiet >/dev/null
  note "granted ${IAP_SETTINGS_READ_ROLE} (iap.web.getSettings; project/region/service read-only)"

  IAP_WRITE_CONDITION_EXPR="resource.service == \"iap.googleapis.com\" && resource.name.startsWith(\"projects/${PROJECT_NUMBER}/iap_web/cloud_run-${REGION}/services/\")"
  IAP_WRITE_CONDITION="expression=${IAP_WRITE_CONDITION_EXPR},title=Cloud Run IAP ${REGION} scope,description=Scope IAP write and policy permissions to Cloud Run services in ${REGION}"
  retry_cmd gcloud projects add-iam-policy-binding "$PROJECT" \
    --member "serviceAccount:${SA_EMAIL}" \
    --role "$IAP_WRITE_ROLE" \
    --condition="$IAP_WRITE_CONDITION" --quiet >/dev/null
  note "granted ${IAP_WRITE_ROLE} (iap.webServices.getIamPolicy, iap.webServices.setIamPolicy, iap.web.updateSettings)"
  note "  condition: ${IAP_WRITE_CONDITION_EXPR}"

  if gcloud projects get-iam-policy "$PROJECT" \
      --flatten="bindings[]" \
      --filter="bindings.role=roles/iap.admin AND bindings.members=\"serviceAccount:${SA_EMAIL}\" AND -bindings.condition:*" \
      --format="value(bindings.role)" 2>/dev/null | grep -q '^roles/iap.admin$'; then
    retry_cmd gcloud projects remove-iam-policy-binding "$PROJECT" \
      --member "serviceAccount:${SA_EMAIL}" \
      --role roles/iap.admin \
      --condition=None --quiet >/dev/null
    note "removed legacy unconditional roles/iap.admin binding from ${SA_EMAIL}"
  fi

  if [[ -z "$PREBUILT_IMAGE" ]]; then
    step "Artifact Registry: ${REGION}-docker.pkg.dev/${PROJECT}/cloud-run-source-deploy"
    if ! gcloud artifacts repositories describe cloud-run-source-deploy \
          --project "$PROJECT" --location "$REGION" &>/dev/null; then
      gcloud artifacts repositories create cloud-run-source-deploy \
        --project "$PROJECT" --location "$REGION" --repository-format docker \
        --description "Cloud Run container images" --quiet
    else
      note "already exists"
    fi
  fi

  step "State bucket: gs://${BUCKET}"
  if ! gcloud storage buckets describe "gs://${BUCKET}" --project "$PROJECT" &>/dev/null; then
    gcloud storage buckets create "gs://${BUCKET}" \
      --project "$PROJECT" --location "$REGION" --uniform-bucket-level-access
  else
    note "already exists"
  fi
  retry_cmd gcloud storage buckets update "gs://${BUCKET}" \
    --project "$PROJECT" --uniform-bucket-level-access --versioning --quiet >/dev/null
  note "uniform bucket-level access and object versioning enabled on gs://${BUCKET}"

  STATE_BLOB_CONDITION_EXPR="resource.name == \"projects/_/buckets/${BUCKET}/objects/state.json\""
  STATE_BLOB_CONDITION="expression=${STATE_BLOB_CONDITION_EXPR},title=State file only,description=Scope state bucket object access to state.json"
  retry_cmd gcloud storage buckets add-iam-policy-binding "gs://${BUCKET}" \
    --member "serviceAccount:${SA_EMAIL}" \
    --role roles/storage.objectUser \
    --condition="$STATE_BLOB_CONDITION" --quiet >/dev/null
  note "granted roles/storage.objectUser on gs://${BUCKET} (condition: ${STATE_BLOB_CONDITION_EXPR})"

  if gcloud storage buckets get-iam-policy "gs://${BUCKET}" \
      --flatten="bindings[]" \
      --filter="bindings.role=roles/storage.objectAdmin AND bindings.members=\"serviceAccount:${SA_EMAIL}\" AND -bindings.condition:*" \
      --format="value(bindings.role)" 2>/dev/null | grep -q '^roles/storage.objectAdmin$'; then
    retry_cmd gcloud storage buckets remove-iam-policy-binding "gs://${BUCKET}" \
      --member "serviceAccount:${SA_EMAIL}" \
      --role roles/storage.objectAdmin \
      --condition=None --quiet >/dev/null
    note "removed legacy unconditional roles/storage.objectAdmin binding from gs://${BUCKET}"
  fi
fi

if [[ -n "$PREBUILT_IMAGE" ]]; then
  IMAGE="$PREBUILT_IMAGE"
  step "Using prebuilt image ${IMAGE}"
else
  IMAGE="${IMAGE_REPO}:$(date +%Y%m%d-%H%M%S)"
  step "Building ${IMAGE}"
  gcloud builds submit "$SCRIPT_DIR" --project "$PROJECT" --tag "$IMAGE" \
    --suppress-logs --quiet
fi

ENV_VARS="^;^GOOGLE_CLOUD_PROJECT=${PROJECT};GOOGLE_CLOUD_PROJECT_NUMBER=${PROJECT_NUMBER};GOOGLE_CLOUD_REGION=${REGION}"
ENV_VARS="${ENV_VARS};IAP_MANAGER_REQUIRE_IAP=1;IAP_MANAGER_IAP_AUDIENCE=${IAP_AUDIENCE};IAP_MANAGER_BUCKET=${BUCKET}"
ENV_VARS="${ENV_VARS};IAP_MANAGER_SUPER_ADMINS=${SUPER_ADMINS};IAP_MANAGER_SERVICE=${SERVICE}"
ENV_VARS="${ENV_VARS};IAP_MANAGER_INTERNAL_DOMAIN=${INTERNAL_DOMAIN}"
if [[ -n "$ALLOWED_DOMAINS" ]]; then
  ENV_VARS="${ENV_VARS};IAP_MANAGER_ALLOWED_DOMAINS=${ALLOWED_DOMAINS}"
fi
if [[ -n "$PROTECTED_SERVICES" ]]; then
  ENV_VARS="${ENV_VARS};IAP_MANAGER_PROTECTED_SERVICES=${PROTECTED_SERVICES}"
fi
if [[ -n "$IAP_OAUTH_CLIENT_ID_SECRET" && -n "$IAP_OAUTH_CLIENT_SECRET_SECRET" ]]; then
  ENV_VARS="${ENV_VARS};IAP_MANAGER_OAUTH_CLIENT_ID_SECRET=${IAP_OAUTH_CLIENT_ID_SECRET}"
  ENV_VARS="${ENV_VARS};IAP_MANAGER_OAUTH_CLIENT_SECRET_SECRET=${IAP_OAUTH_CLIENT_SECRET_SECRET}"
fi

step "Deploying ${SERVICE}"
gcloud run deploy "$SERVICE" \
  --image "$IMAGE" \
  --project "$PROJECT" \
  --region "$REGION" \
  --service-account "$SA_EMAIL" \
  --execution-environment gen2 \
  --set-env-vars "$ENV_VARS" \
  --port 8080 \
  --cpu 1 \
  --memory 512Mi \
  --min-instances 0 \
  --max-instances 5 \
  --no-allow-unauthenticated

if [[ "$SETUP" == 1 ]]; then
  step "Enabling IAP on ${SERVICE}"
  gcloud beta services identity create --service=iap.googleapis.com --project "$PROJECT" >/dev/null 2>&1 || true
  gcloud beta run services update "$SERVICE" \
    --project "$PROJECT" --region "$REGION" --iap

  retry_cmd gcloud run services add-iam-policy-binding "$SERVICE" \
    --project "$PROJECT" --region "$REGION" \
    --member "serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-iap.iam.gserviceaccount.com" \
    --role roles/run.invoker --quiet >/dev/null

  if [[ -n "$IAP_OAUTH_CLIENT_ID_SECRET" && -n "$IAP_OAUTH_CLIENT_SECRET_SECRET" ]]; then
    step "Granting least-privilege Secret Manager access & configuring IAP OAuth client"
    for _sec in "$IAP_OAUTH_CLIENT_ID_SECRET" "$IAP_OAUTH_CLIENT_SECRET_SECRET"; do
      retry_cmd gcloud secrets add-iam-policy-binding "$_sec" \
        --project "$PROJECT" \
        --member "serviceAccount:${SA_EMAIL}" \
        --role roles/secretmanager.secretAccessor --quiet >/dev/null
    done
    unset _sec
    _tmp_iap="$(mktemp)"
    trap 'rm -f "${_tmp_iap:-}"' EXIT
    _cid="$(gcloud secrets versions access latest --secret="$IAP_OAUTH_CLIENT_ID_SECRET" --project="$PROJECT")"
    _csec="$(gcloud secrets versions access latest --secret="$IAP_OAUTH_CLIENT_SECRET_SECRET" --project="$PROJECT")"
    printf 'accessSettings:\n  oauthSettings:\n    clientId: %s\n    clientSecret: %s\n' "$_cid" "$_csec" > "$_tmp_iap"
    retry_cmd gcloud iap settings set "$_tmp_iap" \
      --project "$PROJECT" \
      --resource-type=cloud-run \
      --region "$REGION" \
      --service "$SERVICE" >/dev/null
    rm -f "$_tmp_iap"
    trap - EXIT
    unset _tmp_iap _cid _csec
    note "configured OAuth client from secrets ${IAP_OAUTH_CLIENT_ID_SECRET} / ${IAP_OAUTH_CLIENT_SECRET_SECRET}"
  fi

  step "Granting IAP access on ${SERVICE} to ${IAP_MEMBERS}"
  for _raw_member in ${IAP_MEMBERS//,/ }; do
    [[ -z "$_raw_member" ]] && continue
    [[ "$_raw_member" == *:* ]] && _member="$_raw_member" || _member="user:${_raw_member}"
    retry_cmd gcloud beta iap web add-iam-policy-binding \
      --project "$PROJECT" \
      --resource-type=cloud-run --service="$SERVICE" --region="$REGION" \
      --member "$_member" \
      --role roles/iap.httpsResourceAccessor --quiet >/dev/null
    note "granted IAP access to ${_member}"
  done
fi

step "Done"
note "URL:             $(url_of "$SERVICE")"
note "Runtime SA:      ${SA_EMAIL} (Cloud Run IAP in ${REGION})"
note "Super Admin:     ${SUPER_ADMINS}"
note "Internal Domain: ${INTERNAL_DOMAIN}"
note "IAP Access:      ${IAP_MEMBERS}"
note "State Bucket:    gs://${BUCKET} (versioning enabled; state.json scoped)"
