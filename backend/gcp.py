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

"""Google Cloud Run v2 & Identity-Aware Proxy (IAP) v1 API client."""

from __future__ import annotations

import base64
import logging
import re
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from http import HTTPStatus
from typing import Any

import google.auth
from google.auth.transport.requests import AuthorizedSession

from backend import config

log = logging.getLogger(__name__)

IAP_ACCESSOR_ROLE = "roles/iap.httpsResourceAccessor"
_CLOUD_PLATFORM_SCOPES = ("https://www.googleapis.com/auth/cloud-platform",)
_IAM_POLICY_VERSION = 3
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
SPECIAL_IAM_PRINCIPALS: dict[str, str] = {
    "allauthenticatedusers": "allAuthenticatedUsers",
    "allusers": "allUsers",
}
_CANONICAL_PREFIXES: dict[str, str] = {
    "user": "user",
    "group": "group",
    "serviceaccount": "serviceAccount",
    "domain": "domain",
}
_USER_NOT_EXIST_RE = re.compile(
    r"User\s+([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\s+does not exist\.?",
    re.IGNORECASE,
)
_GROUP_NOT_EXIST_RE = re.compile(
    r"Group\s+([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\s+does not exist\.?",
    re.IGNORECASE,
)


def format_iap_policy_error(service_name: str, raw_error: str) -> tuple[int, str]:
    """Translate raw GCP IAM/IAP error payloads into human-readable explanations."""
    user_match = _USER_NOT_EXIST_RE.search(raw_error)
    if user_match:
        missing_email = user_match.group(1)
        return (
            HTTPStatus.BAD_REQUEST,
            (
                f"Cannot grant IAP access on '{service_name}': '{missing_email}' is not a "
                f'registered Google Account (GCP IAM returned: "User {missing_email} does not exist."). '
                "Google Cloud Identity-Aware Proxy requires every user email to be backed by a "
                "Google Account (Google Workspace, Cloud Identity, Gmail, or a corporate email "
                "linked to a Google Account). To use this work email, ask the user to link it "
                "to a Google Account (no Gmail address required) at "
                "https://accounts.google.com/SignUpWithoutGmail — or provide an existing "
                "Google-linked email address."
            ),
        )

    group_match = _GROUP_NOT_EXIST_RE.search(raw_error)
    if group_match:
        missing_group = group_match.group(1)
        return (
            HTTPStatus.BAD_REQUEST,
            (
                f"Cannot grant IAP access on '{service_name}': '{missing_group}' is not a "
                f'recognized Google Group (GCP IAM returned: "Group {missing_group} does not exist."). '
                "Google Cloud IAP requires group principals to be valid Google Groups in "
                "Google Workspace / Cloud Identity or groups.google.com."
            ),
        )

    return (
        HTTPStatus.BAD_GATEWAY,
        f"Failed to update IAP policy for '{service_name}': {raw_error}",
    )


@dataclass(frozen=True)
class CloudRunServiceInfo:
    """Metadata summary for a Cloud Run service returned by the Admin API."""

    name: str
    region: str
    uri: str
    iap_enabled: bool
    last_modifier: str
    update_time: str
    description: str = ""
    custom_domains: tuple[str, ...] = ()


@dataclass
class _SessionCacheState:
    credentials: Any | None = None
    generation: int = 0


_CREDENTIALS_LOCK = threading.Lock()
_SESSION_CACHE = _SessionCacheState()
_THREAD_LOCAL = threading.local()


def _get_credentials() -> tuple[Any, int]:
    with _CREDENTIALS_LOCK:
        if _SESSION_CACHE.credentials is None:
            credentials, _ = google.auth.default(scopes=list(_CLOUD_PLATFORM_SCOPES))
            _SESSION_CACHE.credentials = credentials
        return _SESSION_CACHE.credentials, _SESSION_CACHE.generation


def clear_session_cache() -> None:
    """Clear cached GCP credentials and thread-local HTTP sessions (primarily for tests)."""
    with _CREDENTIALS_LOCK:
        _SESSION_CACHE.credentials = None
        _SESSION_CACHE.generation += 1

    session: AuthorizedSession | None = getattr(_THREAD_LOCAL, "session", None)
    if session is not None:
        close = getattr(session, "close", None)
        if callable(close):
            close()
        _THREAD_LOCAL.session = None
        _THREAD_LOCAL.generation = None


def _session() -> AuthorizedSession:
    session: AuthorizedSession | None = getattr(_THREAD_LOCAL, "session", None)
    session_gen: int | None = getattr(_THREAD_LOCAL, "generation", None)
    if session is not None and session_gen == _SESSION_CACHE.generation:
        return session

    if session is not None:
        close = getattr(session, "close", None)
        if callable(close):
            close()

    credentials, generation = _get_credentials()
    new_session: AuthorizedSession = AuthorizedSession(credentials)  # type: ignore[no-untyped-call]
    _THREAD_LOCAL.session = new_session
    _THREAD_LOCAL.generation = generation
    return new_session


def _require_project(project: str | None = None) -> str:
    settings = config.get_settings()
    raw = settings.project if project is None else project
    value = raw.strip()
    if not value:
        raise ValueError(
            "GCP project ID is not configured. Set GOOGLE_CLOUD_PROJECT (or GCP_PROJECT_ID)."
        )
    return value


def _require_project_number(project_number: str | None = None) -> str:
    settings = config.get_settings()
    raw = settings.project_number if project_number is None else project_number
    value = raw.strip()
    if not value:
        raise ValueError("GCP project number is not configured. Set GOOGLE_CLOUD_PROJECT_NUMBER.")
    return value


def _require_region(region: str | None = None) -> str:
    settings = config.get_settings()
    raw = settings.region if region is None else region
    value = raw.strip()
    if not value:
        raise ValueError("GCP region is not configured. Set GOOGLE_CLOUD_REGION.")
    return value


def normalize_iam_member(raw: str) -> str:
    """Normalize and validate an IAM principal for granting IAP access.

    Accepts bare emails (normalized to ``user:``) as well as ``user:``, ``group:``,
    ``serviceAccount:`` (preserving canonical camelCase), and ``domain:`` principals.
    Rejects broad public principals (``allAuthenticatedUsers``, ``allUsers``).

    When ``IAP_MANAGER_ALLOWED_DOMAINS`` is configured, it is enforced on ``user:``,
    ``group:``, ``domain:``, and ``serviceAccount:`` grants; service account domains
    (such as ``<project>.iam.gserviceaccount.com``) must be explicitly included in
    ``IAP_MANAGER_ALLOWED_DOMAINS`` when the allowlist is enabled.
    """
    settings = config.get_settings()
    token = raw.strip()
    if not token:
        raise ValueError("Member cannot be blank.")

    if token.lower() in SPECIAL_IAM_PRINCIPALS:
        canonical = SPECIAL_IAM_PRINCIPALS[token.lower()]
        raise ValueError(f"Broad public principal '{canonical}' cannot be granted via IAP Manager.")

    if ":" in token:
        prefix_raw, address = token.split(":", 1)
        prefix_key = prefix_raw.strip().lower()
        address = address.strip().lower()
        canonical_prefix = _CANONICAL_PREFIXES.get(prefix_key)
        if canonical_prefix is None:
            raise ValueError(
                f"Unsupported principal type '{prefix_raw.strip()}:'. "
                "Only 'user:', 'group:', 'serviceAccount:', and 'domain:' are allowed."
            )
        prefix = canonical_prefix
    else:
        prefix = "user"
        address = token.lower()

    if prefix == "domain":
        if not _DOMAIN_RE.match(address):
            raise ValueError(f"Invalid domain: '{address}'.")
        domain = address
    else:
        if not _EMAIL_RE.match(address):
            raise ValueError(f"Invalid email address: '{address}'.")
        domain = address.split("@", 1)[1]

    if settings.allowed_domains and domain not in settings.allowed_domains:
        allowed = ", ".join(sorted(settings.allowed_domains))
        raise ValueError(f"Domain '@{domain}' is not permitted. Allowed domains: {allowed}.")
    return f"{prefix}:{address}"


def normalize_iam_member_for_removal(raw: str) -> str:
    """Normalize an IAM principal for revocation and anti-lockout comparison.

    Preserves exact canonical casing for ``allAuthenticatedUsers`` and ``allUsers``
    without adding a ``user:`` prefix, normalizes ``user:``, ``group:``,
    ``serviceAccount:``, and ``domain:`` prefixes and lowercases their identifiers,
    and prefixes bare email addresses with ``user:``.
    """
    token = raw.strip()
    if not token:
        raise ValueError("Member cannot be blank.")

    special = SPECIAL_IAM_PRINCIPALS.get(token.lower())
    if special is not None:
        return special

    if ":" in token:
        prefix_raw, address = token.split(":", 1)
        prefix_key = prefix_raw.strip().lower()
        canonical_prefix = _CANONICAL_PREFIXES.get(prefix_key)
        if canonical_prefix is not None:
            return f"{canonical_prefix}:{address.strip().lower()}"
        return token

    return f"user:{token.lower()}"


def _fetch_domain_mappings(
    sess: AuthorizedSession, project: str, region: str
) -> dict[str, list[str]]:
    """Fetch Cloud Run custom DomainMappings for the region, keyed by service name."""
    by_service: dict[str, list[str]] = {}
    dm_url = (
        f"https://{region}-run.googleapis.com/apis/domains.cloudrun.com/v1"
        f"/namespaces/{project}/domainmappings"
    )
    try:
        resp = sess.get(dm_url, timeout=15)
        if resp.status_code == HTTPStatus.OK:
            for item in resp.json().get("items", []):
                domain = (item.get("metadata") or {}).get("name", "").strip()
                route = (
                    (item.get("spec") or {}).get("routeName")
                    or (item.get("status") or {}).get("mappedRouteName")
                    or ""
                ).strip()
                if domain and route:
                    full_url = domain if domain.startswith("http") else f"https://{domain}"
                    by_service.setdefault(route, []).append(full_url)
    except Exception as exc:  # noqa: BLE001 — best-effort custom domain enrichment
        log.warning("Could not fetch Cloud Run domain mappings: %s", exc)
    return by_service


def list_project_cloud_run_services(
    project: str | None = None, region: str | None = None
) -> list[CloudRunServiceInfo]:
    """Query Cloud Run Admin API v2 for all services in the project/region."""
    proj = _require_project(project)
    reg = _require_region(region)
    url = f"https://run.googleapis.com/v2/projects/{proj}/locations/{reg}/services"

    sess = _session()
    domains_by_svc = _fetch_domain_mappings(sess, proj, reg)
    out: list[CloudRunServiceInfo] = []
    page_token = ""
    while True:
        params: dict[str, Any] = {"pageSize": 100}
        if page_token:
            params["pageToken"] = page_token
        resp = sess.get(url, params=params, timeout=20)
        if resp.status_code != HTTPStatus.OK:
            raise RuntimeError(f"Cloud Run API error ({resp.status_code}): {resp.text[:300]}")
        payload = resp.json()
        for item in payload.get("services", []):
            full_name = item.get("name", "")
            short_name = full_name.rsplit("/", 1)[-1]
            annotations = item.get("annotations") or {}
            iap_flag = annotations.get("run.googleapis.com/iap-enabled") == "true" or bool(
                item.get("iapEnabled")
            )
            # Combine custom domains from DomainMappings API and non-.run.app URLs
            mapped_domains = list(domains_by_svc.get(short_name, []))
            for u in item.get("urls", []) or []:
                if u and not u.rstrip("/").endswith(".run.app") and u not in mapped_domains:
                    mapped_domains.append(u)

            out.append(
                CloudRunServiceInfo(
                    name=short_name,
                    region=reg,
                    uri=item.get("uri", ""),
                    iap_enabled=iap_flag,
                    last_modifier=item.get("lastModifier", ""),
                    update_time=item.get("updateTime", ""),
                    description=item.get("description", ""),
                    custom_domains=tuple(sorted(set(mapped_domains))),
                )
            )
        page_token = payload.get("nextPageToken", "")
        if not page_token:
            break

    return sorted(out, key=lambda s: s.name)


def _iap_resource_url(project_number: str, region: str, service_name: str, method: str) -> str:
    return (
        f"https://iap.googleapis.com/v1/projects/{project_number}"
        f"/iap_web/cloud_run-{region}/services/{service_name}:{method}"
    )


def get_iap_accessors(service_name: str, region: str | None = None) -> dict[str, Any]:
    """Fetch current roles/iap.httpsResourceAccessor members for a Cloud Run service."""
    project_number = _require_project_number()
    reg = _require_region(region)
    url = _iap_resource_url(project_number, reg, service_name, "getIamPolicy")
    sess = _session()
    resp = sess.post(
        url,
        json={"options": {"requestedPolicyVersion": _IAM_POLICY_VERSION}},
        timeout=20,
    )
    if resp.status_code != HTTPStatus.OK:
        raise RuntimeError(
            f"IAP getIamPolicy failed for {service_name} ({resp.status_code}): {resp.text[:300]}"
        )
    policy = resp.json()
    members: list[str] = []
    for binding in policy.get("bindings", []):
        if binding.get("role") == IAP_ACCESSOR_ROLE and not binding.get("condition"):
            members.extend(binding.get("members", []))

    return {
        "members": sorted(set(members)),
        "etag": policy.get("etag", ""),
        "raw_policy": policy,
    }


def mutate_iap_accessors(
    service_name: str,
    region: str | None = None,
    add_members: Sequence[str] | None = None,
    remove_members: Sequence[str] | None = None,
) -> list[str]:
    """Atomically add/remove members on roles/iap.httpsResourceAccessor for a service.

    Strictly preserves all other role bindings (such as roles/iap.admin) and conditional
    bindings, consolidates any duplicate unconditional accessor bindings, and passes the
    policy etag so concurrent changes cannot clobber each other.
    """
    project_number = _require_project_number()
    reg = _require_region(region)
    get_url = _iap_resource_url(project_number, reg, service_name, "getIamPolicy")
    set_url = _iap_resource_url(project_number, reg, service_name, "setIamPolicy")
    sess = _session()

    resp = sess.post(
        get_url,
        json={"options": {"requestedPolicyVersion": _IAM_POLICY_VERSION}},
        timeout=20,
    )
    if resp.status_code != HTTPStatus.OK:
        raise RuntimeError(
            f"IAP getIamPolicy failed for {service_name} ({resp.status_code}): {resp.text[:300]}"
        )
    policy = resp.json()
    bindings: list[dict[str, Any]] = list(policy.get("bindings", []))

    preserved_bindings: list[dict[str, Any]] = []
    original_members: set[str] = set()
    insert_index: int | None = None
    unconditional_binding_count = 0

    for b in bindings:
        if b.get("role") == IAP_ACCESSOR_ROLE and not b.get("condition"):
            unconditional_binding_count += 1
            if insert_index is None:
                insert_index = len(preserved_bindings)
            original_members.update(b.get("members", []))
        else:
            preserved_bindings.append(b)

    current_set = set(original_members)
    for m in add_members or ():
        current_set.add(m)
    for m in remove_members or ():
        current_set.discard(m)

    updated_members = sorted(current_set)
    if current_set == original_members and unconditional_binding_count <= 1:
        return updated_members

    if updated_members:
        canonical_binding: dict[str, Any] = {
            "role": IAP_ACCESSOR_ROLE,
            "members": updated_members,
        }
        if insert_index is None:
            preserved_bindings.append(canonical_binding)
        else:
            preserved_bindings.insert(insert_index, canonical_binding)

    policy["bindings"] = [b for b in preserved_bindings if b.get("members")]
    policy["version"] = max(
        int(policy.get("version") or _IAM_POLICY_VERSION),
        _IAM_POLICY_VERSION,
    )

    set_resp = sess.post(set_url, json={"policy": policy}, timeout=20)
    if set_resp.status_code != HTTPStatus.OK:
        raise RuntimeError(
            f"IAP setIamPolicy failed for {service_name} ({set_resp.status_code}): {set_resp.text[:300]}"
        )
    return updated_members


def _iap_resource_name(
    project_number: str,
    region: str | None = None,
    service_name: str | None = None,
) -> str:
    base = f"projects/{project_number}"
    if region and service_name:
        return f"{base}/iap_web/cloud_run-{region}/services/{service_name}"
    if region:
        return f"{base}/iap_web/cloud_run-{region}"
    return base


def _iap_settings_url(
    project_number: str,
    region: str | None = None,
    service_name: str | None = None,
) -> str:
    return (
        f"https://iap.googleapis.com/v1/"
        f"{_iap_resource_name(project_number, region, service_name)}:iapSettings"
    )


def get_iap_oauth_status(service_name: str, region: str | None = None) -> dict[str, Any]:
    """Inspect IAP OAuth client settings across service, region, and project scopes."""
    settings = config.get_settings()
    project_number = settings.project_number.strip()
    reg = (settings.region if region is None else region).strip()
    if not project_number:
        return {"configured": False, "client_id": "", "scope": "unknown"}

    sess = _session()
    scopes: list[tuple[str, str]] = []
    if reg:
        scopes.append(("service", _iap_settings_url(project_number, reg, service_name)))
        scopes.append(("region", _iap_settings_url(project_number, reg)))
    scopes.append(("project", _iap_settings_url(project_number)))
    any_ok = False
    for scope_name, url in scopes:
        try:
            resp = sess.get(url, timeout=15)
            if resp.status_code == HTTPStatus.OK:
                any_ok = True
                data = resp.json()
                oauth = (data.get("accessSettings") or {}).get("oauthSettings") or {}
                client_id = str(oauth.get("clientId") or "").strip()
                if client_id:
                    return {
                        "configured": True,
                        "client_id": client_id,
                        "scope": scope_name,
                    }
        except Exception as exc:  # noqa: BLE001 — best-effort IAP OAuth settings check
            log.warning("Could not read IAP settings at %s scope: %s", scope_name, exc)

    return {
        "configured": False,
        "client_id": "",
        "scope": "none" if any_ok else "unknown",
    }


def read_secret_latest(secret_name: str, project: str | None = None) -> str:
    """Read the latest version of a Secret Manager secret via REST API."""
    proj = _require_project(project)
    url = (
        f"https://secretmanager.googleapis.com/v1/projects/{proj}"
        f"/secrets/{secret_name}/versions/latest:access"
    )
    sess = _session()
    resp = sess.get(url, timeout=15)
    if resp.status_code != HTTPStatus.OK:
        raise RuntimeError(
            f"Secret Manager access failed for '{secret_name}' ({resp.status_code}): {resp.text[:200]}"
        )
    encoded = (resp.json().get("payload") or {}).get("data", "")
    return base64.b64decode(encoded).decode("utf-8").strip()


def set_iap_oauth_client(
    service_name: str,
    client_id: str,
    client_secret: str,
    region: str | None = None,
) -> dict[str, Any]:
    """Attach a custom OAuth client ID and secret to a Cloud Run service's IAP settings."""
    project_number = _require_project_number()
    reg = _require_region(region)
    resource_name = _iap_resource_name(project_number, reg, service_name)
    url = f"https://iap.googleapis.com/v1/{resource_name}:iapSettings"
    sess = _session()

    # Preserve any existing IAP settings via GET-merge-PATCH without updateMask
    # (Cloud IAP v1 rejects updateMask for oauthSettings on Cloud Run services).
    get_resp = sess.get(url, timeout=15)
    if get_resp.status_code == HTTPStatus.OK:
        existing: dict[str, Any] = get_resp.json()
    elif get_resp.status_code == HTTPStatus.NOT_FOUND:
        existing = {}
    else:
        log.error(
            "IAP getIapSettings failed for %s (%s): %s",
            service_name,
            get_resp.status_code,
            get_resp.text[:300],
        )
        raise RuntimeError(
            f"IAP getIapSettings failed for {service_name} ({get_resp.status_code}): {get_resp.text[:300]}"
        )

    access_settings = dict(existing.get("accessSettings") or {})
    oauth_settings = dict(access_settings.get("oauthSettings") or {})
    oauth_settings.pop("clientSecretSha256", None)
    oauth_settings["clientId"] = client_id.strip()
    oauth_settings["clientSecret"] = client_secret.strip()
    access_settings["oauthSettings"] = oauth_settings

    payload: dict[str, Any] = {
        **existing,
        "name": resource_name,
        "accessSettings": access_settings,
    }
    resp = sess.patch(url, json=payload, timeout=20)
    if resp.status_code != HTTPStatus.OK:
        log.error(
            "IAP updateIapSettings failed for %s (%s): %s",
            service_name,
            resp.status_code,
            resp.text[:300],
        )
        raise RuntimeError(
            f"IAP updateIapSettings failed for {service_name} ({resp.status_code}): {resp.text[:300]}"
        )
    oauth = (resp.json().get("accessSettings") or {}).get("oauthSettings") or {}
    log.info(
        "Updated IAP OAuth settings for %s (client_id=%s)",
        service_name,
        oauth.get("clientId") or client_id.strip(),
    )
    return {
        "configured": True,
        "client_id": str(oauth.get("clientId") or client_id.strip()),
        "scope": "service",
    }
