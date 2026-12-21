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

"""FastAPI application for Cloud Run IAP Access Manager."""

from __future__ import annotations

import logging
import re
from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend import __version__, gcp
from backend.auth import Caller, current_caller
from backend.config import get_settings
from backend.store import ManagedService, store

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s [%(name)s] %(message)s",
)
log = logging.getLogger(__name__)

app = FastAPI(
    title="Cloud Run IAP Manager",
    description="Delegated Identity-Aware Proxy access control plane for Cloud Run services.",
    version=__version__,
)

settings = get_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class EnrollServiceRequest(BaseModel):
    """Request body for enrolling a Cloud Run service into IAP Manager."""

    name: str = Field(..., min_length=1, max_length=120)
    region: str = Field(default="")
    description: str = Field(default="")
    managers: list[str] = Field(default_factory=list)


class UpdateManagersRequest(BaseModel):
    """Request body for replacing the designated Service Managers on a service."""

    managers: list[str] = Field(default_factory=list)


class ModifyAccessRequest(BaseModel):
    """Request body for granting or revoking IAP access principals."""

    members: list[str] = Field(..., min_length=1)


class ConfigureOAuthRequest(BaseModel):
    """Request body for attaching a custom OAuth client to a service's IAP settings."""

    use_project_secrets: bool = Field(default=False)
    client_id: str = Field(default="")
    client_secret: str = Field(default="")


def _require_super_admin(caller: Caller = Depends(current_caller)) -> Caller:
    if not caller.is_super_admin:
        raise HTTPException(
            status_code=403,
            detail="Only a Super Admin can perform this action.",
        )
    return caller


def _require_service_manager(
    service_name: str, caller: Caller = Depends(current_caller)
) -> tuple[Caller, ManagedService]:
    svc = store.get_service(service_name)
    if svc is None:
        raise HTTPException(
            status_code=404,
            detail=f"Service '{service_name}' is not enrolled in IAP Manager.",
        )
    if not store.can_manage(caller.email, service_name):
        raise HTTPException(
            status_code=403,
            detail=f"You ({caller.email}) are not authorized to manage '{service_name}'.",
        )
    return caller, svc


def _protected_iam_members(svc: ManagedService, caller_email: str) -> set[str]:
    """Members that cannot be removed from IAP access on this service to prevent lockout."""
    cfg = get_settings()
    protected = {f"user:{a}" for a in cfg.super_admins}
    for mgr in svc.managers:
        protected.add(f"user:{mgr.strip().lower()}")
    protected.add(f"user:{caller_email.strip().lower()}")
    return protected


def _sync_manager_access_to_self_app(
    target_service: str,
    target_region: str,
    new_managers: list[str],
    removed_managers: list[str] | None = None,
) -> list[str]:
    """Synchronize Service Manager IAP access on target and self services.

    1. Ensure every designated Service Manager has roles/iap.httpsResourceAccessor on
       BOTH the target service they manage AND on `iap-manager` itself (so they can log in).
    2. If a manager is demoted and no longer manages ANY service in `iap-manager`,
       automatically remove their IAP access from `iap-manager` (while leaving their
       Accessor access on the target service untouched).

    Returns a list of user-facing warning messages for any IAM mutation that failed.
    """
    cfg = get_settings()
    warnings: list[str] = []
    iam_to_add = [gcp.normalize_iam_member(m) for m in new_managers if m and m.strip()]

    if iam_to_add:
        # 1a. Ensure they can access the target service itself
        try:
            gcp.mutate_iap_accessors(
                service_name=target_service,
                region=target_region,
                add_members=iam_to_add,
            )
        except Exception as exc:  # noqa: BLE001 — best-effort target-IAP sync must not fail enrollment
            msg = f"Failed to grant IAP access on '{target_service}' to managers: {exc}"
            log.warning(msg)
            warnings.append(msg)

        # 1b. Ensure they can log into iap-manager itself
        if cfg.self_service:
            try:
                gcp.mutate_iap_accessors(
                    service_name=cfg.self_service,
                    region=cfg.region,
                    add_members=iam_to_add,
                )
            except Exception as exc:  # noqa: BLE001 — best-effort self-IAP sync must not fail enrollment
                msg = f"Failed to grant login access on '{cfg.self_service}' to managers: {exc}"
                log.warning(msg)
                warnings.append(msg)

    # 2. If anyone was demoted and no longer manages any service, revoke from iap-manager
    if cfg.self_service and removed_managers:
        still_active_managers = store.all_designated_managers()
        revoke_from_self = [
            gcp.normalize_iam_member_for_removal(m)
            for m in removed_managers
            if m.strip().lower() not in still_active_managers
        ]
        if revoke_from_self:
            try:
                gcp.mutate_iap_accessors(
                    service_name=cfg.self_service,
                    region=cfg.region,
                    remove_members=revoke_from_self,
                )
            except Exception as exc:  # noqa: BLE001 — best-effort self-IAP revocation must not fail update
                msg = (
                    f"Failed to revoke login access on '{cfg.self_service}' "
                    f"for removed managers: {exc}"
                )
                log.warning(msg)
                warnings.append(msg)

    return warnings


@app.get("/api/health")
def health() -> dict[str, str]:
    """Return service liveness status and application version."""
    return {"status": "ok", "version": __version__}


@app.get("/api/me")
def get_me(caller: Caller = Depends(current_caller)) -> dict[str, Any]:
    """Return authenticated caller identity, permissions, and project metadata."""
    cfg = get_settings()
    all_services = store.list_services()
    visible = [s.name for s in all_services if store.can_manage(caller.email, s.name)]
    is_real_admin = caller.real_super_admin
    all_known_managers = sorted(store.all_designated_managers()) if is_real_admin else []
    return {
        "email": caller.email,
        "real_email": caller.real_email,
        "is_super_admin": caller.is_super_admin,
        "real_super_admin": caller.real_super_admin,
        "project": cfg.project,
        "project_number": cfg.project_number,
        "region": cfg.region,
        "internal_domain": cfg.internal_domain,
        "version": __version__,
        "super_admins": sorted(cfg.super_admins) if is_real_admin else [],
        "protected_services": sorted(cfg.protected_services) if is_real_admin else [],
        "has_project_oauth_secrets": cfg.has_project_oauth_secrets,
        "managed_services": visible,
        "known_managers": all_known_managers,
    }


@app.get("/api/services")
def list_managed_services(
    caller: Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Return only the enrolled Cloud Run services that this caller is permitted to manage."""
    enrolled = [s for s in store.list_services() if store.can_manage(caller.email, s.name)]

    # Best-effort enrich with live Cloud Run URLs & IAP status
    live_by_name: dict[str, gcp.CloudRunServiceInfo] = {}
    try:
        for item in gcp.list_project_cloud_run_services():
            live_by_name[item.name] = item
    except Exception as exc:  # noqa: BLE001 — best-effort Cloud Run API enrichment
        log.warning("Could not enrich services from Cloud Run API: %s", exc)

    out: list[dict[str, Any]] = []
    for svc in enrolled:
        live = live_by_name.get(svc.name)
        out.append(
            {
                "name": svc.name,
                "region": svc.region,
                "description": svc.description or (live.description if live else ""),
                "uri": live.uri
                if live
                else f"https://{svc.name}-{get_settings().project_number}.{svc.region}.run.app",
                "custom_domains": list(live.custom_domains) if live else [],
                "iap_enabled": live.iap_enabled if live else True,
                "last_modifier": live.last_modifier if live else "",
                "update_time": live.update_time if live else svc.added_at,
                "added_by": svc.added_by,
                "added_at": svc.added_at,
                "managers": svc.managers,
                "can_edit_managers": caller.is_super_admin,
            }
        )

    return {"services": out}


@app.get("/api/catalog/cloud-run")
def list_available_cloud_run_services(
    caller: Caller = Depends(_require_super_admin),
) -> dict[str, Any]:
    """Super Admin ONLY: list all Cloud Run services in the project to enroll into IAP Manager."""
    enrolled_names = {s.name for s in store.list_services()}
    try:
        live_services = gcp.list_project_cloud_run_services()
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to query Cloud Run services in {get_settings().project}: {exc}",
        ) from exc

    return {
        "services": [
            {
                "name": s.name,
                "region": s.region,
                "uri": s.uri,
                "custom_domains": list(s.custom_domains),
                "iap_enabled": s.iap_enabled,
                "last_modifier": s.last_modifier,
                "update_time": s.update_time,
                "enrolled": s.name in enrolled_names,
            }
            for s in live_services
        ]
    }


def _validate_service_manager_email(raw_m: str) -> str:
    """Validate that a Service Manager is an individual user in the configured internal domain."""
    cfg = get_settings()
    try:
        norm = gcp.normalize_iam_member(raw_m)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not norm.startswith("user:"):
        raise HTTPException(
            status_code=422,
            detail=(
                f"Service managers must be individual user emails "
                f"(e.g. colleague@{cfg.internal_domain})."
            ),
        )
    email = norm.split(":", 1)[1]
    domain = email.split("@", 1)[1].lower() if "@" in email else ""
    if domain != cfg.internal_domain:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Only @{cfg.internal_domain} users can be designated as Service Managers "
                f"(got '{email}'). External accounts may only be added as IAP Accessors."
            ),
        )
    return email


@app.post("/api/services")
def enroll_service(
    req: EnrollServiceRequest,
    caller: Caller = Depends(_require_super_admin),
) -> dict[str, Any]:
    """Super Admin ONLY: add a Cloud Run service from the catalog to be managed."""
    name = req.name.strip()
    if not re.match(r"^[a-z0-9-]+$", name):
        raise HTTPException(status_code=422, detail="Invalid Cloud Run service name.")

    region = req.region.strip() or get_settings().region
    if not re.fullmatch(r"[a-z]+-[a-z]+[0-9]+", region):
        raise HTTPException(status_code=422, detail="Invalid Cloud Run region.")

    cleaned_managers = [
        _validate_service_manager_email(raw_m) for raw_m in req.managers if raw_m.strip()
    ]

    svc, previous_managers = store.upsert_service(
        name=name,
        region=region,
        description=req.description.strip(),
        managers=cleaned_managers,
        actor=caller.real_email,
    )
    removed = sorted(set(previous_managers) - set(svc.managers))
    sync_warnings = _sync_manager_access_to_self_app(
        target_service=svc.name,
        target_region=svc.region,
        new_managers=svc.managers,
        removed_managers=removed,
    )
    return {"service": svc.__dict__, "sync_warnings": sync_warnings}


@app.put("/api/services/{service_name}/managers")
def update_service_managers(
    service_name: str,
    req: UpdateManagersRequest,
    caller: Caller = Depends(_require_super_admin),
) -> dict[str, Any]:
    """Super Admin ONLY: designate which individuals can manage IAP access for a service."""
    existing = store.get_service(service_name)
    if existing is None:
        raise HTTPException(status_code=404, detail=f"Service '{service_name}' is not enrolled.")

    cleaned_managers = [
        _validate_service_manager_email(raw_m) for raw_m in req.managers if raw_m.strip()
    ]

    svc, previous_managers = store.upsert_service(
        name=service_name,
        region=existing.region,
        description=existing.description,
        managers=cleaned_managers,
        actor=caller.real_email,
    )
    removed = sorted(set(previous_managers) - set(svc.managers))
    sync_warnings = _sync_manager_access_to_self_app(
        target_service=svc.name,
        target_region=svc.region,
        new_managers=svc.managers,
        removed_managers=removed,
    )
    return {"service": svc.__dict__, "sync_warnings": sync_warnings}


@app.delete("/api/services/{service_name}")
def unenroll_service(
    service_name: str,
    caller: Caller = Depends(_require_super_admin),
) -> dict[str, Any]:
    """Super Admin ONLY: remove a service from IAP Manager's catalog."""
    if service_name in get_settings().protected_services:
        raise HTTPException(
            status_code=400,
            detail=f"{service_name} is marked as a protected service and cannot be unenrolled.",
        )
    removed = store.remove_service(service_name, actor=caller.real_email)
    if removed is None:
        raise HTTPException(status_code=404, detail="Service not found.")
    target_region, previous_managers = removed
    sync_warnings = _sync_manager_access_to_self_app(
        target_service=service_name,
        target_region=target_region,
        new_managers=[],
        removed_managers=previous_managers,
    )
    return {"removed": service_name, "sync_warnings": sync_warnings}


@app.get("/api/services/{service_name}/access")
def get_service_iap_access(
    dep: tuple[Caller, ManagedService] = Depends(_require_service_manager),
) -> dict[str, Any]:
    """Get live IAP roles/iap.httpsResourceAccessor members for a managed service."""
    caller, svc = dep
    try:
        iap_data = gcp.get_iap_accessors(svc.name, svc.region)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to read IAP policy for '{svc.name}': {exc}",
        ) from exc

    cfg = get_settings()
    protected = _protected_iam_members(svc, caller.real_email)
    super_set = {f"user:{a.strip().lower()}" for a in cfg.super_admins}
    manager_set = {f"user:{m.strip().lower()}" for m in svc.managers}

    principals = []
    for member in iap_data["members"]:
        canonical_member = gcp.normalize_iam_member_for_removal(member)
        if member.lower() in gcp.SPECIAL_IAM_PRINCIPALS or ":" not in member:
            kind = "special"
            address = member
            domain = ""
            is_external = True
        else:
            kind, address = member.split(":", 1)
            if kind.lower() == "domain":
                domain = address.strip().lower()
            else:
                domain = address.split("@", 1)[1].lower() if "@" in address else ""
            is_external = domain != cfg.internal_domain

        role_badge = "Accessor"
        if canonical_member in super_set:
            role_badge = "Super Admin"
        elif canonical_member in manager_set:
            role_badge = "Service Manager"

        principals.append(
            {
                "member": member,
                "type": kind,
                "email": address,
                "domain": domain,
                "is_external": is_external,
                "role_badge": role_badge,
                "protected": canonical_member in protected,
            }
        )

    try:
        oauth_status = gcp.get_iap_oauth_status(svc.name, svc.region)
    except Exception as exc:  # noqa: BLE001 — best-effort OAuth settings diagnostic
        log.warning("Could not fetch IAP OAuth status for '%s': %s", svc.name, exc)
        oauth_status = {"configured": False, "client_id": "", "scope": "unknown"}

    return {
        "service": svc.name,
        "region": svc.region,
        "managers": svc.managers,
        "can_edit_managers": caller.is_super_admin,
        "principals": principals,
        "etag": iap_data["etag"],
        "oauth_status": oauth_status,
    }


@app.post("/api/services/{service_name}/oauth")
def configure_service_iap_oauth(
    service_name: str,
    req: ConfigureOAuthRequest,
    caller: Caller = Depends(_require_super_admin),
) -> dict[str, Any]:
    """Super Admin ONLY: attach a custom OAuth client to a service's IAP settings."""
    svc = store.get_service(service_name)
    if svc is None:
        raise HTTPException(
            status_code=404,
            detail=f"Service '{service_name}' is not enrolled in IAP Manager.",
        )

    cfg = get_settings()
    if req.use_project_secrets:
        if not cfg.has_project_oauth_secrets:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Project OAuth secrets are not configured on iap-manager "
                    "(set IAP_MANAGER_OAUTH_CLIENT_ID_SECRET and IAP_MANAGER_OAUTH_CLIENT_SECRET_SECRET)."
                ),
            )
        try:
            client_id = gcp.read_secret_latest(cfg.oauth_client_id_secret)
            client_secret = gcp.read_secret_latest(cfg.oauth_client_secret_secret)
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Failed to read OAuth secrets from Secret Manager: {exc}",
            ) from exc
        source_desc = "project Secret Manager secrets"
    else:
        client_id = req.client_id.strip()
        client_secret = req.client_secret.strip()
        if not client_id or not client_secret:
            raise HTTPException(
                status_code=422,
                detail="Both OAuth client_id and client_secret are required.",
            )
        source_desc = "write-only manual entry"

    try:
        oauth_status = gcp.set_iap_oauth_client(
            service_name=svc.name,
            client_id=client_id,
            client_secret=client_secret,
            region=svc.region,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to update IAP OAuth settings for '{svc.name}': {exc}",
        ) from exc

    store.record_audit(
        actor=caller.real_email,
        service=svc.name,
        action="CONFIGURE_OAUTH",
        target=oauth_status["client_id"],
        detail=f"Attached custom IAP OAuth client via {source_desc}",
    )
    return {"service": svc.name, "oauth_status": oauth_status}


@app.post("/api/services/{service_name}/access/add")
def add_service_iap_access(
    req: ModifyAccessRequest,
    dep: tuple[Caller, ManagedService] = Depends(_require_service_manager),
) -> dict[str, Any]:
    """Add one or more users/groups to roles/iap.httpsResourceAccessor for this service."""
    caller, svc = dep
    normalized: list[str] = []
    for raw in req.members:
        # Support comma/newline/space separated bulk input
        for token in re.split(r"[\s,;]+", raw):
            if not token.strip():
                continue
            try:
                normalized.append(gcp.normalize_iam_member(token))
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

    if not normalized:
        raise HTTPException(status_code=422, detail="Provide at least one valid email or group.")

    try:
        updated = gcp.mutate_iap_accessors(
            service_name=svc.name,
            region=svc.region,
            add_members=normalized,
        )
    except Exception as exc:
        status_code, detail = gcp.format_iap_policy_error(svc.name, str(exc))
        raise HTTPException(
            status_code=status_code,
            detail=detail,
        ) from exc

    store.record_audit(
        actor=caller.real_email,
        service=svc.name,
        action="GRANT_ACCESS",
        target=", ".join(normalized),
        detail=f"Granted roles/iap.httpsResourceAccessor on {svc.name}",
    )
    return {"service": svc.name, "added": normalized, "members": updated}


@app.post("/api/services/{service_name}/access/remove")
def remove_service_iap_access(
    req: ModifyAccessRequest,
    dep: tuple[Caller, ManagedService] = Depends(_require_service_manager),
) -> dict[str, Any]:
    """Remove one or more users/groups from roles/iap.httpsResourceAccessor (with anti-lockout guard)."""
    caller, svc = dep
    protected = _protected_iam_members(svc, caller.real_email)

    to_remove: list[str] = []
    for raw in req.members:
        try:
            norm = gcp.normalize_iam_member_for_removal(raw)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if norm in protected:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Cannot revoke '{norm}': Super Admins, designated Service Managers, "
                    "and your own active account are protected against lockout."
                ),
            )
        if norm not in to_remove:
            to_remove.append(norm)

    try:
        iap_data = gcp.get_iap_accessors(svc.name, svc.region)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to read IAP policy for '{svc.name}': {exc}",
        ) from exc

    live_by_canonical: dict[str, list[str]] = {}
    for live_member in iap_data["members"]:
        key = gcp.normalize_iam_member_for_removal(live_member)
        live_by_canonical.setdefault(key, []).append(live_member)

    actual_to_remove: list[str] = []
    seen_removals: set[str] = set()
    for req_member in to_remove:
        for matched in live_by_canonical.get(req_member, ()):
            if matched not in seen_removals:
                seen_removals.add(matched)
                actual_to_remove.append(matched)

    if not actual_to_remove:
        raise HTTPException(
            status_code=404,
            detail=(
                f"None of the requested principal(s) currently have IAP access on "
                f"'{svc.name}': {', '.join(to_remove)}."
            ),
        )

    try:
        updated = gcp.mutate_iap_accessors(
            service_name=svc.name,
            region=svc.region,
            remove_members=actual_to_remove,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to update IAP policy for '{svc.name}': {exc}",
        ) from exc

    store.record_audit(
        actor=caller.real_email,
        service=svc.name,
        action="REVOKE_ACCESS",
        target=", ".join(actual_to_remove),
        detail=f"Revoked roles/iap.httpsResourceAccessor on {svc.name}",
    )
    return {"service": svc.name, "removed": actual_to_remove, "members": updated}


@app.get("/api/audit")
def get_audit_logs(caller: Caller = Depends(current_caller)) -> dict[str, Any]:
    """Return audit trail entries scoped to the caller's permitted services."""
    if caller.is_super_admin:
        return {"entries": store.list_audit(allowed_services=None)}
    allowed = {s.name for s in store.list_services() if store.can_manage(caller.email, s.name)}
    return {"entries": store.list_audit(allowed_services=allowed)}


# Serve compiled React SPA in production
if settings.frontend_dir.exists() and (settings.frontend_dir / "index.html").exists():
    assets_dir = settings.frontend_dir / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str) -> FileResponse:
        """Serve static frontend assets with path-traversal protection or SPA fallback."""
        if full_path:
            candidate = (settings.frontend_dir / full_path).resolve()
            if candidate.is_relative_to(settings.frontend_dir) and candidate.is_file():
                return FileResponse(str(candidate))
        return FileResponse(str(settings.frontend_dir / "index.html"))
