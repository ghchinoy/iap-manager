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

"""Persistent state store for enrolled services, per-service managers, and audit log.

Uses Google Cloud Storage (`gs://<bucket>/state.json`) in production on Cloud Run
and falls back to `./data/state.json` for local development and tests.
"""

from __future__ import annotations

import json
import logging
import threading
import uuid
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from google.cloud import storage

from backend import config

log = logging.getLogger(__name__)
_LOCK = threading.Lock()
_MAX_AUDIT_ENTRIES = 200


def utcnow_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class ManagedService:
    """An enrolled Cloud Run service and its delegated Service Managers."""

    name: str
    region: str
    description: str = ""
    added_by: str = ""
    added_at: str = field(default_factory=utcnow_iso)
    # Emails (lowercase) of individuals designated to manage IAP users on this service.
    # Note: Super Admins can ALWAYS manage every enrolled service.
    managers: list[str] = field(default_factory=list)


@dataclass
class AuditEntry:
    """A single recorded administrative or IAP access change event."""

    id: str
    timestamp: str
    actor: str
    service: str
    action: str  # "GRANT_ACCESS" | "REVOKE_ACCESS" | "ENROLL_SERVICE" | "REMOVE_SERVICE" | "UPDATE_MANAGERS" | "CONFIGURE_OAUTH"
    target: str
    detail: str = ""


def _default_state() -> dict[str, Any]:
    """Return an empty initial state for fresh deployments."""
    return {
        "services": {},
        "audit_log": [],
    }


class StateStore:
    """Thread-safe JSON store backed by GCS or local filesystem."""

    def _load_raw(self) -> dict[str, Any]:
        settings = config.get_settings()
        if settings.state_bucket:
            try:
                client = storage.Client(project=settings.project)
                bucket = client.bucket(settings.state_bucket)
                blob = bucket.blob(settings.state_blob)
                if blob.exists():
                    loaded = json.loads(blob.download_as_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        return loaded
                initial = _default_state()
                blob.upload_from_string(
                    json.dumps(initial, indent=2), content_type="application/json"
                )
                return initial
            except Exception as exc:  # noqa: BLE001 — intentional fallback to local state file
                log.warning("GCS state load failed, falling back to local file: %s", exc)

        settings.data_dir.mkdir(parents=True, exist_ok=True)
        path = settings.data_dir / "state.json"
        if path.exists():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    return loaded
            except (json.JSONDecodeError, OSError) as exc:
                log.warning("Local state file %s unreadable, resetting to default: %s", path, exc)
        initial = _default_state()
        path.write_text(json.dumps(initial, indent=2), encoding="utf-8")
        return initial

    def _save_raw(self, data: dict[str, Any]) -> None:
        settings = config.get_settings()
        payload = json.dumps(data, indent=2)
        if settings.state_bucket:
            try:
                client = storage.Client(project=settings.project)
                bucket = client.bucket(settings.state_bucket)
                blob = bucket.blob(settings.state_blob)
                blob.upload_from_string(payload, content_type="application/json")
            except Exception as exc:  # noqa: BLE001 — log GCS write error and still persist locally
                log.error(
                    "Failed to write state to GCS bucket %s: %s",
                    settings.state_bucket,
                    exc,
                )

        settings.data_dir.mkdir(parents=True, exist_ok=True)
        path = settings.data_dir / "state.json"
        path.write_text(payload, encoding="utf-8")

    def list_services(self) -> list[ManagedService]:
        """Return all enrolled services sorted alphabetically by name."""
        with _LOCK:
            raw = self._load_raw()
            out: list[ManagedService] = []
            for _, item in sorted(raw.get("services", {}).items()):
                out.append(
                    ManagedService(
                        name=item["name"],
                        region=item.get("region", config.get_settings().region),
                        description=item.get("description", ""),
                        added_by=item.get("added_by", ""),
                        added_at=item.get("added_at", utcnow_iso()),
                        managers=sorted(
                            {m.strip().lower() for m in item.get("managers", []) if m.strip()}
                        ),
                    )
                )
            return out

    def get_service(self, name: str) -> ManagedService | None:
        """Return an enrolled service by name, or None if not enrolled."""
        for svc in self.list_services():
            if svc.name == name:
                return svc
        return None

    def can_manage(self, email: str, service_name: str) -> bool:
        """Return whether the caller email may manage the named service."""
        settings = config.get_settings()
        addr = email.strip().lower()
        if settings.is_super_admin(addr):
            return self.get_service(service_name) is not None
        svc = self.get_service(service_name)
        if not svc:
            return False
        return addr in {m.lower() for m in svc.managers}

    def all_designated_managers(self) -> set[str]:
        """Return every email that manages at least one service (plus super admins)."""
        settings = config.get_settings()
        out = set(settings.super_admins)
        for svc in self.list_services():
            for m in svc.managers:
                out.add(m.strip().lower())
        return out

    def upsert_service(
        self,
        *,
        name: str,
        region: str,
        description: str,
        managers: Sequence[str],
        actor: str,
    ) -> tuple[ManagedService, list[str]]:
        """Create or update an enrolled service and record an audit log entry.

        Returns a tuple of ``(service, previous_managers)`` computed atomically
        under the store lock.
        """
        settings = config.get_settings()
        clean_managers = sorted(
            {m.strip().lower() for m in managers if m.strip()} | set(settings.super_admins)
        )
        with _LOCK:
            raw = self._load_raw()
            services = raw.setdefault("services", {})
            is_new = name not in services
            existing = services.get(name, {})
            previous_managers = sorted(
                {m.strip().lower() for m in existing.get("managers", []) if m.strip()}
            )
            svc = ManagedService(
                name=name,
                region=region or settings.region,
                description=description
                if description is not None
                else existing.get("description", ""),
                added_by=existing.get("added_by", actor),
                added_at=existing.get("added_at", utcnow_iso()),
                managers=clean_managers,
            )
            services[name] = asdict(svc)
            self._append_audit_unlocked(
                raw,
                actor=actor,
                service=name,
                action="ENROLL_SERVICE" if is_new else "UPDATE_MANAGERS",
                target=", ".join(clean_managers),
                detail=f"Managers set to: {', '.join(clean_managers)}",
            )
            self._save_raw(raw)
            return svc, previous_managers

    def remove_service(self, name: str, actor: str) -> tuple[str, list[str]] | None:
        """Remove an enrolled service from the catalog and record an audit entry.

        Returns a tuple of ``(region, previous_managers)`` computed atomically
        under the store lock, or ``None`` if the service is not enrolled.
        """
        with _LOCK:
            raw = self._load_raw()
            services = raw.get("services", {})
            if name not in services:
                return None
            existing = services.pop(name)
            region = str(existing.get("region") or config.get_settings().region)
            previous_managers = sorted(
                {m.strip().lower() for m in existing.get("managers", []) if m.strip()}
            )
            self._append_audit_unlocked(
                raw,
                actor=actor,
                service=name,
                action="REMOVE_SERVICE",
                target=name,
                detail="Removed service from IAP Manager catalog",
            )
            self._save_raw(raw)
            return region, previous_managers

    def record_audit(
        self,
        *,
        actor: str,
        service: str,
        action: str,
        target: str,
        detail: str = "",
    ) -> None:
        """Persist a new audit log entry under the store lock."""
        with _LOCK:
            raw = self._load_raw()
            self._append_audit_unlocked(
                raw,
                actor=actor,
                service=service,
                action=action,
                target=target,
                detail=detail,
            )
            self._save_raw(raw)

    def _append_audit_unlocked(
        self,
        raw: dict[str, Any],
        *,
        actor: str,
        service: str,
        action: str,
        target: str,
        detail: str,
    ) -> None:
        logs = raw.setdefault("audit_log", [])
        entry = AuditEntry(
            id=f"aud-{uuid.uuid4().hex}",
            timestamp=utcnow_iso(),
            actor=actor,
            service=service,
            action=action,
            target=target,
            detail=detail,
        )
        logs.insert(0, asdict(entry))
        raw["audit_log"] = logs[:_MAX_AUDIT_ENTRIES]

    def list_audit(self, allowed_services: set[str] | None = None) -> list[dict[str, Any]]:
        """Return audit log entries, optionally filtered to allowed service names."""
        with _LOCK:
            raw = self._load_raw()
            raw_logs = raw.get("audit_log", [])
            entries: list[dict[str, Any]] = [e for e in raw_logs if isinstance(e, dict)]
            if allowed_services is None:
                return entries
            return [e for e in entries if e.get("service") in allowed_services]


store = StateStore()
