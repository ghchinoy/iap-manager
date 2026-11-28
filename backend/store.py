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
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from .config import get_settings

log = logging.getLogger(__name__)
_LOCK = threading.Lock()


def utcnow_iso() -> str:
  return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class ManagedService:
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
  id: str
  timestamp: str
  actor: str
  service: str
  action: str  # "GRANT_ACCESS" | "REVOKE_ACCESS" | "ENROLL_SERVICE" | "REMOVE_SERVICE" | "UPDATE_MANAGERS"
  target: str
  detail: str = ""


def _default_state() -> dict[str, Any]:
  """Initial empty state for fresh deployments."""
  return {
      "services": {},
      "audit_log": [],
  }


class StateStore:
  """Thread-safe JSON store backed by GCS or local filesystem."""

  def _load_raw(self) -> dict[str, Any]:
    settings = get_settings()
    if settings.state_bucket:
      try:
        from google.cloud import storage

        client = storage.Client(project=settings.project)
        bucket = client.bucket(settings.state_bucket)
        blob = bucket.blob(settings.state_blob)
        if blob.exists():
          return json.loads(blob.download_as_text(encoding="utf-8"))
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
        return json.loads(path.read_text(encoding="utf-8"))
      except (json.JSONDecodeError, OSError) as exc:
        log.warning("Local state file %s unreadable, resetting to default: %s", path, exc)
    initial = _default_state()
    path.write_text(json.dumps(initial, indent=2), encoding="utf-8")
    return initial

  def _save_raw(self, data: dict[str, Any]) -> None:
    settings = get_settings()
    payload = json.dumps(data, indent=2)
    if settings.state_bucket:
      try:
        from google.cloud import storage

        client = storage.Client(project=settings.project)
        bucket = client.bucket(settings.state_bucket)
        blob = bucket.blob(settings.state_blob)
        blob.upload_from_string(payload, content_type="application/json")
      except Exception as exc:  # noqa: BLE001 — log GCS write error and still persist locally
        log.error("Failed to write state to GCS bucket %s: %s", settings.state_bucket, exc)

    settings.data_dir.mkdir(parents=True, exist_ok=True)
    path = settings.data_dir / "state.json"
    path.write_text(payload, encoding="utf-8")

  def list_services(self) -> list[ManagedService]:
    with _LOCK:
      raw = self._load_raw()
      out: list[ManagedService] = []
      for _, item in sorted(raw.get("services", {}).items()):
        out.append(
            ManagedService(
                name=item["name"],
                region=item.get("region", get_settings().region),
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
    for svc in self.list_services():
      if svc.name == name:
        return svc
    return None

  def can_manage(self, email: str, service_name: str) -> bool:
    settings = get_settings()
    addr = email.strip().lower()
    if settings.is_super_admin(addr):
      return self.get_service(service_name) is not None
    svc = self.get_service(service_name)
    if not svc:
      return False
    return addr in {m.lower() for m in svc.managers}

  def all_designated_managers(self) -> set[str]:
    """Every email that manages at least one service (plus super admins)."""
    settings = get_settings()
    out = set(settings.super_admins)
    for svc in self.list_services():
      for m in svc.managers:
        out.add(m.strip().lower())
    return out

  def upsert_service(
      self,
      name: str,
      region: str,
      description: str,
      managers: list[str],
      actor: str,
      is_new: bool = True,
  ) -> ManagedService:
    settings = get_settings()
    clean_managers = sorted(
        {m.strip().lower() for m in managers if m.strip()}
        | set(settings.super_admins)
    )
    with _LOCK:
      raw = self._load_raw()
      services = raw.setdefault("services", {})
      existing = services.get(name, {})
      svc = ManagedService(
          name=name,
          region=region or settings.region,
          description=description if description is not None else existing.get("description", ""),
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
      return svc

  def remove_service(self, name: str, actor: str) -> bool:
    with _LOCK:
      raw = self._load_raw()
      services = raw.get("services", {})
      if name not in services:
        return False
      del services[name]
      self._append_audit_unlocked(
          raw,
          actor=actor,
          service=name,
          action="REMOVE_SERVICE",
          target=name,
          detail="Removed service from IAP Manager catalog",
      )
      self._save_raw(raw)
      return True

  def record_audit(
      self, actor: str, service: str, action: str, target: str, detail: str = ""
  ) -> None:
    with _LOCK:
      raw = self._load_raw()
      self._append_audit_unlocked(raw, actor, service, action, target, detail)
      self._save_raw(raw)

  def _append_audit_unlocked(
      self,
      raw: dict[str, Any],
      actor: str,
      service: str,
      action: str,
      target: str,
      detail: str,
  ) -> None:
    logs = raw.setdefault("audit_log", [])
    entry = {
        "id": f"aud-{len(logs) + 1}-{int(datetime.now(UTC).timestamp())}",
        "timestamp": utcnow_iso(),
        "actor": actor,
        "service": service,
        "action": action,
        "target": target,
        "detail": detail,
    }
    logs.insert(0, entry)
    raw["audit_log"] = logs[:200]

  def list_audit(self, allowed_services: set[str] | None = None) -> list[dict[str, Any]]:
    with _LOCK:
      raw = self._load_raw()
      logs = raw.get("audit_log", [])
      if allowed_services is None:
        return logs
      return [e for e in logs if e.get("service") in allowed_services]


store = StateStore()
