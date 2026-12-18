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

"""Unit tests for the Cloud Run IAP Manager delegation and anti-lockout rules."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from backend import config, gcp, main, store


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("IAP_MANAGER_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IAP_MANAGER_BUCKET", "")
    monkeypatch.setenv("IAP_MANAGER_SUPER_ADMINS", "admin@example.com")
    monkeypatch.setenv("IAP_MANAGER_INTERNAL_DOMAIN", "example.com")
    config.get_settings.cache_clear()

    # Mock GCP API calls so tests run offline and fast
    fake_policies: dict[str, set[str]] = {
        "demo-app": {
            "user:admin@example.com",
            "user:manager@example.com",
        },
        "analytics-app": {
            "user:admin@example.com",
        },
    }

    def fake_list_services(
        project: str | None = None, region: str | None = None
    ) -> list[gcp.CloudRunServiceInfo]:
        del project, region
        return [
            gcp.CloudRunServiceInfo(
                name="demo-app",
                region="us-central1",
                uri="https://demo-app-123456789012.us-central1.run.app",
                iap_enabled=True,
                last_modifier="admin@example.com",
                update_time="2026-09-24T19:43:52Z",
            ),
            gcp.CloudRunServiceInfo(
                name="analytics-app",
                region="us-central1",
                uri="https://analytics-app-123456789012.us-central1.run.app",
                iap_enabled=True,
                last_modifier="admin@example.com",
                update_time="2026-09-19T23:43:29Z",
            ),
        ]

    def fake_get_accessors(service_name: str, region: str | None = None) -> dict[str, Any]:
        del region
        return {
            "members": sorted(fake_policies.get(service_name, set())),
            "etag": "etag-1",
            "raw_policy": {},
        }

    def fake_mutate_accessors(
        service_name: str,
        region: str | None = None,
        add_members: Sequence[str] | None = None,
        remove_members: Sequence[str] | None = None,
    ) -> list[str]:
        del region
        members = fake_policies.setdefault(service_name, set())
        for m in add_members or ():
            members.add(m)
        for m in remove_members or ():
            members.discard(m)
        return sorted(members)

    def fake_oauth_status(service_name: str, region: str | None = None) -> dict[str, Any]:
        del service_name, region
        return {
            "configured": False,
            "client_id": "",
            "scope": "none",
        }

    monkeypatch.setattr(gcp, "list_project_cloud_run_services", fake_list_services)
    monkeypatch.setattr(gcp, "get_iap_accessors", fake_get_accessors)
    monkeypatch.setattr(gcp, "mutate_iap_accessors", fake_mutate_accessors)
    monkeypatch.setattr(gcp, "get_iap_oauth_status", fake_oauth_status)


def _as(email: str) -> dict[str, str]:
    return {"X-Goog-Authenticated-User-Email": f"accounts.google.com:{email}"}


def _enroll_demo_app(client: TestClient) -> None:
    res = client.post(
        "/api/services",
        json={
            "name": "demo-app",
            "region": "us-central1",
            "description": "Demo Application",
            "managers": ["manager@example.com"],
        },
        headers=_as("admin@example.com"),
    )
    assert res.status_code == 200


def test_fresh_state_is_empty_until_super_admin_enrolls_service() -> None:
    client = TestClient(main.app)

    # Fresh deployment starts with an empty catalog
    assert client.get("/api/me", headers=_as("admin@example.com")).json()["managed_services"] == []
    assert (
        client.get("/api/me", headers=_as("manager@example.com")).json()["managed_services"] == []
    )

    # Super Admin enrolls demo-app with manager@example.com as Service Manager
    _enroll_demo_app(client)

    # manager@example.com is a Service Manager for demo-app, NOT a Super Admin
    res_mgr = client.get("/api/me", headers=_as("manager@example.com")).json()
    assert res_mgr["is_super_admin"] is False
    assert res_mgr["managed_services"] == ["demo-app"]

    # admin@example.com is Super Admin
    res_admin = client.get("/api/me", headers=_as("admin@example.com")).json()
    assert res_admin["is_super_admin"] is True
    assert "demo-app" in res_admin["managed_services"]


def test_only_super_admin_can_enroll_new_services_and_managers_cannot_see_them_by_default() -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    # Service Manager cannot browse project catalog or enroll analytics-app
    assert (
        client.get("/api/catalog/cloud-run", headers=_as("manager@example.com")).status_code == 403
    )
    assert (
        client.post(
            "/api/services",
            json={"name": "analytics-app", "managers": []},
            headers=_as("manager@example.com"),
        ).status_code
        == 403
    )

    # Super Admin enrolls analytics-app with no extra managers
    enroll = client.post(
        "/api/services",
        json={"name": "analytics-app", "managers": []},
        headers=_as("admin@example.com"),
    )
    assert enroll.status_code == 200

    # Super Admin sees both services; Service Manager STILL only sees demo-app
    admin_svcs = [
        s["name"]
        for s in client.get("/api/services", headers=_as("admin@example.com")).json()["services"]
    ]
    mgr_svcs = [
        s["name"]
        for s in client.get("/api/services", headers=_as("manager@example.com")).json()["services"]
    ]
    assert admin_svcs == ["analytics-app", "demo-app"]
    assert mgr_svcs == ["demo-app"]

    # Service Manager gets 403 if trying to access or mutate analytics-app
    assert (
        client.get(
            "/api/services/analytics-app/access",
            headers=_as("manager@example.com"),
        ).status_code
        == 403
    )


def test_service_manager_can_add_and_remove_users_with_anti_lockout() -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    # Service Manager adds alice@example.com to demo-app
    add_res = client.post(
        "/api/services/demo-app/access/add",
        json={"members": ["alice@example.com"]},
        headers=_as("manager@example.com"),
    )
    assert add_res.status_code == 200
    assert "user:alice@example.com" in add_res.json()["members"]

    # Service Manager cannot remove Super Admin or themselves
    lockout_res = client.post(
        "/api/services/demo-app/access/remove",
        json={"members": ["admin@example.com"]},
        headers=_as("manager@example.com"),
    )
    assert lockout_res.status_code == 400

    # Service Manager CAN remove alice@example.com
    rem_res = client.post(
        "/api/services/demo-app/access/remove",
        json={"members": ["alice@example.com"]},
        headers=_as("manager@example.com"),
    )
    assert rem_res.status_code == 200
    assert "user:alice@example.com" not in rem_res.json()["members"]


def test_unregistered_external_email_returns_human_readable_400_explanation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    def fake_mutate_failing(
        service_name: str,
        region: str | None = None,
        add_members: Sequence[str] | None = None,
        remove_members: Sequence[str] | None = None,
    ) -> list[str]:
        del service_name, region, add_members, remove_members
        raise RuntimeError(
            "IAP setIamPolicy failed for demo-app (400): "
            '{ "error": { "code": 400, "message": "User external.user@partner.example does not exist.", '
            '"status": "INVALID_ARGUMENT" } }'
        )

    monkeypatch.setattr(gcp, "mutate_iap_accessors", fake_mutate_failing)

    res = client.post(
        "/api/services/demo-app/access/add",
        json={"members": ["external.user@partner.example"]},
        headers=_as("manager@example.com"),
    )
    assert res.status_code == 400
    detail = res.json()["detail"]
    assert "external.user@partner.example" in detail
    assert "not a registered Google Account" in detail
    assert "https://accounts.google.com/SignUpWithoutGmail" in detail


def test_oauth_diagnostics_and_super_admin_attachment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    # Access response includes unconfigured oauth_status
    access = client.get(
        "/api/services/demo-app/access",
        headers=_as("admin@example.com"),
    )
    assert access.status_code == 200
    assert access.json()["oauth_status"] == {
        "configured": False,
        "client_id": "",
        "scope": "none",
    }

    # Service Manager cannot attach an OAuth client (403)
    forbidden = client.post(
        "/api/services/demo-app/oauth",
        json={"client_id": "123.apps.googleusercontent.com", "client_secret": "GOCSPX-secret"},
        headers=_as("manager@example.com"),
    )
    assert forbidden.status_code == 403

    # Super Admin attaches via write-only manual entry (secret never stored in audit)
    attached: dict[str, str] = {}

    def fake_set_oauth(
        service_name: str,
        client_id: str,
        client_secret: str,
        region: str | None = None,
    ) -> dict[str, Any]:
        del service_name, region
        attached["client_id"] = client_id
        attached["client_secret"] = client_secret
        return {"configured": True, "client_id": client_id, "scope": "service"}

    monkeypatch.setattr(gcp, "set_iap_oauth_client", fake_set_oauth)

    res = client.post(
        "/api/services/demo-app/oauth",
        json={
            "client_id": "123.apps.googleusercontent.com",
            "client_secret": "GOCSPX-super-secret",
        },
        headers=_as("admin@example.com"),
    )
    assert res.status_code == 200
    assert res.json()["oauth_status"]["configured"] is True
    assert attached["client_secret"] == "GOCSPX-super-secret"

    # Audit log records client_id but NEVER the secret
    audit_entries = client.get("/api/audit", headers=_as("admin@example.com")).json()["entries"]
    oauth_entry = next(e for e in audit_entries if e["action"] == "CONFIGURE_OAUTH")
    assert oauth_entry["target"] == "123.apps.googleusercontent.com"
    assert "GOCSPX-super-secret" not in str(oauth_entry)

    # Super Admin 1-click attach via Secret Manager
    monkeypatch.setenv("IAP_MANAGER_OAUTH_CLIENT_ID_SECRET", "my-cid-secret")
    monkeypatch.setenv("IAP_MANAGER_OAUTH_CLIENT_SECRET_SECRET", "my-csec-secret")
    config.get_settings.cache_clear()

    def fake_read_secret(name: str, project: str | None = None) -> str:
        del project
        return "sm-client-id" if name == "my-cid-secret" else "sm-secret-val"

    monkeypatch.setattr(gcp, "read_secret_latest", fake_read_secret)

    res_sm = client.post(
        "/api/services/demo-app/oauth",
        json={"use_project_secrets": True},
        headers=_as("admin@example.com"),
    )
    assert res_sm.status_code == 200
    assert res_sm.json()["oauth_status"]["client_id"] == "sm-client-id"
    assert attached["client_secret"] == "sm-secret-val"


def test_iam_sync_partial_failure_isolation_and_warnings(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    calls: list[tuple[str, list[str], list[str]]] = []

    def partially_failing_mutate(
        service_name: str,
        region: str | None = None,
        add_members: Sequence[str] | None = None,
        remove_members: Sequence[str] | None = None,
    ) -> list[str]:
        del region
        adds = list(add_members or ())
        rems = list(remove_members or ())
        calls.append((service_name, adds, rems))
        if service_name == "demo-app":
            raise RuntimeError("target IAM permission denied")
        return adds

    monkeypatch.setattr(gcp, "mutate_iap_accessors", partially_failing_mutate)

    with caplog.at_level("WARNING", logger=main.log.name):
        res = client.put(
            "/api/services/demo-app/managers",
            json={"managers": ["new-manager@example.com"]},
            headers=_as("admin@example.com"),
        )

    assert res.status_code == 200
    body = res.json()
    assert body["service"]["name"] == "demo-app"
    assert len(body["sync_warnings"]) == 1
    assert "demo-app" in body["sync_warnings"][0]
    assert "target IAM permission denied" in body["sync_warnings"][0]
    assert any("target IAM permission denied" in r.message for r in caplog.records)

    # All three isolated IAM sync steps ran despite target-service failure:
    # 1a target grant (failed), 1b self-app grant, 2 self-app demoted-manager revocation
    assert len(calls) == 3
    assert calls[0][0] == "demo-app"
    assert calls[1][0] == "iap-manager"
    assert "user:new-manager@example.com" in calls[1][1]
    assert calls[2][0] == "iap-manager"
    assert calls[2][2] == ["user:manager@example.com"]


def test_iam_sync_skips_self_service_when_empty_without_warnings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = TestClient(main.app)
    cfg = config.get_settings()
    monkeypatch.setattr(cfg, "self_service", "")

    called_services: list[str] = []

    def tracking_mutate(
        service_name: str,
        region: str | None = None,
        add_members: Sequence[str] | None = None,
        remove_members: Sequence[str] | None = None,
    ) -> list[str]:
        del region, add_members, remove_members
        called_services.append(service_name)
        return []

    monkeypatch.setattr(gcp, "mutate_iap_accessors", tracking_mutate)

    res = client.post(
        "/api/services",
        json={"name": "demo-app", "region": "us-central1", "managers": ["manager@example.com"]},
        headers=_as("admin@example.com"),
    )
    assert res.status_code == 200
    assert res.json()["sync_warnings"] == []
    assert called_services == ["demo-app"]


def test_reenroll_service_revokes_dropped_managers_from_self_app() -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    # Confirm manager@example.com has access on iap-manager after initial enrollment
    self_before = gcp.get_iap_accessors("iap-manager")["members"]
    assert "user:manager@example.com" in self_before

    # Re-enroll demo-app dropping manager@example.com
    reenroll = client.post(
        "/api/services",
        json={
            "name": "demo-app",
            "region": "us-central1",
            "description": "Updated Demo",
            "managers": [],
        },
        headers=_as("admin@example.com"),
    )
    assert reenroll.status_code == 200
    assert reenroll.json()["sync_warnings"] == []

    # Dropped manager is revoked from iap-manager
    self_after = gcp.get_iap_accessors("iap-manager")["members"]
    assert "user:manager@example.com" not in self_after

    # Audit log records UPDATE_MANAGERS for re-enrollment and ENROLL_SERVICE for initial
    audit_entries = client.get("/api/audit", headers=_as("admin@example.com")).json()["entries"]
    assert audit_entries[0]["action"] == "UPDATE_MANAGERS"
    assert audit_entries[1]["action"] == "ENROLL_SERVICE"


def test_enroll_service_validates_region_and_allows_empty_default() -> None:
    client = TestClient(main.app)

    for bad_region in [
        "us-central1/services/evil",
        "../europe-west1",
        "US-CENTRAL1",
        "us_central1",
        "us-central",
    ]:
        res = client.post(
            "/api/services",
            json={"name": "demo-app", "region": bad_region, "managers": []},
            headers=_as("admin@example.com"),
        )
        assert res.status_code == 422

    # Empty region falls back to configured default region and succeeds
    ok = client.post(
        "/api/services",
        json={"name": "demo-app", "region": "   ", "managers": []},
        headers=_as("admin@example.com"),
    )
    assert ok.status_code == 200
    assert ok.json()["service"]["region"] == "us-central1"
    assert ok.json()["sync_warnings"] == []


def test_audit_ids_remain_unique_past_200_entries_in_same_second(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(store, "utcnow_iso", lambda: "2026-12-17T00:00:00Z")

    for i in range(215):
        store.store.record_audit(
            actor="admin@example.com",
            service="demo-app",
            action="GRANT_ACCESS",
            target=f"user:u{i}@example.com",
        )

    entries = store.store.list_audit()
    assert len(entries) == 200
    ids = [e["id"] for e in entries]
    assert len(set(ids)) == 200
    assert all(eid.startswith("aud-") and len(eid) == 36 for eid in ids)


def test_internal_domain_derivation_and_override(monkeypatch: pytest.MonkeyPatch) -> None:
    # Unset IAP_MANAGER_INTERNAL_DOMAIN derives from first super_admins entry
    monkeypatch.delenv("IAP_MANAGER_INTERNAL_DOMAIN", raising=False)
    monkeypatch.setenv("IAP_MANAGER_SUPER_ADMINS", "admin@acme.com,backup@other.org")
    config.get_settings.cache_clear()
    assert config.get_settings().internal_domain == "acme.com"

    # Unset IAP_MANAGER_INTERNAL_DOMAIN with no super_admins falls back to example.com
    monkeypatch.setenv("IAP_MANAGER_SUPER_ADMINS", "")
    config.get_settings.cache_clear()
    assert config.get_settings().internal_domain == "example.com"

    # Explicit IAP_MANAGER_INTERNAL_DOMAIN overrides super_admins domain
    monkeypatch.setenv("IAP_MANAGER_SUPER_ADMINS", "admin@acme.com")
    monkeypatch.setenv("IAP_MANAGER_INTERNAL_DOMAIN", "custom.org")
    config.get_settings.cache_clear()
    assert config.get_settings().internal_domain == "custom.org"


def test_get_me_exposes_internal_domain_and_manager_validation_uses_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    # /api/me returns configured internal_domain (example.com from fixture)
    me_res = client.get("/api/me", headers=_as("admin@example.com"))
    assert me_res.status_code == 200
    assert me_res.json()["internal_domain"] == "example.com"

    # Non-user principal returns 422 referencing colleague@example.com
    invalid_res = client.put(
        "/api/services/demo-app/managers",
        json={"managers": ["group:ops@example.com"]},
        headers=_as("admin@example.com"),
    )
    assert invalid_res.status_code == 422
    assert "colleague@example.com" in invalid_res.json()["detail"]
    assert "google.com" not in invalid_res.json()["detail"]

    # When derived from acme.com super admin, /api/me and 422 error both reflect acme.com
    monkeypatch.delenv("IAP_MANAGER_INTERNAL_DOMAIN", raising=False)
    monkeypatch.setenv("IAP_MANAGER_SUPER_ADMINS", "admin@acme.com")
    config.get_settings.cache_clear()

    me_acme = client.get("/api/me", headers=_as("admin@acme.com"))
    assert me_acme.status_code == 200
    assert me_acme.json()["internal_domain"] == "acme.com"

    invalid_acme = client.put(
        "/api/services/demo-app/managers",
        json={"managers": ["group:ops@acme.com"]},
        headers=_as("admin@acme.com"),
    )
    assert invalid_acme.status_code == 422
    assert "colleague@acme.com" in invalid_acme.json()["detail"]
