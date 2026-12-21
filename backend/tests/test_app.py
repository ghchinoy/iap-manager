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

import json
import logging
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

import backend
from backend import auth, config, gcp, main, store

_REAL_MUTATE_IAP_ACCESSORS = gcp.mutate_iap_accessors


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("IAP_MANAGER_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IAP_MANAGER_BUCKET", "")
    monkeypatch.setenv("IAP_MANAGER_SUPER_ADMINS", "admin@example.com")
    monkeypatch.setenv("IAP_MANAGER_INTERNAL_DOMAIN", "example.com")
    monkeypatch.setenv("IAP_MANAGER_REQUIRE_IAP", "0")
    monkeypatch.delenv("K_SERVICE", raising=False)
    monkeypatch.delenv("IAP_MANAGER_ALLOW_CLOUD_RUN_DEV_BYPASS", raising=False)
    monkeypatch.delenv("IAP_MANAGER_IAP_AUDIENCE", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT_NUMBER", raising=False)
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


class _FakeJwkResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self.status = 200
        self.data = json.dumps(payload).encode("utf-8")


def _setup_iap_jwks(
    monkeypatch: pytest.MonkeyPatch,
    *,
    audience: str = "/projects/123456789012/locations/us-central1/services/iap-manager",
    kid: str = "iap-test-key-1",
) -> tuple[ec.EllipticCurvePrivateKey, str]:
    """Configure strict IAP JWT verification with an ephemeral ES256 keypair."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    pub_jwk: dict[str, Any] = json.loads(
        pyjwt.algorithms.ECAlgorithm.to_jwk(private_key.public_key())
    )
    pub_jwk["kid"] = kid
    pub_jwk["alg"] = "ES256"
    pub_jwk["use"] = "sig"
    jwks_payload = {"keys": [pub_jwk]}

    def fake_request(url: str, method: str = "GET", **kwargs: Any) -> _FakeJwkResponse:
        del kwargs
        assert url == auth.IAP_CERTS_URL
        assert method == "GET"
        return _FakeJwkResponse(jwks_payload)

    monkeypatch.setenv("IAP_MANAGER_REQUIRE_IAP", "1")
    monkeypatch.setenv("IAP_MANAGER_IAP_AUDIENCE", audience)
    config.get_settings.cache_clear()
    monkeypatch.setattr(auth, "_get_iap_request", lambda: fake_request)
    return private_key, audience


def _sign_iap_jwt(
    private_key: ec.EllipticCurvePrivateKey,
    *,
    email: str = "admin@example.com",
    audience: str = "/projects/123456789012/locations/us-central1/services/iap-manager",
    issuer: str = auth.IAP_ISSUER,
    exp_offset: int | None = 300,
    kid: str = "iap-test-key-1",
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "sub": f"accounts.google.com:{email}",
        "email": email,
    }
    if exp_offset is not None:
        payload["exp"] = now + exp_offset
    return pyjwt.encode(payload, private_key, algorithm="ES256", headers={"kid": kid})


def test_iap_jwt_valid_token_ignores_unsigned_header_and_records_verified_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key, audience = _setup_iap_jwks(monkeypatch)
    client = TestClient(main.app)

    admin_jwt = _sign_iap_jwt(private_key, email="admin@example.com", audience=audience)
    # Even if an attacker sends a conflicting unsigned header, the verified JWT email wins
    res_me = client.get(
        "/api/me",
        headers={
            "X-Goog-IAP-JWT-Assertion": admin_jwt,
            "X-Goog-Authenticated-User-Email": "accounts.google.com:spoofed@example.com",
        },
    )
    assert res_me.status_code == 200
    assert res_me.json()["real_email"] == "admin@example.com"
    assert res_me.json()["is_super_admin"] is True

    # Enroll demo-app and perform access grant + revoke using a verified manager JWT
    enroll = client.post(
        "/api/services",
        json={
            "name": "demo-app",
            "region": "us-central1",
            "description": "Demo Application",
            "managers": ["manager@example.com"],
        },
        headers={"X-Goog-IAP-JWT-Assertion": admin_jwt},
    )
    assert enroll.status_code == 200

    manager_jwt = _sign_iap_jwt(private_key, email="manager@example.com", audience=audience)
    add_res = client.post(
        "/api/services/demo-app/access/add",
        json={"members": ["alice@example.com"]},
        headers={
            "X-Goog-IAP-JWT-Assertion": manager_jwt,
            "X-Goog-Authenticated-User-Email": "accounts.google.com:admin@example.com",
        },
    )
    assert add_res.status_code == 200

    rem_res = client.post(
        "/api/services/demo-app/access/remove",
        json={"members": ["alice@example.com"]},
        headers={"X-Goog-IAP-JWT-Assertion": manager_jwt},
    )
    assert rem_res.status_code == 200

    audit_entries = client.get(
        "/api/audit", headers={"X-Goog-IAP-JWT-Assertion": admin_jwt}
    ).json()["entries"]
    grant_entry = next(e for e in audit_entries if e["action"] == "GRANT_ACCESS")
    revoke_entry = next(e for e in audit_entries if e["action"] == "REVOKE_ACCESS")
    assert grant_entry["actor"] == "manager@example.com"
    assert revoke_entry["actor"] == "manager@example.com"


def test_iap_jwt_rejects_unsigned_header_spoofing_and_missing_token_but_allows_health(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _setup_iap_jwks(monkeypatch)
    client = TestClient(main.app)

    # /api/health must remain accessible without IAP headers for Docker HEALTHCHECK
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # Forged X-Goog-Authenticated-User-Email without signed JWT must be rejected across routes
    spoof_headers = _as("admin@example.com")
    for path in ("/api/me", "/api/services", "/api/catalog/cloud-run", "/api/audit"):
        assert client.get(path, headers=spoof_headers).status_code == 401
        assert client.get(path).status_code == 401


def test_iap_jwt_fails_closed_when_audience_unset(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    private_key, _ = _setup_iap_jwks(monkeypatch, audience="")
    client = TestClient(main.app)
    token = _sign_iap_jwt(private_key, email="admin@example.com")

    with caplog.at_level(logging.ERROR, logger="backend.auth"):
        res = client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": token})

    assert res.status_code == 401
    assert "IAP_MANAGER_IAP_AUDIENCE" in caplog.text


def test_iap_jwt_rejects_invalid_signature_expired_wrong_audience_issuer_and_alg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key, audience = _setup_iap_jwks(monkeypatch)
    other_key = ec.generate_private_key(ec.SECP256R1())
    client = TestClient(main.app)

    # 1. Invalid signature (signed with untrusted ES256 key)
    bad_sig = _sign_iap_jwt(other_key, email="admin@example.com", audience=audience)
    assert client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": bad_sig}).status_code == 401

    # 2. Expired token
    expired = _sign_iap_jwt(
        private_key, email="admin@example.com", audience=audience, exp_offset=-60
    )
    assert client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": expired}).status_code == 401

    # 3. Missing exp claim
    no_exp = _sign_iap_jwt(
        private_key, email="admin@example.com", audience=audience, exp_offset=None
    )
    assert client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": no_exp}).status_code == 401

    # 4. Wrong audience
    wrong_aud = _sign_iap_jwt(
        private_key,
        email="admin@example.com",
        audience="/projects/999999999999/locations/us-central1/services/other",
    )
    assert client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": wrong_aud}).status_code == 401

    # 5. Wrong issuer
    wrong_iss = _sign_iap_jwt(
        private_key,
        email="admin@example.com",
        audience=audience,
        issuer="https://accounts.google.com",
    )
    assert client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": wrong_iss}).status_code == 401

    # 6. Non-ES256 algorithm (e.g. HS256)
    hs256_token = pyjwt.encode(
        {
            "iss": auth.IAP_ISSUER,
            "aud": audience,
            "exp": int(time.time()) + 300,
            "email": "admin@example.com",
        },
        "shared-secret-key-for-test-only-32bytes",
        algorithm="HS256",
        headers={"kid": "iap-test-key-1"},
    )
    assert (
        client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": hs256_token}).status_code == 401
    )


def test_iap_jwt_preserves_super_admin_impersonation_only_after_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key, audience = _setup_iap_jwks(monkeypatch)
    client = TestClient(main.app)

    admin_jwt = _sign_iap_jwt(private_key, email="admin@example.com", audience=audience)
    res_admin = client.get(
        "/api/me",
        headers={
            "X-Goog-IAP-JWT-Assertion": admin_jwt,
            "X-Impersonate-User": "manager@example.com",
        },
    )
    assert res_admin.status_code == 200
    body = res_admin.json()
    assert body["real_email"] == "admin@example.com"
    assert body["real_super_admin"] is True
    assert body["email"] == "manager@example.com"
    assert body["is_super_admin"] is False

    # Non-Super Admin cannot impersonate a Super Admin
    manager_jwt = _sign_iap_jwt(private_key, email="manager@example.com", audience=audience)
    res_mgr = client.get(
        "/api/me",
        headers={
            "X-Goog-IAP-JWT-Assertion": manager_jwt,
            "X-Impersonate-User": "admin@example.com",
        },
    )
    assert res_mgr.status_code == 200
    mgr_body = res_mgr.json()
    assert mgr_body["real_email"] == "manager@example.com"
    assert mgr_body["email"] == "manager@example.com"
    assert mgr_body["is_super_admin"] is False
    assert mgr_body["real_super_admin"] is False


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

    # /api/me returns configured internal_domain and lockstep application version
    me_res = client.get("/api/me", headers=_as("admin@example.com"))
    assert me_res.status_code == 200
    assert me_res.json()["internal_domain"] == "example.com"
    assert me_res.json()["version"] == backend.__version__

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


def test_domain_and_service_account_grants_and_allowed_domains(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    # Grant domain: and serviceAccount: with mixed casing
    res = client.post(
        "/api/services/demo-app/access/add",
        json={
            "members": [
                "domain:Example.COM",
                "serviceaccount:Bot@Proj.iam.gserviceaccount.com",
            ]
        },
        headers=_as("manager@example.com"),
    )
    assert res.status_code == 200
    body = res.json()
    assert body["added"] == [
        "domain:example.com",
        "serviceAccount:bot@proj.iam.gserviceaccount.com",
    ]
    assert "domain:example.com" in body["members"]
    assert "serviceAccount:bot@proj.iam.gserviceaccount.com" in body["members"]

    # Invalid domain values are rejected with 422
    for bad_domain in ("domain:not-a-domain", "domain:alice@example.com", "domain:.example.com"):
        bad = client.post(
            "/api/services/demo-app/access/add",
            json={"members": [bad_domain]},
            headers=_as("manager@example.com"),
        )
        assert bad.status_code == 422

    # Enforce IAP_MANAGER_ALLOWED_DOMAINS on domain: and serviceAccount:
    monkeypatch.setenv("IAP_MANAGER_ALLOWED_DOMAINS", "example.com")
    config.get_settings.cache_clear()

    assert (
        client.post(
            "/api/services/demo-app/access/add",
            json={"members": ["domain:example.com"]},
            headers=_as("manager@example.com"),
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/services/demo-app/access/add",
            json={"members": ["domain:partner.example"]},
            headers=_as("manager@example.com"),
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/services/demo-app/access/add",
            json={"members": ["serviceAccount:bot@proj.iam.gserviceaccount.com"]},
            headers=_as("manager@example.com"),
        ).status_code
        == 422
    )

    monkeypatch.setenv("IAP_MANAGER_ALLOWED_DOMAINS", "example.com,proj.iam.gserviceaccount.com")
    config.get_settings.cache_clear()
    assert (
        client.post(
            "/api/services/demo-app/access/add",
            json={"members": ["serviceAccount:bot@proj.iam.gserviceaccount.com"]},
            headers=_as("manager@example.com"),
        ).status_code
        == 200
    )


def test_rejects_public_special_principals_on_grant() -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    for principal in ("allAuthenticatedUsers", "allUsers", "allusers"):
        res = client.post(
            "/api/services/demo-app/access/add",
            json={"members": [principal]},
            headers=_as("admin@example.com"),
        )
        assert res.status_code == 422


def test_get_access_classifies_special_domain_and_service_account_principals(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    live_members = [
        "allAuthenticatedUsers",
        "allUsers",
        "domain:example.com",
        "domain:partner.example",
        "serviceAccount:bot@proj.iam.gserviceaccount.com",
        "user:Admin@example.com",
        "user:manager@example.com",
    ]
    monkeypatch.setattr(
        gcp,
        "get_iap_accessors",
        lambda service_name, region=None: {
            "members": list(live_members),
            "etag": "etag-special",
            "raw_policy": {},
        },
    )

    res = client.get("/api/services/demo-app/access", headers=_as("admin@example.com"))
    assert res.status_code == 200
    by_member = {p["member"]: p for p in res.json()["principals"]}

    assert by_member["allAuthenticatedUsers"]["type"] == "special"
    assert by_member["allAuthenticatedUsers"]["domain"] == ""
    assert by_member["allAuthenticatedUsers"]["is_external"] is True
    assert by_member["allAuthenticatedUsers"]["protected"] is False

    assert by_member["allUsers"]["type"] == "special"
    assert by_member["allUsers"]["domain"] == ""
    assert by_member["allUsers"]["is_external"] is True
    assert by_member["allUsers"]["protected"] is False

    assert by_member["domain:example.com"]["type"] == "domain"
    assert by_member["domain:example.com"]["domain"] == "example.com"
    assert by_member["domain:example.com"]["is_external"] is False

    assert by_member["domain:partner.example"]["type"] == "domain"
    assert by_member["domain:partner.example"]["domain"] == "partner.example"
    assert by_member["domain:partner.example"]["is_external"] is True

    sa = by_member["serviceAccount:bot@proj.iam.gserviceaccount.com"]
    assert sa["type"] == "serviceAccount"
    assert sa["domain"] == "proj.iam.gserviceaccount.com"
    assert sa["is_external"] is True

    # Mixed-case Super Admin still matches canonical lowercase keys
    assert by_member["user:Admin@example.com"]["role_badge"] == "Super Admin"
    assert by_member["user:Admin@example.com"]["protected"] is True


def test_revoke_special_principals_preserves_casing_and_removes_from_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    policy_members = {
        "user:admin@example.com",
        "user:manager@example.com",
        "allAuthenticatedUsers",
        "allUsers",
    }

    def fake_get(service_name: str, region: str | None = None) -> dict[str, Any]:
        del service_name, region
        return {"members": sorted(policy_members), "etag": "etag-1", "raw_policy": {}}

    def fake_mutate(
        service_name: str,
        region: str | None = None,
        add_members: Sequence[str] | None = None,
        remove_members: Sequence[str] | None = None,
    ) -> list[str]:
        del service_name, region
        for m in add_members or ():
            policy_members.add(m)
        for m in remove_members or ():
            policy_members.discard(m)
        return sorted(policy_members)

    monkeypatch.setattr(gcp, "get_iap_accessors", fake_get)
    monkeypatch.setattr(gcp, "mutate_iap_accessors", fake_mutate)

    for special in ("allAuthenticatedUsers", "allUsers"):
        res = client.post(
            "/api/services/demo-app/access/remove",
            json={"members": [special]},
            headers=_as("admin@example.com"),
        )
        assert res.status_code == 200
        assert res.json()["removed"] == [special]
        assert special not in res.json()["members"]

    audit_entries = client.get("/api/audit", headers=_as("admin@example.com")).json()["entries"]
    revoked_targets = [e["target"] for e in audit_entries if e["action"] == "REVOKE_ACCESS"]
    assert "allAuthenticatedUsers" in revoked_targets
    assert "allUsers" in revoked_targets


def test_revoke_missing_member_returns_404_with_zero_audit_entries_and_partial_batch() -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    # Missing member revocation returns 404 and records zero REVOKE_ACCESS audit entries
    missing = client.post(
        "/api/services/demo-app/access/remove",
        json={"members": ["ghost@example.com"]},
        headers=_as("manager@example.com"),
    )
    assert missing.status_code == 404

    audit_before = client.get("/api/audit", headers=_as("admin@example.com")).json()["entries"]
    assert [e for e in audit_before if e["action"] == "REVOKE_ACCESS"] == []

    # Partial batch: only existing member is removed and audited
    add_res = client.post(
        "/api/services/demo-app/access/add",
        json={"members": ["alice@example.com"]},
        headers=_as("manager@example.com"),
    )
    assert add_res.status_code == 200

    partial = client.post(
        "/api/services/demo-app/access/remove",
        json={"members": ["alice@example.com", "ghost@example.com"]},
        headers=_as("manager@example.com"),
    )
    assert partial.status_code == 200
    assert partial.json()["removed"] == ["user:alice@example.com"]
    assert "user:alice@example.com" not in partial.json()["members"]

    audit_after = client.get("/api/audit", headers=_as("admin@example.com")).json()["entries"]
    revoke_entries = [e for e in audit_after if e["action"] == "REVOKE_ACCESS"]
    assert len(revoke_entries) == 1
    assert revoke_entries[0]["target"] == "user:alice@example.com"


def test_mixed_case_protected_admin_revocation_returns_400() -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    for target in ("user:Admin@example.com", "USER:MANAGER@EXAMPLE.COM"):
        res = client.post(
            "/api/services/demo-app/access/remove",
            json={"members": [target]},
            headers=_as("manager@example.com"),
        )
        assert res.status_code == 400

    audit_entries = client.get("/api/audit", headers=_as("admin@example.com")).json()["entries"]
    assert [e for e in audit_entries if e["action"] == "REVOKE_ACCESS"] == []


def test_mutate_iap_accessors_skips_set_iam_policy_on_noop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT_NUMBER", "123456789012")
    config.get_settings.cache_clear()
    calls: list[str] = []

    class FakeResp:
        def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
            self.status_code = status_code
            self._payload = payload
            self.text = str(payload)

        def json(self) -> dict[str, Any]:
            return self._payload

    class FakeSession:
        def post(self, url: str, json: dict[str, Any], timeout: int = 20) -> FakeResp:
            del json, timeout
            calls.append(url)
            if url.endswith(":getIamPolicy"):
                return FakeResp(
                    200,
                    {
                        "version": 1,
                        "etag": "etag-1",
                        "bindings": [
                            {
                                "role": gcp.IAP_ACCESSOR_ROLE,
                                "members": ["user:admin@example.com"],
                            }
                        ],
                    },
                )
            return FakeResp(200, {})

    monkeypatch.setattr(gcp, "_session", FakeSession)

    # Removing a missing member should NOT call setIamPolicy
    result_noop_remove = _REAL_MUTATE_IAP_ACCESSORS(
        "demo-app", remove_members=["user:missing@example.com"]
    )
    assert result_noop_remove == ["user:admin@example.com"]
    assert not any(u.endswith(":setIamPolicy") for u in calls)

    # Adding an already-present member should NOT call setIamPolicy
    calls.clear()
    result_noop_add = _REAL_MUTATE_IAP_ACCESSORS("demo-app", add_members=["user:admin@example.com"])
    assert result_noop_add == ["user:admin@example.com"]
    assert not any(u.endswith(":setIamPolicy") for u in calls)

    # Adding a new member SHOULD call setIamPolicy
    calls.clear()
    result_add = _REAL_MUTATE_IAP_ACCESSORS("demo-app", add_members=["domain:example.com"])
    assert result_add == ["domain:example.com", "user:admin@example.com"]
    assert sum(1 for u in calls if u.endswith(":setIamPolicy")) == 1


def test_require_iap_defaults_fail_closed_when_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("IAP_MANAGER_REQUIRE_IAP", raising=False)
    config.get_settings.cache_clear()

    assert config.Settings().require_iap is True
    assert config.get_settings().require_iap is True

    client = TestClient(main.app)
    assert client.get("/api/me").status_code == 401
    assert client.get("/api/me", headers=_as("admin@example.com")).status_code == 401
    assert client.get("/api/health").status_code == 200


def test_cloud_run_k_service_blocks_dev_bypass_unless_overridden(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("IAP_MANAGER_REQUIRE_IAP", "0")
    monkeypatch.setenv("K_SERVICE", "iap-manager")
    config.get_settings.cache_clear()

    with caplog.at_level(logging.WARNING, logger="backend.config"):
        settings = config.get_settings()

    assert settings.require_iap is True
    assert "K_SERVICE=iap-manager" in caplog.text

    client = TestClient(main.app)
    assert client.get("/api/me", headers=_as("admin@example.com")).status_code == 401

    # Explicit testing override allows dev bypass when K_SERVICE is set
    monkeypatch.setenv("IAP_MANAGER_ALLOW_CLOUD_RUN_DEV_BYPASS", "1")
    config.get_settings.cache_clear()
    assert config.get_settings().require_iap is False
    assert client.get("/api/me", headers=_as("admin@example.com")).status_code == 200


def test_iap_audience_derived_from_project_metadata_and_overridden_by_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    derived_audience = "/projects/123456789012/locations/us-central1/services/iap-manager"
    private_key, _ = _setup_iap_jwks(monkeypatch, audience="")
    monkeypatch.delenv("IAP_MANAGER_IAP_AUDIENCE", raising=False)
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT_NUMBER", "123456789012")
    monkeypatch.setenv("GOOGLE_CLOUD_REGION", "us-central1")
    monkeypatch.setenv("IAP_MANAGER_SERVICE", "iap-manager")
    config.get_settings.cache_clear()

    assert config.get_settings().iap_audience == derived_audience

    client = TestClient(main.app)
    valid_jwt = _sign_iap_jwt(private_key, email="admin@example.com", audience=derived_audience)
    res = client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": valid_jwt})
    assert res.status_code == 200
    assert res.json()["real_email"] == "admin@example.com"

    # Explicit IAP_MANAGER_IAP_AUDIENCE overrides derived audience
    explicit_aud = "/projects/123456789012/global/backendServices/999999"
    monkeypatch.setenv("IAP_MANAGER_IAP_AUDIENCE", explicit_aud)
    config.get_settings.cache_clear()
    assert config.get_settings().iap_audience == explicit_aud
    assert client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": valid_jwt}).status_code == 401

    explicit_jwt = _sign_iap_jwt(private_key, email="admin@example.com", audience=explicit_aud)
    assert (
        client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": explicit_jwt}).status_code == 200
    )


def test_impersonation_allows_reads_and_blocks_all_mutating_endpoints() -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    impersonate_headers = {
        **_as("admin@example.com"),
        "X-Impersonate-User": "manager@example.com",
    }

    # Read endpoints succeed under View As impersonation
    me_res = client.get("/api/me", headers=impersonate_headers)
    assert me_res.status_code == 200
    assert me_res.json()["email"] == "manager@example.com"
    assert me_res.json()["real_email"] == "admin@example.com"

    svcs_res = client.get("/api/services", headers=impersonate_headers)
    assert svcs_res.status_code == 200
    assert [s["name"] for s in svcs_res.json()["services"]] == ["demo-app"]

    access_res = client.get("/api/services/demo-app/access", headers=impersonate_headers)
    assert access_res.status_code == 200
    assert access_res.json()["can_edit_managers"] is False

    # Every mutating endpoint returns HTTP 403 when X-Impersonate-User is present
    mutating_calls = [
        client.post(
            "/api/services/demo-app/access/add",
            json={"members": ["alice@example.com"]},
            headers=impersonate_headers,
        ),
        client.post(
            "/api/services/demo-app/access/remove",
            json={"members": ["alice@example.com"]},
            headers=impersonate_headers,
        ),
        client.post(
            "/api/services",
            json={"name": "analytics-app", "managers": []},
            headers=impersonate_headers,
        ),
        client.put(
            "/api/services/demo-app/managers",
            json={"managers": ["manager@example.com"]},
            headers=impersonate_headers,
        ),
        client.delete("/api/services/demo-app", headers=impersonate_headers),
        client.post(
            "/api/services/demo-app/oauth",
            json={"client_id": "123.apps.googleusercontent.com", "client_secret": "secret"},
            headers=impersonate_headers,
        ),
    ]
    for resp in mutating_calls:
        assert resp.status_code == 403
        assert "read-only" in resp.json()["detail"].lower()

    # Non-Super Admin sending X-Impersonate-User on mutating endpoints also receives 403
    non_admin_impersonate = {
        **_as("manager@example.com"),
        "X-Impersonate-User": "admin@example.com",
    }
    res_non_admin = client.post(
        "/api/services/demo-app/access/add",
        json={"members": ["alice@example.com"]},
        headers=non_admin_impersonate,
    )
    assert res_non_admin.status_code == 403


def test_anti_lockout_uses_real_email_not_impersonated_email(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    # Add a regular accessor alice@example.com to demo-app
    add_res = client.post(
        "/api/services/demo-app/access/add",
        json={"members": ["alice@example.com"]},
        headers=_as("admin@example.com"),
    )
    assert add_res.status_code == 200

    # Even if an impersonated target passes can_manage, anti-lockout uses caller.real_email
    monkeypatch.setattr(store.store, "can_manage", lambda email, service_name: True)
    res = client.get(
        "/api/services/demo-app/access",
        headers={**_as("admin@example.com"), "X-Impersonate-User": "alice@example.com"},
    )
    assert res.status_code == 200
    by_member = {p["member"]: p for p in res.json()["principals"]}
    assert by_member["user:admin@example.com"]["protected"] is True
    assert by_member["user:manager@example.com"]["protected"] is True
    assert by_member["user:alice@example.com"]["protected"] is False


def test_get_me_scopes_admin_metadata_to_real_super_admins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("IAP_MANAGER_PROTECTED_SERVICES", "demo-app")
    config.get_settings.cache_clear()

    client = TestClient(main.app)
    _enroll_demo_app(client)

    # Non-admin receives empty lists for admin metadata while keeping response keys
    mgr_me = client.get("/api/me", headers=_as("manager@example.com")).json()
    assert mgr_me["super_admins"] == []
    assert mgr_me["known_managers"] == []
    assert mgr_me["protected_services"] == []
    assert mgr_me["managed_services"] == ["demo-app"]

    # Real Super Admin receives populated admin metadata
    admin_me = client.get("/api/me", headers=_as("admin@example.com")).json()
    assert admin_me["super_admins"] == ["admin@example.com"]
    assert admin_me["known_managers"] == ["admin@example.com", "manager@example.com"]
    assert admin_me["protected_services"] == ["demo-app"]

    # Real Super Admin previewing as a non-admin retains admin metadata for View As UI
    preview_me = client.get(
        "/api/me",
        headers={**_as("admin@example.com"), "X-Impersonate-User": "manager@example.com"},
    ).json()
    assert preview_me["real_super_admin"] is True
    assert preview_me["is_super_admin"] is False
    assert preview_me["super_admins"] == ["admin@example.com"]
    assert preview_me["known_managers"] == ["admin@example.com", "manager@example.com"]
    assert preview_me["protected_services"] == ["demo-app"]


def test_require_super_admin_403_does_not_leak_admin_emails() -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    forbidden_responses = [
        client.get("/api/catalog/cloud-run", headers=_as("manager@example.com")),
        client.post(
            "/api/services",
            json={"name": "analytics-app", "managers": []},
            headers=_as("manager@example.com"),
        ),
        client.put(
            "/api/services/demo-app/managers",
            json={"managers": []},
            headers=_as("manager@example.com"),
        ),
        client.delete("/api/services/demo-app", headers=_as("manager@example.com")),
        client.post(
            "/api/services/demo-app/oauth",
            json={"client_id": "123.apps.googleusercontent.com", "client_secret": "secret"},
            headers=_as("manager@example.com"),
        ),
    ]
    for res in forbidden_responses:
        assert res.status_code == 403
        detail = res.json()["detail"]
        assert "admin@example.com" not in detail
        assert "Super Admin" in detail


def test_unenroll_service_revokes_stale_manager_access_and_keeps_active_managers() -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    # Enroll a second service managed by both manager@example.com and co-manager@example.com
    res_enroll = client.post(
        "/api/services",
        json={
            "name": "analytics-app",
            "region": "us-central1",
            "description": "Analytics Application",
            "managers": ["manager@example.com", "co-manager@example.com"],
        },
        headers=_as("admin@example.com"),
    )
    assert res_enroll.status_code == 200

    self_before = gcp.get_iap_accessors("iap-manager")["members"]
    assert "user:admin@example.com" in self_before
    assert "user:manager@example.com" in self_before
    assert "user:co-manager@example.com" in self_before

    # Unenroll analytics-app: co-manager@example.com has no remaining services and is revoked,
    # while manager@example.com (still managing demo-app) and admin@example.com (Super Admin) remain.
    res_first = client.delete("/api/services/analytics-app", headers=_as("admin@example.com"))
    assert res_first.status_code == 200
    assert res_first.json() == {"removed": "analytics-app", "sync_warnings": []}

    self_after_first = gcp.get_iap_accessors("iap-manager")["members"]
    assert "user:co-manager@example.com" not in self_after_first
    assert "user:manager@example.com" in self_after_first
    assert "user:admin@example.com" in self_after_first

    # Unenroll demo-app: manager@example.com now has zero remaining services and is revoked,
    # while Super Admin admin@example.com retains access.
    res_second = client.delete("/api/services/demo-app", headers=_as("admin@example.com"))
    assert res_second.status_code == 200
    assert res_second.json() == {"removed": "demo-app", "sync_warnings": []}

    self_after_second = gcp.get_iap_accessors("iap-manager")["members"]
    assert "user:manager@example.com" not in self_after_second
    assert "user:admin@example.com" in self_after_second


def test_unenroll_unknown_service_returns_404_and_skips_iam_sync(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = TestClient(main.app)
    mutate_calls: list[str] = []

    def tracking_mutate(
        service_name: str,
        region: str | None = None,
        add_members: Sequence[str] | None = None,
        remove_members: Sequence[str] | None = None,
    ) -> list[str]:
        del region, add_members, remove_members
        mutate_calls.append(service_name)
        return []

    monkeypatch.setattr(gcp, "mutate_iap_accessors", tracking_mutate)

    res = client.delete("/api/services/nonexistent-app", headers=_as("admin@example.com"))
    assert res.status_code == 404
    assert mutate_calls == []


def test_unenroll_service_surfaces_sync_warnings_on_iam_revocation_failure(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = TestClient(main.app)
    _enroll_demo_app(client)

    def failing_revoke(
        service_name: str,
        region: str | None = None,
        add_members: Sequence[str] | None = None,
        remove_members: Sequence[str] | None = None,
    ) -> list[str]:
        del region, add_members
        if service_name == "iap-manager" and remove_members:
            raise RuntimeError("self IAM revocation denied")
        return []

    monkeypatch.setattr(gcp, "mutate_iap_accessors", failing_revoke)

    with caplog.at_level("WARNING", logger=main.log.name):
        res = client.delete("/api/services/demo-app", headers=_as("admin@example.com"))

    assert res.status_code == 200
    body = res.json()
    assert body["removed"] == "demo-app"
    assert len(body["sync_warnings"]) == 1
    assert "iap-manager" in body["sync_warnings"][0]
    assert "self IAM revocation denied" in body["sync_warnings"][0]
    assert any("self IAM revocation denied" in r.message for r in caplog.records)
    assert store.store.get_service("demo-app") is None
