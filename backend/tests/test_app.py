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

from backend import auth, config, gcp, main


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


class _FakeJwkResponse:
    def __init__(
        self,
        payload: dict[str, Any],
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status = status
        self.headers = headers or {}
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


def _make_jwk_entry(private_key: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, Any]:
    pub_jwk: dict[str, Any] = json.loads(
        pyjwt.algorithms.ECAlgorithm.to_jwk(private_key.public_key())
    )
    pub_jwk["kid"] = kid
    pub_jwk["alg"] = "ES256"
    pub_jwk["use"] = "sig"
    return pub_jwk


def test_iap_jwk_cache_reuses_keys_respects_max_age_and_handles_key_rotation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    audience = "/projects/123456789012/locations/us-central1/services/iap-manager"
    key_v1 = ec.generate_private_key(ec.SECP256R1())
    key_v2 = ec.generate_private_key(ec.SECP256R1())

    now = [1000.0]
    fetch_count = [0]
    active_keys: list[dict[str, Any]] = [_make_jwk_entry(key_v1, "iap-key-v1")]
    response_headers = {"Cache-Control": "public, max-age=300"}

    def fake_inner(url: str, method: str = "GET", **kwargs: Any) -> _FakeJwkResponse:
        del kwargs
        assert url == auth.IAP_CERTS_URL
        assert method == "GET"
        fetch_count[0] += 1
        return _FakeJwkResponse({"keys": list(active_keys)}, headers=response_headers)

    cached_transport = auth._CachedIapRequest(
        fake_inner,
        min_refresh_interval=60.0,
        clock=lambda: now[0],
    )
    monkeypatch.setenv("IAP_MANAGER_REQUIRE_IAP", "1")
    monkeypatch.setenv("IAP_MANAGER_IAP_AUDIENCE", audience)
    config.get_settings.cache_clear()
    monkeypatch.setattr(auth, "_get_iap_request", lambda: cached_transport)

    client = TestClient(main.app)
    token_v1 = _sign_iap_jwt(key_v1, email="admin@example.com", audience=audience, kid="iap-key-v1")

    # First request fetches JWK set; subsequent requests within max-age reuse cached keys
    assert client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": token_v1}).status_code == 200
    assert client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": token_v1}).status_code == 200
    assert fetch_count[0] == 1

    # Unknown kid within min_refresh_interval does not trigger a refetch flood
    forged_kid_token = _sign_iap_jwt(
        key_v2, email="admin@example.com", audience=audience, kid="unknown-kid"
    )
    now[0] += 10.0
    assert (
        client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": forged_kid_token}).status_code
        == 401
    )
    assert fetch_count[0] == 1

    # After min_refresh_interval, a rotated signing key triggers one refresh and succeeds
    active_keys.append(_make_jwk_entry(key_v2, "iap-key-v2"))
    token_v2 = _sign_iap_jwt(key_v2, email="admin@example.com", audience=audience, kid="iap-key-v2")
    now[0] += 60.0
    res_v2 = client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": token_v2})
    assert res_v2.status_code == 200
    assert res_v2.json()["real_email"] == "admin@example.com"
    assert fetch_count[0] == 2

    # Advancing past max-age=300 expires the cache and triggers a fresh fetch
    now[0] += 301.0
    assert client.get("/api/me", headers={"X-Goog-IAP-JWT-Assertion": token_v2}).status_code == 200
    assert fetch_count[0] == 3


def test_iap_jwk_cache_skips_non_200_and_no_store_responses() -> None:
    now = [100.0]
    responses = [
        _FakeJwkResponse({"error": "unavailable"}, status=503),
        _FakeJwkResponse({"keys": []}, status=200, headers={"Cache-Control": "no-store"}),
        _FakeJwkResponse({"keys": []}, status=200, headers={"Cache-Control": "public, max-age=60"}),
    ]
    calls = [0]

    def fake_inner(url: str, method: str = "GET", **kwargs: Any) -> _FakeJwkResponse:
        del url, method, kwargs
        resp = responses[calls[0]]
        calls[0] += 1
        return resp

    cached = auth._CachedIapRequest(fake_inner, clock=lambda: now[0])

    # 503 response is not cached
    assert cached(auth.IAP_CERTS_URL).status == 503
    # no-store response is not cached
    assert cached(auth.IAP_CERTS_URL).status == 200
    # max-age=60 response IS cached
    assert cached(auth.IAP_CERTS_URL).status == 200
    assert cached(auth.IAP_CERTS_URL).status == 200
    assert calls[0] == 3
