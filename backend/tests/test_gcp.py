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

"""Transport-level unit tests for backend.gcp helpers."""

from __future__ import annotations

import base64
import json
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

import google.auth
import pytest
import requests
from google.auth.credentials import Credentials
from google.auth.transport.requests import AuthorizedSession
from requests.adapters import HTTPAdapter

from backend import config, gcp


class _FakeCredentials(Credentials):
    """Minimal valid Google credentials for offline AuthorizedSession tests."""

    def __init__(self) -> None:
        super().__init__()  # type: ignore[no-untyped-call]
        self.token = "fake-access-token"

    @property
    def valid(self) -> bool:
        return True

    def refresh(self, request: Any) -> None:
        del request
        self.token = "fake-access-token"


@dataclass
class _RecordedRequest:
    method: str
    url: str
    json_body: Any
    headers: dict[str, str]


def _make_response(
    status_code: int,
    *,
    json_body: Any | None = None,
    text: str = "",
    url: str = "https://example.invalid",
) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp.url = url
    resp.encoding = "utf-8"
    if json_body is not None:
        resp._content = json.dumps(json_body).encode("utf-8")
        resp.headers["Content-Type"] = "application/json"
    else:
        resp._content = text.encode("utf-8")
    return resp


class _TransportHarness:
    """Mocks google.auth.default and requests.adapters.HTTPAdapter.send."""

    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        handler: Callable[[_RecordedRequest], requests.Response],
    ) -> None:
        self.auth_calls = 0
        self.requests: list[_RecordedRequest] = []
        self._lock = threading.Lock()
        self._handler = handler

        def fake_default(
            scopes: Any = None,
            request: Any = None,
            quota_project_id: str | None = None,
            default_scopes: Any = None,
        ) -> tuple[Credentials, str]:
            del scopes, request, quota_project_id, default_scopes
            with self._lock:
                self.auth_calls += 1
            return _FakeCredentials(), "test-project"

        def fake_send(
            adapter: HTTPAdapter,
            request: requests.PreparedRequest,
            stream: bool = False,
            timeout: float | tuple[float, float] | tuple[float, None] | None = None,
            verify: bool | str = True,
            cert: bytes | str | tuple[bytes | str, bytes | str] | None = None,
            proxies: Any = None,
        ) -> requests.Response:
            del adapter, stream, timeout, verify, cert, proxies
            raw_body = request.body
            parsed_body: Any = None
            if isinstance(raw_body, bytes) and raw_body:
                parsed_body = json.loads(raw_body.decode("utf-8"))
            elif isinstance(raw_body, str) and raw_body:
                parsed_body = json.loads(raw_body)

            recorded = _RecordedRequest(
                method=(request.method or "").upper(),
                url=request.url or "",
                json_body=parsed_body,
                headers=dict(request.headers),
            )
            with self._lock:
                self.requests.append(recorded)
            return self._handler(recorded)

        monkeypatch.setattr(google.auth, "default", fake_default)
        monkeypatch.setattr(HTTPAdapter, "send", fake_send)


@pytest.fixture(autouse=True)
def clean_gcp_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "your-gcp-project-id")
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT_NUMBER", "123456789012")
    monkeypatch.setenv("GOOGLE_CLOUD_REGION", "us-central1")
    config.get_settings.cache_clear()
    gcp.clear_session_cache()


@pytest.mark.parametrize("status_code", [403, 429, 500, 503])
def test_set_iap_oauth_client_aborts_before_patch_on_non_200_non_404_get(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
) -> None:
    def handler(req: _RecordedRequest) -> requests.Response:
        if req.method == "GET":
            return _make_response(status_code, text=f"upstream error {status_code}", url=req.url)
        pytest.fail(f"Unexpected {req.method} request after failed GET")

    harness = _TransportHarness(monkeypatch, handler)

    fake_secret = "GOCSPX-test-secret"
    with pytest.raises(
        RuntimeError,
        match=f"IAP getIapSettings failed for demo-app \\({status_code}\\)",
    ):
        gcp.set_iap_oauth_client(
            service_name="demo-app",
            client_id="123.apps.googleusercontent.com",
            client_secret=fake_secret,
        )

    assert [r.method for r in harness.requests] == ["GET"]


def test_set_iap_oauth_client_patches_when_get_returns_404(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(req: _RecordedRequest) -> requests.Response:
        if req.method == "GET":
            return _make_response(404, text="not found", url=req.url)
        if req.method == "PATCH":
            return _make_response(
                200,
                json_body={
                    "name": req.json_body["name"],
                    "accessSettings": {
                        "oauthSettings": {
                            "clientId": req.json_body["accessSettings"]["oauthSettings"]["clientId"]
                        }
                    },
                },
                url=req.url,
            )
        pytest.fail(f"Unexpected {req.method}")

    harness = _TransportHarness(monkeypatch, handler)

    fake_secret = " GOCSPX-test-secret "
    result = gcp.set_iap_oauth_client(
        service_name="demo-app",
        client_id=" 123.apps.googleusercontent.com ",
        client_secret=fake_secret,
    )

    assert result == {
        "configured": True,
        "client_id": "123.apps.googleusercontent.com",
        "scope": "service",
    }
    assert [r.method for r in harness.requests] == ["GET", "PATCH"]
    patch_req = harness.requests[1]
    assert "updateMask" not in patch_req.url
    assert patch_req.json_body == {
        "name": "projects/123456789012/iap_web/cloud_run-us-central1/services/demo-app",
        "accessSettings": {
            "oauthSettings": {
                "clientId": "123.apps.googleusercontent.com",
                "clientSecret": "GOCSPX-test-secret",
            }
        },
    }


def test_set_iap_oauth_client_preserves_existing_settings_on_200(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    existing_settings = {
        "name": "projects/123456789012/iap_web/cloud_run-us-central1/services/demo-app",
        "accessSettings": {
            "corsSettings": {"allowHttpOptions": True},
            "oauthSettings": {
                "clientId": "old.apps.googleusercontent.com",
                "clientSecretSha256": "deadbeef",
                "loginHint": "example.com",
            },
        },
        "applicationSettings": {"cookieDomain": "example.com"},
    }

    def handler(req: _RecordedRequest) -> requests.Response:
        if req.method == "GET":
            return _make_response(200, json_body=existing_settings, url=req.url)
        if req.method == "PATCH":
            return _make_response(200, json_body=req.json_body, url=req.url)
        pytest.fail(f"Unexpected {req.method}")

    harness = _TransportHarness(monkeypatch, handler)

    fake_secret = "GOCSPX-new-secret"
    result = gcp.set_iap_oauth_client(
        service_name="demo-app",
        client_id="new.apps.googleusercontent.com",
        client_secret=fake_secret,
    )

    assert result["client_id"] == "new.apps.googleusercontent.com"
    patch_body = harness.requests[1].json_body
    assert patch_body["applicationSettings"] == {"cookieDomain": "example.com"}
    assert patch_body["accessSettings"]["corsSettings"] == {"allowHttpOptions": True}
    assert patch_body["accessSettings"]["oauthSettings"] == {
        "clientId": "new.apps.googleusercontent.com",
        "clientSecret": "GOCSPX-new-secret",
        "loginHint": "example.com",
    }
    assert "clientSecretSha256" not in patch_body["accessSettings"]["oauthSettings"]


def test_get_iap_accessors_requests_policy_v3_and_filters_conditional_bindings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_response = {
        "version": 3,
        "etag": "etag-abc",
        "bindings": [
            {
                "role": gcp.IAP_ACCESSOR_ROLE,
                "members": ["user:bob@example.com", "user:alice@example.com"],
            },
            {
                "role": gcp.IAP_ACCESSOR_ROLE,
                "members": ["user:carol@example.com", "user:alice@example.com"],
            },
            {
                "role": gcp.IAP_ACCESSOR_ROLE,
                "members": ["user:temp@example.com"],
                "condition": {
                    "title": "temp-access",
                    "expression": "request.time < timestamp('2030-01-01T00:00:00Z')",
                },
            },
            {
                "role": "roles/iap.admin",
                "members": ["user:admin@example.com"],
            },
        ],
    }

    def handler(req: _RecordedRequest) -> requests.Response:
        return _make_response(200, json_body=policy_response, url=req.url)

    harness = _TransportHarness(monkeypatch, handler)

    result = gcp.get_iap_accessors("demo-app")

    assert len(harness.requests) == 1
    assert harness.requests[0].method == "POST"
    assert harness.requests[0].url.endswith(":getIamPolicy")
    assert harness.requests[0].json_body == {"options": {"requestedPolicyVersion": 3}}
    assert result["members"] == [
        "user:alice@example.com",
        "user:bob@example.com",
        "user:carol@example.com",
    ]
    assert result["etag"] == "etag-abc"


def test_mutate_iap_accessors_merges_duplicates_preserves_conditions_and_writes_v3(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conditional_binding = {
        "role": gcp.IAP_ACCESSOR_ROLE,
        "members": ["user:revoked@example.com", "user:temp@example.com"],
        "condition": {
            "title": "business-hours",
            "expression": "request.time.getHours('UTC') >= 8",
        },
    }
    admin_binding = {
        "role": "roles/iap.admin",
        "members": ["user:admin@example.com"],
    }
    existing_policy = {
        "version": 1,
        "etag": "etag-xyz",
        "bindings": [
            admin_binding,
            {
                "role": gcp.IAP_ACCESSOR_ROLE,
                "members": ["user:alice@example.com", "user:revoked@example.com"],
            },
            conditional_binding,
            {
                "role": gcp.IAP_ACCESSOR_ROLE,
                "members": ["user:revoked@example.com", "user:bob@example.com"],
            },
        ],
    }

    def handler(req: _RecordedRequest) -> requests.Response:
        if req.url.endswith(":getIamPolicy"):
            return _make_response(200, json_body=existing_policy, url=req.url)
        if req.url.endswith(":setIamPolicy"):
            return _make_response(200, json_body=req.json_body["policy"], url=req.url)
        pytest.fail(f"Unexpected URL: {req.url}")

    harness = _TransportHarness(monkeypatch, handler)

    updated = gcp.mutate_iap_accessors(
        service_name="demo-app",
        add_members=["user:carol@example.com"],
        remove_members=["user:revoked@example.com"],
    )

    assert updated == [
        "user:alice@example.com",
        "user:bob@example.com",
        "user:carol@example.com",
    ]
    assert len(harness.requests) == 2
    get_req, set_req = harness.requests
    assert get_req.json_body == {"options": {"requestedPolicyVersion": 3}}

    written_policy = set_req.json_body["policy"]
    assert written_policy["version"] == 3
    assert written_policy["etag"] == "etag-xyz"

    unconditional = [
        b
        for b in written_policy["bindings"]
        if b["role"] == gcp.IAP_ACCESSOR_ROLE and not b.get("condition")
    ]
    assert unconditional == [
        {
            "role": gcp.IAP_ACCESSOR_ROLE,
            "members": [
                "user:alice@example.com",
                "user:bob@example.com",
                "user:carol@example.com",
            ],
        }
    ]
    assert conditional_binding in written_policy["bindings"]
    assert admin_binding in written_policy["bindings"]


def test_mutate_iap_accessors_drops_empty_unconditional_binding_but_keeps_conditional(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conditional_binding = {
        "role": gcp.IAP_ACCESSOR_ROLE,
        "members": ["user:temp@example.com"],
        "condition": {"title": "temp", "expression": "true"},
    }
    existing_policy = {
        "version": 3,
        "etag": "etag-empty",
        "bindings": [
            {"role": gcp.IAP_ACCESSOR_ROLE, "members": ["user:only@example.com"]},
            {"role": gcp.IAP_ACCESSOR_ROLE, "members": ["user:only@example.com"]},
            conditional_binding,
        ],
    }

    def handler(req: _RecordedRequest) -> requests.Response:
        if req.url.endswith(":getIamPolicy"):
            return _make_response(200, json_body=existing_policy, url=req.url)
        return _make_response(200, json_body=req.json_body["policy"], url=req.url)

    harness = _TransportHarness(monkeypatch, handler)

    updated = gcp.mutate_iap_accessors(
        service_name="demo-app",
        remove_members=["user:only@example.com"],
    )

    assert updated == []
    written_policy = harness.requests[1].json_body["policy"]
    assert written_policy["version"] == 3
    assert written_policy["bindings"] == [conditional_binding]


def test_session_reuses_cached_credentials_and_thread_local_sessions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_payload = base64.b64encode(b"my-secret-value").decode("ascii")

    def handler(req: _RecordedRequest) -> requests.Response:
        if req.url.endswith(":getIamPolicy"):
            return _make_response(200, json_body={"version": 3, "bindings": []}, url=req.url)
        if req.url.endswith(":iapSettings"):
            return _make_response(
                200,
                json_body={"accessSettings": {"oauthSettings": {"clientId": "cid-1"}}},
                url=req.url,
            )
        if req.url.endswith(":access"):
            return _make_response(
                200,
                json_body={"payload": {"data": secret_payload}},
                url=req.url,
            )
        pytest.fail(f"Unexpected URL: {req.url}")

    harness = _TransportHarness(monkeypatch, handler)

    first_session = gcp._session()
    assert isinstance(first_session, AuthorizedSession)

    gcp.get_iap_accessors("demo-app")
    second_session = gcp._session()
    gcp.get_iap_oauth_status("demo-app")
    secret_val = gcp.read_secret_latest("my-secret")
    third_session = gcp._session()

    assert secret_val == "my-secret-value"
    assert harness.auth_calls == 1
    assert first_session is second_session
    assert second_session is third_session

    # Concurrent threads should reuse cached credentials but get isolated sessions
    def get_worker_session() -> AuthorizedSession:
        return gcp._session()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(get_worker_session)
        f2 = pool.submit(get_worker_session)
        s1 = f1.result()
        s2 = f2.result()

    assert harness.auth_calls == 1
    assert s1 is not first_session
    assert s2 is not first_session

    # Clearing cache forces fresh credential discovery and a new AuthorizedSession
    gcp.clear_session_cache()
    refreshed_session = gcp._session()
    assert harness.auth_calls == 2
    assert refreshed_session is not first_session


def test_helpers_reject_empty_project_project_number_and_region_before_http(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_handler(req: _RecordedRequest) -> requests.Response:
        pytest.fail(f"HTTP call should not have been made: {req.method} {req.url}")

    harness = _TransportHarness(monkeypatch, fail_handler)

    # Empty project
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "")
    monkeypatch.setenv("GCP_PROJECT_ID", "")
    config.get_settings.cache_clear()

    with pytest.raises(ValueError, match="GOOGLE_CLOUD_PROJECT"):
        gcp.list_project_cloud_run_services()

    with pytest.raises(ValueError, match="GOOGLE_CLOUD_PROJECT"):
        gcp.read_secret_latest("my-secret")

    # Explicit empty project overrides even when env var is populated
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "your-gcp-project-id")
    config.get_settings.cache_clear()
    with pytest.raises(ValueError, match="GOOGLE_CLOUD_PROJECT"):
        gcp.list_project_cloud_run_services(project="   ")
    with pytest.raises(ValueError, match="GOOGLE_CLOUD_PROJECT"):
        gcp.read_secret_latest("my-secret", project="")

    # Empty project_number
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT_NUMBER", "")
    config.get_settings.cache_clear()

    with pytest.raises(ValueError, match="GOOGLE_CLOUD_PROJECT_NUMBER"):
        gcp.get_iap_accessors("demo-app")

    with pytest.raises(ValueError, match="GOOGLE_CLOUD_PROJECT_NUMBER"):
        gcp.mutate_iap_accessors("demo-app", add_members=["user:alice@example.com"])

    with pytest.raises(ValueError, match="GOOGLE_CLOUD_PROJECT_NUMBER"):
        gcp.set_iap_oauth_client("demo-app", "cid", "csec")

    # get_iap_oauth_status remains best-effort when project_number is missing
    assert gcp.get_iap_oauth_status("demo-app") == {
        "configured": False,
        "client_id": "",
        "scope": "unknown",
    }

    # Empty region
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT_NUMBER", "123456789012")
    config.get_settings.cache_clear()

    with pytest.raises(ValueError, match="GOOGLE_CLOUD_REGION"):
        gcp.list_project_cloud_run_services(region="   ")

    with pytest.raises(ValueError, match="GOOGLE_CLOUD_REGION"):
        gcp.get_iap_accessors("demo-app", region="")

    with pytest.raises(ValueError, match="GOOGLE_CLOUD_REGION"):
        gcp.mutate_iap_accessors("demo-app", region="", add_members=["user:alice@example.com"])

    with pytest.raises(ValueError, match="GOOGLE_CLOUD_REGION"):
        gcp.set_iap_oauth_client("demo-app", "cid", "csec", region="")

    assert harness.requests == []
    assert harness.auth_calls == 0
