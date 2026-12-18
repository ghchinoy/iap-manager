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

"""IAP JWT verification, identity resolution, and Super-Admin 'View As' impersonation."""

from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from http import HTTPStatus
from typing import Any

import jwt as pyjwt
from fastapi import Header, HTTPException
from google.auth import exceptions as google_auth_exceptions
from google.auth import transport as google_transport
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token
from jwt.exceptions import PyJWKClientError, PyJWTError

from backend import config

log = logging.getLogger(__name__)

_IAP_PREFIX = "accounts.google.com:"
IAP_CERTS_URL = "https://www.gstatic.com/iap/verify/public_key-jwk"
IAP_ISSUER = "https://cloud.google.com/iap"
_EXPECTED_ALG = "ES256"
IAP_CERTS_DEFAULT_TTL_SECONDS = 3600.0
IAP_CERTS_MAX_TTL_SECONDS = 86400.0
IAP_CERTS_MIN_REFRESH_INTERVAL_SECONDS = 60.0
_CACHE_CONTROL_MAX_AGE_RE = re.compile(r"(?:^|,)\s*max-age\s*=\s*(\d+)", re.IGNORECASE)
_CACHE_CONTROL_NO_CACHE_RE = re.compile(r"(?:^|,)\s*(?:no-cache|no-store)\b", re.IGNORECASE)


@dataclass(frozen=True)
class Caller:
    """Resolved authenticated caller identity and effective privilege flags."""

    email: str  # Effective email (may be impersonated if real caller is super admin)
    real_email: str  # Actual authenticated IAP identity
    is_super_admin: bool  # Effective super-admin status
    real_super_admin: bool


@dataclass(frozen=True)
class _CachedResponse:
    """Cached HTTP response with monotonic expiration and fetch timestamps."""

    response: Any
    expires_at: float
    fetched_at: float


class _CachedIapRequest(google_transport.Request):
    """Thread-safe TTL-caching wrapper around a Google Auth HTTP transport."""

    def __init__(
        self,
        inner: Callable[..., Any] | None = None,
        *,
        default_ttl: float = IAP_CERTS_DEFAULT_TTL_SECONDS,
        max_ttl: float = IAP_CERTS_MAX_TTL_SECONDS,
        min_refresh_interval: float = IAP_CERTS_MIN_REFRESH_INTERVAL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Initialize the caching transport wrapper.

        Args:
            inner: Underlying Google Auth request callable; defaults to a reused
                ``google.auth.transport.requests.Request`` session.
            default_ttl: Fallback cache TTL in seconds when ``Cache-Control`` is absent.
            max_ttl: Upper bound in seconds for any cached response TTL.
            min_refresh_interval: Minimum seconds between forced cache invalidations
                triggered by an unknown JWT ``kid`` (protects against key-rotation outages
                without allowing forged-``kid`` refetch floods).
            clock: Monotonic clock callable used for TTL calculations.
        """
        self._inner: Callable[..., Any] = inner if inner is not None else google_requests.Request()
        self._default_ttl = default_ttl
        self._max_ttl = max_ttl
        self._min_refresh_interval = min_refresh_interval
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: dict[str, _CachedResponse] = {}
        self._last_fetch: dict[str, float] = {}

    def _extract_ttl(self, headers: Mapping[str, str] | None) -> float:
        """Parse ``Cache-Control`` max-age from headers, falling back to ``default_ttl``."""
        if not headers:
            return min(self._default_ttl, self._max_ttl)
        cache_control = ""
        for key, value in headers.items():
            if key.lower() == "cache-control":
                cache_control = value
                break
        if not cache_control:
            return min(self._default_ttl, self._max_ttl)
        if _CACHE_CONTROL_NO_CACHE_RE.search(cache_control):
            return 0.0
        match = _CACHE_CONTROL_MAX_AGE_RE.search(cache_control)
        if match:
            return min(float(int(match.group(1))), self._max_ttl)
        return min(self._default_ttl, self._max_ttl)

    def __call__(
        self,
        url: str,
        method: str = "GET",
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Any:
        """Return a cached GET response while fresh, otherwise fetch from the inner transport."""
        if method.upper() != "GET" or body is not None:
            return self._inner(
                url, method=method, body=body, headers=headers, timeout=timeout, **kwargs
            )

        now = self._clock()
        with self._lock:
            entry = self._cache.get(url)
            if entry is not None and now < entry.expires_at:
                return entry.response

        response = self._inner(
            url, method=method, body=body, headers=headers, timeout=timeout, **kwargs
        )

        if getattr(response, "status", None) == HTTPStatus.OK:
            ttl = self._extract_ttl(getattr(response, "headers", None))
            fetched_at = self._clock()
            with self._lock:
                self._last_fetch[url] = fetched_at
                if ttl > 0:
                    self._cache[url] = _CachedResponse(
                        response=response,
                        expires_at=fetched_at + ttl,
                        fetched_at=fetched_at,
                    )
                else:
                    self._cache.pop(url, None)

        return response

    def invalidate_for_refresh(self, url: str) -> bool:
        """Invalidate a cached URL if enough time has elapsed since the last fetch.

        Args:
            url: Target certificate URL to invalidate.

        Returns:
            True when a cached entry was invalidated and a single retry fetch is permitted.
        """
        now = self._clock()
        with self._lock:
            if url not in self._cache:
                return False
            last_fetch = self._last_fetch.get(url, float("-inf"))
            if now - last_fetch < self._min_refresh_interval:
                return False
            self._cache.pop(url, None)
            return True

    def clear(self) -> None:
        """Clear all cached responses and refresh timestamps."""
        with self._lock:
            self._cache.clear()
            self._last_fetch.clear()


@lru_cache(maxsize=1)
def _get_iap_request() -> _CachedIapRequest:
    """Return a process-level TTL-caching Google Auth HTTP transport for IAP JWK fetching."""
    return _CachedIapRequest(google_requests.Request())


def verify_iap_jwt(iap_jwt: str | None, expected_audience: str) -> str:
    """Cryptographically verify a Google Cloud IAP JWT assertion and return the caller email.

    Validates the ES256 algorithm, signature against Google's IAP JWK endpoint,
    expected audience, issuer (``https://cloud.google.com/iap``), expiration claim,
    and presence of a non-empty ``email`` claim.

    Args:
        iap_jwt: Raw ``X-Goog-IAP-JWT-Assertion`` header value.
        expected_audience: Expected JWT ``aud`` claim for this Cloud Run service.

    Returns:
        Verified lowercase email address from the JWT ``email`` claim.

    Raises:
        HTTPException: With status 401 when configuration is incomplete or the JWT
            is missing or invalid.
    """
    audience = expected_audience.strip()
    if not audience:
        log.error(
            "IAP verification is enabled (IAP_MANAGER_REQUIRE_IAP=1) but "
            "IAP_MANAGER_IAP_AUDIENCE is not configured; rejecting request."
        )
        raise HTTPException(
            status_code=401,
            detail="IAP JWT verification is misconfigured: missing expected audience.",
        )

    token = (iap_jwt or "").strip()
    if not token:
        raise HTTPException(
            status_code=401,
            detail="Missing IAP JWT assertion header (X-Goog-IAP-JWT-Assertion).",
        )

    try:
        header = pyjwt.get_unverified_header(token)
    except PyJWTError as exc:
        log.warning("Rejected malformed IAP JWT header: %s", exc)
        raise HTTPException(
            status_code=401,
            detail="Invalid IAP JWT assertion.",
        ) from exc

    if header.get("alg") != _EXPECTED_ALG:
        log.warning("Rejected IAP JWT with unexpected algorithm: %s", header.get("alg"))
        raise HTTPException(
            status_code=401,
            detail="Invalid IAP JWT assertion.",
        )

    iap_request = _get_iap_request()
    try:
        claims = id_token.verify_token(
            token,
            iap_request,
            audience=audience,
            certs_url=IAP_CERTS_URL,
        )
    except PyJWKClientError as exc:
        if isinstance(iap_request, _CachedIapRequest) and iap_request.invalidate_for_refresh(
            IAP_CERTS_URL
        ):
            try:
                claims = id_token.verify_token(
                    token,
                    iap_request,
                    audience=audience,
                    certs_url=IAP_CERTS_URL,
                )
            except (ValueError, google_auth_exceptions.GoogleAuthError, PyJWTError) as retry_exc:
                log.warning("IAP JWT verification failed after JWK refresh: %s", retry_exc)
                raise HTTPException(
                    status_code=401,
                    detail="Invalid IAP JWT assertion.",
                ) from retry_exc
        else:
            log.warning("IAP JWT verification failed: %s", exc)
            raise HTTPException(
                status_code=401,
                detail="Invalid IAP JWT assertion.",
            ) from exc
    except (ValueError, google_auth_exceptions.GoogleAuthError, PyJWTError) as exc:
        log.warning("IAP JWT verification failed: %s", exc)
        raise HTTPException(
            status_code=401,
            detail="Invalid IAP JWT assertion.",
        ) from exc

    if claims.get("iss") != IAP_ISSUER:
        log.warning("Rejected IAP JWT with unexpected issuer: %s", claims.get("iss"))
        raise HTTPException(
            status_code=401,
            detail="Invalid IAP JWT assertion.",
        )

    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        log.warning("Rejected IAP JWT missing valid exp claim.")
        raise HTTPException(
            status_code=401,
            detail="Invalid IAP JWT assertion.",
        )

    email = claims.get("email")
    if not isinstance(email, str) or not email.strip():
        log.warning("Rejected IAP JWT missing email claim.")
        raise HTTPException(
            status_code=401,
            detail="Invalid IAP JWT assertion: missing email claim.",
        )

    return email.strip().lower()


def resolve_raw_email(raw_header: str | None) -> str:
    """Extract and normalize an email address for local development fallback.

    Only used when ``IAP_MANAGER_REQUIRE_IAP=0`` (local development and offline tests).

    Args:
        raw_header: Raw ``X-Goog-Authenticated-User-Email`` header value.

    Returns:
        Lowercase email address for the caller.

    Raises:
        HTTPException: With status 401 when IAP is required.
    """
    settings = config.get_settings()
    if settings.require_iap:
        raise HTTPException(
            status_code=401,
            detail="Missing IAP JWT assertion header (X-Goog-IAP-JWT-Assertion).",
        )
    value = (raw_header or "").strip()
    if value.lower().startswith(_IAP_PREFIX):
        value = value[len(_IAP_PREFIX) :].strip()
    if value:
        return value.lower()
    return settings.dev_email


def current_caller(
    x_goog_iap_jwt_assertion: str | None = Header(default=None),
    x_goog_authenticated_user_email: str | None = Header(default=None),
    x_impersonate_user: str | None = Header(default=None),
) -> Caller:
    """Resolve the caller and support safe 'Preview as user' for Super Admins."""
    settings = config.get_settings()
    if settings.require_iap:
        real_email = verify_iap_jwt(x_goog_iap_jwt_assertion, settings.iap_audience)
    else:
        real_email = resolve_raw_email(x_goog_authenticated_user_email)
    real_super = settings.is_super_admin(real_email)

    effective_email = real_email
    if real_super and x_impersonate_user and x_impersonate_user.strip():
        effective_email = x_impersonate_user.strip().lower()

    return Caller(
        email=effective_email,
        real_email=real_email,
        is_super_admin=settings.is_super_admin(effective_email),
        real_super_admin=real_super,
    )
