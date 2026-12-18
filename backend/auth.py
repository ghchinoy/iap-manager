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
from dataclasses import dataclass
from functools import lru_cache

import jwt as pyjwt
from fastapi import Header, HTTPException, Request
from google.auth import exceptions as google_auth_exceptions
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token
from jwt.exceptions import PyJWTError

from backend import config

log = logging.getLogger(__name__)

_IAP_PREFIX = "accounts.google.com:"
IAP_CERTS_URL = "https://www.gstatic.com/iap/verify/public_key-jwk"
IAP_ISSUER = "https://cloud.google.com/iap"
_EXPECTED_ALG = "ES256"
_SAFE_IMPERSONATION_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@dataclass(frozen=True)
class Caller:
    """Resolved authenticated caller identity and effective privilege flags."""

    email: str  # Effective email (may be impersonated if real caller is super admin)
    real_email: str  # Actual authenticated IAP identity
    is_super_admin: bool  # Effective super-admin status
    real_super_admin: bool


@lru_cache(maxsize=1)
def _get_iap_request() -> google_requests.Request:
    """Return a process-level Google Auth HTTP transport for IAP JWK fetching."""
    return google_requests.Request()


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

    try:
        claims = id_token.verify_token(
            token,
            _get_iap_request(),
            audience=audience,
            certs_url=IAP_CERTS_URL,
        )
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
    request: Request,
    x_goog_iap_jwt_assertion: str | None = Header(default=None),
    x_goog_authenticated_user_email: str | None = Header(default=None),
    x_impersonate_user: str | None = Header(default=None),
) -> Caller:
    """Resolve the caller and support read-only 'Preview as user' for Super Admins."""
    settings = config.get_settings()
    if settings.require_iap:
        real_email = verify_iap_jwt(x_goog_iap_jwt_assertion, settings.iap_audience)
    else:
        real_email = resolve_raw_email(x_goog_authenticated_user_email)
    real_super = settings.is_super_admin(real_email)

    effective_email = real_email
    impersonate_target = (x_impersonate_user or "").strip().lower()
    if impersonate_target:
        if request.method.upper() not in _SAFE_IMPERSONATION_METHODS:
            raise HTTPException(
                status_code=403,
                detail=(
                    "Impersonation (X-Impersonate-User) is read-only and is not "
                    "permitted on mutating requests. Exit 'View As' preview mode first."
                ),
            )
        if real_super:
            effective_email = impersonate_target

    return Caller(
        email=effective_email,
        real_email=real_email,
        is_super_admin=settings.is_super_admin(effective_email),
        real_super_admin=real_super,
    )
