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

"""IAP identity resolution and optional Super-Admin 'View As' impersonation."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Header, HTTPException

from backend import config

_IAP_PREFIX = "accounts.google.com:"


@dataclass(frozen=True)
class Caller:
    """Resolved authenticated caller identity and effective privilege flags."""

    email: str  # Effective email (may be impersonated if real caller is super admin)
    real_email: str  # Actual authenticated IAP identity
    is_super_admin: bool  # Effective super-admin status
    real_super_admin: bool


def resolve_raw_email(raw_header: str | None) -> str:
    """Extract and normalize an email address from the IAP identity header.

    Args:
        raw_header: Raw ``X-Goog-Authenticated-User-Email`` header value.

    Returns:
        Lowercase email address for the caller.

    Raises:
        HTTPException: With status 401 when IAP is required and header is missing.
    """
    settings = config.get_settings()
    value = (raw_header or "").strip()
    if value.lower().startswith(_IAP_PREFIX):
        value = value[len(_IAP_PREFIX) :].strip()
    if value:
        return value.lower()
    if settings.require_iap:
        raise HTTPException(
            status_code=401,
            detail="Missing IAP identity header (X-Goog-Authenticated-User-Email).",
        )
    return settings.dev_email


def current_caller(
    x_goog_authenticated_user_email: str | None = Header(default=None),
    x_impersonate_user: str | None = Header(default=None),
) -> Caller:
    """Resolve the caller and support safe 'Preview as user' for Super Admins."""
    settings = config.get_settings()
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
