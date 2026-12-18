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

"""Runtime configuration for Cloud Run IAP Manager."""

from __future__ import annotations

import logging
import os
from functools import lru_cache
from pathlib import Path

log = logging.getLogger(__name__)


def _env(*names: str, default: str = "") -> str:
    for name in names:
        val = os.environ.get(name)
        if val:
            return val
    return default


class Settings:
    """Process-wide settings loaded from environment variables."""

    def __init__(self) -> None:
        """Initialize settings from process environment variables."""
        self.project = _env("GOOGLE_CLOUD_PROJECT", "GCP_PROJECT_ID", default="")
        self.project_number = _env("GOOGLE_CLOUD_PROJECT_NUMBER", default="")
        self.region = _env("GOOGLE_CLOUD_REGION", default="us-central1")
        self.self_service = _env("IAP_MANAGER_SERVICE", default="iap-manager")
        self.protected_services: set[str] = {
            s.strip()
            for s in _env("IAP_MANAGER_PROTECTED_SERVICES", default="").split(",")
            if s.strip()
        }
        self.oauth_client_id_secret = _env("IAP_MANAGER_OAUTH_CLIENT_ID_SECRET", default="").strip()
        self.oauth_client_secret_secret = _env(
            "IAP_MANAGER_OAUTH_CLIENT_SECRET_SECRET", default=""
        ).strip()

        self.data_dir = Path(_env("IAP_MANAGER_DATA_DIR", default="./data")).resolve()
        self.frontend_dir = Path(
            _env("IAP_MANAGER_FRONTEND_DIR", default="./frontend/dist")
        ).resolve()
        self.state_bucket = _env("IAP_MANAGER_BUCKET", default="")
        self.state_blob = _env("IAP_MANAGER_STATE_BLOB", default="state.json")

        raw_require_iap = _env("IAP_MANAGER_REQUIRE_IAP", default="1").strip().lower()
        require_iap = raw_require_iap not in {"0", "false", "no", "off"}
        cloud_run_service = _env("K_SERVICE", default="").strip()
        allow_cloud_run_dev_bypass = _env(
            "IAP_MANAGER_ALLOW_CLOUD_RUN_DEV_BYPASS", default="0"
        ).strip().lower() in {"1", "true", "yes"}
        if cloud_run_service and not require_iap and not allow_cloud_run_dev_bypass:
            log.warning(
                "Ignoring IAP_MANAGER_REQUIRE_IAP=%s on Cloud Run (K_SERVICE=%s); "
                "enforcing IAP JWT verification.",
                raw_require_iap,
                cloud_run_service,
            )
            require_iap = True
        self.require_iap = require_iap

        explicit_audience = _env("IAP_MANAGER_IAP_AUDIENCE", default="").strip()
        if explicit_audience:
            self.iap_audience = explicit_audience
        elif self.project_number.strip() and self.region.strip() and self.self_service.strip():
            self.iap_audience = (
                f"/projects/{self.project_number.strip()}"
                f"/locations/{self.region.strip()}"
                f"/services/{self.self_service.strip()}"
            )
        else:
            self.iap_audience = ""
        self.dev_email = _env("IAP_MANAGER_DEV_EMAIL", default="dev@example.com").strip().lower()

        # Super Admins: ONLY these users can enroll new Cloud Run services from the
        # project catalog, remove enrolled services, and assign per-service managers.
        raw_super_admins = [
            e.strip().lower()
            for e in _env("IAP_MANAGER_SUPER_ADMINS", default="").split(",")
            if e.strip()
        ]
        self.super_admins: set[str] = set(raw_super_admins)

        # Primary internal organization domain (used to group Internal vs External users in UI
        # and restrict Service Manager delegation).
        explicit_internal_domain = _env("IAP_MANAGER_INTERNAL_DOMAIN", default="").strip().lower()
        if explicit_internal_domain:
            self.internal_domain = explicit_internal_domain
        else:
            derived_domain = ""
            if raw_super_admins:
                first_admin = raw_super_admins[0]
                if "@" in first_admin:
                    local_part, domain_part = first_admin.split("@", 1)
                    if (
                        local_part
                        and domain_part
                        and "." in domain_part
                        and not any(ch.isspace() for ch in domain_part)
                    ):
                        derived_domain = domain_part
            self.internal_domain = derived_domain or "example.com"

        # Optional allowlist of email/group domains. Blank (default) allows any valid
        # email domain (e.g. @example.com, @gmail.com, external partners) since Cloud Run
        # IAP is configured for Outside Org Users.
        self.allowed_domains: set[str] = {
            d.strip().lower()
            for d in _env("IAP_MANAGER_ALLOWED_DOMAINS", default="").split(",")
            if d.strip()
        }

        self.cors_origins = [
            o.strip()
            for o in _env(
                "IAP_MANAGER_CORS_ORIGINS",
                default="http://localhost:5173,http://127.0.0.1:5173",
            ).split(",")
            if o.strip()
        ]

    def is_super_admin(self, email: str) -> bool:
        """Return whether the given email belongs to a configured Super Admin."""
        return email.strip().lower() in self.super_admins

    @property
    def has_project_oauth_secrets(self) -> bool:
        """Return whether both project OAuth Secret Manager secret names are set."""
        return bool(self.oauth_client_id_secret and self.oauth_client_secret_secret)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached process-wide Settings instance."""
    return Settings()
