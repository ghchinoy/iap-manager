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

"""Offline tests for deploy.sh IAM scoping, custom roles, and GCS versioning."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

from backend import gcp

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_SCRIPT = REPO_ROOT / "deploy.sh"

_FAKE_GCLOUD_SCRIPT = f"""#!{sys.executable}
import json
import os
import sys

args = sys.argv[1:]
with open(os.environ["GCLOUD_CALL_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

with open(os.environ["GCLOUD_STATE_FILE"], "r", encoding="utf-8") as fh:
    state = json.load(fh)

if args[:2] == ["projects", "describe"]:
    print(state["project_number"])
    sys.exit(0)

if args[:3] == ["iam", "service-accounts", "describe"]:
    sys.exit(0 if state.get("sa_exists", True) else 1)

if args[:3] == ["iam", "roles", "describe"]:
    role_id = args[3]
    existing = state.get("existing_roles", {{}})
    if role_id not in existing:
        sys.exit(1)
    if existing[role_id].get("deleted"):
        print("True")
    sys.exit(0)

if args[:2] == ["projects", "get-iam-policy"]:
    if state.get("has_legacy_iap_admin", False):
        print("roles/iap.admin")
    sys.exit(0)

if args[:3] == ["storage", "buckets", "describe"]:
    sys.exit(0 if state.get("bucket_exists", False) else 1)

if args[:3] == ["storage", "buckets", "get-iam-policy"]:
    if state.get("has_legacy_object_admin", False):
        print("roles/storage.objectAdmin")
    sys.exit(0)

if args[:3] == ["run", "services", "describe"]:
    print("https://iap-manager-123456789012.us-central1.run.app")
    sys.exit(0)

sys.exit(0)
"""


def _run_deploy(
    tmp_path: Path,
    *,
    state: dict[str, Any],
    extra_args: list[str] | None = None,
    region: str = "us-central1",
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    fake_gcloud = bin_dir / "gcloud"
    fake_gcloud.write_text(_FAKE_GCLOUD_SCRIPT, encoding="utf-8")
    fake_gcloud.chmod(fake_gcloud.stat().st_mode | stat.S_IXUSR)

    call_log = tmp_path / "gcloud-calls.jsonl"
    state_file = tmp_path / "gcloud-state.json"
    state_file.write_text(json.dumps(state), encoding="utf-8")

    env = os.environ.copy()
    env.update(
        {
            "PATH": f"{bin_dir}:{env.get('PATH', '')}",
            "GCLOUD_CALL_LOG": str(call_log),
            "GCLOUD_STATE_FILE": str(state_file),
            "PROJECT": "demo-proj",
            "REGION": region,
            "SUPER_ADMINS": "admin@example.com",
        }
    )

    bash_path = shutil.which("bash") or "/usr/bin/bash"
    cmd = [
        bash_path,
        str(DEPLOY_SCRIPT),
        "--image",
        "ghcr.io/example/iap-manager:latest",
        *(extra_args or []),
    ]
    result = subprocess.run(  # noqa: S603
        cmd,
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    calls = (
        [json.loads(line) for line in call_log.read_text(encoding="utf-8").splitlines() if line]
        if call_log.exists()
        else []
    )
    return result, calls


def _flag_value(args: list[str], flag: str) -> str | None:
    prefix = f"{flag}="
    for idx, token in enumerate(args):
        if token == flag and idx + 1 < len(args):
            return args[idx + 1]
        if token.startswith(prefix):
            return token[len(prefix) :]
    return None


def test_fresh_project_provisions_scoped_custom_roles_and_versioned_bucket(tmp_path: Path) -> None:
    result, calls = _run_deploy(
        tmp_path,
        state={
            "project_number": "123456789012",
            "sa_exists": True,
            "existing_roles": {},
            "has_legacy_iap_admin": False,
            "bucket_exists": False,
            "has_legacy_object_admin": False,
        },
    )
    assert result.returncode == 0, result.stderr

    # Enables iam.googleapis.com alongside the other required APIs.
    enable_calls = [c for c in calls if c[:2] == ["services", "enable"]]
    assert len(enable_calls) == 1
    assert "iam.googleapis.com" in enable_calls[0]

    # Creates both custom roles with the exact minimal permissions.
    create_roles = {c[3]: c for c in calls if c[:3] == ["iam", "roles", "create"]}
    assert set(create_roles) == {"iapManagerCloudRunAdmin", "iapManagerSettingsReader"}
    assert (
        _flag_value(create_roles["iapManagerCloudRunAdmin"], "--permissions")
        == "iap.webServices.getIamPolicy,iap.webServices.setIamPolicy,iap.web.updateSettings"
    )
    assert (
        _flag_value(create_roles["iapManagerSettingsReader"], "--permissions")
        == "iap.web.getSettings"
    )

    # Project IAM bindings: never grants roles/iap.admin; binds scoped write role with CEL condition.
    project_bindings = [c for c in calls if c[:2] == ["projects", "add-iam-policy-binding"]]
    bound_roles = {_flag_value(c, "--role"): c for c in project_bindings}
    assert "roles/iap.admin" not in bound_roles
    assert set(bound_roles) == {
        "roles/run.viewer",
        "projects/demo-proj/roles/iapManagerSettingsReader",
        "projects/demo-proj/roles/iapManagerCloudRunAdmin",
    }
    assert _flag_value(bound_roles["roles/run.viewer"], "--condition") == "None"
    assert (
        _flag_value(
            bound_roles["projects/demo-proj/roles/iapManagerSettingsReader"],
            "--condition",
        )
        == "None"
    )
    write_condition = _flag_value(
        bound_roles["projects/demo-proj/roles/iapManagerCloudRunAdmin"],
        "--condition",
    )
    expected_iap_expr = (
        'resource.service == "iap.googleapis.com" && '
        'resource.name.startsWith("projects/123456789012/iap_web/cloud_run-us-central1/services/")'
    )
    assert write_condition is not None
    assert f"expression={expected_iap_expr}" in write_condition

    # Does not attempt to remove absent legacy bindings.
    assert not [c for c in calls if c[:2] == ["projects", "remove-iam-policy-binding"]]
    assert not [c for c in calls if c[:3] == ["storage", "buckets", "remove-iam-policy-binding"]]

    # Enables UBLA + Object Versioning and binds roles/storage.objectUser conditioned on state.json.
    bucket_updates = [c for c in calls if c[:3] == ["storage", "buckets", "update"]]
    assert len(bucket_updates) == 1
    assert "--uniform-bucket-level-access" in bucket_updates[0]
    assert "--versioning" in bucket_updates[0]
    assert "gs://iap-manager-state-demo-proj" in bucket_updates[0]

    bucket_bindings = [
        c for c in calls if c[:3] == ["storage", "buckets", "add-iam-policy-binding"]
    ]
    assert len(bucket_bindings) == 1
    assert _flag_value(bucket_bindings[0], "--role") == "roles/storage.objectUser"
    bucket_condition = _flag_value(bucket_bindings[0], "--condition")
    expected_bucket_expr = (
        'resource.name == "projects/_/buckets/iap-manager-state-demo-proj/objects/state.json"'
    )
    assert bucket_condition is not None
    assert f"expression={expected_bucket_expr}" in bucket_condition

    # Output prints the exact IAM scope applied.
    assert expected_iap_expr in result.stdout
    assert expected_bucket_expr in result.stdout


def test_upgrade_removes_legacy_admin_bindings_after_adding_scoped_roles(tmp_path: Path) -> None:
    result, calls = _run_deploy(
        tmp_path,
        state={
            "project_number": "123456789012",
            "sa_exists": True,
            "existing_roles": {
                "iapManagerCloudRunAdmin": {"deleted": False},
                "iapManagerSettingsReader": {"deleted": False},
            },
            "has_legacy_iap_admin": True,
            "bucket_exists": True,
            "has_legacy_object_admin": True,
        },
    )
    assert result.returncode == 0, result.stderr

    # Existing roles are updated rather than recreated.
    assert not [c for c in calls if c[:3] == ["iam", "roles", "create"]]
    updated_roles = {c[3] for c in calls if c[:3] == ["iam", "roles", "update"]}
    assert updated_roles == {"iapManagerCloudRunAdmin", "iapManagerSettingsReader"}

    # Scoped custom write role is added BEFORE legacy roles/iap.admin is removed.
    add_write_idx = next(
        i
        for i, c in enumerate(calls)
        if c[:2] == ["projects", "add-iam-policy-binding"]
        and _flag_value(c, "--role") == "projects/demo-proj/roles/iapManagerCloudRunAdmin"
    )
    remove_legacy_iap_idx = next(
        i
        for i, c in enumerate(calls)
        if c[:2] == ["projects", "remove-iam-policy-binding"]
        and _flag_value(c, "--role") == "roles/iap.admin"
        and _flag_value(c, "--condition") == "None"
    )
    assert add_write_idx < remove_legacy_iap_idx

    # UBLA and bucket versioning are enabled on the existing bucket BEFORE adding the
    # conditional roles/storage.objectUser binding, which runs BEFORE removing legacy
    # roles/storage.objectAdmin.
    assert not [c for c in calls if c[:3] == ["storage", "buckets", "create"]]
    bucket_update_idx = next(
        i
        for i, c in enumerate(calls)
        if c[:3] == ["storage", "buckets", "update"]
        and "--uniform-bucket-level-access" in c
        and "--versioning" in c
    )
    add_obj_user_idx = next(
        i
        for i, c in enumerate(calls)
        if c[:3] == ["storage", "buckets", "add-iam-policy-binding"]
        and _flag_value(c, "--role") == "roles/storage.objectUser"
    )
    remove_obj_admin_idx = next(
        i
        for i, c in enumerate(calls)
        if c[:3] == ["storage", "buckets", "remove-iam-policy-binding"]
        and _flag_value(c, "--role") == "roles/storage.objectAdmin"
        and _flag_value(c, "--condition") == "None"
    )
    assert bucket_update_idx < add_obj_user_idx < remove_obj_admin_idx


def test_soft_deleted_custom_role_is_undeleted_before_update(tmp_path: Path) -> None:
    result, calls = _run_deploy(
        tmp_path,
        state={
            "project_number": "123456789012",
            "sa_exists": True,
            "existing_roles": {
                "iapManagerCloudRunAdmin": {"deleted": True},
                "iapManagerSettingsReader": {"deleted": False},
            },
            "has_legacy_iap_admin": False,
            "bucket_exists": True,
            "has_legacy_object_admin": False,
        },
    )
    assert result.returncode == 0, result.stderr

    undelete_idx = next(
        i
        for i, c in enumerate(calls)
        if c[:4] == ["iam", "roles", "undelete", "iapManagerCloudRunAdmin"]
    )
    update_idx = next(
        i
        for i, c in enumerate(calls)
        if c[:4] == ["iam", "roles", "update", "iapManagerCloudRunAdmin"]
    )
    assert undelete_idx < update_idx


def test_skip_setup_does_not_touch_iam_roles_or_bucket(tmp_path: Path) -> None:
    result, calls = _run_deploy(
        tmp_path,
        state={"project_number": "123456789012"},
        extra_args=["--skip-setup"],
    )
    assert result.returncode == 0, result.stderr
    assert not [c for c in calls if c[:2] == ["iam", "roles"]]
    assert not [c for c in calls if c[:2] == ["projects", "add-iam-policy-binding"]]
    assert not [c for c in calls if c[:2] == ["storage", "buckets"]]


def test_cel_condition_prefix_matches_backend_cloud_run_paths_only() -> None:
    project_number = "123456789012"
    region = "us-central1"
    prefix = f"projects/{project_number}/iap_web/cloud_run-{region}/services/"

    # Cloud Run services managed by backend/gcp.py match the condition prefix.
    assert gcp._iap_resource_name(project_number, region, "iap-manager").startswith(prefix)
    assert gcp._iap_resource_name(project_number, region, "billing-ui").startswith(prefix)

    # Non-Cloud-Run surfaces and other Cloud Run regions are excluded by the condition prefix.
    excluded_resources = [
        f"projects/{project_number}/iap_web/appengine-demo-proj/services/default",
        f"projects/{project_number}/iap_web/compute/services/my-backend",
        f"projects/{project_number}/iap_tunnel/zones/us-central1-a/instances/vm-1",
        gcp._iap_resource_name(project_number, "europe-west1", "billing-ui"),
        gcp._iap_resource_name(project_number, region),
        gcp._iap_resource_name(project_number),
    ]
    for resource in excluded_resources:
        assert not resource.startswith(prefix), f"Unexpectedly matched prefix: {resource}"
