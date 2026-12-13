"""Bind a diagnostic protected-branch run to its exact event and immutable template."""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Mapping
from pathlib import Path

LOCK_LIMIT = 4096
PROFILES = ("baseline", "python", "critical-ml", "node", "powershell")
SOURCE = "koios-ai/ci-platform"
SCHEDULE = "37 3 * * 1"
CALLER = ".github/workflows/protected-validation-v1.yml"
TEMPLATE = Path(__file__).resolve().parents[1] / "templates/pre-release/protected-validation-v1.yml"


def _sha(value: str) -> str:
    if re.fullmatch("[a-f0-9]{40}", value) is None or value == "0" * 40:
        raise ValueError("invalid or empty revision")
    return value


def render(profile: str, platform_sha: str) -> bytes:
    """Materialize a static preview for comparison only. Never install a workflow."""
    if profile not in PROFILES:
        raise ValueError("unsupported protected validation profile")
    return (
        TEMPLATE.read_bytes()
        .replace(b"__CI_PLATFORM_FULL_SHA__", _sha(platform_sha).encode())
        .replace(b"__CI_PLATFORM_PROFILE__", profile.encode())
    )


def _git(root: Path, *args: str) -> bytes:
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args], env=env, timeout=30)


def _checkout(root: Path, sha: str) -> None:
    if _git(root, "rev-parse", "HEAD").strip() != sha.encode() or _git(
        root, "status", "--porcelain", "--untracked-files=all", "--ignored"
    ):
        raise ValueError("protected validation checkout is dirty or stale")


def _tracked_blob(root: Path, commit: str, relative: str, limit: int) -> bytes:
    key = f"{commit}:{relative}"
    entry = _git(root, "ls-tree", commit, "--", relative)
    if not entry.startswith(b"100644 blob ") or int(_git(root, "cat-file", "-s", key)) > limit:
        raise ValueError(f"expected a bounded tracked file at {relative}")
    return _git(root, "cat-file", "blob", key)


def _unique_lock(pairs: list[tuple[str, object]]) -> dict[str, object]:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("ambiguous platform lock")
    return data


def parse_platform_lock(raw: bytes) -> str:
    """Use one unambiguous platform revision format for PR and protected validation."""
    if len(raw) > LOCK_LIMIT:
        raise ValueError("ci-platform lock is too large")
    lock = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_lock)
    if (
        not isinstance(lock, dict)
        or set(lock) != {"sha", "contract_version"}
        or type(lock["contract_version"]) is not int
        or lock["contract_version"] != 1
        or not isinstance(lock["sha"], str)
        or not re.fullmatch("[a-f0-9]{40}", lock["sha"])
        or lock["sha"] == "0" * 40
    ):
        raise ValueError("ci-platform lock must specify version 1 and a full revision")
    return str(lock["sha"])


def bind(env: Mapping[str, str], platform: Path, target: Path) -> str:
    repository = env["GITHUB_REPOSITORY"]
    head = _sha(env["GITHUB_SHA"])
    pin = _sha(env["PLATFORM_SHA"])
    ref = "refs/heads/main"
    if (
        not re.fullmatch(r"koios-ai/[A-Za-z0-9_.-]{1,100}", repository)
        or repository.casefold() == SOURCE
        or repository.split("/")[1] in (".", "..")
        or env["EVENT_REPOSITORY"] != repository
        or env["EVENT_REPOSITORY_ID"] != env["GITHUB_REPOSITORY_ID"]
        or not re.fullmatch("[1-9][0-9]*", env["GITHUB_REPOSITORY_ID"])
        or env["DEFAULT_BRANCH"] != "main"
        or env["GITHUB_REF"] != ref
        or env["GITHUB_REF_PROTECTED"] != "true"
        or env["GITHUB_WORKFLOW_REF"] != f"{repository}/{CALLER}@{ref}"
        or env["GITHUB_WORKFLOW_SHA"] != head
    ):
        raise ValueError("expected a protected default-branch workflow on the exact revision")
    event = env["GITHUB_EVENT_NAME"]
    if event == "push":
        if (
            env["PUSH_AFTER"] != head
            or env["PUSH_REF"] != ref
            or any(env[key] != "false" for key in ("CREATED", "DELETED", "FORCED"))
        ):
            raise ValueError("expected a normal main push")
        base = _sha(env["PUSH_BEFORE"])
        if base == head:
            raise ValueError("empty push range")
    elif event == "schedule" and env["CRON"] == SCHEDULE:
        # No invented diff. Recheck the full current protected policy and tree.
        base = head
    else:
        raise ValueError("unsupported protected event")
    expected = render(env["CI_PROFILE"], pin)
    _checkout(platform, pin)
    _checkout(target, head)
    if _tracked_blob(target, head, CALLER, len(expected)) != expected:
        raise ValueError("caller does not match the pinned protected validation template")
    raw = _tracked_blob(target, head, ".github/ci-platform.lock.json", LOCK_LIMIT)
    if parse_platform_lock(raw) != pin:
        raise ValueError("platform lock and caller must agree")
    if _git(target, "rev-parse", f"{base}^{{commit}}").strip() != base.encode():
        raise ValueError("base must be a commit")
    _git(target, "merge-base", "--is-ancestor", base, head)
    return base


def main() -> None:
    base = bind(os.environ, Path(__file__).resolve().parents[1], Path("target"))
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8", newline="\n") as output:
        output.write(f"base_sha={base}\n")


if __name__ == "__main__":
    main()
