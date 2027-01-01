"""Fail-closed builder, validator, and pin verifier for supported release manifests.

Authenticates a bounded list of allowed full platform commit SHAs together with the
exact SHA-256 digests of every generated merge-gate workflow and closed consumer-facing
contract/runtime file set. Supports sequential consumer upgrades across multiple pinned
releases without accepting arbitrary historical commits or breaking older supported pins.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import stat
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from generate_merge_gate_profiles import PROFILE_WORKFLOWS, SOURCE_REPOSITORY
from jsonschema import Draft202012Validator
from validate_ci_platform_v1 import _publication_tree_attestation

SCHEMA_ID = "koios-ci/supported-release-manifest-v1"
DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parents[1] / "contract" / "supported-release-manifest-v1.schema.json"
MAX_MANIFEST_BYTES = 256 * 1024
MAX_HASHED_FILE_BYTES = 10 * 1024 * 1024
MAX_SUPPORTED_RELEASES = 10
RELEASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
VALID_STATUSES = frozenset({"active", "deprecated", "revoked"})
VALID_SUPPORT_TIERS = frozenset({"hosted-canaries-only", "supported"})

REQUIRED_MERGE_GATE_WORKFLOWS: tuple[str, ...] = tuple(
    sorted(f".github/workflows/{filename}" for filename in PROFILE_WORKFLOWS.values())
)
REQUIRED_CONSUMER_FILES: tuple[str, ...] = (
    "contract/bandit-v1.ini",
    "contract/coverage-v1.ini",
    "contract/deterministic-quality-v1.json",
    "contract/mypy-v1.ini",
    "contract/pytest-v1.ini",
    "contract/ruff-v1.toml",
    "contract/secret-scan-v1.json",
    "contract/test-policy-v1.schema.json",
    "contract/v1.json",
    "docker/ci-python-runtime.Dockerfile",
    "requirements-dev-linux.lock",
)


def _is_reparse_point(metadata: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (getattr(metadata, "st_file_attributes", 0) & reparse_flag))


def _read_regular_bytes(path: Path, *, max_bytes: int, label: str, root: Path | None = None) -> bytes:
    """Read one bounded regular non-symlink file, optionally anchored inside root."""
    if root is not None:
        resolved_root = root.resolve()
        current = resolved_root
        try:
            relative = path.relative_to(root)
        except ValueError as error:
            raise ValueError(f"{label} escapes the repository root") from error
        for part in relative.parts:
            if part in {"", ".", ".."}:
                raise ValueError(f"{label} contains an invalid path component")
            current = current / part
            try:
                part_meta = os.lstat(current)
            except OSError as error:
                raise ValueError(f"{label} is missing or unreadable") from error
            if stat.S_ISLNK(part_meta.st_mode) or _is_reparse_point(part_meta):
                raise ValueError(f"{label} traverses a symlink or reparse point")
        target = current
    else:
        target = path
        if target.is_symlink():
            raise ValueError(f"{label} must be a regular non-symlink file")

    try:
        before = os.lstat(target)
    except OSError as error:
        raise ValueError(f"{label} is missing or unreadable") from error
    if not stat.S_ISREG(before.st_mode) or _is_reparse_point(before):
        raise ValueError(f"{label} must be a regular non-symlink file")
    if not hasattr(os, "O_NOFOLLOW") and before.st_ino == 0:
        raise ValueError(f"{label} cannot be verified as a non-symlink regular file")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(target, flags)
    except OSError as error:
        raise ValueError(f"{label} is missing or unreadable") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or not os.path.samestat(before, metadata):
            raise ValueError(f"{label} changed during read or is not a regular file")
        if metadata.st_size <= 0 or metadata.st_size > max_bytes:
            raise ValueError(f"{label} is empty or exceeds the size limit")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 65_536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError as error:
        raise ValueError(f"{label} is missing or unreadable") from error
    finally:
        os.close(descriptor)

    if not raw or len(raw) > max_bytes:
        raise ValueError(f"{label} is empty or exceeds the size limit")
    return raw


def strict_json_loads(raw: bytes, *, label: str) -> dict[str, Any]:
    """Parse a JSON object strictly, rejecting duplicate keys and non-standard constants."""

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"{label} contains duplicate JSON key: {key}")
            result[key] = value
        return result

    def reject_constant(token: str) -> Any:
        raise ValueError(f"{label} contains non-standard JSON constant: {token}")

    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"{label} is not valid UTF-8 JSON") from error
    if not isinstance(parsed, dict):
        raise ValueError(f"{label} root must be a JSON object")
    return parsed


def _load_schema(schema_path: Path = DEFAULT_SCHEMA_PATH) -> dict[str, Any]:
    raw = _read_regular_bytes(schema_path, max_bytes=MAX_MANIFEST_BYTES, label="supported release manifest schema")
    schema = strict_json_loads(raw, label="supported release manifest schema")
    Draft202012Validator.check_schema(schema)
    return schema


def compute_file_digests(root: Path, relative_paths: tuple[str, ...]) -> dict[str, str]:
    """Return exact SHA-256 hex digests for a closed tuple of tracked regular files."""
    resolved_root = root.resolve()
    digests: dict[str, str] = {}
    for rel in relative_paths:
        raw = _read_regular_bytes(
            resolved_root / rel,
            max_bytes=MAX_HASHED_FILE_BYTES,
            label=f"platform file {rel}",
            root=resolved_root,
        )
        digests[rel] = hashlib.sha256(raw).hexdigest()
    return digests


def build_release_entry(
    root: Path,
    *,
    release_id: str,
    commit_sha: str,
    status: str = "active",
    support_tier: str = "hosted-canaries-only",
    cutover_permitted: bool = False,
) -> dict[str, Any]:
    """Build one release entry from a verified platform checkout."""
    if not RELEASE_ID_RE.fullmatch(release_id):
        raise ValueError("release_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    if not FULL_SHA_RE.fullmatch(commit_sha):
        raise ValueError("commit_sha must be a full 40-character lowercase hex Git SHA")
    if status not in VALID_STATUSES:
        raise ValueError(f"unsupported release status: {status}")
    if support_tier not in VALID_SUPPORT_TIERS:
        raise ValueError(f"unsupported support_tier: {support_tier}")
    if type(cutover_permitted) is not bool:
        raise ValueError("cutover_permitted must be a boolean")

    artifact_count, artifact_tree_sha256 = _publication_tree_attestation(root)
    return {
        "release_id": release_id,
        "commit_sha": commit_sha,
        "status": status,
        "support_tier": support_tier,
        "cutover_permitted": cutover_permitted,
        "artifact_count": artifact_count,
        "artifact_tree_sha256": artifact_tree_sha256,
        "merge_gate_workflow_digests": compute_file_digests(root, REQUIRED_MERGE_GATE_WORKFLOWS),
        "consumer_file_digests": compute_file_digests(root, REQUIRED_CONSUMER_FILES),
    }


def validate_manifest(
    manifest: Mapping[str, Any],
    *,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
    allow_supported_tier: bool = False,
    allow_cutover: bool = False,
) -> dict[str, Any]:
    """Validate a parsed release manifest fail-closed against schema and release invariants."""
    schema = _load_schema(schema_path)
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(manifest), key=lambda err: list(err.path))
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.path) or "<root>"
        raise ValueError(f"supported release manifest schema violation at {location}: {first.message}")

    if manifest.get("repository") != SOURCE_REPOSITORY:
        raise ValueError(f"supported release manifest repository must be {SOURCE_REPOSITORY!r}")
    max_releases = manifest["maximum_supported_releases"]
    if type(max_releases) is not int or not (1 <= max_releases <= MAX_SUPPORTED_RELEASES):
        raise ValueError("maximum_supported_releases must be an integer between 1 and 10")

    releases = manifest["releases"]
    if not isinstance(releases, list) or not (1 <= len(releases) <= max_releases):
        raise ValueError("releases count must be between 1 and maximum_supported_releases")

    seen_ids: set[str] = set()
    seen_shas: set[str] = set()
    non_revoked = 0
    expected_workflows = set(REQUIRED_MERGE_GATE_WORKFLOWS)
    expected_consumer_files = set(REQUIRED_CONSUMER_FILES)

    for entry in releases:
        release_id = entry["release_id"]
        commit_sha = entry["commit_sha"]
        if release_id in seen_ids:
            raise ValueError(f"duplicate release_id in supported release manifest: {release_id}")
        if commit_sha in seen_shas:
            raise ValueError(f"duplicate commit_sha in supported release manifest: {commit_sha}")
        seen_ids.add(release_id)
        seen_shas.add(commit_sha)

        if entry["status"] != "revoked":
            non_revoked += 1
        if not allow_supported_tier and entry["support_tier"] != "hosted-canaries-only":
            raise ValueError(f"release {release_id} claims support_tier={entry['support_tier']!r} before authorization")
        if not allow_cutover and entry["cutover_permitted"] is not False:
            raise ValueError(f"release {release_id} sets cutover_permitted=true before release authorization")
        if type(entry["artifact_count"]) is not int or entry["artifact_count"] < 1:
            raise ValueError(f"release {release_id} has invalid artifact_count")
        if set(entry["merge_gate_workflow_digests"]) != expected_workflows:
            raise ValueError(f"release {release_id} merge_gate_workflow_digests does not match closed workflow set")
        if set(entry["consumer_file_digests"]) != expected_consumer_files:
            raise ValueError(f"release {release_id} consumer_file_digests does not match closed consumer file set")

    if non_revoked == 0:
        raise ValueError("supported release manifest must retain at least one non-revoked release")
    return dict(manifest)


def load_and_validate_manifest(
    manifest_path: Path,
    *,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
    allow_supported_tier: bool = False,
    allow_cutover: bool = False,
) -> dict[str, Any]:
    """Read and validate a release manifest file from disk without following symlinks."""
    raw = _read_regular_bytes(manifest_path, max_bytes=MAX_MANIFEST_BYTES, label="supported release manifest")
    parsed = strict_json_loads(raw, label="supported release manifest")
    return validate_manifest(
        parsed,
        schema_path=schema_path,
        allow_supported_tier=allow_supported_tier,
        allow_cutover=allow_cutover,
    )


def verify_platform_pin(
    manifest: Mapping[str, Any],
    *,
    commit_sha: str,
    workflow_path: str,
    workflow_sha256: str,
    consumer_file_digests: Mapping[str, str] | None = None,
    require_active: bool = False,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
    allow_supported_tier: bool = False,
    allow_cutover: bool = False,
) -> dict[str, Any]:
    """Authenticate one pinned platform SHA and exact workflow/consumer file digests."""
    if not FULL_SHA_RE.fullmatch(commit_sha):
        raise ValueError("pinned platform commit_sha must be a full 40-character lowercase hex SHA")
    if workflow_path not in REQUIRED_MERGE_GATE_WORKFLOWS:
        raise ValueError(f"workflow path is not a closed merge-gate workflow: {workflow_path}")
    if not DIGEST_RE.fullmatch(workflow_sha256):
        raise ValueError("observed workflow_sha256 must be a 64-character lowercase hex digest")

    validated = validate_manifest(
        manifest,
        schema_path=schema_path,
        allow_supported_tier=allow_supported_tier,
        allow_cutover=allow_cutover,
    )
    releases = validated["releases"]

    matched: dict[str, Any] | None = None
    for entry in releases:
        if hmac.compare_digest(entry["commit_sha"], commit_sha):
            matched = dict(entry)
            break
    if matched is None:
        raise ValueError(f"platform commit {commit_sha} is not authenticated by the supported release manifest")

    status = matched["status"]
    if status == "revoked":
        raise ValueError(f"platform commit {commit_sha} is revoked")
    if require_active and status != "active":
        raise ValueError(f"platform commit {commit_sha} is {status!r}, but an active release is required")

    expected_workflow_digest = matched["merge_gate_workflow_digests"][workflow_path]
    if not hmac.compare_digest(expected_workflow_digest, workflow_sha256):
        raise ValueError(f"workflow digest mismatch for {workflow_path} at {commit_sha}")

    if consumer_file_digests is not None:
        expected_consumer = matched["consumer_file_digests"]
        if set(consumer_file_digests) != set(expected_consumer):
            raise ValueError("observed consumer_file_digests does not match the closed consumer file inventory")
        for rel, expected_digest in expected_consumer.items():
            observed = consumer_file_digests[rel]
            if not isinstance(observed, str) or not DIGEST_RE.fullmatch(observed):
                raise ValueError(f"observed digest for {rel} is malformed")
            if not hmac.compare_digest(expected_digest, observed):
                raise ValueError(f"consumer file digest mismatch for {rel} at {commit_sha}")

    return matched


def verify_checkout_matches_manifest(
    root: Path,
    manifest: Mapping[str, Any],
    *,
    commit_sha: str,
    require_active: bool = False,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
    allow_supported_tier: bool = False,
    allow_cutover: bool = False,
) -> dict[str, Any]:
    """Verify every merge-gate workflow, consumer file, and tree attestation in root against manifest."""
    observed_workflows = compute_file_digests(root, REQUIRED_MERGE_GATE_WORKFLOWS)
    observed_consumer = compute_file_digests(root, REQUIRED_CONSUMER_FILES)
    matched: dict[str, Any] | None = None
    for wf_path, wf_digest in observed_workflows.items():
        matched = verify_platform_pin(
            manifest,
            commit_sha=commit_sha,
            workflow_path=wf_path,
            workflow_sha256=wf_digest,
            consumer_file_digests=observed_consumer if matched is None else None,
            require_active=require_active,
            schema_path=schema_path,
            allow_supported_tier=allow_supported_tier,
            allow_cutover=allow_cutover,
        )
    if matched is None:
        raise ValueError("no merge-gate workflows verified")

    artifact_count, artifact_tree_sha256 = _publication_tree_attestation(root)
    if artifact_count != matched["artifact_count"] or not hmac.compare_digest(
        matched["artifact_tree_sha256"], artifact_tree_sha256
    ):
        raise ValueError(f"publication tree attestation mismatch for {commit_sha}")
    return matched


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build, validate, and verify supported release manifests.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate", type=Path, help="Validate an existing release manifest JSON file.")
    mode.add_argument("--build-entry", action="store_true", help="Emit one release entry JSON from --root.")
    mode.add_argument("--verify-checkout", type=Path, help="Verify --root against a manifest file for --commit-sha.")
    parser.add_argument("--root", type=Path, default=Path("."), help="Platform checkout root.")
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA_PATH, help="JSON Schema path.")
    parser.add_argument("--release-id", help="Release identifier (for --build-entry).")
    parser.add_argument("--commit-sha", help="Full 40-char commit SHA (for --build-entry or --verify-checkout).")
    parser.add_argument("--status", default="active", choices=sorted(VALID_STATUSES))
    parser.add_argument("--require-active", action="store_true", help="Reject deprecated pins during verification.")
    args = parser.parse_args(argv)

    try:
        if args.validate is not None:
            manifest = load_and_validate_manifest(args.validate, schema_path=args.schema)
            print(
                json.dumps(
                    {
                        "repository": manifest["repository"],
                        "schema": manifest["schema"],
                        "supported_releases": len(manifest["releases"]),
                        "valid": True,
                    },
                    sort_keys=True,
                )
            )
            return 0

        if args.build_entry:
            if not args.release_id or not args.commit_sha:
                raise ValueError("--build-entry requires --release-id and --commit-sha")
            entry = build_release_entry(
                args.root,
                release_id=args.release_id,
                commit_sha=args.commit_sha,
                status=args.status,
            )
            print(json.dumps(entry, indent=2, sort_keys=True))
            return 0

        if not args.commit_sha:
            raise ValueError("--verify-checkout requires --commit-sha")
        manifest = load_and_validate_manifest(args.verify_checkout, schema_path=args.schema)
        matched = verify_checkout_matches_manifest(
            args.root,
            manifest,
            commit_sha=args.commit_sha,
            require_active=args.require_active,
            schema_path=args.schema,
        )
        print(
            json.dumps(
                {
                    "commit_sha": matched["commit_sha"],
                    "release_id": matched["release_id"],
                    "status": matched["status"],
                    "verified": True,
                },
                sort_keys=True,
            )
        )
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Supported release manifest error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
