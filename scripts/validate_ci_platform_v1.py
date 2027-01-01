"""Fail-closed local validation for the immutable merge-gate v1 artifacts."""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, cast

import jsonschema
import yaml
from evaluate_coverage import load_policy, load_policy_bytes
from first_release_scope import validate_first_release_scope
from generate_merge_gate_profiles import (
    PROFILE_WORKFLOW_NAMES,
    PROFILE_WORKFLOWS,
    SOURCE_JOB_GUARD,
    SOURCE_REPOSITORY,
    generated_workflows,
)
from jsonschema import Draft202012Validator
from policy_non_regression import validate_coverage_non_regression
from run_quality_canaries import PRODUCTION_STATIC_POLICY
from run_quality_canaries import run as run_quality_canaries
from secret_scan import scan as scan_secrets
from test_policy import parse_policy_bytes, validate_test_policy

PROFILES = {"baseline", "python", "node", "powershell", "critical-ml"}
QUALITY_CLASSES = {
    "wrong-arguments",
    "multiple-definition",
    "identical-expression-comparison",
    "undefined-export",
    "unreachable-statements",
    "calls-to-non-callables",
    "exit-quit",
    "conflicting-attributes",
    "implicit-list-string-concatenation",
}
REQUIRED_JOBS = {
    "fast-scope",
    "fast-deterministic",
    "final-candidate",
    "deterministic",
    "security",
    "runtime-evidence",
    "coverage",
    "codex-evidence",
    "findings-resolved",
    "merge",
}
CONTRACT_SECTIONS = {
    "$id",
    "description",
    "title",
    "x-admitted-consumers",
    "x-approval-delegation",
    "x-canary-ruleset-exception",
    "x-codex-policy",
    "x-consumer-test-policy",
    "x-context-owners",
    "x-coverage-exclusion-policy",
    "x-dependabot-policy",
    "x-first-release",
    "x-github-code-quality-policy",
    "x-merge-gate-v1",
    "x-pilot-ruleset-exception",
    "x-platform-delivery",
    "x-platform-release-policy",
    "x-platform-toolchain-integrity",
    "x-protected-default-branch",
    "x-required-context-spoofing-policy",
    "x-required-contexts",
    "x-rollout-guards",
    "x-rollout-status",
}
PUBLIC_PRERELEASE_MANIFEST = "contract/public-prerelease-v1.json"
SUPPORTED_RELEASE_MANIFEST_SCHEMA = "contract/supported-release-manifest-v1.schema.json"
SUPPORTED_RELEASE_MANIFEST_SCRIPT = "scripts/supported_release_manifest.py"
RUNTIME_COMPLETION_SUPERVISOR_SCRIPT = "scripts/runtime_completion_supervisor.py"
SUPPORTED_RELEASE_SCHEMA_ID = "koios-ci/supported-release-manifest-v1"
SUPPORTED_RELEASE_MAX_RELEASES = 10
SUPPORTED_RELEASE_STATUSES = ("active", "deprecated", "revoked")
SUPPORTED_RELEASE_SUPPORT_TIERS = ("hosted-canaries-only", "supported")
SUPPORTED_RELEASE_CONSUMER_FILES: tuple[str, ...] = (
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
SUPERVISOR_ASSURANCE_LEVEL = "host-validated-consistency"
SUPERVISOR_REMAINING_LIMIT = "in-process-test-completion"
SUPERVISOR_REQUIRED_DISALLOWED_HOOKS = frozenset(
    {
        "pytest_collection_modifyitems",
        "pytest_generate_tests",
        "pytest_plugins",
        "pytest_pycollect_makeitem",
    }
)
SUPERVISOR_REQUIRED_FORBIDDEN_FILES = frozenset(
    {
        "completion-verdict.json",
        "host-verdict.json",
        "runtime-attestation.json",
    }
)
SUPERVISOR_REQUIRED_RETIREMENT_KEYS = frozenset(
    {
        "status",
        "execution_authenticated",
        "coverage_authenticated",
        "inventory_complete",
        "stream_complete",
        "container_exit_verified",
        "coverage_digest_verified",
        "remaining_limits",
        "tamper_reasons",
    }
)
PUBLICATION_TRANSIENT_PARTS = {
    ".git",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "__pycache__",
}
PUBLICATION_FORBIDDEN_PATH_PREFIXES = (".superpowers/", "docs/superpowers/")
PUBLICATION_FORBIDDEN_TEXT_HEX = (
    "686f7273655f726163696e67",
    "686f7273652d726163696e67",
    "686f72736520726163696e67",
    "7367726569",
    "6772656974736368",
)
PUBLICATION_GIT_REGULAR_MODES = {"100644", "100755"}
PUBLICATION_REPARSE_FLAG = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
PUBLICATION_EMAIL = re.compile(r"\b[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PUBLICATION_ALLOWED_NON_PERSONAL_ADDRESSES = {"git@github.com", "user@github.com"}


SHA = re.compile(r"^[0-9a-f]{40}$")
JOB_ENV_UNAVAILABLE_DEREFERENCE = re.compile(
    r"(?<![\w.])(?:job|runner)\b",
    re.IGNORECASE,
)


def _github_expression_bodies(value: str) -> list[str]:
    """Return expression bodies with quoted literals masked.

    A delimiter-looking ``}}`` inside a quoted format string is content, not
    the end of the GitHub expression. Masking literals also keeps prose such as
    ``'runner.temp'`` from impersonating the unavailable runner root context.
    """
    bodies: list[str] = []
    cursor = 0
    while True:
        start = value.find("${{", cursor)
        if start < 0:
            return bodies
        index = start + 3
        masked: list[str] = []
        quote: str | None = None
        while index < len(value):
            character = value[index]
            if quote is not None:
                masked.append(" ")
                if character == quote:
                    if index + 1 < len(value) and value[index + 1] == quote:
                        masked.append(" ")
                        index += 2
                        continue
                    quote = None
                index += 1
                continue
            if character in {"'", '"'}:
                quote = character
                masked.append(" ")
                index += 1
                continue
            if value.startswith("}}", index):
                bodies.append("".join(masked))
                cursor = index + 2
                break
            masked.append(character)
            index += 1
        else:
            return bodies


def job_env_uses_unavailable_context(value: str) -> bool:
    """Whether a job-level env scalar dereferences the root job/runner context."""
    return any(JOB_ENV_UNAVAILABLE_DEREFERENCE.search(body) for body in _github_expression_bodies(value))


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _git_publication_entries(root: Path) -> list[tuple[str, str]] | None:
    tracked = subprocess.run(
        ["git", "ls-files", "--stage", "-z", "--cached"],
        cwd=root,
        check=False,
        capture_output=True,
        timeout=60,
    )
    untracked = subprocess.run(
        ["git", "ls-files", "-z", "--others", "--exclude-standard"],
        cwd=root,
        check=False,
        capture_output=True,
        timeout=60,
    )
    if tracked.returncode != 0 or untracked.returncode != 0:
        return None
    entries: dict[str, str] = {}
    for record in tracked.stdout.split(b"\0"):
        if not record:
            continue
        metadata, separator, raw_path = record.partition(b"\t")
        fields = metadata.decode("ascii").split()
        if not separator or len(fields) != 3:
            raise ValueError("public pre-release Git index entry is malformed")
        mode, _object_id, stage = fields
        relative = raw_path.decode("utf-8")
        if stage != "0":
            raise ValueError(f"public pre-release Git index contains an unmerged entry: {relative}")
        if mode not in PUBLICATION_GIT_REGULAR_MODES:
            raise ValueError(f"public pre-release Git mode is not a regular blob: {relative} ({mode})")
        if relative in entries:
            raise ValueError(f"public pre-release Git index contains a duplicate path: {relative}")
        entries[relative] = mode
    for raw_path in untracked.stdout.split(b"\0"):
        if not raw_path:
            continue
        relative = raw_path.decode("utf-8")
        if relative in entries:
            raise ValueError(f"public pre-release Git inventory contains a duplicate path: {relative}")
        entries[relative] = ""
    return sorted(entries.items())


def _publication_files(root: Path) -> list[tuple[str, Path, str]]:
    lexical_root = root.absolute()
    try:
        resolved_root = lexical_root.resolve(strict=True)
    except OSError as error:
        raise ValueError("public pre-release publication root is unavailable") from error
    git_entries = _git_publication_entries(lexical_root)
    if git_entries is None:
        candidates = [(path.relative_to(lexical_root).as_posix(), "") for path in lexical_root.rglob("*")]
    else:
        candidates = git_entries
    files: list[tuple[str, Path, str]] = []
    for relative, git_mode in candidates:
        lexical = lexical_root / relative
        try:
            relative_path = lexical.relative_to(lexical_root)
        except ValueError as error:
            raise ValueError(f"public pre-release path escapes publication root: {relative}") from error
        canonical_relative = relative_path.as_posix()
        if canonical_relative == PUBLIC_PRERELEASE_MANIFEST or any(
            part in PUBLICATION_TRANSIENT_PARTS for part in relative_path.parts
        ):
            continue
        try:
            metadata = lexical.lstat()
        except FileNotFoundError:
            continue
        except OSError as error:
            raise ValueError(f"public pre-release path is unavailable: {canonical_relative}") from error
        attributes = int(getattr(metadata, "st_file_attributes", 0))
        if lexical.is_symlink():
            raise ValueError(f"public pre-release path is not a regular non-symlink file: {canonical_relative}")
        if attributes & PUBLICATION_REPARSE_FLAG:
            raise ValueError(f"public pre-release path is a reparse point: {canonical_relative}")
        if stat.S_ISDIR(metadata.st_mode):
            continue
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"public pre-release path is not a regular file: {canonical_relative}")
        try:
            resolved = lexical.resolve(strict=True)
        except OSError as error:
            raise ValueError(f"public pre-release path is unavailable: {canonical_relative}") from error
        if resolved != resolved_root and resolved_root not in resolved.parents:
            raise ValueError(f"public pre-release path escapes publication root: {canonical_relative}")
        effective_mode = git_mode or ("100755" if metadata.st_mode & 0o111 else "100644")
        files.append((canonical_relative, lexical, effective_mode))
    return sorted(files)


def _publication_tree_attestation(
    root: Path,
    *,
    files: list[tuple[str, Path, str]] | None = None,
) -> tuple[int, str]:
    inventory = [
        {"mode": mode, "path": relative, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        for relative, path, mode in (files if files is not None else _publication_files(root))
    ]
    return len(inventory), hashlib.sha256(canonical_json_bytes(inventory)).hexdigest()


def _contains_forbidden_publication_text(value: str) -> bool:
    lowered = value.lower().encode("utf-8")
    return any(bytes.fromhex(encoded) in lowered for encoded in PUBLICATION_FORBIDDEN_TEXT_HEX)


def _require_merge_identity(blockers: object) -> None:
    """Keep merge-time enforcement in the release requirements until audited."""
    expected = {
        "id": "same-head-latest-attempt-enforcement",
        "requirement": (
            "A source-bound ruleset workflow or dedicated external publisher App must prove that newer "
            "cancelled or zero-job startup_failure attempts and close-to-reopen or draft-to-ready transitions "
            "invalidate older successful manual contexts on the same SHA. "
            "Before activation, independent enforcement at merge must bind the repository, pull request, "
            "current lifecycle, base and head revisions and latest attempt. "
            "A named commit context alone cannot authorize a merge, even from a trusted source."
        ),
    }
    if not isinstance(blockers, list):
        raise ValueError("merge-time identity requirement missing")
    matching = [item for item in blockers if isinstance(item, dict) and item.get("id") == expected["id"]]
    if matching != [expected]:
        raise ValueError("merge-time identity requirement missing, changed or duplicated")


def _require_provider_recovery(blockers: object) -> None:
    """Require independent hosted proof before relying on review recovery."""
    expected = {
        "id": "provider-native-evidence-canaries",
        "requirement": (
            "Codex is the only required review provider. A hosted canary must prove the exact shape of its "
            "App-owned review summary and complete resolved-thread behavior. The merge gate reads that "
            "summary live, and it must report a completed review of the exact head without findings. "
            "Synthetic results are forbidden. A draft, a newer run of the same gate or a summary "
            "edited by anyone else must block. A missing, pending, stale, rate-limited "
            "or ambiguous Codex review must block, and no other service or person can "
            "stand in for it. Before activation, retain authenticated hosted evidence that a blocked "
            "review recovers only through a fresh review of the exact head and that a review of an "
            "older head cannot transfer to the new head."
        ),
    }
    if not isinstance(blockers, list):
        raise ValueError("provider recovery requirement missing")
    matching = [item for item in blockers if isinstance(item, dict) and item.get("id") == expected["id"]]
    if matching != [expected]:
        raise ValueError("provider recovery requirement missing, changed or duplicated")


def validate_publication_boundary(root: Path) -> None:
    """Validate the sanitized, canary-only public pre-release boundary."""
    manifest_path = root / PUBLIC_PRERELEASE_MANIFEST
    if not manifest_path.is_file():
        raise ValueError("public pre-release manifest is missing")
    manifest = strict_json_load(manifest_path.read_bytes(), "public pre-release manifest")
    required_manifest = {
        "schema": "koios-ci/public-prerelease-v1",
        "repository": SOURCE_REPOSITORY,
        "visibility": "public",
        "support_level": "hosted-canaries-only",
        "publication_authorized": True,
        "authoritative_gates": False,
        "cutover_permitted": False,
        "consumer_pin_permitted": False,
        "ruleset_activation_permitted": False,
        "merge_freeze_release_permitted": False,
        "history_publication": "sanitized-root-snapshot-only",
        "attestation_scope": "all-publication-files-except-this-manifest",
    }
    if (
        not isinstance(manifest, dict)
        or set(manifest) != {*required_manifest, "artifact_count", "artifact_tree_sha256"}
        or any(manifest.get(key) != value for key, value in required_manifest.items())
        or type(manifest.get("artifact_count")) is not int
        or manifest["artifact_count"] <= 0
        or not isinstance(manifest.get("artifact_tree_sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", manifest["artifact_tree_sha256"])
    ):
        raise ValueError("public pre-release manifest policy is not closed and non-authoritative")

    contract = strict_json_load((root / "contract/v1.json").read_bytes(), "platform contract")
    expected_delivery = {
        "current_required_and_final_workflow_dependency": "cross-repository-checkout",
        "distribution": "sanitized-public-prerelease",
        "public_repository_authorized": True,
        "public_prerelease_publication_permitted": True,
        "hosted_canary_use_only": True,
        "consumer_pin_permitted": False,
        "ruleset_activation_permitted": False,
        "source_history_publication_permitted": False,
        "publication_history": "sanitized-root-snapshot-only",
        "prerelease_manifest": PUBLIC_PRERELEASE_MANIFEST,
        "pat_permitted": False,
    }
    expected_release = {
        "current_head_only": True,
        "staged_rollout_supported": False,
        "arbitrary_historical_sha_permitted": False,
        "public_prerelease_manifest": PUBLIC_PRERELEASE_MANIFEST,
        "public_prerelease_support": "hosted-canaries-only",
        "required_resolution": "protected-supported-release-manifest-with-closed-workflow-and-consumer-file-digests",
    }
    rollout = contract.get("x-rollout-status") if isinstance(contract, dict) else None
    if (
        contract.get("x-platform-delivery") != expected_delivery
        or contract.get("x-platform-release-policy") != expected_release
        or not isinstance(rollout, dict)
        or rollout.get("cutover_permitted") is not False
        or rollout.get("disposition") != "NOT READY"
    ):
        raise ValueError("public pre-release publication is not separated from cutover authority")
    blockers = rollout.get("blocking_requirements")
    _require_merge_identity(blockers)
    _require_provider_recovery(blockers)
    blocker_ids = (
        {item.get("id") for item in blockers if isinstance(item, dict)} if isinstance(blockers, list) else set()
    )
    if "private-platform-delivery" in blocker_ids or "supported-release-manifest" not in blocker_ids:
        raise ValueError("public pre-release publication blockers contradict the approved delivery boundary")

    security = contract.get("x-merge-gate-v1", {}).get("common_security")
    if (
        not isinstance(security, dict)
        or security.get("tool") != "scripts/secret_scan.py"
        or security.get("config") != "contract/secret-scan-v1.json"
        or not isinstance(security.get("config_sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", security["config_sha256"])
    ):
        raise ValueError("public pre-release secret policy is not bound to the common-security contract")
    publication_files = _publication_files(root)
    artifact_count, artifact_digest = _publication_tree_attestation(root, files=publication_files)
    findings = scan_secrets(
        root,
        config=root / security["config"],
        expected_config_sha256=security["config_sha256"],
        paths=[path for _, path, _ in publication_files],
    )
    if findings:
        summary = ", ".join(f"{relative}: {rule}" for relative, rule in findings)
        raise ValueError(f"public pre-release tree contains pinned secret material: {summary}")

    for relative, path, _mode in publication_files:
        lowered_path = relative.lower()
        if lowered_path.startswith(PUBLICATION_FORBIDDEN_PATH_PREFIXES):
            raise ValueError(f"public pre-release tree contains internal staging material: {relative}")
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as error:
            raise ValueError(f"public pre-release tree contains a non-text source artifact: {relative}") from error
        if _contains_forbidden_publication_text(text):
            raise ValueError(f"public pre-release tree contains consumer-specific or personal material: {relative}")
        for address in PUBLICATION_EMAIL.findall(text):
            normalized = address.lower()
            if (
                not normalized.endswith("@example.invalid")
                and normalized not in PUBLICATION_ALLOWED_NON_PERSONAL_ADDRESSES
            ):
                raise ValueError(f"public pre-release tree contains a non-synthetic email address: {relative}")

    confirmed_count, confirmed_digest = _publication_tree_attestation(root, files=publication_files)
    if (confirmed_count, confirmed_digest) != (artifact_count, artifact_digest):
        raise ValueError("public pre-release tree changed during publication validation")
    if manifest["artifact_count"] != artifact_count or manifest["artifact_tree_sha256"] != artifact_digest:
        raise ValueError("public pre-release artifact count or digest does not match the publication tree")


def strict_json_load(payload: bytes, name: str) -> Any:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError(f"{name} contains duplicate JSON key {key!r}")
            value[key] = item
        return value

    def reject_constant(value: str) -> None:
        raise ValueError(f"{name} contains non-finite JSON value {value!r}")

    try:
        return json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"{name} is not valid JSON") from error


class _UniqueKeyLoader(yaml.SafeLoader):
    """Reject a repeated key, because the parser would silently keep only the last value."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        if any(key.tag == "tag:yaml.org,2002:merge" for key, _ in node.value):
            raise ValueError(f"workflow uses a merge key (<<), write its keys out{node.start_mark}")
        keys = [self.construct_object(key, deep=True) for key, _ in node.value]
        if any(key in keys[:index] for index, key in enumerate(keys)):
            raise ValueError(f"workflow repeats a key{node.start_mark}")
        return super().construct_mapping(node, deep=deep)


def _load_yaml_bytes(raw: bytes, label: str, *, normalize_on: bool = False) -> dict[str, Any]:
    value = yaml.load(raw.decode("utf-8"), Loader=_UniqueKeyLoader)
    if not isinstance(value, dict):
        raise ValueError(f"{label} is not a mapping")
    mapping: dict[Any, Any] = value
    if normalize_on and True in mapping and "on" not in mapping:
        mapping["on"] = mapping.pop(True)
    if any(not isinstance(key, str) for key in mapping):
        raise ValueError(f"{label} has a non-string top-level key")
    return cast(dict[str, Any], mapping)


def load_yaml(path: Path) -> dict[str, Any]:
    return _load_yaml_bytes(path.read_bytes(), f"workflow: {path}", normalize_on=True)


def source_job_is_suppressed(condition: Any) -> bool:
    return condition == SOURCE_JOB_GUARD or (
        isinstance(condition, str) and condition.startswith(f"{SOURCE_JOB_GUARD} && ") and "||" not in condition
    )


def workflow_event_names(events: Any) -> set[str]:
    if isinstance(events, str):
        return {events}
    if isinstance(events, list):
        return {event for event in events if isinstance(event, str)}
    if isinstance(events, dict):
        return {event for event in events if isinstance(event, str)}
    return set()


def validate_code_quality_receipt(
    value: Any,
    *,
    name: str,
    surface: str,
    expected_state: dict[str, Any],
    as_of: dt.datetime,
) -> None:
    if not isinstance(value, dict) or set(value) != {
        "schema",
        "source",
        "captured_at",
        "authentication",
        "reviewer",
        "provider",
        "state",
        "sha256",
    }:
        raise ValueError(f"GitHub Code Quality {name} receipt is malformed")
    digest = value["sha256"]
    unsigned = {key: item for key, item in value.items() if key != "sha256"}
    if (
        not isinstance(digest, str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
        or hashlib.sha256(canonical_json_bytes(unsigned)).hexdigest() != digest
    ):
        raise ValueError(f"GitHub Code Quality {name} receipt sha256 is invalid")
    source = value["source"]
    authentication = value["authentication"]
    reviewer = value["reviewer"]
    provider = value["provider"]
    if source != {"organization": "koios-ai", "surface": surface}:
        raise ValueError(f"GitHub Code Quality {name} receipt source is invalid")
    if (
        not isinstance(authentication, dict)
        or set(authentication) != {"authenticated", "method"}
        or authentication.get("authenticated") is not True
        or authentication.get("method") not in {"github-api", "authenticated-in-app-browser"}
    ):
        raise ValueError(f"GitHub Code Quality {name} receipt authentication is invalid")
    if (
        not isinstance(reviewer, dict)
        or set(reviewer) != {"login", "id", "type"}
        or not isinstance(reviewer.get("login"), str)
        or not reviewer["login"]
        or type(reviewer.get("id")) is not int
        or reviewer["id"] <= 0
        or reviewer.get("type") not in {"User", "App"}
    ):
        raise ValueError(f"GitHub Code Quality {name} receipt reviewer is invalid")
    if provider != {"name": "GitHub", "domain": "github.com"}:
        raise ValueError(f"GitHub Code Quality {name} receipt provider identity is invalid")
    if value["state"] != expected_state:
        raise ValueError(f"GitHub Code Quality {name} receipt state is contradictory")
    captured_at = value["captured_at"]
    if not isinstance(captured_at, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", captured_at):
        raise ValueError(f"GitHub Code Quality {name} receipt captured_at is invalid")
    captured = dt.datetime.fromisoformat(captured_at.replace("Z", "+00:00"))
    if as_of.tzinfo is None or captured > as_of or as_of - captured > dt.timedelta(days=30):
        raise ValueError(f"GitHub Code Quality {name} receipt captured_at is stale or in the future")


def validate_consumer_test_policy_template(root: Path) -> None:
    """Validate the consumer test policy template against both v1 schema and reader."""
    schema_path = root / "contract/test-policy-v1.schema.json"
    template_path = root / "templates/consumer/.github/ci-platform-test-policy.json"
    for label, path in (
        ("consumer test policy schema", schema_path),
        ("consumer test policy template", template_path),
    ):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{label} is missing or not a regular file")
    schema = strict_json_load(schema_path.read_bytes(), "consumer test policy schema")
    if not isinstance(schema, dict):
        raise ValueError("consumer test policy schema must be an object")
    try:
        Draft202012Validator.check_schema(schema)
    except jsonschema.exceptions.SchemaError as error:
        raise ValueError(f"consumer test policy schema is invalid: {error.message}") from error
    raw = template_path.read_bytes()
    template = strict_json_load(raw, "consumer test policy template")
    validator = Draft202012Validator(schema)
    errors = sorted(
        validator.iter_errors(template),
        key=lambda err: ([str(part) for part in err.absolute_path], err.message),
    )
    if errors:
        raise ValueError(f"consumer test policy template violates schema: {errors[0].message}")
    raw_policy = parse_policy_bytes(raw)
    validate_test_policy(raw_policy)
    if "accepted_limits" in raw_policy:
        raise ValueError("consumer test policy template must not set accepted_limits")


def _is_reparse_point(metadata: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (getattr(metadata, "st_file_attributes", 0) & reparse_flag))


def validate_consumer_quality_debt_template(root: Path) -> None:
    """Validate the consumer quality_debt.yml starter template against coverage defaults."""
    max_template_bytes = 256 * 1024
    template_path = root / "templates/consumer/quality_debt.yml"
    if template_path.is_symlink():
        raise ValueError("consumer quality_debt.yml template is missing or not a regular file")
    try:
        before = os.lstat(template_path)
    except OSError as error:
        raise ValueError("consumer quality_debt.yml template is missing or not a regular file") from error
    if not stat.S_ISREG(before.st_mode) or _is_reparse_point(before):
        raise ValueError("consumer quality_debt.yml template is missing or not a regular file")
    if not hasattr(os, "O_NOFOLLOW") and before.st_ino == 0:
        raise ValueError("consumer quality_debt.yml template cannot be verified as a non-symlink regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(template_path, flags)
    except OSError as error:
        raise ValueError("consumer quality_debt.yml template is missing or not a regular file") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or not os.path.samestat(before, metadata):
            raise ValueError("consumer quality_debt.yml template is missing or not a regular file")
        if metadata.st_size <= 0 or metadata.st_size > max_template_bytes:
            raise ValueError("consumer quality_debt.yml template is empty or exceeds the size limit")
        chunks: list[bytes] = []
        remaining = max_template_bytes + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 65_536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError as error:
        raise ValueError("consumer quality_debt.yml template is missing or not a regular file") from error
    finally:
        os.close(descriptor)
    if not raw or len(raw) > max_template_bytes:
        raise ValueError("consumer quality_debt.yml template is empty or exceeds the size limit")
    mapping = _load_yaml_bytes(raw, "consumer quality_debt.yml template")
    if set(mapping) != {"coverage"}:
        raise ValueError("consumer quality_debt.yml template must contain only the coverage section")
    coverage_section = mapping["coverage"]
    if not isinstance(coverage_section, dict):
        raise ValueError("consumer quality_debt.yml template coverage section must be a mapping")
    expected_keys = {"global_floor", "diff_floor", "critical_patch", "path_groups"}
    if set(coverage_section) != expected_keys:
        raise ValueError("consumer quality_debt.yml template coverage keys differ from the starter schema")
    if coverage_section["path_groups"] != {}:
        raise ValueError("consumer quality_debt.yml template must declare empty path_groups")
    critical_section = coverage_section["critical_patch"]
    if not isinstance(critical_section, dict) or set(critical_section) != {"target", "paths"}:
        raise ValueError("consumer quality_debt.yml template critical_patch must set target and paths")
    defaults = load_policy(None)
    policy = load_policy_bytes(raw)
    validate_coverage_non_regression(defaults, policy)
    if policy != defaults:
        raise ValueError("consumer quality_debt.yml template must match evaluate_coverage defaults exactly")


def _read_anchored_regular_bytes(root: Path, relative: str, *, max_bytes: int, label: str) -> bytes:
    """Read one bounded regular non-symlink file strictly inside root."""
    resolved_root = root.resolve()
    current = resolved_root
    parts = Path(relative).parts
    if not parts or Path(relative).is_absolute():
        raise ValueError(f"{label} path must be relative")
    for part in parts:
        if part in {"", ".", ".."}:
            raise ValueError(f"{label} contains an invalid path component")
        current = current / part
        try:
            part_meta = os.lstat(current)
        except OSError as error:
            raise ValueError(f"{label} is missing or unreadable") from error
        if stat.S_ISLNK(part_meta.st_mode) or _is_reparse_point(part_meta):
            raise ValueError(f"{label} must be a regular non-symlink file")
    before = os.lstat(current)
    if not stat.S_ISREG(before.st_mode) or _is_reparse_point(before):
        raise ValueError(f"{label} must be a regular non-symlink file")
    if not hasattr(os, "O_NOFOLLOW") and before.st_ino == 0:
        raise ValueError(f"{label} cannot be verified as a non-symlink regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(current, flags)
    except OSError as error:
        raise ValueError(f"{label} is missing or unreadable") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or not os.path.samestat(before, metadata):
            raise ValueError(f"{label} is missing or not a regular file")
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
    if not raw or len(raw) > max_bytes or len(raw) != metadata.st_size:
        raise ValueError(f"{label} is empty, truncated, or exceeds the size limit")
    return raw


def _ast_const_value(node: ast.AST) -> Any:
    """Safely evaluate literal tuples, sets, frozenset({...}), and scalar constants."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Tuple):
        return tuple(_ast_const_value(elt) for elt in node.elts)
    if isinstance(node, ast.List):
        return [_ast_const_value(elt) for elt in node.elts]
    if isinstance(node, ast.Set):
        return {_ast_const_value(elt) for elt in node.elts}
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "frozenset"
        and len(node.args) == 1
        and not node.keywords
    ):
        inner = _ast_const_value(node.args[0])
        if isinstance(inner, (set, tuple, list)):
            return frozenset(inner)
    raise ValueError("non-literal AST constant")


def _extract_top_level_module_symbols(
    tree: ast.Module, *, label: str
) -> tuple[dict[str, ast.AST], dict[str, ast.FunctionDef], dict[str, ast.ClassDef]]:
    """Collect unique top-level symbols across bindings, defs, classes, and imports."""
    assignments: dict[str, ast.AST] = {}
    functions: dict[str, ast.FunctionDef] = {}
    classes: dict[str, ast.ClassDef] = {}
    seen: set[str] = set()
    dotted_import_roots: set[str] = set()

    def _claim(name: str) -> None:
        if name in seen or name in dotted_import_roots:
            raise ValueError(f"{label} redefines top-level symbol: {name}")
        seen.add(name)

    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    _claim(target.id)
                    assignments[target.id] = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            _claim(stmt.target.id)
            assignments[stmt.target.id] = stmt.value
        elif isinstance(stmt, ast.FunctionDef):
            _claim(stmt.name)
            functions[stmt.name] = stmt
        elif isinstance(stmt, ast.AsyncFunctionDef):
            _claim(stmt.name)
        elif isinstance(stmt, ast.ClassDef):
            _claim(stmt.name)
            classes[stmt.name] = stmt
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.asname is not None:
                    _claim(alias.asname)
                elif "." in alias.name:
                    root_name = alias.name.split(".", 1)[0]
                    if root_name in seen:
                        raise ValueError(f"{label} redefines top-level symbol: {root_name}")
                    dotted_import_roots.add(root_name)
                else:
                    _claim(alias.name)
        elif isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                if alias.name == "*":
                    raise ValueError(f"{label} must not use wildcard imports")
                _claim(alias.asname or alias.name)
    return assignments, functions, classes


def _kwonly_default_literal(func: ast.FunctionDef, param_name: str, *, label: str) -> Any:
    for arg, default in zip(func.args.kwonlyargs, func.args.kw_defaults, strict=True):
        if arg.arg == param_name:
            if default is None:
                raise ValueError(f"{label}:{func.name} parameter {param_name} must have a fail-closed default")
            return _ast_const_value(default)
    raise ValueError(f"{label}:{func.name} is missing keyword-only parameter {param_name}")


def _validate_digest_map_schema(section: Any, expected_keys: set[str], *, label: str) -> None:
    if (
        not isinstance(section, dict)
        or section.get("type") != "object"
        or section.get("additionalProperties") is not False
    ):
        raise ValueError(f"{label} must be a closed object schema")
    required = section.get("required")
    properties = section.get("properties")
    if not isinstance(required, list) or not isinstance(properties, dict):
        raise ValueError(f"{label} must declare required and properties")
    if len(required) != len(set(required)) or set(required) != expected_keys or set(properties) != expected_keys:
        raise ValueError(f"{label} keys do not match the closed digest inventory")
    for key in expected_keys:
        prop = properties.get(key)
        if not isinstance(prop, dict) or prop.get("type") != "string" or prop.get("pattern") != "^[0-9a-f]{64}$":
            raise ValueError(f"{label} entry {key} must enforce a 64-character lowercase SHA-256 hex digest")


def validate_supported_release_manifest_contract(root: Path) -> None:
    """Validate supported-release-manifest v1 schema and module fail-closed consistency."""
    raw_schema = _read_anchored_regular_bytes(
        root,
        SUPPORTED_RELEASE_MANIFEST_SCHEMA,
        max_bytes=256 * 1024,
        label="supported release manifest schema",
    )
    schema = strict_json_load(raw_schema, "supported release manifest schema")
    if not isinstance(schema, dict):
        raise ValueError("supported release manifest schema must be a JSON object")
    try:
        Draft202012Validator.check_schema(schema)
    except jsonschema.exceptions.SchemaError as error:
        raise ValueError(f"supported release manifest schema is invalid: {error.message}") from error

    if schema.get("type") != "object" or schema.get("additionalProperties") is not False:
        raise ValueError("supported release manifest schema root must be a closed object")
    root_required = schema.get("required")
    root_props = schema.get("properties")
    expected_root_required = {"schema", "repository", "maximum_supported_releases", "releases"}
    if (
        not isinstance(root_required, list)
        or len(root_required) != len(set(root_required))
        or set(root_required) != expected_root_required
        or not isinstance(root_props, dict)
        or set(root_props) != expected_root_required
    ):
        raise ValueError("supported release manifest schema top-level required fields drifted")
    if not all(isinstance(prop, dict) for prop in root_props.values()):
        raise ValueError("supported release manifest schema root properties must be objects")
    if root_props["schema"].get("const") != SUPPORTED_RELEASE_SCHEMA_ID:
        raise ValueError("supported release manifest schema id const drifted")
    if root_props["repository"].get("const") != SOURCE_REPOSITORY:
        raise ValueError("supported release manifest repository const drifted")
    max_rel_prop = root_props["maximum_supported_releases"]
    if (
        not isinstance(max_rel_prop, dict)
        or max_rel_prop.get("type") != "integer"
        or max_rel_prop.get("minimum") != 1
        or max_rel_prop.get("maximum") != SUPPORTED_RELEASE_MAX_RELEASES
    ):
        raise ValueError("supported release manifest maximum_supported_releases bounds drifted")

    releases_prop = root_props["releases"]
    if (
        not isinstance(releases_prop, dict)
        or releases_prop.get("type") != "array"
        or releases_prop.get("minItems") != 1
        or releases_prop.get("maxItems") != SUPPORTED_RELEASE_MAX_RELEASES
    ):
        raise ValueError("supported release manifest releases array bounds drifted")
    items = releases_prop.get("items")
    expected_item_required = {
        "release_id",
        "commit_sha",
        "status",
        "support_tier",
        "cutover_permitted",
        "artifact_count",
        "artifact_tree_sha256",
        "merge_gate_workflow_digests",
        "consumer_file_digests",
    }
    if not isinstance(items, dict) or items.get("type") != "object" or items.get("additionalProperties") is not False:
        raise ValueError("supported release manifest release item must be a closed object")
    item_required = items.get("required")
    item_props = items.get("properties")
    if (
        not isinstance(item_required, list)
        or len(item_required) != len(set(item_required))
        or set(item_required) != expected_item_required
        or not isinstance(item_props, dict)
        or set(item_props) != expected_item_required
    ):
        raise ValueError("supported release manifest release item required fields drifted")
    if not all(isinstance(prop, dict) for prop in item_props.values()):
        raise ValueError("supported release manifest release item properties must be objects")
    if item_props["commit_sha"].get("pattern") != "^[0-9a-f]{40}$":
        raise ValueError("supported release manifest commit_sha pattern drifted")
    if item_props["artifact_tree_sha256"].get("pattern") != "^[0-9a-f]{64}$":
        raise ValueError("supported release manifest artifact_tree_sha256 pattern drifted")
    if item_props["status"].get("enum") != list(SUPPORTED_RELEASE_STATUSES):
        raise ValueError("supported release manifest status enum drifted")
    if item_props["support_tier"].get("enum") != list(SUPPORTED_RELEASE_SUPPORT_TIERS):
        raise ValueError("supported release manifest support_tier enum drifted")
    if item_props["cutover_permitted"].get("type") != "boolean":
        raise ValueError("supported release manifest cutover_permitted must be boolean")
    artifact_count_prop = item_props["artifact_count"]
    if (
        not isinstance(artifact_count_prop, dict)
        or artifact_count_prop.get("type") != "integer"
        or artifact_count_prop.get("minimum") != 1
    ):
        raise ValueError("supported release manifest artifact_count bounds drifted")

    expected_workflows = {f".github/workflows/{filename}" for filename in PROFILE_WORKFLOWS.values()}
    _validate_digest_map_schema(
        item_props["merge_gate_workflow_digests"],
        expected_workflows,
        label="supported release manifest merge_gate_workflow_digests",
    )
    _validate_digest_map_schema(
        item_props["consumer_file_digests"],
        set(SUPPORTED_RELEASE_CONSUMER_FILES),
        label="supported release manifest consumer_file_digests",
    )
    for rel in (*sorted(expected_workflows), *SUPPORTED_RELEASE_CONSUMER_FILES):
        _read_anchored_regular_bytes(root, rel, max_bytes=10 * 1024 * 1024, label=f"supported release file {rel}")

    raw_module = _read_anchored_regular_bytes(
        root,
        SUPPORTED_RELEASE_MANIFEST_SCRIPT,
        max_bytes=2 * 1024 * 1024,
        label="supported release manifest script",
    )
    try:
        tree = ast.parse(raw_module.decode("utf-8"), filename=SUPPORTED_RELEASE_MANIFEST_SCRIPT)
    except (UnicodeDecodeError, SyntaxError) as error:
        raise ValueError("supported release manifest script is not valid UTF-8 Python") from error
    assignments, functions, _classes = _extract_top_level_module_symbols(
        tree, label="supported release manifest script"
    )
    try:
        schema_id = _ast_const_value(assignments["SCHEMA_ID"])
        max_releases = _ast_const_value(assignments["MAX_SUPPORTED_RELEASES"])
        valid_statuses = _ast_const_value(assignments["VALID_STATUSES"])
        valid_tiers = _ast_const_value(assignments["VALID_SUPPORT_TIERS"])
        consumer_files = _ast_const_value(assignments["REQUIRED_CONSUMER_FILES"])
    except (KeyError, ValueError) as error:
        raise ValueError("supported release manifest script is missing required literal constants") from error
    if "REQUIRED_MERGE_GATE_WORKFLOWS" not in assignments:
        raise ValueError("supported release manifest script is missing REQUIRED_MERGE_GATE_WORKFLOWS")
    if schema_id != SUPPORTED_RELEASE_SCHEMA_ID:
        raise ValueError("supported release manifest script SCHEMA_ID disagrees with schema")
    if type(max_releases) is not int or max_releases != SUPPORTED_RELEASE_MAX_RELEASES:
        raise ValueError("supported release manifest script MAX_SUPPORTED_RELEASES disagrees with schema")
    if valid_statuses != frozenset(SUPPORTED_RELEASE_STATUSES):
        raise ValueError("supported release manifest script VALID_STATUSES disagrees with schema")
    if valid_tiers != frozenset(SUPPORTED_RELEASE_SUPPORT_TIERS):
        raise ValueError("supported release manifest script VALID_SUPPORT_TIERS disagrees with schema")
    if consumer_files != SUPPORTED_RELEASE_CONSUMER_FILES:
        raise ValueError("supported release manifest script REQUIRED_CONSUMER_FILES disagrees with schema")

    required_functions = {
        "build_release_entry",
        "validate_manifest",
        "load_and_validate_manifest",
        "verify_platform_pin",
        "verify_checkout_matches_manifest",
    }
    missing_functions = sorted(required_functions - set(functions))
    if missing_functions:
        raise ValueError(f"supported release manifest script is missing required function(s): {missing_functions}")
    if _kwonly_default_literal(
        functions["build_release_entry"], "support_tier", label="supported_release_manifest"
    ) != ("hosted-canaries-only"):
        raise ValueError(
            "supported_release_manifest:build_release_entry must default support_tier to hosted-canaries-only"
        )
    if (
        _kwonly_default_literal(
            functions["build_release_entry"], "cutover_permitted", label="supported_release_manifest"
        )
        is not False
    ):
        raise ValueError("supported_release_manifest:build_release_entry must default cutover_permitted to False")
    for fn_name in (
        "validate_manifest",
        "load_and_validate_manifest",
        "verify_platform_pin",
        "verify_checkout_matches_manifest",
    ):
        if (
            _kwonly_default_literal(functions[fn_name], "allow_supported_tier", label="supported_release_manifest")
            is not False
        ):
            raise ValueError(f"supported_release_manifest:{fn_name} must default allow_supported_tier to False")
        if (
            _kwonly_default_literal(functions[fn_name], "allow_cutover", label="supported_release_manifest")
            is not False
        ):
            raise ValueError(f"supported_release_manifest:{fn_name} must default allow_cutover to False")


def _is_false_literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_assurance_expr(node: ast.AST) -> bool:
    return (isinstance(node, ast.Name) and node.id == "ASSURANCE_LEVEL") or (
        isinstance(node, ast.Constant) and node.value == SUPERVISOR_ASSURANCE_LEVEL
    )


def _is_remaining_limits_expr(node: ast.AST) -> bool:
    if not isinstance(node, ast.Tuple) or len(node.elts) != 1:
        return False
    item = node.elts[0]
    return (isinstance(item, ast.Name) and item.id == "REMAINING_COMPLETION_LIMIT") or (
        isinstance(item, ast.Constant) and item.value == SUPERVISOR_REMAINING_LIMIT
    )


def _validate_completion_verdict_call(call: ast.Call) -> None:
    if call.args or any(kw.arg is None for kw in call.keywords):
        raise ValueError("runtime completion supervisor CompletionVerdict call must use explicit keyword arguments")
    kw_map = {kw.arg: kw.value for kw in call.keywords if kw.arg is not None}
    if "assurance" not in kw_map or not _is_assurance_expr(kw_map["assurance"]):
        raise ValueError("runtime completion supervisor must set assurance=ASSURANCE_LEVEL")
    if "execution_authenticated" not in kw_map or not _is_false_literal(kw_map["execution_authenticated"]):
        raise ValueError("runtime completion supervisor must keep execution_authenticated=False")
    if "coverage_authenticated" not in kw_map or not _is_false_literal(kw_map["coverage_authenticated"]):
        raise ValueError("runtime completion supervisor must keep coverage_authenticated=False")
    if "remaining_limits" not in kw_map or not _is_remaining_limits_expr(kw_map["remaining_limits"]):
        raise ValueError("runtime completion supervisor must retain in-process-test-completion in remaining_limits")


def validate_runtime_completion_supervisor_contract(root: Path) -> None:
    """Validate scripts/runtime_completion_supervisor.py presence and fail-closed boundary invariants."""
    raw = _read_anchored_regular_bytes(
        root,
        RUNTIME_COMPLETION_SUPERVISOR_SCRIPT,
        max_bytes=2 * 1024 * 1024,
        label="runtime completion supervisor script",
    )
    try:
        tree = ast.parse(raw.decode("utf-8"), filename=RUNTIME_COMPLETION_SUPERVISOR_SCRIPT)
    except (UnicodeDecodeError, SyntaxError) as error:
        raise ValueError("runtime completion supervisor script is not valid UTF-8 Python") from error
    assignments, functions, classes = _extract_top_level_module_symbols(
        tree, label="runtime completion supervisor script"
    )

    try:
        schema_version = _ast_const_value(assignments["SCHEMA_VERSION"])
        assurance_level = _ast_const_value(assignments["ASSURANCE_LEVEL"])
        remaining_limit = _ast_const_value(assignments["REMAINING_COMPLETION_LIMIT"])
        disallowed_hooks = _ast_const_value(assignments["DISALLOWED_COLLECTION_HOOKS"])
        forbidden_files = _ast_const_value(assignments["FORBIDDEN_CONTAINER_FILES"])
    except (KeyError, ValueError) as error:
        raise ValueError("runtime completion supervisor script is missing mandatory boundary constants") from error

    if type(schema_version) is not int or schema_version != 1:
        raise ValueError("runtime completion supervisor SCHEMA_VERSION must be integer 1")
    if assurance_level != SUPERVISOR_ASSURANCE_LEVEL:
        raise ValueError("runtime completion supervisor ASSURANCE_LEVEL drifted from host-validated-consistency")
    if remaining_limit != SUPERVISOR_REMAINING_LIMIT:
        raise ValueError("runtime completion supervisor REMAINING_COMPLETION_LIMIT drifted")
    if not isinstance(disallowed_hooks, frozenset) or not disallowed_hooks.issuperset(
        SUPERVISOR_REQUIRED_DISALLOWED_HOOKS
    ):
        raise ValueError("runtime completion supervisor DISALLOWED_COLLECTION_HOOKS weakened")
    if not isinstance(forbidden_files, frozenset) or not forbidden_files.issuperset(
        SUPERVISOR_REQUIRED_FORBIDDEN_FILES
    ):
        raise ValueError("runtime completion supervisor FORBIDDEN_CONTAINER_FILES weakened")

    missing_classes = sorted(
        {"TestInventory", "ContainerExitMetadata", "CompletionVerdict", "HostPipeReceiver"} - set(classes)
    )
    if missing_classes:
        raise ValueError(f"runtime completion supervisor is missing required class(es): {missing_classes}")
    missing_functions = sorted(
        {
            "discover_ast_test_inventory",
            "parse_container_exit_metadata",
            "evaluate_completion",
            "evaluate_pipe_receiver",
            "allows_limit_retirement",
        }
        - set(functions)
    )
    if missing_functions:
        raise ValueError(f"runtime completion supervisor is missing required function(s): {missing_functions}")

    verdict_calls_total = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "CompletionVerdict":
            _validate_completion_verdict_call(node)
            verdict_calls_total += 1
    eval_calls = [
        node
        for node in ast.walk(functions["evaluate_completion"])
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "CompletionVerdict"
    ]
    if verdict_calls_total == 0 or not eval_calls:
        raise ValueError("runtime completion supervisor evaluate_completion must construct CompletionVerdict")

    retire_fn = functions["allows_limit_retirement"]
    retire_returns = [node for node in ast.walk(retire_fn) if isinstance(node, ast.Return)]
    if not retire_returns:
        raise ValueError("runtime completion supervisor allows_limit_retirement must return a boolean conjunction")
    expected_comparisons: dict[str, tuple[type[ast.cmpop], Any]] = {
        "status": (ast.Eq, "passed"),
        "execution_authenticated": (ast.Is, True),
        "coverage_authenticated": (ast.Is, True),
        "inventory_complete": (ast.Is, True),
        "stream_complete": (ast.Is, True),
        "container_exit_verified": (ast.Is, True),
        "coverage_digest_verified": (ast.Is, True),
        "remaining_limits": (ast.Eq, []),
        "tamper_reasons": (ast.Eq, []),
    }
    dict_literal_names: set[str] = set()
    for sub in ast.walk(retire_fn):
        if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Dict):
            for target in sub.targets:
                if isinstance(target, ast.Name):
                    dict_literal_names.add(target.id)
        elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name) and isinstance(sub.value, ast.Dict):
            dict_literal_names.add(sub.target.id)
    for ret in retire_returns:
        if not isinstance(ret.value, ast.BoolOp) or not isinstance(ret.value.op, ast.And):
            raise ValueError(
                "runtime completion supervisor allows_limit_retirement must fail closed via AND conjunction"
            )
        if any(isinstance(sub, ast.BoolOp) and isinstance(sub.op, ast.Or) for sub in ast.walk(ret.value)):
            raise ValueError("runtime completion supervisor allows_limit_retirement must not use OR disjunction")
        verified_keys: set[str] = set()
        receivers: set[str] = set()
        for clause in ret.value.values:
            if (
                isinstance(clause, ast.Compare)
                and len(clause.ops) == 1
                and len(clause.comparators) == 1
                and isinstance(clause.left, ast.Call)
                and not clause.left.keywords
                and isinstance(clause.left.func, ast.Attribute)
                and isinstance(clause.left.func.value, ast.Name)
                and clause.left.func.value.id not in dict_literal_names
                and clause.left.func.attr == "get"
                and len(clause.left.args) == 1
                and isinstance(clause.left.args[0], ast.Constant)
                and isinstance(clause.left.args[0].value, str)
            ):
                key = clause.left.args[0].value
                spec = expected_comparisons.get(key)
                if spec is None:
                    continue
                op_type, expected_val = spec
                if isinstance(clause.ops[0], op_type):
                    try:
                        actual_val = _ast_const_value(clause.comparators[0])
                    except ValueError:
                        continue
                    if type(actual_val) is type(expected_val) and actual_val == expected_val:
                        verified_keys.add(key)
                        receivers.add(clause.left.func.value.id)
        if len(receivers) > 1:
            raise ValueError(
                "runtime completion supervisor allows_limit_retirement must read all gate keys from one verdict mapping"
            )
        missing_retire_keys = sorted(SUPERVISOR_REQUIRED_RETIREMENT_KEYS - verified_keys)
        if missing_retire_keys:
            raise ValueError(
                f"runtime completion supervisor allows_limit_retirement omits required gate key(s): "
                f"{missing_retire_keys}"
            )


def validate_common_security(root: Path) -> None:
    contract = json.loads((root / "contract/v1.json").read_text(encoding="utf-8"))
    security = contract.get("x-merge-gate-v1", {}).get("common_security")
    if not isinstance(security, dict):
        raise ValueError("common secret-scan contract is absent")
    required = {
        "status": "required-all-profiles",
        "tool": "scripts/secret_scan.py",
        "tool_version": "1.0.0",
        "config": "contract/secret-scan-v1.json",
        "positive_canary": "tests/canaries/secrets/pass.txt",
        "negative_canary_parts": [
            "tests/canaries/secrets/token-prefix.txt",
            "tests/canaries/secrets/token-suffix.txt",
        ],
        "negative_exit": 2,
        "target_scope": "git-tracked-files",
        "target_code_execution": False,
    }
    if any(security.get(key) != value for key, value in required.items()):
        raise ValueError("common secret-scan ownership or canary contract is invalid")
    digest = security.get("config_sha256")
    config = root / security["config"]
    scanner = root / security["tool"]
    config_value = json.loads(config.read_text(encoding="utf-8")) if config.is_file() else None
    canonical_config = json.dumps(
        config_value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode()
    if (
        not isinstance(digest, str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
        or not config.is_file()
        or hashlib.sha256(canonical_config).hexdigest() != digest
        or not scanner.is_file()
    ):
        raise ValueError("common secret-scan tool/config pin is invalid")

    def run_canary(canary_root: Path, canary: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(scanner),
                "--root",
                str(canary_root),
                "--config",
                str(config),
                "--expected-config-sha256",
                digest,
                "--path",
                str(canary),
            ],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )

    positive = root / security["positive_canary"]
    if not positive.is_file():
        raise ValueError("common secret-scan positive canary is missing")
    result = run_canary(root, positive)
    if result.returncode != 0:
        raise ValueError(f"common secret-scan positive canary returned {result.returncode}, expected 0")

    parts = [root / relative for relative in security["negative_canary_parts"]]
    if any(not part.is_file() for part in parts):
        raise ValueError("common secret-scan composed negative canary part is missing")
    for part in parts:
        if run_canary(root, part).returncode != 0:
            raise ValueError("common secret-scan negative canary part is independently credential-shaped")
    composed = b"".join(part.read_bytes().strip() for part in parts)
    with tempfile.TemporaryDirectory(prefix="koios-secret-canary-") as temporary:
        canary_root = Path(temporary)
        negative = canary_root / "composed.txt"
        negative.write_bytes(composed)
        result = run_canary(canary_root, negative)
    if result.returncode != security["negative_exit"]:
        raise ValueError(
            f"common secret-scan negative canary returned {result.returncode}, expected {security['negative_exit']}"
        )
    if "github-token" not in result.stderr:
        raise ValueError("common secret-scan negative canary lacks the expected diagnostic")


def validate_profile_contract(root: Path, *, as_of: dt.datetime | None = None) -> None:
    as_of = as_of or dt.datetime.now(dt.UTC)
    contract = json.loads((root / "contract/v1.json").read_text(encoding="utf-8"))
    if set(contract) != CONTRACT_SECTIONS:
        raise ValueError("platform contract has missing or unknown sections")
    merge_gate = contract.get("x-merge-gate-v1")
    if not isinstance(merge_gate, dict):
        raise ValueError("merge-gate v1 contract is absent")
    expected_workflows = {profile: f".github/workflows/{workflow}" for profile, workflow in PROFILE_WORKFLOWS.items()}
    expected_selection = {
        "authority": "separate-organization-rulesets",
        "target_filter_template": "props.ci_profile:<profile>",
        "assignment_authority": "explicit-user-specified-only",
        "runtime_custom_property_input": False,
        "one_active_required_workflow_per_repository": True,
        "hosted_readback_required": True,
    }
    expected_source_repository_policy = {
        "repository": SOURCE_REPOSITORY,
        "profile_workflow_jobs": "source-guarded",
        "consumer_required_context": "CI / required",
        "hosted_profile_workflow_state": "disabled-in-source-repository",
        "hosted_disable_readback_required": True,
        "ruleset_concurrency_cancel_in_progress": False,
        "internal_workflow": ".github/workflows/continuous-validation.yml",
        "internal_job": "Koios CI / source validation",
        "internal_triggers": ["pull_request", "merge_group", "push-main", "schedule"],
    }
    expected_property = {
        "name": "ci_profile",
        "owner": "organization",
        "type": "single_select",
        "required": True,
        "assignment_mode": "explicit-user-specified",
        "default_value": None,
        "inheritance_permitted": False,
        "empty_value_permitted": False,
        "allowed_values": list(PROFILE_WORKFLOWS),
        "repository_actor_updates": False,
    }
    expected_rulesets = [
        {
            "name": f"Koios CI / {profile} merge gate",
            "branch_target": "~DEFAULT_BRANCH",
            "target_filter": f"props.ci_profile:{profile}",
            "required_workflow": workflow,
            "required_job": "CI / required",
        }
        for profile, workflow in expected_workflows.items()
    ]
    if (
        merge_gate.get("profile_workflows") != expected_workflows
        or merge_gate.get("profile_selection") != expected_selection
        or merge_gate.get("source_repository_policy") != expected_source_repository_policy
        or merge_gate.get("profile_property") != expected_property
        or merge_gate.get("profile_rulesets") != expected_rulesets
        or merge_gate.get("terminal_job") != {"id": "merge", "name": "CI / required"}
    ):
        raise ValueError("merge-gate profile/ruleset contract is not closed")
    expected_ci_owner = {
        "publisher": "organization-required-workflow-terminal",
        "profile_workflows": expected_workflows,
        "job": "merge",
        "required_job": "CI / required",
        "target": "event-head",
        "trusted_metadata_only": False,
    }
    if contract.get("x-required-contexts") != ["CI / required"] or contract.get("x-context-owners") != {
        "CI / required": expected_ci_owner
    }:
        raise ValueError("CI / required is not the only required context, owned by the active profile terminal")
    expected_codex = {
        "review_cadence": "exact-head-final-only",
        "provider_pass_requires_exact_head": True,
        "purchased_credits_enabled": False,
        "automatic_credit_reload": False,
        "usage_overage_permitted": False,
        "quota_exhaustion": "fail-closed-wait-no-provider-pass",
        "hosted_readback_required": True,
    }
    expected_code_quality = {
        "state": "disabled",
        "policy": "permanent-exclusion",
        "observed_control": "Enable Code Quality",
        "context_present": False,
        "configuration_present": False,
        "canary_present": False,
        "organization_repository_access_required": "no-repositories",
        "organization_repository_access_enforcement_required": True,
        "reactivation_permitted": False,
        "replacement": "contract/deterministic-quality-v1.json",
        "observed_on": "2026-07-27",
    }
    expected_toolchain = {
        "control_plane_python": "3.12.13",
        "requirements_file": "requirements-dev.txt",
        "requirements_state": "linux-wheel-lock-hosted-unverified",
        "linux_lockfile": "requirements-dev-linux.lock",
        "immutable_supply_chain_proven": False,
        "required_resolution": [
            "hash-locked-requirements-with-require-hashes",
            "digest-pinned-prebuilt-control-plane-image",
        ],
    }
    expected_dependabot = {
        "current_state": "blocked-no-secret-finalization",
        "paid_ai_exemption_active": False,
        "future_exemption_binding_required": {
            "pull_request_actor": "dependabot[bot]-exact-app-identity",
            "event_sender": "dependabot[bot]-exact-app-identity",
            "event_name": "pull_request",
            "repository": "same-repository-id-and-full-name",
            "pull_request_number": "exact-current-pull-request",
            "head_sha": "exact-current-head",
            "base_sha": "exact-current-base",
            "changed_paths": "dependency-only-full-copy-rename-delete-proof",
        },
        "synthetic_provider_pass_permitted": False,
    }
    code_quality = contract.get("x-github-code-quality-policy")
    code_quality_static = (
        {
            key: value
            for key, value in code_quality.items()
            if key not in {"organization_repository_access_receipt", "billing_cessation_receipt"}
        }
        if isinstance(code_quality, dict)
        else None
    )
    if (
        contract.get("x-codex-policy") != expected_codex
        or code_quality_static != expected_code_quality
        or not isinstance(code_quality, dict)
        or set(code_quality)
        != {
            *expected_code_quality,
            "organization_repository_access_receipt",
            "billing_cessation_receipt",
        }
        or contract.get("x-platform-toolchain-integrity") != expected_toolchain
        or contract.get("x-dependabot-policy") != expected_dependabot
    ):
        raise ValueError("provider cost controls or Dependabot future-exemption bindings are not closed")
    blockers = merge_gate.get("release_blockers")
    deepsource_blocker = "deepsource-retain-or-replace-dispositions-and-ai-review-disabled-readback"
    code_quality_blockers = {
        "github-code-quality-org-no-repositories-enforced-readback",
        "github-code-quality-billing-cessation-readback",
    }
    code_quality_receipts = (
        code_quality.get("organization_repository_access_receipt"),
        code_quality.get("billing_cessation_receipt"),
    )
    if all(receipt is None for receipt in code_quality_receipts):
        required_code_quality_blockers = code_quality_blockers
    elif all(isinstance(receipt, dict) for receipt in code_quality_receipts):
        validate_code_quality_receipt(
            code_quality_receipts[0],
            name="organization repository access",
            surface="organization-code-quality-repository-access",
            expected_state={"repository_access": "no-repositories", "enforced": True},
            as_of=as_of,
        )
        validate_code_quality_receipt(
            code_quality_receipts[1],
            name="billing cessation",
            surface="organization-code-quality-billing",
            expected_state={"billing_state": "ceased", "future_charges": False},
            as_of=as_of,
        )
        required_code_quality_blockers = set()
    else:
        raise ValueError("GitHub Code Quality receipts are incomplete")
    required_blockers = {
        "platform-source-profile-workflows-disabled-readback",
        "profile-ruleset-hosted-readback",
        "untrusted-runtime-evidence-hosted-canary",
        "runtime-output-bounded-supervisor-hosted-canary",
        "protected-affected-test-supervisor-canary",
        "mypy-adoption-ratchet-hosted-canary",
        "first-critical-consumer-test-policy-v1-migration",
        "first-critical-consumer-python-manifest-v1-migration",
        "coderabbit-cost-controls-hosted-readback",
        "codex-cost-controls-hosted-readback",
        "deepsource-ai-cost-controls-hosted-readback",
        "trusted-same-run-source-attestation-adapter-wiring",
        "complete-graphql-equivalent-review-thread-resolution-readback",
        "immutable-workflow-promoter-identities",
        "exact-label-invalidation-same-sha-lifecycle-controller",
        "complete-same-pr-head-run-inventory-no-newer-failure",
        "github-native-transactional-single-flight-across-hosted-runners",
        "node-corepack-manager-artifact-digests",
        "powershell-pester-artifact-digest",
        "node-test-manifest-protected-base-comparison",
        "consumer-test-policy-template-required-fields",
        "hash-locked-platform-toolchain-or-digest-pinned-image",
    }
    if (
        merge_gate.get("release_status") != "NOT READY"
        or not isinstance(blockers, list)
        or not (required_blockers | required_code_quality_blockers) <= set(blockers)
        or bool(code_quality_blockers & set(blockers)) != bool(required_code_quality_blockers)
    ):
        raise ValueError("merge-gate release blockers omit required hosted or consumer migration proof")
    if deepsource_blocker not in blockers or any(
        isinstance(blocker, str) and "deepsource" in blocker.lower() and "retir" in blocker.lower()
        for blocker in blockers
    ):
        raise ValueError(
            "DeepSource release remains blocked on retain-or-replace dispositions and AI Review disabled readback"
        )


REVIEW_LANES = ("deterministic", "security", "runtime-evidence", "coverage")
REVIEW_JOBS: dict[str, tuple[str, str, tuple[str, ...], tuple[str, ...]]] = {
    "codex-evidence": (
        "Koios CI / Codex evidence",
        "Read live Codex evidence for the exact head",
        ("codex",),
        (),
    ),
    # A re-run keeps results that passed earlier, so the last job reads the review again.
    "findings-resolved": (
        "Koios CI / findings resolved",
        "Recheck the review and require resolved findings",
        ("codex", "threads"),
        ("codex-evidence",),
    ),
}


# One CPU, no Docker and a 15-minute limit, for a third of the price. Only jobs
# that never build, test or scan target code may use it.
SMALL_RUNNER = "ubuntu-slim"
SMALL_JOBS = {"fast-scope", "final-candidate", *REVIEW_JOBS, "merge"}
ADMISSION_STEP = {
    "name": "Enforce authoritative final-candidate admission",
    "shell": "bash",
    "run": """if [[ '${{ needs.fast-scope.outputs.admitted }}' != 'true' ]]; then
  echo "Final candidate blocked: ${{ needs.fast-scope.outputs.blocker }}" >&2
  exit 1
fi
if [[ '${{ needs.fast-scope.outputs.draft }}' != 'false' && '${{ github.run_attempt }}' == '1' ]]; then
  echo "Draft: only the fast checks ran. Mark it ready, wait for the Codex review, then re-run the failed jobs." >&2
  exit 1
fi
echo "Exact-head final candidate admitted"
""",
}


def expected_review_job(job_id: str) -> dict[str, Any]:
    """Return the only accepted shape of a job that may hold the read-only token."""
    name, title, readers, reviews = REVIEW_JOBS[job_id]
    lanes = [*REVIEW_LANES, *reviews]
    return {
        "name": name,
        "needs": ["fast-scope", "final-candidate", *lanes],
        "if": " && ".join(
            [
                SOURCE_JOB_GUARD,
                "needs.final-candidate.result == 'success'",
                "needs.final-candidate.outputs.admitted == 'true'",
                *[f"needs.{lane}.result == 'success'" for lane in lanes],
            ]
        ),
        "runs-on": SMALL_RUNNER,
        "timeout-minutes": 5,
        "permissions": dict.fromkeys(("actions", "contents", "pull-requests"), "read"),
        "steps": [
            {
                "name": "Check out immutable platform source",
                "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "with": {
                    "repository": "${{ job.workflow_repository }}",
                    "ref": "${{ job.workflow_sha }}",
                    "path": "platform",
                    "persist-credentials": False,
                },
            },
            {
                "name": "Set up pinned Python",
                "uses": "actions/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97",
                "with": {"python-version": "3.12.13"},
            },
            {
                "name": title,
                "shell": "bash",
                "env": {
                    "GITHUB_TOKEN": "${{ github.token }}",
                    "PLATFORM_WORKFLOW_SHA": "${{ job.workflow_sha }}",
                    "PLATFORM_WORKFLOW_PATH": "${{ job.workflow_file_path }}",
                },
                "run": "".join(
                    f"python -I -B platform/scripts/review_evidence.py --reader {reader}\n" for reader in readers
                ),
            },
        ],
    }


LOCKED_INSTALL = (
    "python -I -m pip --isolated install --disable-pip-version-check --only-binary=:all: "
    "--require-hashes --force-reinstall --requirement "
)
LINUX_LOCK = "requirements-dev-linux.lock"


def validate_toolchain_lock(root: Path) -> None:
    """Require one exact wheel digest per package and preserve every direct tool pin."""
    lock = root / LINUX_LOCK
    if lock.is_symlink() or not lock.is_file():
        raise ValueError(f"missing platform wheel lock: {lock}")
    pins: dict[str, str] = {}
    for line in lock.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([a-z0-9]+(?:-[a-z0-9]+)*)==([0-9]+(?:\.[0-9]+)*) --hash=sha256:[0-9a-f]{64}", line)
        if not match or match[1] in pins:
            raise ValueError("invalid or duplicate platform wheel pin")
        pins[match[1]] = match[2]
    for line in (root / "requirements-dev.txt").read_text(encoding="utf-8").splitlines():
        name, sep, version = line.partition("==")
        if not sep or pins.get(re.sub(r"[-_.]+", "-", name).lower()) != version:
            raise ValueError("platform wheel lock differs from direct requirements")


def _affected_test_stop_is_closed(step: dict[str, Any]) -> bool:
    """Affected-test selection has no authority. Only the full-suite profile may pass without it."""
    return step.get("if") == "needs.fast-scope.outputs.profile != 'python'" and str(
        step.get("run", "")
    ).rstrip().endswith("exit 1")


def _check_gate_header(workflow: dict[str, Any], profile: str) -> None:
    """Pin the name, triggers, permissions, profile and concurrency."""
    events = workflow.get("on")
    if workflow.get("name") != PROFILE_WORKFLOW_NAMES[profile]:
        raise ValueError("merge gate has an unstable profile-qualified workflow name")
    if events != {"pull_request": None, "merge_group": None}:
        raise ValueError("source-bound merge gate must use only unfiltered pull_request and merge_group")
    if workflow.get("permissions") != {"contents": "read"}:
        raise ValueError("merge gate default permissions must be read-only")
    if workflow.get("env") != {"CI_PLATFORM_PROFILE": profile}:
        raise ValueError("merge gate profile does not match its immutable source path")
    if f"merge-gate-v1-{profile}-" not in str(workflow.get("concurrency", {}).get("group", "")):
        raise ValueError("merge gate concurrency is not profile-scoped")
    if "cancel-in-progress" in workflow.get("concurrency", {}):
        raise ValueError("ruleset workflow must not configure cancel-in-progress")


def _closed_gate_jobs(workflow: dict[str, Any]) -> dict[str, Any]:
    """Return the closed job set after checking guards and the control-plane Python."""
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or set(jobs) != REQUIRED_JOBS:
        raise ValueError("merge gate job topology is not closed")
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            raise ValueError("merge gate has malformed job")
        if not source_job_is_suppressed(job.get("if")):
            raise ValueError(f"merge gate job {job_id} lacks the fail-closed source repository guard")
    setup_python_steps = [
        step
        for job in jobs.values()
        if isinstance(job, dict)
        for step in job.get("steps", [])
        if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/setup-python@")
    ]
    if not setup_python_steps or any(
        step.get("with", {}).get("python-version") != "3.12.13" for step in setup_python_steps
    ):
        raise ValueError("merge gate control-plane Python patch version is not immutable")
    return jobs


def _check_gate_toolchain_and_scope(jobs: dict[str, Any]) -> None:
    """Require locked tools and one source-owned policy decision."""
    for lane in ("fast-deterministic", "deterministic", "security", "runtime-evidence", "coverage"):
        installs = [step for step in jobs[lane]["steps"] if str(step.get("name", "")).startswith("Install pinned ")]
        expected = LOCKED_INSTALL + "platform/" + LINUX_LOCK + "\npython -I -m pip check"
        if len(installs) != 1 or installs[0] != {
            "name": {
                "fast-deterministic": "Install pinned platform-only fast tools",
                "coverage": "Install pinned verifier-only dependencies",
                "runtime-evidence": "Install pinned runtime supervisor dependencies",
            }.get(lane, "Install pinned platform runner dependencies"),
            "shell": "bash",
            "run": expected + "\n",
        }:
            raise ValueError(f"{lane} requires the locked platform toolchain")
    selected_profile = jobs["fast-scope"].get("outputs", {}).get("profile")
    if "strategy" in jobs["deterministic"] or selected_profile != "${{ steps.scope.outputs.profile }}":
        raise ValueError("merge gate must select one source-owned profile")
    policy_steps = [
        step
        for step in jobs["fast-scope"].get("steps", [])
        if isinstance(step, dict) and "merge_gate_policy.py" in str(step.get("run", ""))
    ]
    if len(policy_steps) != 1:
        raise ValueError("merge gate does not execute the authoritative policy model")


def _check_admission(jobs: dict[str, Any]) -> None:
    """Stop the first attempt of a draft with a failure, so that a re-run repeats it."""
    if jobs["final-candidate"].get("steps") != [ADMISSION_STEP]:
        raise ValueError("final-candidate admission differs from the closed one")
    outputs = jobs["fast-scope"].get("outputs", {})
    if any(outputs.get(name) != f"${{{{ steps.scope.outputs.{name} }}}}" for name in ("admitted", "blocker", "draft")):
        raise ValueError("final-candidate admission does not read the authoritative scope")
    for job_id, job in jobs.items():
        if job.get("runs-on") != (SMALL_RUNNER if job_id in SMALL_JOBS else "ubuntu-24.04"):
            raise ValueError(f"merge gate job {job_id} uses an unexpected runner")


def _check_fast_lane(fast_job: dict[str, Any]) -> None:
    """Keep the always-on lane bounded and closed."""
    fast_raw = json.dumps(fast_job, sort_keys=True)
    fast_step_names = [step.get("name") for step in fast_job.get("steps", []) if isinstance(step, dict)]
    expected_fast_step_names = [
        "Check out immutable platform source",
        "Check out exact untrusted target",
        "Set up pinned Python",
        "Install pinned platform-only fast tools",
        "Run bounded format lint and protected manifest validation",
        "Scan all tracked bytes for secrets",
        "Fail closed pending protected affected-test supervisor canary",
    ]
    forbidden_fast_commands = (
        "run_isolated_runtime.py",
        "run_test_policy.py",
        "python -m bandit",
        "pip-audit",
        "target/requirements",
        "node_modules",
        "python -m pytest",
        "invoke-pester",
    )
    if (
        fast_job.get("needs") != "fast-scope"
        or fast_job.get("if") != f"{SOURCE_JOB_GUARD} && needs.fast-scope.result == 'success'"
        or "final-candidate" in fast_raw
        or "profile_runner.py --execute" not in fast_raw
        or "--lane deterministic" not in fast_raw
        or "secret_scan.py" not in fast_raw
        or "pending protected affected-test supervisor canary" not in fast_raw
        or not _affected_test_stop_is_closed(fast_job["steps"][-1])
        or fast_step_names != expected_fast_step_names
        or any(command in fast_raw.lower() for command in forbidden_fast_commands)
    ):
        raise ValueError("always-on fast deterministic lane is not fail-closed and scope-bound")


def _check_heavy_lanes(jobs: dict[str, Any]) -> None:
    """Bind every quality lane to admission, the platform SHA and the exact head."""
    for job_id in REVIEW_LANES:
        job = jobs[job_id]
        if (
            "final-candidate" not in job.get("needs", [])
            or "needs.final-candidate.result == 'success'" not in str(job.get("if", ""))
            or "needs.final-candidate.outputs.admitted == 'true'" not in str(job.get("if", ""))
        ):
            raise ValueError("heavy profile execution is not final-candidate gated")
        steps = job.get("steps", [])
        platform_steps = [
            step for step in steps if isinstance(step, dict) and step.get("with", {}).get("path") == "platform"
        ]
        if len(platform_steps) != 1 or platform_steps[0].get("with") != {
            "repository": "${{ job.workflow_repository }}",
            "ref": "${{ job.workflow_sha }}",
            "path": "platform",
            "persist-credentials": False,
        }:
            raise ValueError("immutable platform source checkout is not bound to job.workflow_sha")
        target_steps = [
            step for step in steps if isinstance(step, dict) and step.get("with", {}).get("path") == "target"
        ]
        if len(target_steps) != 1 or target_steps[0].get("with") != {
            "ref": "${{ needs.fast-scope.outputs.head_sha }}",
            "fetch-depth": 0,
            "path": "target",
            "persist-credentials": False,
        }:
            raise ValueError("profile execution target is not bound to the exact event head")
    for job_id in REVIEW_JOBS:
        if jobs[job_id] != expected_review_job(job_id):
            raise ValueError(f"merge gate job {job_id} is not the closed read-only review reader")


POLICY_NON_REGRESSION_STEP = {
    "name": "Enforce protected-base CI policy non-regression",
    "shell": "bash",
    "working-directory": "target",
    "env": {
        "BASE_SHA": "${{ needs.fast-scope.outputs.base_sha }}",
        "HEAD_SHA": "${{ needs.fast-scope.outputs.head_sha }}",
    },
    "run": (
        "python -E -s -B ../platform/scripts/policy_non_regression.py "
        '--base-sha "$BASE_SHA" --head-sha "$HEAD_SHA" '
        '--output "$RUNNER_TEMP/ci-platform-policy/non-regression-summary.json"'
    ),
}


def _check_profile_lanes(jobs: dict[str, Any]) -> None:
    """Require the authoritative deterministic, review and security steps."""
    # It must run before anything from the target can touch the checkout.
    if jobs["deterministic"].get("steps", [])[4:5] != [POLICY_NON_REGRESSION_STEP]:
        raise ValueError("deterministic lane does not enforce the protected-base policy floor")
    runner_steps = [
        step
        for step in jobs["deterministic"].get("steps", [])
        if isinstance(step, dict) and step.get("name") == "Run deterministic profile"
    ]
    if (
        len(runner_steps) != 1
        or "profile_runner.py --execute" not in str(runner_steps[0].get("run", ""))
        or "--lane deterministic" not in str(runner_steps[0].get("run", ""))
    ):
        raise ValueError("profile execution is not authoritatively wired")
    security_steps = jobs["security"].get("steps", [])
    required_security = [
        step
        for step in security_steps
        if isinstance(step, dict) and step.get("name") == "Run required security profile"
    ]
    not_applicable_security = [
        step
        for step in security_steps
        if isinstance(step, dict) and step.get("name") == "Record explicit security not-applicable"
    ]
    if (
        len(required_security) != 1
        or "--lane security" not in str(required_security[0].get("run", ""))
        or len(not_applicable_security) != 1
        or "not-applicable" not in str(not_applicable_security[0].get("run", ""))
    ):
        raise ValueError("merge gate security applicability handling is incomplete")


COMPLETION_ACCEPTANCE_STEP = {
    "name": "Fail closed unless the protected base accepts forgeable test completion",
    "shell": "bash",
    "env": {
        "CI_PROFILE": "${{ needs.fast-scope.outputs.profile }}",
        "BASE_SHA": "${{ needs.fast-scope.outputs.base_sha }}",
    },
    "run": (
        "python -E -s -B platform/scripts/completion_acceptance.py "
        '--root target --base-sha "$BASE_SHA" --profile "$CI_PROFILE"'
    ),
}


def _check_runtime_lanes(jobs: dict[str, Any]) -> None:
    """Require fresh verification of isolated runtime evidence."""
    runtime_raw = json.dumps(jobs["runtime-evidence"], sort_keys=True)
    coverage_raw = json.dumps(jobs["coverage"], sort_keys=True)
    if (
        "run_isolated_runtime.py" not in runtime_raw
        or "upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a" not in runtime_raw
        or "/var/run/docker.sock" in runtime_raw
        or "python -I -B platform/scripts/verify_runtime_evidence.py" not in coverage_raw
        or "download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c" not in coverage_raw
    ):
        raise ValueError("isolated runtime evidence is not fresh-verified and fail-closed")
    if jobs["coverage"].get("steps", [])[-1:] != [COMPLETION_ACCEPTANCE_STEP]:
        raise ValueError("coverage lane does not end with the protected-base completion acceptance")


def _check_terminal(terminal: dict[str, Any]) -> None:
    """Require one terminal job that rejects every non-success result."""
    if set(terminal) != {"name", "needs", "if", "runs-on", "timeout-minutes", "permissions", "steps"}:
        raise ValueError("terminal gate job has unexpected or missing settings")
    if terminal.get("name") != "CI / required" or terminal.get("if") != f"{SOURCE_JOB_GUARD} && always()":
        raise ValueError("merge gate has no stable fail-closed terminal job")
    terminal_needs = terminal.get("needs", [])
    if set(terminal_needs) != REQUIRED_JOBS - {"merge"}:
        raise ValueError("terminal gate does not consume every admission lane")
    terminal_steps = terminal.get("steps", [])
    expected_terminal_assertions = {f"test '${{{{ needs.{job_id}.result }}}}' = success" for job_id in terminal_needs}
    expected_terminal_assertions.add("test '${{ needs.final-candidate.outputs.admitted }}' = true")
    if (
        len(terminal_steps) != 1
        or not isinstance(terminal_steps[0], dict)
        or set(terminal_steps[0]) != {"name", "shell", "run"}
        or terminal_steps[0].get("name") != "Enforce one stable fail-closed admission result"
        or terminal_steps[0].get("shell") != "bash"
        or {line.strip() for line in str(terminal_steps[0].get("run", "")).splitlines() if line.strip()}
        != expected_terminal_assertions
    ):
        raise ValueError("terminal gate aggregation does not reject every non-success result and admitted=false")


def _check_gate_capabilities(raw: str, jobs: dict[str, Any]) -> None:
    """Reject secrets, writes, mutable actions and any token outside the review jobs."""
    # The closed review jobs above are the only place that may read the job token.
    if raw.count("github.token") != len(REVIEW_JOBS):
        raise ValueError("untrusted merge gate contains forbidden capability: github.token")
    forbidden_capabilities = (
        "secrets.",
        "statuses: write",
        "checks: write",
        "pull_request_target",
        "workflow_dispatch",
        "props.ci_profile",
        # It would report a failed evidence job to the terminal job as a success.
        "continue-on-error",
    )
    for forbidden in forbidden_capabilities:
        if forbidden in raw:
            raise ValueError(f"untrusted merge gate contains forbidden capability: {forbidden}")
    for job in jobs.values():
        if not isinstance(job, dict):
            raise ValueError("merge gate has malformed job")
        permissions = job.get("permissions")
        if not isinstance(permissions, dict) or any(value not in {"read", "none"} for value in permissions.values()):
            raise ValueError("untrusted merge gate job has non-read permission")
        for step in job.get("steps", []):
            if not isinstance(step, dict) or "uses" not in step:
                continue
            reference = str(step["uses"])
            if reference.startswith("./"):
                raise ValueError("untrusted merge gate may not use local actions")
            if "@" not in reference or not SHA.fullmatch(reference.rsplit("@", 1)[1]):
                raise ValueError("merge gate action is not full-SHA pinned")


def _continuous_steps(root: Path) -> list[Any]:
    """Return the steps of the single source repository gate."""
    continuous = load_yaml(root / ".github/workflows/continuous-validation.yml")
    continuous_events = continuous.get("on")
    expected_continuous_events = {
        "pull_request": None,
        "merge_group": None,
        "push": {"branches": ["main"]},
        "schedule": [{"cron": "17 3 * * *"}],
    }
    if continuous_events != expected_continuous_events:
        raise ValueError("continuous validation must cover source pull requests, merge groups, main, and schedule")
    if continuous.get("name") in set(PROFILE_WORKFLOW_NAMES.values()):
        raise ValueError("continuous validation must not impersonate merge admission")
    continuous_jobs = continuous.get("jobs", {})
    if not isinstance(continuous_jobs, dict) or set(continuous_jobs) != {"validation"}:
        raise ValueError("continuous validation must remain the single source repository gate")
    continuous_job = continuous_jobs.get("validation", {})
    if not isinstance(continuous_job, dict) or continuous_job.get("name") != "Koios CI / source validation":
        raise ValueError("continuous validation has no stable source repository job")
    steps = continuous_job.get("steps", [])
    if not isinstance(steps, list):
        raise ValueError("continuous validation has no stable source repository job")
    return steps


def _check_continuous_runtime(continuous_steps: list[Any]) -> None:
    """Require the pinned interpreter, hash-locked tools and structural validation."""
    setup_steps = [
        step for step in continuous_steps if isinstance(step, dict) and step.get("name") == "Set up pinned Python"
    ]
    install_steps = [
        step
        for step in continuous_steps
        if isinstance(step, dict) and step.get("name") == "Install pinned validation dependencies"
    ]
    validate_steps = [
        step
        for step in continuous_steps
        if isinstance(step, dict) and step.get("name") == "Validate immutable platform contract"
    ]
    integrity_steps = [
        step
        for step in continuous_steps
        if isinstance(step, dict) and step.get("name") == "Verify validation dependency integrity"
    ]
    if (
        len(setup_steps) != 1
        or setup_steps[0].get("with", {}).get("python-version") != "3.12.13"
        or len(install_steps) != 1
        or install_steps[0]
        != {
            "name": "Install pinned validation dependencies",
            "shell": "bash",
            "run": LOCKED_INSTALL + LINUX_LOCK,
        }
        or len(integrity_steps) != 1
        or integrity_steps[0].get("run") != "python -I -m pip check"
        or len(validate_steps) != 1
    ):
        raise ValueError("continuous validation does not provision its pinned structural runtime")


def _check_continuous_commands(continuous_steps: list[Any]) -> None:
    """Require every substantive source check in both plugin modes."""
    expected_source_commands = {
        "Reject generated workflow drift": "python scripts/generate_merge_gate_profiles.py --root . --check",
        "Validate immutable platform contract": "python scripts/validate_ci_platform_v1.py --root .",
        "Lint platform source": "python -m ruff check . --no-cache",
        "Check platform formatting": "python -m ruff format --check . --no-cache",
        "Type-check all platform scripts": "python -m mypy scripts --ignore-missing-imports",
        "Test platform with plugins auto-loaded": (
            'python -B -m pytest tests -q -n 2 -k "not test_complete_platform_suite_runs_in_each_plugin_mode"'
        ),
        "Test platform with plugins disabled": (
            "python -B -m pytest tests -q -p xdist.plugin -n 2 "
            '-k "not test_complete_platform_suite_runs_in_each_plugin_mode"'
        ),
    }
    source_steps_by_name = {
        step.get("name"): step
        for step in continuous_steps
        if isinstance(step, dict) and isinstance(step.get("name"), str)
    }
    if any(
        source_steps_by_name.get(name, {}).get("run") != command for name, command in expected_source_commands.items()
    ):
        raise ValueError("continuous validation omits substantive source repository checks")
    if "env" in source_steps_by_name["Test platform with plugins auto-loaded"] or source_steps_by_name[
        "Test platform with plugins disabled"
    ].get("env") != {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}:
        raise ValueError("continuous validation pytest plugin matrix is incomplete")


def _check_read_only(workflow: dict[str, Any], name: str) -> None:
    """Allow no workflow a write permission or a trigger that runs with more trust."""
    privileged = {"pull_request_target", "workflow_run", "workflow_call"} & workflow_event_names(workflow.get("on"))
    if privileged:
        raise ValueError(f"workflow uses a privileged trigger: {name}: {sorted(privileged)}")
    scopes = [workflow.get("permissions"), *(job.get("permissions", {}) for job in workflow["jobs"].values())]
    # The default token may write, so every workflow must state its permissions.
    if any(not isinstance(scope, dict) or not set(scope.values()) <= {"read", "none"} for scope in scopes):
        raise ValueError(f"workflow permissions are not explicitly read-only: {name}")


def _check_source_admission(root: Path) -> None:
    """Allow no other workflow to run source events in this repository."""
    source_triggers = {"pull_request", "merge_group", "push", "schedule"}
    internal_source_workflow = "continuous-validation.yml"
    workflow_directory = root / ".github" / "workflows"
    if any(workflow_directory.glob("*.yaml")):
        raise ValueError("workflow files must end in .yml, because the other checks read only those")
    for candidate_path in sorted(workflow_directory.glob("*.yml")):
        candidate = load_yaml(candidate_path)
        candidate_jobs = candidate.get("jobs")
        if not isinstance(candidate_jobs, dict):
            raise ValueError(f"workflow has malformed jobs: {candidate_path.name}")
        for job_id, job in candidate_jobs.items():
            if not isinstance(job, dict):
                raise ValueError(f"workflow has malformed job: {candidate_path.name}:{job_id}")
            job_env = job.get("env", {})
            if not isinstance(job_env, dict):
                raise ValueError(f"workflow job env is malformed: {candidate_path.name}:{job_id}")
            for name, value in job_env.items():
                raw = str(value)
                if job_env_uses_unavailable_context(raw):
                    raise ValueError(
                        f"workflow context is unavailable at job-level env scope: {candidate_path.name}:{job_id}:{name}"
                    )
        _check_read_only(candidate, candidate_path.name)
        candidate_event_names = workflow_event_names(candidate.get("on"))
        if not source_triggers & candidate_event_names:
            continue
        if candidate_path.name == internal_source_workflow:
            continue
        if any(
            not isinstance(job, dict) or not source_job_is_suppressed(job.get("if")) for job in candidate_jobs.values()
        ):
            raise ValueError(
                "continuous validation is not the sole source repository admission-capable gate: "
                f"{candidate_path.name} has an unsuppressed source-triggered job"
            )


# The checks above explain what each job must do. This digest also stops a change
# they do not foresee, such as a disabled step or another shell. Update it only
# with a reviewed change to the gate jobs, which are the same in every profile.
REVIEWED_GATE_JOBS_SHA256 = "b6afb1cf90ada2378c3f7383cfdb55186df66f524ad599fe9d7afe4e8d5fdd7b"


def _check_reviewed_jobs(workflow: dict[str, Any]) -> None:
    if set(workflow) != {"name", "on", "permissions", "env", "concurrency", "jobs"}:
        raise ValueError("merge gate has unexpected or missing workflow settings")
    digest = hashlib.sha256(json.dumps(workflow["jobs"], sort_keys=True).encode("utf-8")).hexdigest()
    if digest != REVIEWED_GATE_JOBS_SHA256:
        raise ValueError(f"merge gate jobs differ from the reviewed ones: {digest}")


def _validate_merge_gate(path: Path, profile: str) -> None:
    workflow = load_yaml(path)
    _check_gate_header(workflow, profile)
    jobs = _closed_gate_jobs(workflow)
    _check_gate_toolchain_and_scope(jobs)
    _check_admission(jobs)
    _check_fast_lane(jobs["fast-deterministic"])
    _check_heavy_lanes(jobs)
    _check_profile_lanes(jobs)
    _check_runtime_lanes(jobs)
    _check_terminal(jobs["merge"])
    _check_gate_capabilities(path.read_text(encoding="utf-8").lower(), jobs)
    _check_reviewed_jobs(workflow)


def validate_workflow(root: Path) -> None:
    if not (root / "scripts/merge_gate_policy.py").is_file() or not (root / "scripts/profile_runner.py").is_file():
        raise ValueError("authoritative merge-gate scripts are missing")
    validate_toolchain_lock(root)
    for profile, filename in PROFILE_WORKFLOWS.items():
        _validate_merge_gate(root / ".github" / "workflows" / filename, profile)
    for generated_path, expected in generated_workflows(root).items():
        if not generated_path.is_file() or generated_path.read_text(encoding="utf-8") != expected:
            raise ValueError(f"generated merge-gate workflow drift: {generated_path.name}")

    continuous_steps = _continuous_steps(root)
    _check_continuous_runtime(continuous_steps)
    _check_continuous_commands(continuous_steps)
    _check_source_admission(root)


def validate_quality_map(root: Path) -> None:
    quality = json.loads((root / "contract/deterministic-quality-v1.json").read_text(encoding="utf-8"))
    exclusion = quality.get("github_code_quality")
    if exclusion != {
        "enabled": False,
        "policy": "permanent-exclusion",
        "contexts": [],
        "workflows": [],
        "extensions": [],
        "configurations": [],
        "canaries": [],
        "organization_repository_access_required": "no-repositories",
        "organization_repository_access_enforcement_required": True,
        "reactivation_permitted": False,
    }:
        raise ValueError("GitHub Code Quality exclusion is not permanent and empty")
    classes = quality.get("classes")
    if not isinstance(classes, dict) or set(classes) != QUALITY_CLASSES:
        raise ValueError("deterministic quality map does not cover every severe class")
    for name, entry in classes.items():
        if not isinstance(entry, dict):
            raise ValueError(f"quality class {name} is malformed")
        owner = entry.get("owner")
        if owner == "native-only":
            raise ValueError(f"quality class {name} is native-only")
        if not isinstance(owner, dict):
            raise ValueError(f"quality class {name} has no owner")
        if owner.get("tool") not in PRODUCTION_STATIC_POLICY:
            raise ValueError(f"quality class {name} has an unapproved owner")
        for key in ("package", "command", "config", "rule", "version"):
            if not isinstance(owner.get(key), str) or not owner[key].strip():
                raise ValueError(f"quality class {name} lacks enforced {key}")
        expected_package = "ruff" if owner["tool"] == "ruff" else "mypy"
        expected_policy = PRODUCTION_STATIC_POLICY[owner["tool"]]
        if (
            owner["package"] != expected_package
            or owner["command"] != expected_policy["command"]
            or owner["config"] != expected_policy["config"]
            or not re.fullmatch(r"\d+\.\d+\.\d+", owner["version"])
        ):
            raise ValueError(f"quality class {name} has an invalid executable version binding")
        for key in ("positive_canary", "negative_canary"):
            fixture = entry.get(key)
            if not isinstance(fixture, str) or not fixture.strip():
                raise ValueError(f"quality class {name} lacks {key}")
            candidate = (root / fixture).resolve()
            if root.resolve() not in candidate.parents or not candidate.is_file():
                raise ValueError(f"quality class {name} {key} is unavailable: {fixture}")
    run_quality_canaries(root, root / "contract/deterministic-quality-v1.json")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--as-of")
    args = parser.parse_args()
    try:
        raw_as_of = args.as_of or dt.datetime.now(dt.UTC).isoformat()
        as_of = dt.datetime.fromisoformat(raw_as_of.replace("Z", "+00:00"))
        if as_of.tzinfo is None:
            raise ValueError("--as-of must include a timezone")
        validate_workflow(args.root)
        validate_profile_contract(args.root, as_of=as_of)
        validate_first_release_scope(json.loads((args.root / "contract/v1.json").read_text(encoding="utf-8")))
        validate_consumer_test_policy_template(args.root)
        validate_consumer_quality_debt_template(args.root)
        validate_supported_release_manifest_contract(args.root)
        validate_runtime_completion_supervisor_contract(args.root)
        validate_common_security(args.root)
        validate_quality_map(args.root)
        validate_publication_boundary(args.root)
    except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print("LOCAL STRUCTURAL VALIDATION ONLY: independent hosted/evidence review remains required")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
