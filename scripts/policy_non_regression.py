"""Reject consumer CI policy/config changes that weaken the protected base."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import tomllib
from collections.abc import Mapping
from typing import Any

import yaml
from evaluate_coverage import CoveragePolicy, load_policy, load_policy_bytes
from test_policy import (
    canonical_policy_digest,
    parse_policy_bytes,
    validate_test_policy,
)
from verify_runtime_evidence import NODE_POLICY_PATH, validate_node_policy

FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
QUALITY_DEBT_PATH = "quality_debt.yml"
TEST_POLICY_PATH = ".github/ci-platform-test-policy.json"
MAX_POLICY_BYTES = 256 * 1024
EXACT_PROTECTED_CONFIGS = frozenset(
    {
        ".bandit",
        ".mypy.ini",
        ".ruff.toml",
        ".semgrep.yml",
        ".semgrep.yaml",
        "bandit.yaml",
        "bandit.yml",
        "mypy.ini",
        "pytest.ini",
        "ruff.toml",
        "scripts/install_hooks.py",
        "scripts/sync_venvs.sh",
        "setup.cfg",
        "tox.ini",
    }
)
PYPROJECT_PROTECTED_TOOLS = frozenset(
    {
        "bandit",
        "coverage",
        "mypy",
        "pytest",
        "pytest.ini_options",
        "ruff",
        "semgrep",
    }
)


class UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""


def _construct_unique_mapping(
    loader: UniqueKeyLoader,
    node: yaml.nodes.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    result: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in result:
            raise ValueError(f"duplicate YAML key: {key}")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _load_yaml_mapping(raw: bytes, name: str) -> dict[str, Any]:
    if len(raw) > MAX_POLICY_BYTES:
        raise ValueError(f"{name} exceeds the policy size limit")
    try:
        decoded = raw.decode("utf-8")
        value = yaml.load(decoded, Loader=UniqueKeyLoader)
    except (UnicodeDecodeError, yaml.YAMLError) as error:
        raise ValueError(f"{name} is not valid UTF-8 YAML") from error
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be a mapping")
    return {str(key): item for key, item in value.items()}


def _git(root: pathlib.Path, *arguments: str) -> bytes:
    environment = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    result = subprocess.run(
        ["git", "--no-replace-objects", *arguments], cwd=root, check=False, capture_output=True, env=environment
    )
    if result.returncode != 0:
        raise ValueError("the exact Git objects of this pull request are unavailable")
    return result.stdout


def _tree(root: pathlib.Path, sha: str, *paths: str) -> dict[str, tuple[str, str]]:
    """Map the tracked paths of one exact commit to their mode and object."""
    if not FULL_SHA.fullmatch(sha):
        raise ValueError("protected-base or head SHA is malformed")
    entries: dict[str, tuple[str, str]] = {}
    recursive = () if paths else ("-r",)
    for record in _git(root, "ls-tree", "-z", "--full-tree", *recursive, sha, "--", *paths).split(b"\0")[:-1]:
        header, name = record.split(b"\t", 1)
        mode, _, oid = header.decode("ascii").split()
        entries[os.fsdecode(name)] = (mode, oid)
    return entries


def _git_blob(
    root: pathlib.Path,
    sha: str,
    relative: str,
    *,
    required: bool,
) -> bytes | None:
    """Read one policy file from an exact commit, never from the checkout.

    Attributes of the target can change what a checkout writes to disk.
    """
    entry = _tree(root, sha, relative).get(relative)
    if entry is None:
        if required:
            raise ValueError(f"commit {sha[:12]} has no readable {relative}")
        return None
    mode, oid = entry
    if mode not in {"100644", "100755"}:
        raise ValueError(f"{relative} must be an ordinary tracked file")
    if int(_git(root, "cat-file", "-s", oid)) > MAX_POLICY_BYTES:
        raise ValueError(f"{relative} exceeds the policy size limit")
    return _git(root, "cat-file", "blob", oid)


def validate_checkout(root: pathlib.Path, head_sha: str) -> None:
    """Require the files on disk to be the committed ones.

    Later steps test, scan and lint the checkout, while reviewers and the next
    protected base see the commit. Only a line ending may differ.
    """
    if _git(root, "rev-parse", "HEAD").decode("ascii").strip() != head_sha:
        raise ValueError("the checkout is not the exact pull-request head")
    for relative, (mode, oid) in _tree(root, head_sha).items():
        path = root / relative
        if mode == "160000":
            continue
        if mode == "120000":
            raw = os.fsencode(os.readlink(path)) if path.is_symlink() else None
        else:
            raw = path.read_bytes() if path.is_file() and not path.is_symlink() else None
        if raw is None:
            raise ValueError(f"checkout differs from the commit: {relative!r}")
        if hashlib.sha1(b"blob %d\0" % len(raw) + raw, usedforsecurity=False).hexdigest() == oid:
            continue
        committed = _git(root, "cat-file", "blob", oid)
        if raw.replace(b"\r\n", b"\n") != committed.replace(b"\r\n", b"\n"):
            raise ValueError(f"checkout differs from the commit: {relative!r}")


def _set_non_regression(
    base: list[str],
    head: list[str],
    *,
    field: str,
    reversed_strength: bool = False,
) -> None:
    base_set = set(base)
    head_set = set(head)
    removed = sorted((head_set - base_set) if reversed_strength else (base_set - head_set))
    if removed:
        direction = "added weakening entries" if reversed_strength else "removed protected entries"
        raise ValueError(f"{field} {direction}: {removed}")


def validate_test_policy_non_regression(
    base_raw: bytes,
    head_raw: bytes,
    *,
    root: pathlib.Path,
) -> tuple[str, str]:
    base = validate_test_policy(parse_policy_bytes(base_raw), root=root)
    head = validate_test_policy(parse_policy_bytes(head_raw), root=root)
    _set_non_regression(base["test_roots"], head["test_roots"], field="test_roots")
    _set_non_regression(
        base["coverage_sources"],
        head["coverage_sources"],
        field="coverage_sources",
    )
    _set_non_regression(
        base["marker_exclusions"],
        head["marker_exclusions"],
        field="marker_exclusions",
        reversed_strength=True,
    )
    _set_non_regression(
        base["registered_markers"],
        head["registered_markers"],
        field="registered_markers",
    )
    _set_non_regression(
        base["disabled_plugins"],
        head["disabled_plugins"],
        field="disabled_plugins",
        reversed_strength=True,
    )
    if head.get("accepted_limits", []) not in ([], base.get("accepted_limits", [])):
        raise ValueError("accepted_limits were added or changed")
    _set_non_regression(
        base["protected_support_files"],
        head["protected_support_files"],
        field="protected_support_files",
    )
    for category in sorted(base["critical_tests"]):
        _set_non_regression(
            base["critical_tests"][category],
            head["critical_tests"][category],
            field=f"critical_tests.{category}",
        )
    return canonical_policy_digest(base), canonical_policy_digest(head)


def _parse_node_policy_bytes(raw: bytes, name: str) -> dict[str, Any]:
    if not raw or len(raw) > MAX_POLICY_BYTES:
        raise ValueError(f"{name} is empty or exceeds the policy size limit")

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError(f"{name} contains a duplicate JSON key: {key}")
            value[key] = item
        return value

    def reject_constant(token: str) -> Any:
        raise ValueError(f"{name} contains a non-standard JSON constant: {token}")

    try:
        decoded = raw.decode("utf-8")
        value = json.loads(
            decoded,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"{name} is not valid UTF-8 JSON") from error
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} root must be an object")
    return validate_node_policy(value)


def _canonical_node_policy_digest(policy: Mapping[str, Any]) -> str:
    payload = (json.dumps(policy, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _validate_node_policy_files(
    policy: Mapping[str, Any],
    root: pathlib.Path,
    *,
    tracked_tree: Mapping[str, tuple[str, str]] | None = None,
) -> None:
    resolved_root = root.resolve()
    if not resolved_root.is_dir():
        raise ValueError("Node test policy repository root is unavailable")
    missing: list[str] = []
    for relative in [*policy["test_files"], *policy.get("vitest_files", {})]:
        if tracked_tree is not None:
            entry = tracked_tree.get(relative)
            if entry is None or entry[0] not in {"100644", "100755"}:
                missing.append(relative)
                continue
        path = resolved_root / pathlib.PurePosixPath(relative)
        try:
            metadata = path.lstat()
            resolved = path.resolve(strict=True)
        except OSError:
            missing.append(relative)
            continue
        if (
            path != resolved
            or path.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or resolved_root not in resolved.parents
        ):
            missing.append(relative)
    if missing:
        raise ValueError(f"declared Node test file is absent or non-regular at the candidate head: {missing}")


def validate_head_node_policy(
    head_raw: bytes,
    *,
    root: pathlib.Path,
    head_tree: Mapping[str, tuple[str, str]] | None = None,
) -> str:
    head = _parse_node_policy_bytes(head_raw, "head Node test policy")
    _validate_node_policy_files(head, root, tracked_tree=head_tree)
    return _canonical_node_policy_digest(head)


def validate_node_policy_non_regression(
    base_raw: bytes,
    head_raw: bytes,
    *,
    root: pathlib.Path,
    head_tree: Mapping[str, tuple[str, str]] | None = None,
) -> tuple[str, str]:
    base = _parse_node_policy_bytes(base_raw, "protected Node test policy")
    head = _parse_node_policy_bytes(head_raw, "head Node test policy")
    if head["version"] < base["version"]:
        raise ValueError(f"Node test policy version downgraded from {base['version']} to {head['version']}")
    if head["version"] == base["version"] and head["adapter"] != base["adapter"]:
        raise ValueError(f"Node test policy adapter changed from {base['adapter']} to {head['adapter']}")
    _set_non_regression(
        base["test_files"],
        head["test_files"],
        field="node_test_policy.test_files",
    )
    base_vitest: Mapping[str, int] = base.get("vitest_files", {})
    head_vitest: Mapping[str, int] = head.get("vitest_files", {})
    _set_non_regression(
        sorted(base_vitest),
        sorted(head_vitest),
        field="node_test_policy.vitest_files",
    )
    for path in sorted(base_vitest):
        base_min = base_vitest[path]
        head_min = head_vitest[path]
        if head_min < base_min:
            raise ValueError(
                f"node_test_policy.vitest_files.{path} assertion minimum decreased from {base_min} to {head_min}"
            )
    _validate_node_policy_files(head, root, tracked_tree=head_tree)
    return _canonical_node_policy_digest(base), _canonical_node_policy_digest(head)


def _require_at_least(base: float, head: float, field: str) -> None:
    if head + 1e-9 < base:
        raise ValueError(f"{field} decreased from {base:g} to {head:g}")


def validate_coverage_non_regression(
    base: CoveragePolicy,
    head: CoveragePolicy,
) -> None:
    _require_at_least(base.global_floor, head.global_floor, "coverage.global_floor")
    _require_at_least(base.diff_floor, head.diff_floor, "coverage.diff_floor")
    _require_at_least(
        base.critical_patch_floor,
        head.critical_patch_floor,
        "coverage.critical_patch.target",
    )
    _set_non_regression(
        list(base.critical_paths),
        list(head.critical_paths),
        field="coverage.critical_patch.paths",
    )
    missing_groups = sorted(set(base.path_groups) - set(head.path_groups))
    if missing_groups:
        raise ValueError(f"coverage.path_groups removed protected entries: {missing_groups}")
    for prefix, base_group in base.path_groups.items():
        head_group = head.path_groups[prefix]
        _require_at_least(
            base_group.floor,
            head_group.floor,
            f"coverage.path_groups.{prefix}.floor",
        )
        _require_at_least(
            base_group.target,
            head_group.target,
            f"coverage.path_groups.{prefix}.target",
        )


def validate_quality_debt_non_regression(
    base_raw: bytes,
    head_raw: bytes,
) -> tuple[str, str]:
    base_mapping = _load_yaml_mapping(base_raw, "protected quality_debt.yml")
    head_mapping = _load_yaml_mapping(head_raw, "head quality_debt.yml")
    validate_coverage_non_regression(
        load_policy_bytes(base_raw),
        load_policy_bytes(head_raw),
    )
    base_data_quality = base_mapping.get("data_quality")
    head_data_quality = head_mapping.get("data_quality")
    if (
        isinstance(base_data_quality, Mapping)
        and base_data_quality.get("pull_request_fixture_required") is True
        and (
            not isinstance(head_data_quality, Mapping)
            or head_data_quality.get("pull_request_fixture_required") is not True
        )
    ):
        raise ValueError("data_quality.pull_request_fixture_required was weakened")
    if "docstrings" in base_mapping and "docstrings" not in head_mapping:
        raise ValueError("docstrings policy was removed")
    return hashlib.sha256(base_raw).hexdigest(), hashlib.sha256(head_raw).hexdigest()


def _protected_pyproject_tools(raw: bytes | None) -> Mapping[str, Any] | None:
    if raw is None:
        return None
    try:
        value = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ValueError("pyproject.toml is not valid UTF-8 TOML") from error
    tool = value.get("tool", {})
    if not isinstance(tool, Mapping):
        raise ValueError("pyproject.toml tool section is malformed")
    return {key: tool[key] for key in sorted(PYPROJECT_PROTECTED_TOOLS) if key in tool}


def validate_protected_configs(
    root: pathlib.Path,
    base_sha: str,
    head_sha: str,
) -> list[str]:
    checked: list[str] = []
    for relative in sorted(EXACT_PROTECTED_CONFIGS):
        base = _git_blob(root, base_sha, relative, required=False)
        head = _git_blob(root, head_sha, relative, required=False)
        if base != head:
            raise ValueError(
                f"protected CI/tool configuration changed without an audited platform migration: {relative}"
            )
        if base is not None:
            checked.append(relative)
    # A file without protected tool sections counts like no file at all.
    base_pyproject = _protected_pyproject_tools(_git_blob(root, base_sha, "pyproject.toml", required=False))
    head_pyproject = _protected_pyproject_tools(_git_blob(root, head_sha, "pyproject.toml", required=False))
    if (base_pyproject or {}) != (head_pyproject or {}):
        raise ValueError("protected pyproject.toml tool configuration changed")
    if base_pyproject is not None:
        checked.append("pyproject.toml:[tool]")
    return checked


def validate_repository_policy(
    *,
    root: pathlib.Path,
    base_sha: str,
    head_sha: str,
    output: pathlib.Path,
) -> dict[str, Any]:
    root = root.resolve()
    validate_checkout(root, head_sha)
    base_test = _git_blob(root, base_sha, TEST_POLICY_PATH, required=True)
    head_test = _git_blob(root, head_sha, TEST_POLICY_PATH, required=True)
    assert base_test is not None and head_test is not None
    base_test_digest, head_test_digest = validate_test_policy_non_regression(
        base_test,
        head_test,
        root=root,
    )

    base_node = _git_blob(root, base_sha, NODE_POLICY_PATH, required=False)
    head_node = _git_blob(root, head_sha, NODE_POLICY_PATH, required=False)
    if base_node is None:
        base_node_digest = hashlib.sha256(b"absent\n").hexdigest()
        if head_node is not None:
            head_node_digest = validate_head_node_policy(
                head_node,
                root=root,
                head_tree=_tree(root, head_sha),
            )
        else:
            head_node_digest = hashlib.sha256(b"absent\n").hexdigest()
    else:
        if head_node is None:
            raise ValueError("Node test policy was removed")
        base_node_digest, head_node_digest = validate_node_policy_non_regression(
            base_node,
            head_node,
            root=root,
            head_tree=_tree(root, head_sha),
        )

    base_quality = _git_blob(root, base_sha, QUALITY_DEBT_PATH, required=False)
    head_quality = _git_blob(root, head_sha, QUALITY_DEBT_PATH, required=False)
    if base_quality is None:
        if head_quality is not None:
            # Without the file the platform defaults apply, so a first file must not fall below them.
            _load_yaml_mapping(head_quality, "head quality_debt.yml")
            validate_coverage_non_regression(load_policy(None), load_policy_bytes(head_quality))
        base_quality_digest = hashlib.sha256(b"absent\n").hexdigest()
        head_quality_digest = hashlib.sha256(head_quality if head_quality is not None else b"absent\n").hexdigest()
    else:
        if head_quality is None:
            raise ValueError("quality_debt.yml was removed")
        base_quality_digest, head_quality_digest = validate_quality_debt_non_regression(
            base_quality,
            head_quality,
        )

    summary = {
        "base_sha": base_sha,
        "head_sha": head_sha,
        "base_test_policy_digest": base_test_digest,
        "head_test_policy_digest": head_test_digest,
        "base_node_test_policy_digest": base_node_digest,
        "head_node_test_policy_digest": head_node_digest,
        "base_quality_debt_digest": base_quality_digest,
        "head_quality_debt_digest": head_quality_digest,
        "protected_configs": validate_protected_configs(root, base_sha, head_sha),
        "status": "passed",
    }
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return summary


def added_test_roots(root: pathlib.Path, base_sha: str, head_sha: str) -> list[str]:
    """Name new test folders. After the merge, looser rules for tests apply to the files in them."""
    names = []
    for sha in (base_sha, head_sha):
        raw = _git_blob(root, sha, TEST_POLICY_PATH, required=True)
        assert raw is not None
        names.append(set(parse_policy_bytes(raw)["test_roots"]))
    return sorted(names[1] - names[0])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-sha", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    arguments = parser.parse_args()
    validate_repository_policy(
        root=pathlib.Path.cwd(),
        base_sha=arguments.base_sha,
        head_sha=arguments.head_sha,
        output=arguments.output,
    )
    added = added_test_roots(pathlib.Path.cwd(), arguments.base_sha, arguments.head_sha)
    if added:
        # Policy paths cannot contain a line break or a colon, so they cannot add a command.
        print(
            f"::warning file={TEST_POLICY_PATH}::New test folders: {', '.join(added)}. "
            "They must hold no product code, because their files count only towards the test coverage floor."
        )


if __name__ == "__main__":
    main()
