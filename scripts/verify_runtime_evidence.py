"""Fresh-job verification of bounded runtime evidence treated strictly as data."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Mapping
from typing import Any

MAX_FILE_BYTES = 10_000_000
MAX_BUNDLE_BYTES = 25_000_000
MAX_NODE_POLICY_BYTES = 256 * 1024
MAX_PESTER_TREE_BYTES = 16_000_000
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
SAFE_VITEST_PATH = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.(?:test|spec)\.[cm]?[jt]sx?$")
SAFE_NODE_PATH = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.(?:cjs|js|mjs)$")
PYTHON_EVIDENCE_FILES = {
    "coverage.json",
    "coverage.xml",
    "critical-safety-summary.json",
    "pytest-junit.xml",
    "test-policy-summary.json",
}
CRITICAL_EVIDENCE_FILES = PYTHON_EVIDENCE_FILES | {"critical-junit.xml", "critical-collection.json"}
NODE_EVIDENCE_FILES = {"node-test-summary.json", "node-test.tap"}
POWERSHELL_EVIDENCE_FILES = {"pester-results.xml"}
BASELINE_EVIDENCE_FILES = {"runtime-not-applicable.json"}
NODE_POLICY_PATH = ".github/ci-platform-node-test-policy.json"


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _is_reparse_point(metadata: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (getattr(metadata, "st_file_attributes", 0) & reparse_flag))


def _read_regular_file(
    path: pathlib.Path,
    *,
    max_bytes: int,
    label: str,
    allow_empty: bool = False,
    require_single_link: bool = True,
    expected_stat: os.stat_result | None = None,
    dir_fd: int | None = None,
) -> bytes:
    try:
        if dir_fd is None:
            is_link = path.is_symlink()
            before = os.lstat(path)
        else:
            is_link = False
            before = os.stat(path.name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError as error:
        raise ValueError(f"{label} is missing: {path.name}") from error
    if (
        is_link
        or stat.S_ISLNK(before.st_mode)
        or not stat.S_ISREG(before.st_mode)
        or _is_reparse_point(before)
        or (require_single_link and before.st_nlink != 1)
        or (expected_stat is not None and not os.path.samestat(expected_stat, before))
    ):
        raise ValueError(f"{label} is missing or oversized: {path.name}")
    if not hasattr(os, "O_NOFOLLOW") and before.st_ino == 0:
        raise ValueError(f"{label} cannot be verified as a non-symlink regular file: {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags) if dir_fd is None else os.open(path.name, flags, dir_fd=dir_fd)
    except OSError as error:
        raise ValueError(f"{label} is missing: {path.name}") from error
    close_error: OSError | None = None
    active_error: BaseException | None = None
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or not os.path.samestat(before, metadata)
            or (require_single_link and metadata.st_nlink != 1)
            or (expected_stat is not None and not os.path.samestat(expected_stat, metadata))
        ):
            raise ValueError(f"{label} is missing or oversized: {path.name}")
        if (not allow_empty and metadata.st_size <= 0) or metadata.st_size > max_bytes:
            raise ValueError(f"{label} is missing or oversized: {path.name}")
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
        active_error = ValueError(f"{label} is missing: {path.name}")
        raise active_error from error
    except BaseException as error:
        active_error = error
        raise
    finally:
        try:
            os.close(descriptor)
        except OSError as error:
            close_error = error
            if active_error is not None:
                active_error.add_note(f"descriptor close failed: {error}")
    if close_error is not None:
        raise ValueError(f"{label} is missing: {path.name}") from close_error
    if (not allow_empty and not raw) or len(raw) > max_bytes:
        raise ValueError(f"{label} is missing or oversized: {path.name}")
    if len(raw) != metadata.st_size:
        raise ValueError(f"{label} was truncated or modified during read: {path.name}")
    return raw


def _git_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    return env


def _git(root: pathlib.Path, *args: str) -> bytes:
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args],
        cwd=root,
        env=_git_env(),
        stderr=subprocess.PIPE,
        timeout=60,
    )


def _git_bounded_stdout(
    root: pathlib.Path,
    *args: str,
    max_bytes: int,
    oversized_message: str,
    timeout: float = 60.0,
) -> bytes:
    command = ["git", "--no-replace-objects", *args]
    proc = subprocess.Popen(
        command,
        cwd=root,
        env=_git_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + timeout
    lock = threading.Lock()
    finished = False
    timed_out = False
    timer: threading.Timer | None = None
    timer_started = False
    stdout_closed = False
    reaped = False
    active_error: BaseException | None = None

    def _on_timeout() -> None:
        nonlocal timed_out
        with lock:
            if finished:
                return
            timed_out = True
            with contextlib.suppress(OSError):
                proc.kill()

    try:
        stdout = proc.stdout
        if stdout is None:
            raise OSError("git stdout pipe is unavailable")
        try:
            try:
                timer = threading.Timer(timeout, _on_timeout)
                timer.daemon = True
                timer.start()
                timer_started = True
            except RuntimeError as error:
                raise OSError("git timeout watcher could not be started") from error
            chunks: list[bytes] = []
            total = 0
            oversized = False
            while True:
                chunk = stdout.read(min(65_536, max_bytes + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > max_bytes:
                    oversized = True
                    break
        finally:
            with lock:
                finished = True
            if timer is not None:
                timer.cancel()
                if timer_started and timer.is_alive():
                    timer.join(timeout=5)
            stdout_closed = True
            with contextlib.suppress(OSError):
                stdout.close()
        if timed_out:
            raise subprocess.TimeoutExpired(command, timeout)
        if oversized:
            raise ValueError(oversized_message)
        remaining = max(0.0, deadline - time.monotonic())
        returncode = proc.wait(timeout=remaining)
        reaped = True
        if returncode != 0:
            raise subprocess.CalledProcessError(returncode, command)
        return b"".join(chunks)
    except BaseException as error:
        active_error = error
        raise
    finally:
        if not stdout_closed and proc.stdout is not None:
            with contextlib.suppress(OSError):
                proc.stdout.close()
        if not reaped:
            cleanup_errors: list[BaseException] = []
            try:
                proc.kill()
            except OSError as error:
                cleanup_errors.append(error)
            for _attempt in range(2):
                try:
                    proc.wait(timeout=5)
                    reaped = True
                    break
                except (subprocess.TimeoutExpired, OSError) as error:
                    cleanup_errors.append(error)
                    with contextlib.suppress(OSError):
                        proc.kill()
            if not reaped and cleanup_errors and active_error is not None:
                active_error.add_note(f"git subprocess cleanup failed: {cleanup_errors[-1]}")


def _parse_json_bytes(raw: bytes, name: str) -> Mapping[str, Any]:
    if not raw or len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"runtime JSON evidence is empty or oversized: {name}")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError(f"runtime JSON evidence is malformed: {name}") from error
    if not isinstance(value, Mapping):
        raise ValueError(f"runtime JSON evidence must be an object: {name}")
    return value


def _json(path: pathlib.Path) -> Mapping[str, Any]:
    raw = _read_regular_file(path, max_bytes=MAX_FILE_BYTES, label="runtime JSON evidence")
    return _parse_json_bytes(raw, path.name)


_POSIX_DIR_FD_SUPPORTED = (
    os.name == "posix"
    and hasattr(os, "O_DIRECTORY")
    and os.open in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
    and os.stat in os.supports_follow_symlinks
    and os.scandir in os.supports_fd
)


def _supports_dir_fd() -> bool:
    return _POSIX_DIR_FD_SUPPORTED


def _validate_evidence_root_with_stat(root: pathlib.Path) -> tuple[pathlib.Path, os.stat_result]:
    try:
        root_is_link = root.is_symlink()
        root_metadata = root.lstat()
    except OSError as error:
        raise ValueError("runtime evidence directory is missing") from error
    if (
        root_is_link
        or stat.S_ISLNK(root_metadata.st_mode)
        or _is_reparse_point(root_metadata)
        or not stat.S_ISDIR(root_metadata.st_mode)
    ):
        raise ValueError("runtime evidence directory is missing")
    try:
        resolved = root.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError("runtime evidence directory is unavailable") from error
    return resolved, root_metadata


def _validate_evidence_root(root: pathlib.Path) -> pathlib.Path:
    resolved, _ = _validate_evidence_root_with_stat(root)
    return resolved


def _assert_same_evidence_root(
    root: pathlib.Path,
    expected_resolved: pathlib.Path,
    expected_stat: os.stat_result,
) -> None:
    try:
        current_is_link = root.is_symlink()
        current_metadata = root.lstat()
        current_resolved = root.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError("runtime evidence directory changed during capture") from error
    if (
        current_is_link
        or stat.S_ISLNK(current_metadata.st_mode)
        or _is_reparse_point(current_metadata)
        or not stat.S_ISDIR(current_metadata.st_mode)
        or not os.path.samestat(expected_stat, current_metadata)
        or current_resolved != expected_resolved
    ):
        raise ValueError("runtime evidence directory changed during capture")


def _scan_bundle_entries(
    resolved_root: pathlib.Path,
    allowlist: set[str],
    *,
    require_attestation: bool = False,
    dir_fd: int | None = None,
) -> dict[str, os.stat_result]:
    observed: dict[str, os.stat_result] = {}
    total = 0
    max_entries = len(allowlist) + (0 if "runtime-attestation.json" in allowlist else 1)
    scan_target: int | pathlib.Path = dir_fd if dir_fd is not None else resolved_root
    try:
        with os.scandir(scan_target) as entries:
            for entry in entries:
                relative = entry.name
                if relative not in allowlist and relative != "runtime-attestation.json":
                    raise ValueError("runtime evidence differs from the closed allowlist")
                if relative in observed or len(observed) >= max_entries:
                    raise ValueError("runtime evidence differs from the closed allowlist")
                if dir_fd is not None:
                    try:
                        entry_is_link = (resolved_root / relative).is_symlink()
                        metadata = os.stat(relative, dir_fd=dir_fd, follow_symlinks=False)
                    except OSError as error:
                        raise ValueError("runtime evidence entry is unavailable") from error
                else:
                    path = resolved_root / relative
                    try:
                        entry_is_link = path.is_symlink()
                        metadata = path.lstat()
                    except OSError as error:
                        raise ValueError("runtime evidence entry is unavailable") from error
                if (
                    entry_is_link
                    or stat.S_ISLNK(metadata.st_mode)
                    or _is_reparse_point(metadata)
                    or not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_nlink != 1
                ):
                    raise ValueError("runtime evidence contains a non-regular entry")
                if dir_fd is None:
                    path = resolved_root / relative
                    try:
                        resolved = path.resolve(strict=True)
                    except (OSError, RuntimeError) as error:
                        raise ValueError("runtime evidence entry is unavailable") from error
                    if resolved_root not in resolved.parents:
                        raise ValueError("runtime evidence entry escapes its root")
                observed[relative] = metadata
                size = metadata.st_size
                if size > MAX_FILE_BYTES:
                    raise ValueError(f"runtime evidence file is oversized: {relative}")
                total += size
    except (OSError, RuntimeError) as error:
        raise ValueError("runtime evidence directory is unavailable") from error
    expected = set(allowlist)
    if require_attestation or "runtime-attestation.json" in observed:
        expected.add("runtime-attestation.json")
    if set(observed) != expected:
        raise ValueError(f"runtime evidence differs from the closed allowlist: {sorted(set(observed) ^ expected)}")
    if total > MAX_BUNDLE_BYTES:
        raise ValueError("runtime evidence bundle is oversized")
    return observed


def _open_evidence_dir_fd(resolved_root: pathlib.Path, expected_stat: os.stat_result) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(resolved_root, flags)
    except OSError as error:
        raise ValueError("runtime evidence directory is unavailable") from error
    try:
        dir_stat = os.fstat(dir_fd)
    except OSError as error:
        with contextlib.suppress(OSError):
            os.close(dir_fd)
        raise ValueError("runtime evidence directory is unavailable") from error
    if not stat.S_ISDIR(dir_stat.st_mode) or not os.path.samestat(expected_stat, dir_stat):
        with contextlib.suppress(OSError):
            os.close(dir_fd)
        raise ValueError("runtime evidence directory changed during capture")
    return dir_fd


def validate_bundle(
    root: pathlib.Path,
    allowlist: set[str],
    *,
    require_attestation: bool = False,
) -> None:
    """Require exactly the bounded, regular evidence files for one profile."""
    resolved_root, root_metadata = _validate_evidence_root_with_stat(root)
    if _supports_dir_fd():
        dir_fd = _open_evidence_dir_fd(resolved_root, root_metadata)
        active_error: BaseException | None = None
        close_error: OSError | None = None
        try:
            _scan_bundle_entries(
                resolved_root,
                allowlist,
                require_attestation=require_attestation,
                dir_fd=dir_fd,
            )
            _assert_same_evidence_root(root, resolved_root, root_metadata)
        except BaseException as error:
            active_error = error
            raise
        finally:
            try:
                os.close(dir_fd)
            except OSError as error:
                close_error = error
                if active_error is not None:
                    active_error.add_note(f"evidence directory close failed: {error}")
        if close_error is not None:
            raise ValueError("runtime evidence directory is unavailable") from close_error
        return
    _scan_bundle_entries(resolved_root, allowlist, require_attestation=require_attestation)
    _assert_same_evidence_root(root, resolved_root, root_metadata)


def _validate_snapshot(payload: Mapping[str, bytes], expected_files: set[str]) -> Mapping[str, bytes]:
    if set(payload) != expected_files:
        raise ValueError(f"runtime evidence differs from the closed allowlist: {sorted(set(payload) ^ expected_files)}")
    total = 0
    for relative, raw in payload.items():
        if not isinstance(raw, bytes) or len(raw) > MAX_FILE_BYTES:
            raise ValueError(f"runtime evidence file is oversized: {relative}")
        total += len(raw)
    if total > MAX_BUNDLE_BYTES:
        raise ValueError("runtime evidence bundle is oversized")
    return payload


def _snapshot_bundle(root: pathlib.Path, allowlist: set[str]) -> tuple[dict[str, bytes], bytes]:
    """Validate an attested evidence directory and capture payload and attestation bytes once."""
    resolved_root, root_metadata = _validate_evidence_root_with_stat(root)
    dir_fd = _open_evidence_dir_fd(resolved_root, root_metadata) if _supports_dir_fd() else None
    active_error: BaseException | None = None
    close_error: OSError | None = None
    try:
        observed = _scan_bundle_entries(
            resolved_root,
            allowlist,
            require_attestation=True,
            dir_fd=dir_fd,
        )
        _assert_same_evidence_root(root, resolved_root, root_metadata)
        raw_attestation = _read_regular_file(
            resolved_root / "runtime-attestation.json",
            max_bytes=MAX_FILE_BYTES,
            label="runtime JSON evidence",
            expected_stat=observed["runtime-attestation.json"],
            dir_fd=dir_fd,
        )
        _assert_same_evidence_root(root, resolved_root, root_metadata)
        snapshot: dict[str, bytes] = {}
        total = len(raw_attestation)
        if total > MAX_BUNDLE_BYTES:
            raise ValueError("runtime evidence bundle is oversized")
        for relative in sorted(allowlist):
            raw = _read_regular_file(
                resolved_root / relative,
                max_bytes=MAX_FILE_BYTES,
                label="runtime evidence",
                allow_empty=True,
                expected_stat=observed[relative],
                dir_fd=dir_fd,
            )
            _assert_same_evidence_root(root, resolved_root, root_metadata)
            total += len(raw)
            if total > MAX_BUNDLE_BYTES:
                raise ValueError("runtime evidence bundle is oversized")
            snapshot[relative] = raw
    except BaseException as error:
        active_error = error
        raise
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError as error:
                close_error = error
                if active_error is not None:
                    active_error.add_note(f"evidence directory close failed: {error}")
    if close_error is not None:
        raise ValueError("runtime evidence directory is unavailable") from close_error
    return snapshot, raw_attestation


def _junit_results(path: pathlib.Path) -> tuple[dict[str, int], Counter[tuple[str, str]]]:
    raw = _read_regular_file(path, max_bytes=MAX_FILE_BYTES, label="runtime JUnit evidence", allow_empty=True)
    counts, cases, _ = _parse_junit(raw)
    return counts, cases


class _NoDoctype(ET.TreeBuilder):
    """Refuse a document type in the parser, because a text search misses other encodings."""

    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise ValueError("runtime JUnit evidence declares a document type")


def _parse_junit(raw: bytes) -> tuple[dict[str, int], Counter[tuple[str, str]], ET.Element]:
    if not raw or len(raw) > MAX_FILE_BYTES or b"\0" in raw or b"<!" in raw:
        raise ValueError("runtime JUnit evidence is unsafe")
    try:
        root = ET.fromstring(raw, parser=ET.XMLParser(target=_NoDoctype()))  # nosec B314 # bounded XML, no doctype
    except (ET.ParseError, ValueError) as error:
        raise ValueError("runtime JUnit evidence is malformed") from error
    if root.tag not in {"testsuite", "testsuites"}:
        raise ValueError("runtime JUnit root is invalid")
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    if not suites:
        raise ValueError("runtime JUnit evidence has zero suites")
    counts = {
        key: sum(int(suite.attrib.get(key, "0")) for suite in suites)
        for key in ("errors", "failures", "skipped", "tests")
    }
    if counts["tests"] <= 0:
        raise ValueError("runtime evidence reports zero executed tests")
    if counts["errors"] or counts["failures"] or counts["skipped"]:
        raise ValueError(f"runtime evidence is not fully green: {counts}")
    cases: Counter[tuple[str, str]] = Counter()
    for suite in suites:
        records = suite.findall("testcase")
        if (
            any(not re.fullmatch(r"[0-9]{1,9}", suite.get(key, "")) for key in counts)
            or int(suite.attrib["tests"]) != len(records)
            or any(int(suite.attrib[key]) for key in ("errors", "failures", "skipped"))
        ):
            raise ValueError("runtime JUnit suite counts disagree with its cases")
        for record in records:
            name = record.get("name")
            classname = record.get("classname")
            if (
                not name
                or not classname
                or any(child.tag not in {"properties", "system-out", "system-err"} for child in record)
            ):
                raise ValueError("runtime JUnit case is incomplete or unsuccessful")
            cases[classname, name] += 1
    if (
        len(list(root.iter("testsuite"))) != len(suites)
        or len(list(root.iter("testcase"))) != counts["tests"]
        or any(item.tag in {"failure", "error", "skipped"} for item in root.iter())
    ):
        raise ValueError("runtime JUnit contains inconsistent outcomes")
    return counts, cases, root


def python_payload(profile: str) -> set[str]:
    return CRITICAL_EVIDENCE_FILES if profile == "critical-ml" else PYTHON_EVIDENCE_FILES


def _protected_policy(root: pathlib.Path, base_sha: str, profile: str) -> tuple[dict[str, Any], str]:
    # Load the adjacent platform implementation even under python -I.
    path = pathlib.Path(__file__).with_name("test_policy.py")
    spec = importlib.util.spec_from_file_location("_verified_test_policy", path)
    if spec is None or spec.loader is None:
        raise ValueError("protected test policy implementation is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    policy, digest = module.load_policy_from_base(root, base_sha)
    module.validate_profile_policy(policy, profile)
    return policy, digest


def _verify_critical_cases(
    evidence: pathlib.Path,
    critical: Mapping[str, Any],
    policy: Mapping[str, Any],
    *,
    payload: Mapping[str, bytes] | None = None,
) -> None:
    categories = policy["critical_tests"]
    selected = [path for group in sorted(categories) for path in categories[group]]
    if critical["categories"] != categories or critical["selected_tests"] != selected:
        raise ValueError("critical selection differs from the protected policy")
    collection = (
        _parse_json_bytes(payload["critical-collection.json"], "critical-collection.json")
        if payload is not None
        else _json(evidence / "critical-collection.json")
    )
    nodes = collection.get("nodeids")
    if (
        set(collection) != {"nodeids"}
        or not isinstance(nodes, list)
        or not 0 < len(nodes) <= 100_000
        or not all(isinstance(node, str) and node and not any(c in node for c in "\r\n\0") for node in nodes)
        or nodes != sorted(set(nodes))
    ):
        raise ValueError("critical collection is invalid")
    by_file: Counter[str] = Counter()
    expected: Counter[tuple[str, str]] = Counter()
    for node in nodes:
        # Match pytest JUnit classname and name, preserving parametrization.
        prefix, bracket, params = node.partition("[")
        parts = prefix.split("::")
        if len(parts) < 2 or not all(parts):
            raise ValueError("critical node ID is incomplete")
        by_file[parts[0]] += 1
        module = parts[0].removesuffix(".py").replace("/", ".")
        expected[".".join([module, *parts[1:-1]]), parts[-1] + bracket + params] += 1
    raw_junit = (
        payload["critical-junit.xml"]
        if payload is not None
        else _read_regular_file(
            evidence / "critical-junit.xml",
            max_bytes=MAX_FILE_BYTES,
            label="critical JUnit evidence",
            allow_empty=True,
        )
    )
    counts, actual, _ = _parse_junit(raw_junit)
    if (
        set(by_file) != set(selected)
        or dict(by_file) != critical["collected_by_file"]
        or type(critical["collection_test_count"]) is not int
        or critical["collection_test_count"] != len(nodes)
        or critical["collection_digest"] != hashlib.sha256("".join(f"{node}\n" for node in nodes).encode()).hexdigest()
        or critical["junit_digest"] != hashlib.sha256(raw_junit).hexdigest()
        or not _same_counts(critical["test_counts"], counts)
        or actual != expected
    ):
        raise ValueError("critical collection and execution records disagree")


def _same_counts(observed: Any, expected: dict[str, int]) -> bool:
    return observed == expected and all(type(value) is int for value in observed.values())


def verify_python_evidence(
    evidence: pathlib.Path,
    *,
    profile: str,
    base_sha: str,
    root: pathlib.Path,
    payload: Mapping[str, bytes] | None = None,
) -> str:
    if profile not in {"python", "critical-ml"} or not FULL_SHA.fullmatch(base_sha):
        raise ValueError("Python runtime verification inputs are invalid")
    expected_files = python_payload(profile)
    if payload is None:
        validate_bundle(evidence, expected_files)
        counts, _ = _junit_results(evidence / "pytest-junit.xml")
        summary = _json(evidence / "test-policy-summary.json")
        critical = _json(evidence / "critical-safety-summary.json")
    else:
        _validate_snapshot(payload, expected_files)
        counts, _, _ = _parse_junit(payload["pytest-junit.xml"])
        summary = _parse_json_bytes(payload["test-policy-summary.json"], "test-policy-summary.json")
        critical = _parse_json_bytes(payload["critical-safety-summary.json"], "critical-safety-summary.json")
    policy, digest = _protected_policy(root, base_sha, profile)
    expected_keys = {
        "base_sha",
        "critical_command",
        "disabled_plugins",
        "full_command",
        "marker_exclusions",
        "policy_digest",
        "profile",
        "protected_support_files",
        "registered_markers",
        "test_counts",
        "test_roots",
        "unexpected_skip_policy",
        "status",
    }
    if set(summary) != expected_keys:
        raise ValueError("test-policy summary has an open schema")
    if (
        summary["base_sha"] != base_sha
        or summary["profile"] != profile
        or summary["status"] != "passed"
        or summary["unexpected_skip_policy"] != "fail"
        or not _same_counts(summary["test_counts"], counts)
        or summary["policy_digest"] != digest
        or any(
            summary[key] != policy[key]
            for key in (
                "disabled_plugins",
                "marker_exclusions",
                "registered_markers",
                "protected_support_files",
                "test_roots",
            )
        )
    ):
        raise ValueError("test-policy summary is not bound to the verified runtime")
    if profile == "critical-ml":
        required = {
            "categories",
            "collected_by_file",
            "collection_digest",
            "collection_test_count",
            "junit_digest",
            "profile",
            "selected_tests",
            "status",
            "test_counts",
        }
        per_file = critical.get("collected_by_file")
        if (
            set(critical) != required
            or critical.get("status") != "passed"
            or critical.get("profile") != profile
            or not isinstance(per_file, Mapping)
            or not per_file
            or any(type(value) is not int or value <= 0 for value in per_file.values())
        ):
            raise ValueError("critical runtime evidence is incomplete")
        _verify_critical_cases(evidence, critical, policy, payload=payload)
    elif critical != {
        "categories": {},
        "profile": profile,
        "selected_tests": [],
        "status": "not-applicable",
    }:
        raise ValueError("ordinary Python runtime has invalid critical evidence")
    return digest


def _safe_test_path(path: Any, *, vitest: bool, version: int) -> bool:
    pattern = SAFE_VITEST_PATH if vitest else SAFE_NODE_PATH
    return (
        isinstance(path, str)
        and (version == 1 or len(path) <= 512)
        and bool(pattern.fullmatch(path))
        and all(part not in {".", "..", "node_modules"} for part in path.split("/"))
    )


def validate_node_policy(value: Mapping[str, Any]) -> dict[str, Any]:
    expected = {"adapter", "test_files", "unexpected_skip_policy", "version"}
    version = value.get("version")
    if type(version) is not int or version not in (1, 2):
        raise ValueError("Node test policy version is unsupported")
    if version == 2:
        expected.add("vitest_files")
    if set(value) != expected or value.get("adapter") != ("vitest" if version == 2 else "node-test"):
        raise ValueError("Node test policy has an open or unsupported schema")
    if value.get("unexpected_skip_policy") != "fail":
        raise ValueError("Node test policy must fail unexpected skips")
    vitest = value.get("vitest_files", {})
    if (
        not isinstance(vitest, dict)
        or (version == 2 and not vitest)
        or len(vitest) > 128
        or any(
            not _safe_test_path(path, vitest=True, version=version)
            or type(count) is not int
            or not 1 <= count <= 100_000
            for path, count in vitest.items()
        )
    ):
        raise ValueError("invalid Vitest file inventory or assertion minimum")
    files = value.get("test_files")
    if (
        not isinstance(files, list)
        or not 1 <= len(files) + len(vitest) <= 128
        or any(not _safe_test_path(path, vitest=False, version=version) for path in files)
        or len(set(files)) != len(files)
        or (version == 2 and len({p.lower() for p in [*files, *vitest]}) != len(files) + len(vitest))
        or files != sorted(files)
    ):
        raise ValueError("Node test policy requires bounded explicit sorted test files")
    return dict(value)


def node_payload(policy: Mapping[str, Any]) -> set[str]:
    verified = validate_node_policy(policy)
    files = set(NODE_EVIDENCE_FILES) if verified["test_files"] else set()
    if verified["version"] == 2:
        files.add("vitest-report.json")
    return files


def load_node_policy_from_base(root: pathlib.Path, base_sha: str) -> dict[str, Any]:
    if not FULL_SHA.fullmatch(base_sha):
        raise ValueError("protected-base SHA is malformed")
    try:
        root = root.resolve()
    except (OSError, RuntimeError) as error:
        raise ValueError("protected-base Node test policy is unavailable") from error
    try:
        if _git(root, "cat-file", "-t", base_sha) != b"commit\n":
            raise ValueError("protected-base Node test policy is unavailable")
        listing = _git(
            root,
            "--literal-pathspecs",
            "ls-tree",
            "-z",
            "--full-tree",
            "-l",
            base_sha,
            "--",
            NODE_POLICY_PATH,
        )
    except (subprocess.SubprocessError, OSError) as error:
        raise ValueError("protected-base Node test policy is unavailable") from error
    if not listing or not listing.endswith(b"\0"):
        raise ValueError("protected-base Node test policy is unavailable")
    records = listing[:-1].split(b"\0")
    if len(records) != 1 or b"\t" not in records[0]:
        raise ValueError("protected-base Node test policy is unavailable")
    header, name = records[0].split(b"\t", 1)
    parts = header.decode("ascii").split()
    if (
        name != NODE_POLICY_PATH.encode("ascii")
        or len(parts) != 4
        or parts[0] not in {"100644", "100755"}
        or parts[1] != "blob"
        or not parts[3].isdigit()
    ):
        raise ValueError("protected-base Node test policy must be a regular tracked file")
    size = int(parts[3])
    if size <= 0 or size > MAX_NODE_POLICY_BYTES:
        raise ValueError("protected-base Node test policy is empty or oversized")
    try:
        raw = _git(root, "cat-file", "blob", parts[2])
        if len(raw) != size:
            raise ValueError("protected-base Node test policy size disagrees with Git metadata")
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_json_constant,
        )
    except (subprocess.SubprocessError, OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("protected-base Node test policy is unavailable") from error
    if not isinstance(value, Mapping):
        raise ValueError("protected-base Node test policy root is invalid")
    policy = validate_node_policy(value)
    missing: list[str] = []
    for relative in [*policy["test_files"], *policy.get("vitest_files", {})]:
        path_parts = pathlib.PurePosixPath(relative).parts
        current = root
        metadata: os.stat_result | None = None
        traverses_link = False
        try:
            for part in path_parts:
                current = current / part
                metadata = current.lstat()
                if current.is_symlink() or _is_reparse_point(metadata):
                    traverses_link = True
                    break
            resolved = current.resolve(strict=True) if not traverses_link else current
        except (OSError, RuntimeError):
            missing.append(relative)
            continue
        if (
            traverses_link
            or metadata is None
            or current != resolved
            or not stat.S_ISREG(metadata.st_mode)
            or root not in resolved.parents
        ):
            missing.append(relative)
    if missing:
        raise ValueError(f"declared Node test file is absent or non-regular at the candidate head: {missing}")
    return policy


def _node_counts(value: Any, label: str) -> dict[str, int]:
    expected = {"failed", "passed", "skipped", "tests", "todo"}
    if not isinstance(value, Mapping) or set(value) != expected:
        raise ValueError(f"{label} Node counts have an open schema")
    counts = dict(value)
    if any(type(item) is not int or item < 0 for item in counts.values()):
        raise ValueError(f"{label} Node counts are invalid")
    if (
        counts["tests"] <= 0
        or counts["passed"] != counts["tests"]
        or counts["failed"]
        or counts["skipped"]
        or counts["todo"]
    ):
        raise ValueError(f"{label} Node tests are not fully green")
    return counts


def _verify_vitest(report: Mapping[str, Any], manifest: Mapping[str, int]) -> None:
    """Compare native JSON to the protected inventory and recompute totals from assertions."""
    results = report.get("testResults")
    if report.get("success") is not True or not isinstance(results, list) or len(results) != len(manifest):
        raise ValueError("Vitest did not return every protected test file")
    expected = {"/workspace/target/" + path: minimum for path, minimum in manifest.items()}
    total = 0
    for result in results:
        if not isinstance(result, dict) or result.get("status") != "passed" or result.get("message") != "":
            raise ValueError("Vitest file did not pass cleanly")
        path = result.get("name")
        if not isinstance(path, str) or path not in expected:
            raise ValueError("unexpected or duplicate Vitest file")
        assertions = result.get("assertionResults")
        if not isinstance(assertions, list) or len(assertions) < expected.pop(path):
            raise ValueError("Vitest assertion count below protected minimum")
        identities: set[str] = set()
        for assertion in assertions:
            if (
                not isinstance(assertion, dict)
                or assertion.get("status") != "passed"
                or assertion.get("failureMessages") != []
                or not isinstance(assertion.get("fullName"), str)
                or not assertion["fullName"].strip()
                or assertion["fullName"] in identities
            ):
                raise ValueError("Vitest assertion was skipped, failed, duplicated or malformed")
            identities.add(assertion["fullName"])
        total += len(assertions)
    suites = report.get("numTotalTestSuites")
    if type(suites) is not int or suites < len(manifest):
        raise ValueError("invalid Vitest suite count")
    counts = {
        "numPassedTestSuites": suites,
        "numFailedTestSuites": 0,
        "numPendingTestSuites": 0,
        "numTotalTests": total,
        "numPassedTests": total,
        "numFailedTests": 0,
        "numPendingTests": 0,
        "numTodoTests": 0,
    }
    if any(type(report.get(k)) is not int or report[k] != n for k, n in counts.items()):
        raise ValueError("Vitest totals differ from protected file results")
    snapshot = report.get("snapshot")
    if (
        not isinstance(snapshot, dict)
        or snapshot.get("failure") is not False
        or snapshot.get("didUpdate") is not False
        or snapshot.get("filesRemovedList") != []
        or snapshot.get("uncheckedKeysByFile") != []
        or type(snapshot.get("matched")) is not int
        or type(snapshot.get("total")) is not int
        or snapshot["matched"] < 0
        or snapshot["matched"] != snapshot["total"]
        or any(
            type(snapshot.get(k)) is not int or snapshot[k] != 0
            for k in (
                "added",
                "filesAdded",
                "filesRemoved",
                "filesUnmatched",
                "filesUpdated",
                "unchecked",
                "unmatched",
                "updated",
            )
        )
    ):
        raise ValueError("Vitest snapshot changes or omissions")


def verify_node_evidence(
    evidence: pathlib.Path,
    policy: Mapping[str, Any],
    *,
    payload: Mapping[str, bytes] | None = None,
) -> None:
    policy = validate_node_policy(policy)
    expected_files = node_payload(policy)
    if payload is None:
        validate_bundle(evidence, expected_files)
    else:
        _validate_snapshot(payload, expected_files)
    if policy["version"] == 2:
        vitest_report = (
            _parse_json_bytes(payload["vitest-report.json"], "vitest-report.json")
            if payload is not None
            else _json(evidence / "vitest-report.json")
        )
        _verify_vitest(vitest_report, policy["vitest_files"])
        if not policy["test_files"]:
            return
    summary = (
        _parse_json_bytes(payload["node-test-summary.json"], "node-test-summary.json")
        if payload is not None
        else _json(evidence / "node-test-summary.json")
    )
    expected = {"adapter", "per_file", "schema_version", "status", "test_files", "totals"}
    if (
        set(summary) != expected
        or type(summary.get("schema_version")) is not int
        or summary.get("schema_version") != 1
        or summary.get("adapter") != "node-test"
        or summary.get("status") != "passed"
        or summary.get("test_files") != policy["test_files"]
    ):
        raise ValueError("Node test summary is not bound to the protected policy")
    per_file = summary.get("per_file")
    if not isinstance(per_file, Mapping) or set(per_file) != set(policy["test_files"]):
        raise ValueError("Node runtime did not execute every declared test file")
    parsed = [_node_counts(per_file[path], path) for path in policy["test_files"]]
    totals = _node_counts(summary.get("totals"), "aggregate")
    recomputed = {key: sum(item[key] for item in parsed) for key in totals}
    if totals != recomputed:
        raise ValueError("Node aggregate counts do not match per-file evidence")
    if payload is not None:
        raw_tap = payload["node-test.tap"]
        if not raw_tap or len(raw_tap) > MAX_FILE_BYTES:
            raise ValueError("Node TAP evidence is empty or oversized")
    else:
        raw_tap = _read_regular_file(
            evidence / "node-test.tap",
            max_bytes=MAX_FILE_BYTES,
            label="Node TAP evidence",
        )
    try:
        tap = raw_tap.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("Node TAP evidence is not UTF-8") from error
    headings = list(re.finditer(r"(?m)^### ([^\r\n]+)\r?$", tap))
    if [match.group(1) for match in headings] != policy["test_files"]:
        raise ValueError("Node TAP does not cover every declared file in protected order")
    for index, match in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(tap)
        block = tap[match.end() : end]
        values: dict[str, int] = {}
        for tap_name, summary_name in (
            ("tests", "tests"),
            ("pass", "passed"),
            ("fail", "failed"),
            ("skipped", "skipped"),
            ("todo", "todo"),
        ):
            matches = re.findall(rf"(?m)^# {tap_name} (\d+)\r?$", block)
            if len(matches) != 1:
                raise ValueError(f"Node TAP has no unique {tap_name} count for {match.group(1)}")
            values[summary_name] = int(matches[0])
        if values != per_file[match.group(1)]:
            raise ValueError(f"Node TAP counts differ from summary for {match.group(1)}")


PESTER_SHA256 = "4a27904c6814a5fbe4758f8e49861f6a1994aee77b71165a5c43c0371ba6c580"
NODE_IMAGE_DIGEST = "sha256:1c18d9ab3af4585870b92e4dbc5cac5a0dc77dd13df1a5905cea89fc720eb05b"
NO_RUNTIME_IMAGE_DIGEST = "sha256:" + hashlib.sha256(b"no-runtime-image\n").hexdigest()
POWERSHELL_IMAGE_DIGEST = "sha256:042240d57ec9e47e511033b92625a8d95875ee5860af3015992c248b58a8be81"


def _pester_paths(root: pathlib.Path, revision: str) -> set[str]:
    if not FULL_SHA.fullmatch(revision):
        raise ValueError("invalid Pester revision")
    try:
        if _git(root, "cat-file", "-t", revision) != b"commit\n":
            raise ValueError("invalid Pester revision")
        tree = _git_bounded_stdout(
            root,
            "--literal-pathspecs",
            "ls-tree",
            "-r",
            "-z",
            "--full-tree",
            revision,
            "--",
            "tests",
            max_bytes=MAX_PESTER_TREE_BYTES,
            oversized_message="Pester Git test inventory is oversized",
        )
    except (subprocess.SubprocessError, OSError) as error:
        raise ValueError("Pester Git test inventory is unavailable") from error
    if len(tree) > MAX_PESTER_TREE_BYTES:
        raise ValueError("Pester Git test inventory is oversized")
    if tree and not tree.endswith(b"\0"):
        raise ValueError("Pester Git test inventory is truncated")
    paths = set()
    for entry in tree[:-1].split(b"\0") if tree else ():
        if not entry or b"\t" not in entry:
            raise ValueError("Pester Git test inventory is malformed")
        metadata, raw_path = entry.split(b"\t", 1)
        if not raw_path.lower().endswith(b".tests.ps1"):
            continue
        if not (
            metadata.split()[:2] in ([b"100644", b"blob"], [b"100755", b"blob"])
            and re.fullmatch(rb"tests/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.Tests\.ps1", raw_path)
            and len(raw_path) <= 512
        ):
            raise ValueError("unsupported Pester test path")
        paths.add(raw_path.decode("ascii"))
    if not 1 <= len(paths) <= 512 or len({name.lower() for name in paths}) != len(paths):
        raise ValueError("Pester inventory must be nonempty, bounded and unambiguous")
    return paths


def pester_inventory(root: pathlib.Path, base_sha: str, head_sha: str) -> list[str]:
    base = _pester_paths(root, base_sha)
    head = _pester_paths(root, head_sha)
    if not base <= head:
        raise ValueError("protected Pester test file is missing")
    return sorted(head)


def verify_powershell_evidence(
    evidence: pathlib.Path,
    *,
    inventory: list[str],
    payload: Mapping[str, bytes] | None = None,
) -> str:
    if payload is None:
        validate_bundle(evidence, POWERSHELL_EVIDENCE_FILES)
        raw = _read_regular_file(
            evidence / "pester-results.xml",
            max_bytes=MAX_FILE_BYTES,
            label="Pester XML evidence",
            allow_empty=True,
        )
    else:
        _validate_snapshot(payload, POWERSHELL_EVIDENCE_FILES)
        raw = payload["pester-results.xml"]
    counts, cases, report = _parse_junit(raw)
    if (
        report.tag != "testsuites"
        or report.get("name") != "Pester"
        or report.get("tests") != str(counts["tests"])
        or any(report.get(key) != "0" for key in ("errors", "failures", "disabled"))
        or any(child.tag != "testsuite" for child in report)
        or not inventory
        or any(number != 1 for number in cases.values())
    ):
        raise ValueError("Pester report totals or identities are invalid")
    expected = ["/workspace/target/" + item for item in inventory]
    if sorted(suite.get("name", "") for suite in report) != sorted(expected):
        raise ValueError("Pester suites differ from the Git test inventory")
    for suite in report:
        version = suite.findall("./properties/property[@name='framework-version']")
        if (
            len(version) != 1
            or version[0].get("value") != "5.7.1"
            or suite.get("package") != suite.get("name")
            or suite.get("disabled") != "0"
            or int(suite.attrib["tests"]) == 0
            or any(child.tag not in {"properties", "testcase"} for child in suite)
            or any(
                case.get("status") != "Passed" or case.get("classname") != suite.get("name")
                for case in suite.findall("testcase")
            )
        ):
            raise ValueError("incomplete or inconsistent Pester suite")
    policy = {"adapter": "pester-all-tests-v1", "sha256": PESTER_SHA256, "files": inventory}
    return hashlib.sha256((json.dumps(policy, sort_keys=True, separators=(",", ":")) + "\n").encode()).hexdigest()


def verify_baseline_evidence(
    evidence: pathlib.Path,
    *,
    payload: Mapping[str, bytes] | None = None,
) -> None:
    if payload is None:
        validate_bundle(evidence, BASELINE_EVIDENCE_FILES)
        value = _json(evidence / "runtime-not-applicable.json")
    else:
        _validate_snapshot(payload, BASELINE_EVIDENCE_FILES)
        value = _parse_json_bytes(payload["runtime-not-applicable.json"], "runtime-not-applicable.json")
    if value != {"profile": "baseline", "reason": "no runtime tests", "status": "not-applicable"}:
        raise ValueError("baseline runtime N/A evidence is invalid")


def read_workflow_identity(env: Mapping[str, str], attempt: int) -> dict[str, str]:
    """Read the identity independently in the capture and fresh verification jobs."""
    repository = env.get("GITHUB_REPOSITORY_ID", "")
    run = env.get("GITHUB_RUN_ID", "")
    event = env.get("GITHUB_EVENT_NAME", "")
    if any(not re.fullmatch(r"[1-9][0-9]{0,19}", value) for value in (repository, run)):
        raise ValueError("runtime repository or run ID is malformed")
    if event not in {"pull_request", "merge_group", "push", "schedule"}:
        raise ValueError("unsupported runtime event")
    if type(attempt) is not int or attempt < 1 or env.get("GITHUB_RUN_ATTEMPT") != str(attempt):
        raise ValueError("runtime attempt differs from the runner")
    return {"repository_id": repository, "run_id": run, "event_name": event}


def verify_attestation(
    evidence: pathlib.Path,
    payload_files: set[str],
    *,
    profile: str,
    base_sha: str,
    head_sha: str,
    platform_sha: str,
    workflow_attempt: int,
    workflow_identity: Mapping[str, str],
    policy_digest: str,
    payload: Mapping[str, bytes] | None = None,
    attestation_bytes: bytes | None = None,
) -> str:
    if (payload is None) != (attestation_bytes is None):
        raise ValueError("runtime attestation snapshot is incomplete")
    resolved_evidence: pathlib.Path | None = None
    if payload is None:
        validate_bundle(evidence, payload_files)
        resolved_evidence = _validate_evidence_root(evidence)
        attestation_path = resolved_evidence / "runtime-attestation.json"
        try:
            attestation_path.lstat()
        except OSError as error:
            raise ValueError("runtime attestation is missing") from error
        raw_attestation = _read_regular_file(
            attestation_path,
            max_bytes=MAX_FILE_BYTES,
            label="runtime JSON evidence",
        )
    else:
        _validate_snapshot(payload, payload_files)
        if not isinstance(attestation_bytes, bytes) or not attestation_bytes or len(attestation_bytes) > MAX_FILE_BYTES:
            raise ValueError("runtime JSON evidence is empty or oversized: runtime-attestation.json")
        raw_attestation = attestation_bytes
    value = _parse_json_bytes(raw_attestation, "runtime-attestation.json")
    expected_keys = {
        "base_sha",
        "evidence_sha256",
        "head_sha",
        "image_digest",
        "platform_sha",
        "policy_digest",
        "profile",
        "schema_version",
        "status",
        "workflow_attempt",
        "workflow_identity",
    }
    if set(value) != expected_keys:
        raise ValueError("runtime attestation has an open schema")
    expected_provenance = {
        "profile": profile,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "platform_sha": platform_sha,
        "workflow_attempt": workflow_attempt,
        "workflow_identity": workflow_identity,
        "policy_digest": policy_digest,
    }
    if any(value.get(key) != expected for key, expected in expected_provenance.items()):
        raise ValueError("runtime attestation provenance does not match the fresh verifier")
    if (
        type(value.get("schema_version")) is not int
        or value.get("schema_version") != 2
        or type(value.get("workflow_attempt")) is not int
        or workflow_attempt < 1
        or value.get("status") != "captured-after-target-exit"
    ):
        raise ValueError("runtime attestation capture status is invalid")
    image_digest = value.get("image_digest")
    if not isinstance(image_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest):
        raise ValueError("runtime attestation image digest is invalid")
    if profile == "baseline" and image_digest != NO_RUNTIME_IMAGE_DIGEST:
        raise ValueError("unexpected baseline runtime image")
    if profile == "node" and image_digest != NODE_IMAGE_DIGEST:
        raise ValueError("unexpected Node runtime image")
    if profile == "powershell" and image_digest != POWERSHELL_IMAGE_DIGEST:
        raise ValueError("unexpected PowerShell runtime image")
    hashes = value.get("evidence_sha256")
    if not isinstance(hashes, Mapping) or set(hashes) != payload_files:
        raise ValueError("runtime attestation evidence digest inventory is incomplete")
    bundle_bytes = len(raw_attestation)
    for relative in payload_files:
        if payload is not None:
            raw_evidence = payload[relative]
        else:
            if resolved_evidence is None:
                raise ValueError("runtime evidence directory is unavailable")
            raw_evidence = _read_regular_file(
                resolved_evidence / relative,
                max_bytes=MAX_FILE_BYTES,
                label="runtime evidence",
                allow_empty=True,
            )
        bundle_bytes += len(raw_evidence)
        if bundle_bytes > MAX_BUNDLE_BYTES:
            raise ValueError("runtime evidence bundle is oversized")
        actual = hashlib.sha256(raw_evidence).hexdigest()
        if hashes[relative] != actual:
            raise ValueError(f"runtime evidence digest mismatch: {relative}")
    return image_digest


def verify_platform_checkout(root: pathlib.Path, sha: str) -> None:
    if not FULL_SHA.fullmatch(sha):
        raise ValueError("fresh platform checkout does not match the workflow revision")
    try:
        head = _git(root, "rev-parse", "HEAD").decode("ascii").strip()
        kind = _git(root, "cat-file", "-t", head)
        dirty = _git(root, "status", "--porcelain", "--untracked-files=all", "--ignored")
    except (subprocess.SubprocessError, OSError, UnicodeDecodeError) as error:
        raise ValueError("fresh platform checkout does not match the workflow revision") from error
    if head != sha or kind != b"commit\n" or dirty:
        raise ValueError("fresh platform checkout does not match the workflow revision")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, required=True)
    parser.add_argument("--evidence-dir", type=pathlib.Path, required=True)
    parser.add_argument("--profile", choices=("baseline", "python", "node", "powershell", "critical-ml"), required=True)
    parser.add_argument("--base-sha", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--platform-sha", required=True)
    parser.add_argument("--workflow-attempt", type=int, required=True)
    parser.add_argument("--coverage-output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    if not all(FULL_SHA.fullmatch(sha) for sha in (args.base_sha, args.head_sha, args.platform_sha)):
        raise ValueError("runtime SHA is malformed")
    if not sys.flags.isolated or args.workflow_attempt < 1:
        raise ValueError("fresh verification requires isolated Python and a positive workflow attempt")
    identity = read_workflow_identity(os.environ, args.workflow_attempt)
    try:
        script_path = pathlib.Path(__file__).resolve()
        platform_root = script_path.parents[1]
    except (OSError, RuntimeError, IndexError) as error:
        raise ValueError("platform checkout path is unavailable") from error
    verify_platform_checkout(platform_root, args.platform_sha)
    try:
        checkout_head = _git(args.root, "rev-parse", "HEAD").decode("ascii").strip()
        checkout_kind = _git(args.root, "cat-file", "-t", checkout_head)
    except (subprocess.SubprocessError, OSError, UnicodeDecodeError) as error:
        raise ValueError("fresh verifier checkout HEAD is unavailable") from error
    if checkout_head != args.head_sha or checkout_kind != b"commit\n":
        raise ValueError("fresh verifier checkout HEAD does not match runtime provenance")
    if args.profile in {"python", "critical-ml"}:
        payload_files = python_payload(args.profile)
        payload, attestation_bytes = _snapshot_bundle(args.evidence_dir, payload_files)
        policy_digest = verify_python_evidence(
            args.evidence_dir,
            root=args.root,
            profile=args.profile,
            base_sha=args.base_sha,
            payload=payload,
        )
        verify_attestation(
            args.evidence_dir,
            payload_files,
            profile=args.profile,
            base_sha=args.base_sha,
            head_sha=args.head_sha,
            platform_sha=args.platform_sha,
            workflow_attempt=args.workflow_attempt,
            workflow_identity=identity,
            policy_digest=policy_digest,
            payload=payload,
            attestation_bytes=attestation_bytes,
        )
        try:
            temp_dir_context = tempfile.TemporaryDirectory(prefix="koios-verified-coverage-")
        except OSError as error:
            raise ValueError("verified coverage staging failed") from error
        active_error: BaseException | None = None
        cleanup_error: OSError | None = None
        try:
            temp_dir = pathlib.Path(temp_dir_context.name)
            verified_coverage = temp_dir / "coverage.json"
            try:
                verified_coverage.write_bytes(payload["coverage.json"])
                (temp_dir / "coverage.xml").write_bytes(payload["coverage.xml"])
                coverage_output_path = str(args.coverage_output.absolute())
            except OSError as error:
                raise ValueError("verified coverage staging failed") from error
            try:
                subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        str(script_path.with_name("evaluate_coverage.py")),
                        "--coverage-json",
                        str(verified_coverage),
                        "--base-sha",
                        args.base_sha,
                        "--head-sha",
                        args.head_sha,
                        "--profile",
                        args.profile,
                        "--output",
                        coverage_output_path,
                    ],
                    cwd=args.root,
                    check=True,
                    timeout=300,
                )
            except subprocess.TimeoutExpired as error:
                raise ValueError("coverage evaluation timed out") from error
            except subprocess.CalledProcessError as error:
                raise ValueError(f"coverage evaluation failed with exit code {error.returncode}") from error
            except OSError as error:
                raise ValueError("coverage evaluation could not launch") from error
        except BaseException as error:
            active_error = error
            raise
        finally:
            try:
                temp_dir_context.cleanup()
            except OSError as error:
                cleanup_error = error
                if active_error is not None:
                    active_error.add_note(f"verified coverage staging cleanup failed: {error}")
        if cleanup_error is not None:
            raise ValueError("verified coverage staging cleanup failed") from cleanup_error
    elif args.profile == "node":
        policy = load_node_policy_from_base(args.root, args.base_sha)
        payload_files = node_payload(policy)
        payload, attestation_bytes = _snapshot_bundle(args.evidence_dir, payload_files)
        verify_node_evidence(args.evidence_dir, policy, payload=payload)
        verify_attestation(
            args.evidence_dir,
            payload_files,
            profile=args.profile,
            base_sha=args.base_sha,
            head_sha=args.head_sha,
            platform_sha=args.platform_sha,
            workflow_attempt=args.workflow_attempt,
            workflow_identity=identity,
            policy_digest=hashlib.sha256(
                (json.dumps(policy, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
            ).hexdigest(),
            payload=payload,
            attestation_bytes=attestation_bytes,
        )
    elif args.profile == "powershell":
        inventory = pester_inventory(args.root, args.base_sha, args.head_sha)
        payload, attestation_bytes = _snapshot_bundle(args.evidence_dir, POWERSHELL_EVIDENCE_FILES)
        policy_digest = verify_powershell_evidence(args.evidence_dir, inventory=inventory, payload=payload)
        verify_attestation(
            args.evidence_dir,
            POWERSHELL_EVIDENCE_FILES,
            profile=args.profile,
            base_sha=args.base_sha,
            head_sha=args.head_sha,
            platform_sha=args.platform_sha,
            workflow_attempt=args.workflow_attempt,
            workflow_identity=identity,
            policy_digest=policy_digest,
            payload=payload,
            attestation_bytes=attestation_bytes,
        )
    else:
        payload, attestation_bytes = _snapshot_bundle(args.evidence_dir, BASELINE_EVIDENCE_FILES)
        verify_baseline_evidence(args.evidence_dir, payload=payload)
        verify_attestation(
            args.evidence_dir,
            BASELINE_EVIDENCE_FILES,
            profile=args.profile,
            base_sha=args.base_sha,
            head_sha=args.head_sha,
            platform_sha=args.platform_sha,
            workflow_attempt=args.workflow_attempt,
            workflow_identity=identity,
            policy_digest=hashlib.sha256(b"baseline-runtime-not-applicable-v1\n").hexdigest(),
            payload=payload,
            attestation_bytes=attestation_bytes,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
