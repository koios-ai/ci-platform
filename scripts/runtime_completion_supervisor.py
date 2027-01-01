"""Fail-closed host-side test completion and coverage-evidence consistency supervisor.

Establishes host-owned transport integrity, static AST pre-execution inventory
consistency, independent container exit verification, and coverage artifact
digest binding without trusting container-written pass summaries.

Security boundary honesty: while test code and coverage instrumentation execute
in the same container process as untrusted consumer code, this supervisor
establishes *evidence consistency and append-only transport integrity*
(``assurance = "host-validated-consistency"``), NOT producer authenticity.
Every verdict therefore records ``execution_authenticated = False``,
``coverage_authenticated = False``, and retains
``remaining_limits = ["in-process-test-completion"]`` so downstream acceptance
gates cannot retire the completion limit on consistency checks alone.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import dataclasses
import errno
import hashlib
import hmac
import io
import json
import os
import pathlib
import re
import selectors
import stat
import sys
import threading
import time
import warnings
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, BinaryIO, TypeGuard

SCHEMA_VERSION = 1
ASSURANCE_LEVEL = "host-validated-consistency"
REMAINING_COMPLETION_LIMIT = "in-process-test-completion"

MAX_TEST_FILES = 4_096
MAX_SCAN_ENTRIES = 100_000
MAX_SCAN_DEPTH = 32
MAX_SOURCE_FILE_BYTES = 2_000_000
MAX_TOTAL_SOURCE_BYTES = 32_000_000
MAX_AST_NODES_PER_FILE = 100_000
MAX_TEST_NODES = 50_000

MAX_LINE_BYTES = 16_384
MAX_STREAM_BYTES = 16 * 1024 * 1024
MAX_STREAM_EVENTS = 150_000
MAX_COVERAGE_BYTES = 10_000_000
MAX_EXIT_METADATA_BYTES = 64 * 1024
MAX_NODE_ID_LENGTH = 512
MAX_JSON_INT_DIGITS = 18
MAX_REASON_LENGTH = 240

SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
CONTAINER_ID_HEX = re.compile(r"^[0-9a-f]{64}$")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
SAFE_REL_PATH = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
SAFE_CASE_ID = re.compile(r"^[A-Za-z0-9_.:@/+=-]{1,120}$")
SAFE_NODE_SEGMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
ISO_UTC_ZERO = "0001-01-01T00:00:00Z"

ALLOWED_COVERAGE_ARTIFACTS = frozenset({"coverage.json", "coverage.xml", ".coverage"})
FORBIDDEN_CONTAINER_FILES = frozenset(
    {
        "completion-verdict.json",
        "host-verdict.json",
        "runtime-attestation.json",
    }
)
VALID_OUTCOMES = frozenset({"passed", "failed", "error", "skipped", "xfailed", "xpassed"})
SKIP_OUTCOMES = frozenset({"skipped", "xfailed", "xpassed"})
VALID_PHASES = frozenset({"setup", "call", "teardown"})
MARKER_EXCLUSION_ALLOWLIST = frozenset(
    {
        "external",
        "gpu",
        "requires_credentials",
        "requires_network",
        "resource_heavy",
        "slow",
    }
)
DISALLOWED_COLLECTION_HOOKS = frozenset(
    {
        "pytest_collection_modifyitems",
        "pytest_generate_tests",
        "pytest_plugins",
        "pytest_pycollect_makeitem",
    }
)
FAILURE_CATEGORIES = (
    "invalid_evidence",
    "tamper_detected",
    "test_failure",
    "infrastructure_failure",
    "unsupported_inventory",
)

STATE_INITIAL = "INITIAL"
STATE_SESSION_ACTIVE = "SESSION_ACTIVE"
STATE_COVERAGE_COMMITTED = "COVERAGE_COMMITTED"
STATE_ENDED = "ENDED"
STATE_EOF = "EOF"

_SESSION_START_KEYS = frozenset({"type", "seq", "run_id", "inventory_sha256"})
_TEST_START_KEYS = frozenset({"type", "seq", "node_id"})
_TEST_OUTCOME_REQUIRED_KEYS = frozenset({"type", "seq", "node_id", "outcome"})
_TEST_OUTCOME_ALLOWED_KEYS = _TEST_OUTCOME_REQUIRED_KEYS | frozenset({"phase"})
_COLLECTION_ERROR_KEYS = frozenset({"type", "seq", "target", "reason"})
_COVERAGE_DIGEST_KEYS = frozenset({"type", "seq", "artifact", "sha256", "size_bytes"})
_SESSION_END_KEYS = frozenset({"type", "seq", "run_id", "reported_total", "reported_passed", "reported_failed"})


class SupervisorError(ValueError):
    """Fail-closed error raised when supervisor inputs or policy bounds are invalid."""


class InventoryError(SupervisorError):
    """Fail-closed error raised when static AST test inventory cannot be established."""


@dataclasses.dataclass(frozen=True)
class TestNodeSpec:
    """Static AST specification of one discoverable test function or method."""

    node_id: str
    relative_path: str
    parametrized: bool = False
    expected_cases: int = 1
    expected_case_ids: tuple[str, ...] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "expected_cases": self.expected_cases,
            "node_id": self.node_id,
            "parametrized": self.parametrized,
            "relative_path": self.relative_path,
        }
        if self.expected_case_ids is not None:
            payload["expected_case_ids"] = list(self.expected_case_ids)
        return payload


@dataclasses.dataclass(frozen=True)
class TestInventory:
    """Immutable pre-execution AST test inventory bound to exact file digests."""

    test_roots: tuple[str, ...]
    excluded_markers: tuple[str, ...]
    file_sha256: Mapping[str, str]
    nodes: Mapping[str, TestNodeSpec]
    expected_tests: tuple[str, ...]
    excluded_tests: tuple[str, ...]
    inventory_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "excluded_markers": list(self.excluded_markers),
            "excluded_tests": list(self.excluded_tests),
            "expected_tests": list(self.expected_tests),
            "file_sha256": dict(sorted(self.file_sha256.items())),
            "inventory_sha256": self.inventory_sha256,
            "nodes": {key: self.nodes[key].to_dict() for key in sorted(self.nodes)},
            "schema_version": SCHEMA_VERSION,
            "test_roots": list(self.test_roots),
        }


@dataclasses.dataclass(frozen=True)
class ContainerExitMetadata:
    """Independent host-observed container exit inspection metadata."""

    container_id: str
    status: str
    exit_code: int
    oom_killed: bool
    running: bool
    error: str
    signal: int | None = None
    started_at: str | None = None
    finished_at: str | None = None


@dataclasses.dataclass(frozen=True)
class CoverageCommit:
    """Coverage artifact digest committed once on the host-observed event stream."""

    artifact: str
    sha256: str
    size_bytes: int


@dataclasses.dataclass(frozen=True)
class StreamObservation:
    """Host-aggregated state derived strictly from the append-only event stream."""

    final_state: str
    run_id: str | None
    inventory_sha256: str | None
    event_count: int
    stream_bytes: int
    started_tests: tuple[str, ...]
    observed_tests: tuple[str, ...]
    passed_tests: tuple[str, ...]
    failed_tests: tuple[str, ...]
    skipped_tests: tuple[str, ...]
    incomplete_tests: tuple[str, ...]
    coverage_commit: CoverageCommit | None
    reported_counts: Mapping[str, int] | None
    anomalies: tuple[tuple[str, str], ...]


@dataclasses.dataclass(frozen=True)
class CompletionVerdict:
    """Structured fail-closed host verdict with explicit assurance separation."""

    schema_version: int
    status: str
    assurance: str
    execution_authenticated: bool
    coverage_authenticated: bool
    remaining_limits: tuple[str, ...]
    inventory_complete: bool
    stream_complete: bool
    container_exit_verified: bool
    coverage_digest_verified: bool
    run_id: str | None
    container_id: str | None
    inventory_sha256: str
    expected_tests: tuple[str, ...]
    observed_tests: tuple[str, ...]
    missing_tests: tuple[str, ...]
    unexpected_tests: tuple[str, ...]
    failed_tests: tuple[str, ...]
    tamper_reasons: tuple[str, ...]
    failure_categories: Mapping[str, tuple[str, ...]]
    coverage_sha256: str | None
    event_count: int
    stream_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "assurance": self.assurance,
            "container_exit_verified": self.container_exit_verified,
            "container_id": self.container_id,
            "coverage_authenticated": self.coverage_authenticated,
            "coverage_digest_verified": self.coverage_digest_verified,
            "coverage_sha256": self.coverage_sha256,
            "event_count": self.event_count,
            "execution_authenticated": self.execution_authenticated,
            "expected_tests": list(self.expected_tests),
            "failed_tests": list(self.failed_tests),
            "failure_categories": {
                category: list(self.failure_categories.get(category, ())) for category in FAILURE_CATEGORIES
            },
            "inventory_complete": self.inventory_complete,
            "inventory_sha256": self.inventory_sha256,
            "missing_tests": list(self.missing_tests),
            "observed_tests": list(self.observed_tests),
            "remaining_limits": list(self.remaining_limits),
            "run_id": self.run_id,
            "schema_version": self.schema_version,
            "status": self.status,
            "stream_bytes": self.stream_bytes,
            "stream_complete": self.stream_complete,
            "tamper_reasons": list(self.tamper_reasons),
            "unexpected_tests": list(self.unexpected_tests),
        }


def allows_limit_retirement(verdict: CompletionVerdict | Mapping[str, Any]) -> bool:
    """Return True only when execution and coverage are independently authenticated.

    This consistency supervisor never sets ``execution_authenticated`` or
    ``coverage_authenticated`` to True, so downstream gates calling this check
    must keep ``in-process-test-completion`` in force even on a green verdict.
    """
    data: Mapping[str, Any] = verdict.to_dict() if isinstance(verdict, CompletionVerdict) else verdict
    return (
        data.get("status") == "passed"
        and data.get("execution_authenticated") is True
        and data.get("coverage_authenticated") is True
        and data.get("inventory_complete") is True
        and data.get("stream_complete") is True
        and data.get("container_exit_verified") is True
        and data.get("coverage_digest_verified") is True
        and data.get("remaining_limits") == []
        and data.get("tamper_reasons") == []
    )


def _canonical_json_bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")


def _is_reparse_point(metadata: os.stat_result) -> bool:
    reparse_flag = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    return bool(reparse_flag and (int(getattr(metadata, "st_file_attributes", 0)) & reparse_flag))


def _is_exact_int(value: Any) -> TypeGuard[int]:
    return type(value) is int


def _sanitize_reason(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.:/@\[\]() ,=-]", "?", text).strip()
    return cleaned[:MAX_REASON_LENGTH] if cleaned else "unspecified"


def _validate_safe_rel_path(value: str, *, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 240
        or "\\" in value
        or value.startswith("-")
        or not SAFE_REL_PATH.fullmatch(value)
    ):
        raise InventoryError(f"{label} contains an unsafe relative path: {value!r}")
    candidate = pathlib.PurePosixPath(value)
    if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
        raise InventoryError(f"{label} contains an unsafe relative path: {value!r}")
    return candidate.as_posix()


def _validate_directory_not_link(path: pathlib.Path, *, label: str) -> os.stat_result:
    try:
        is_link = path.is_symlink()
        metadata = os.lstat(path)
    except OSError as error:
        raise InventoryError(f"{label} is unavailable") from error
    if is_link or stat.S_ISLNK(metadata.st_mode) or _is_reparse_point(metadata) or not stat.S_ISDIR(metadata.st_mode):
        raise InventoryError(f"{label} must be a regular non-symlink directory")
    return metadata


def _read_bounded_regular_file(
    path: pathlib.Path,
    *,
    max_bytes: int,
    label: str,
    allow_empty: bool = False,
    require_single_link: bool = True,
    dir_fd: int | None = None,
    entry_name: str | None = None,
) -> bytes:
    """Read one bounded regular non-symlink file from a validated descriptor."""
    if max_bytes < 0:
        raise SupervisorError(f"{label} byte limit is invalid")
    target_name = entry_name if dir_fd is not None and entry_name is not None else path
    try:
        if dir_fd is not None and entry_name is not None:
            is_link = path.is_symlink()
            before = os.stat(entry_name, dir_fd=dir_fd, follow_symlinks=False)
        else:
            is_link = path.is_symlink()
            before = os.lstat(path)
    except OSError as error:
        raise SupervisorError(f"{label} is unavailable") from error
    if (
        is_link
        or stat.S_ISLNK(before.st_mode)
        or _is_reparse_point(before)
        or not stat.S_ISREG(before.st_mode)
        or (require_single_link and before.st_nlink != 1)
    ):
        raise SupervisorError(f"{label} is not a regular non-symlink single-link file")
    if not hasattr(os, "O_NOFOLLOW") and before.st_ino == 0:
        raise SupervisorError(f"{label} cannot be verified as a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        if dir_fd is not None and entry_name is not None:
            descriptor = os.open(entry_name, flags, dir_fd=dir_fd)
        else:
            descriptor = os.open(target_name, flags)
    except OSError as error:
        if error.errno in {errno.ELOOP, errno.EISDIR}:
            raise SupervisorError(f"{label} is not a regular non-symlink file") from error
        raise SupervisorError(f"{label} is unavailable") from error
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or not os.path.samestat(before, metadata)
            or (require_single_link and metadata.st_nlink != 1)
        ):
            raise SupervisorError(f"{label} changed or is not a regular single-link file")
        if (not allow_empty and metadata.st_size <= 0) or metadata.st_size > max_bytes:
            raise SupervisorError(f"{label} is empty or exceeds the size limit")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(descriptor, min(65_536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise SupervisorError(f"{label} exceeds the size limit")
        if (not allow_empty and total == 0) or total != metadata.st_size:
            raise SupervisorError(f"{label} was empty or modified during read")
        return b"".join(chunks)
    except OSError as error:
        raise SupervisorError(f"{label} could not be read") from error
    finally:
        os.close(descriptor)


def _strict_json_loads(raw: bytes, *, label: str, max_bytes: int, flat_object_only: bool = False) -> dict[str, Any]:
    if not raw or len(raw) > max_bytes or b"\x00" in raw:
        raise SupervisorError(f"{label} is empty, oversized, or contains NUL bytes")
    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise SupervisorError(f"{label} is not valid UTF-8") from error
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in decoded):
        raise SupervisorError(f"{label} contains surrogate code points")

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in pairs:
            if key in result:
                raise SupervisorError(f"{label} contains duplicate JSON key: {key}")
            result[key] = item
        return result

    def reject_constant(token: str) -> Any:
        raise SupervisorError(f"{label} contains non-finite JSON constant: {token}")

    def bounded_int(text: str) -> int:
        if len(text.lstrip("-")) > MAX_JSON_INT_DIGITS:
            raise SupervisorError(f"{label} contains an oversized integer")
        return int(text)

    try:
        parsed = json.loads(
            decoded,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
            parse_int=bounded_int,
        )
    except SupervisorError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as error:
        raise SupervisorError(f"{label} is malformed JSON") from error
    if not isinstance(parsed, dict):
        raise SupervisorError(f"{label} root must be a JSON object")
    if flat_object_only and any(isinstance(value, (dict, list)) for value in parsed.values()):
        raise SupervisorError(f"{label} must be a flat JSON object without nested structures")
    return parsed


# ---------------------------------------------------------------------------
# Static AST pre-execution inventory
# ---------------------------------------------------------------------------


def _dotted_name(node: ast.expr) -> str | None:
    parts: list[str] = []
    current: ast.expr = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return None


def _is_test_filename(name: str) -> bool:
    return name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py"))


def _is_unittest_testcase_base(node: ast.expr) -> bool:
    dotted = _dotted_name(node)
    return dotted in {"TestCase", "unittest.TestCase", "unittest.case.TestCase"}


def _is_object_base(node: ast.expr) -> bool:
    dotted = _dotted_name(node)
    return dotted in {"object", "builtins.object"}


def _extract_markers_and_parametrize(
    decorators: Sequence[ast.expr],
    *,
    location: str,
) -> tuple[set[str], list[tuple[int, tuple[str, ...] | None]]]:
    """Extract static pytest markers and conservative static parametrize specs."""
    markers: set[str] = set()
    parametrizes: list[tuple[int, tuple[str, ...] | None]] = []
    for decorator in decorators:
        call = decorator if isinstance(decorator, ast.Call) else None
        target = call.func if call is not None else decorator
        dotted = _dotted_name(target)
        if dotted is None:
            continue
        if dotted in {"pytest.mark.parametrize", "mark.parametrize", "parametrize"}:
            if call is None:
                raise InventoryError(f"malformed parametrize decorator without arguments at {location}")
            parametrizes.append(_parse_static_parametrize(call, location=location))
            continue
        if dotted.startswith("pytest.mark."):
            markers.add(dotted.removeprefix("pytest.mark."))
        elif dotted.startswith("mark."):
            markers.add(dotted.removeprefix("mark."))
    return markers, parametrizes


def _parse_static_parametrize(call: ast.Call, *, location: str) -> tuple[int, tuple[str, ...] | None]:
    argvalues: ast.expr | None = None
    ids_expr: ast.expr | None = None
    if len(call.args) >= 2:
        argvalues = call.args[1]
    if len(call.args) > 2:
        raise InventoryError(f"unsupported positional arguments in parametrize at {location}")
    for keyword in call.keywords:
        if keyword.arg is None:
            raise InventoryError(f"dynamic **kwargs in parametrize are unsupported at {location}")
        if keyword.arg == "argvalues":
            if argvalues is not None:
                raise InventoryError(f"duplicate argvalues in parametrize at {location}")
            argvalues = keyword.value
        elif keyword.arg == "ids":
            ids_expr = keyword.value
        elif keyword.arg == "indirect":
            continue
        elif keyword.arg != "argnames":
            raise InventoryError(f"unsupported parametrize keyword {keyword.arg!r} at {location}")
    if not isinstance(argvalues, (ast.List, ast.Tuple)) or not argvalues.elts:
        raise InventoryError(f"dynamic or empty parametrize argvalues are unsupported at {location}")
    explicit_param_ids: list[str] = []
    all_params_have_ids = True
    for item in argvalues.elts:
        if isinstance(item, ast.Starred):
            raise InventoryError(f"starred expansion in parametrize is unsupported at {location}")
        if isinstance(item, ast.Call):
            item_name = _dotted_name(item.func)
            if item_name in {"pytest.param", "param"}:
                item_id: str | None = None
                for kw in item.keywords:
                    if kw.arg is None:
                        raise InventoryError(f"dynamic **kwargs in pytest.param are unsupported at {location}")
                    if kw.arg == "marks":
                        raise InventoryError(f"per-case marks in pytest.param are unsupported at {location}")
                    if kw.arg == "id":
                        if not isinstance(kw.value, ast.Constant) or not isinstance(kw.value.value, str):
                            raise InventoryError(f"non-literal pytest.param id is unsupported at {location}")
                        item_id = kw.value.value
                if item_id is not None:
                    explicit_param_ids.append(item_id)
                else:
                    all_params_have_ids = False
            else:
                all_params_have_ids = False
        else:
            all_params_have_ids = False

    case_count = len(argvalues.elts)
    case_ids: tuple[str, ...] | None = None
    if ids_expr is not None and not (isinstance(ids_expr, ast.Constant) and ids_expr.value is None):
        if not isinstance(ids_expr, (ast.List, ast.Tuple)):
            raise InventoryError(f"dynamic parametrize ids are unsupported at {location}")
        parsed_ids: list[str] = []
        for elem in ids_expr.elts:
            if not isinstance(elem, ast.Constant) or not isinstance(elem.value, str):
                raise InventoryError(f"non-literal parametrize id is unsupported at {location}")
            if not SAFE_CASE_ID.fullmatch(elem.value):
                raise InventoryError(f"unsafe parametrize id at {location}")
            parsed_ids.append(elem.value)
        if len(parsed_ids) != case_count or len(set(parsed_ids)) != case_count:
            raise InventoryError(f"parametrize ids length or uniqueness mismatch at {location}")
        case_ids = tuple(parsed_ids)
    elif all_params_have_ids and len(explicit_param_ids) == case_count:
        invalid_ids = any(not SAFE_CASE_ID.fullmatch(cid) for cid in explicit_param_ids)
        if invalid_ids or len(set(explicit_param_ids)) != case_count:
            raise InventoryError(f"unsafe or duplicate pytest.param ids at {location}")
        case_ids = tuple(explicit_param_ids)
    return case_count, case_ids


def _nested_blocks(statement: ast.stmt) -> Iterable[list[ast.stmt]]:
    for field in ("body", "orelse", "finalbody"):
        block = getattr(statement, field, None)
        if isinstance(block, list):
            yield block
    for handler in getattr(statement, "handlers", []):
        if isinstance(handler.body, list):
            yield handler.body
    for case in getattr(statement, "cases", []):
        if isinstance(case.body, list):
            yield case.body


def _assigned_or_deleted_names(statement: ast.stmt) -> set[str]:
    names: set[str] = set()
    targets: list[ast.expr] = []
    if isinstance(statement, ast.Assign):
        targets.extend(statement.targets)
    elif isinstance(statement, ast.AnnAssign):
        targets.append(statement.target)
    elif isinstance(statement, ast.Delete):
        targets.extend(statement.targets)
    pending = list(targets)
    while pending:
        expr = pending.pop()
        if isinstance(expr, ast.Name):
            names.add(expr.id)
        elif isinstance(expr, (ast.Tuple, ast.List)):
            pending.extend(expr.elts)
    return names


def _scan_conftest_ast(raw: bytes, *, relative: str, max_ast_nodes: int) -> None:
    """Reject dynamic pytest collection hooks defined unconditionally or conditionally in conftest.py."""
    if b"\x00" in raw:
        raise InventoryError(f"conftest module contains NUL bytes: {relative}")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(raw, filename=relative)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        raise InventoryError(f"conftest module failed static AST parsing: {relative}") from error
    for ast_count, _node in enumerate(ast.walk(tree), 1):
        if ast_count > max_ast_nodes:
            raise InventoryError(f"conftest module exceeds AST complexity limit: {relative}")
    pending: list[list[ast.stmt]] = [list(tree.body)]
    while pending:
        block = pending.pop()
        for stmt in block:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if stmt.name in DISALLOWED_COLLECTION_HOOKS:
                    raise InventoryError(f"dynamic pytest collection hook is unsupported: {relative}::{stmt.name}")
                continue
            assigned_hooks = _assigned_or_deleted_names(stmt) & DISALLOWED_COLLECTION_HOOKS
            if assigned_hooks:
                hook_name = sorted(assigned_hooks)[0]
                raise InventoryError(f"dynamic pytest collection hook is unsupported: {relative}::{hook_name}")
            pending.extend(_nested_blocks(stmt))


def _reject_conditional_tests(
    statements: Sequence[ast.stmt],
    *,
    relative: str,
    test_prefix: str = "test_",
) -> None:
    pending: list[list[ast.stmt]] = [list(statements)]
    while pending:
        block = pending.pop()
        for stmt in block:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if stmt.name.startswith(test_prefix) or stmt.name in DISALLOWED_COLLECTION_HOOKS:
                    raise InventoryError(
                        f"conditional or dynamic test/hook definition is unsupported: {relative}:{stmt.name}"
                    )
                continue
            if isinstance(stmt, ast.ClassDef):
                if stmt.name.startswith("Test") or any(_is_unittest_testcase_base(base) for base in stmt.bases):
                    raise InventoryError(
                        f"conditional or dynamic test class definition is unsupported: {relative}:{stmt.name}"
                    )
                continue
            pending.extend(_nested_blocks(stmt))


def _combine_parametrizes(
    specs: Sequence[tuple[int, tuple[str, ...] | None]],
    *,
    location: str,
    max_cases: int,
) -> tuple[bool, int, tuple[str, ...] | None]:
    if not specs:
        return False, 1, None
    total = 1
    for count, _ids in specs:
        total *= count
        if total > max_cases:
            raise InventoryError(f"parametrize case count exceeds inventory limit at {location}")
    if len(specs) == 1 and specs[0][1] is not None:
        return True, total, specs[0][1]
    return True, total, None


def _parse_test_module_ast(
    raw: bytes,
    *,
    relative: str,
    excluded_markers: frozenset[str],
    allow_async: bool,
    max_ast_nodes: int,
    max_cases_per_test: int,
) -> tuple[list[TestNodeSpec], list[str]]:
    if b"\x00" in raw:
        raise InventoryError(f"test module contains NUL bytes: {relative}")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(raw, filename=relative)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        raise InventoryError(f"test module failed static AST parsing: {relative}") from error
    for ast_count, _node in enumerate(ast.walk(tree), 1):
        if ast_count > max_ast_nodes:
            raise InventoryError(f"test module exceeds AST complexity limit: {relative}")

    discovered: list[TestNodeSpec] = []
    excluded: list[str] = []
    seen_top_level: set[str] = set()

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if stmt.name in DISALLOWED_COLLECTION_HOOKS:
                raise InventoryError(f"dynamic pytest collection hook is unsupported: {relative}::{stmt.name}")
            if not stmt.name.startswith("test_"):
                continue
            if not SAFE_NODE_SEGMENT.fullmatch(stmt.name):
                raise InventoryError(f"test function name is not a safe canonical identifier: {relative}::{stmt.name}")
            if isinstance(stmt, ast.AsyncFunctionDef) and not allow_async:
                raise InventoryError(
                    f"async test requires an explicitly enabled async profile: {relative}::{stmt.name}"
                )
            if stmt.name in seen_top_level:
                raise InventoryError(f"duplicate or shadowed test definition: {relative}::{stmt.name}")
            seen_top_level.add(stmt.name)
            node_id = f"{relative}::{stmt.name}"
            markers, parametrizes = _extract_markers_and_parametrize(stmt.decorator_list, location=node_id)
            if markers & excluded_markers:
                excluded.append(node_id)
                continue
            parametrized, expected_cases, case_ids = _combine_parametrizes(
                parametrizes,
                location=node_id,
                max_cases=max_cases_per_test,
            )
            discovered.append(
                TestNodeSpec(
                    node_id=node_id,
                    relative_path=relative,
                    parametrized=parametrized,
                    expected_cases=expected_cases,
                    expected_case_ids=case_ids,
                )
            )
            continue

        if isinstance(stmt, ast.ClassDef):
            is_testcase = any(_is_unittest_testcase_base(base) for base in stmt.bases)
            is_pytest_class = stmt.name.startswith("Test")
            if not (is_pytest_class or is_testcase):
                continue
            if not SAFE_NODE_SEGMENT.fullmatch(stmt.name):
                raise InventoryError(f"test class name is not a safe canonical identifier: {relative}::{stmt.name}")
            if stmt.name in seen_top_level:
                raise InventoryError(f"duplicate or shadowed test class: {relative}::{stmt.name}")
            seen_top_level.add(stmt.name)
            class_location = f"{relative}::{stmt.name}"
            if len(stmt.bases) > 1 or (
                len(stmt.bases) == 1
                and not (_is_object_base(stmt.bases[0]) or _is_unittest_testcase_base(stmt.bases[0]))
            ):
                raise InventoryError(f"test class inheritance cannot be statically resolved: {class_location}")
            class_markers, class_parametrizes = _extract_markers_and_parametrize(
                stmt.decorator_list,
                location=class_location,
            )
            method_prefix = "test" if is_testcase else "test_"
            seen_methods: set[str] = set()
            for member in stmt.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if member.name in {"__init__", "__new__"}:
                        raise InventoryError(
                            f"test class with {member.name} causes ambiguous pytest collection: {class_location}"
                        )
                    if not member.name.startswith(method_prefix):
                        continue
                    if not SAFE_NODE_SEGMENT.fullmatch(member.name):
                        raise InventoryError(
                            f"test method name is not a safe canonical identifier: {class_location}::{member.name}"
                        )
                    if isinstance(member, ast.AsyncFunctionDef) and not allow_async:
                        raise InventoryError(
                            f"async test method requires an explicitly enabled async profile: "
                            f"{class_location}::{member.name}"
                        )
                    if member.name in seen_methods:
                        raise InventoryError(f"duplicate or shadowed test method: {class_location}::{member.name}")
                    seen_methods.add(member.name)
                    node_id = f"{class_location}::{member.name}"
                    method_markers, method_parametrizes = _extract_markers_and_parametrize(
                        member.decorator_list,
                        location=node_id,
                    )
                    if (class_markers | method_markers) & excluded_markers:
                        excluded.append(node_id)
                        continue
                    parametrized, expected_cases, case_ids = _combine_parametrizes(
                        [*class_parametrizes, *method_parametrizes],
                        location=node_id,
                        max_cases=max_cases_per_test,
                    )
                    discovered.append(
                        TestNodeSpec(
                            node_id=node_id,
                            relative_path=relative,
                            parametrized=parametrized,
                            expected_cases=expected_cases,
                            expected_case_ids=case_ids,
                        )
                    )
                elif isinstance(member, ast.ClassDef):
                    if member.name.startswith("Test") or any(_is_unittest_testcase_base(b) for b in member.bases):
                        raise InventoryError(
                            f"nested test class is unsupported in static AST inventory: {class_location}::{member.name}"
                        )
                else:
                    mutated = _assigned_or_deleted_names(member) & seen_methods
                    if mutated:
                        raise InventoryError(
                            f"dynamic reassignment or deletion of test method is unsupported: "
                            f"{class_location}::{sorted(mutated)[0]}"
                        )
                    _reject_conditional_tests([member], relative=relative, test_prefix=method_prefix)
            continue

        mutated_top = _assigned_or_deleted_names(stmt) & seen_top_level
        if mutated_top:
            raise InventoryError(
                f"dynamic reassignment or deletion of test symbol is unsupported: {relative}::{sorted(mutated_top)[0]}"
            )
        assigned_hooks = _assigned_or_deleted_names(stmt) & DISALLOWED_COLLECTION_HOOKS
        if assigned_hooks:
            hook_name = sorted(assigned_hooks)[0]
            raise InventoryError(f"dynamic pytest collection hook is unsupported: {relative}::{hook_name}")
        _reject_conditional_tests([stmt], relative=relative)

    return discovered, excluded


def _validate_test_roots(test_roots: Sequence[str]) -> tuple[str, ...]:
    if not test_roots or len(test_roots) > 8:
        raise InventoryError("test_roots must be a non-empty list of at most 8 paths")
    normalized = [_validate_safe_rel_path(item, label="test_roots") for item in test_roots]
    if len(set(normalized)) != len(normalized):
        raise InventoryError("test_roots contains duplicate paths")
    posix_roots = [pathlib.PurePosixPath(item) for item in normalized]
    for index, left in enumerate(posix_roots):
        for right in posix_roots[index + 1 :]:
            if left in right.parents or right in left.parents:
                raise InventoryError("test_roots contains overlapping directories")
    return tuple(sorted(normalized))


def _validate_excluded_markers(markers: Sequence[str]) -> tuple[str, ...]:
    if len(markers) > len(MARKER_EXCLUSION_ALLOWLIST):
        raise InventoryError("excluded_markers exceeds allowlist size")
    result: list[str] = []
    for item in markers:
        if not isinstance(item, str) or item not in MARKER_EXCLUSION_ALLOWLIST:
            raise InventoryError(f"unapproved excluded marker: {item!r}")
        if item in result:
            raise InventoryError(f"duplicate excluded marker: {item!r}")
        result.append(item)
    return tuple(sorted(result))


def _verify_ancestor_chain(root: pathlib.Path, relative: str) -> pathlib.Path:
    current = root
    for part in pathlib.PurePosixPath(relative).parts:
        current = current / part
        _validate_directory_not_link(current, label=f"test root directory ({relative})")
    try:
        resolved_root = root.resolve(strict=True)
        resolved_target = current.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise InventoryError(f"test root resolution failed: {relative}") from error
    if resolved_target != resolved_root and resolved_root not in resolved_target.parents:
        raise InventoryError(f"test root escapes repository root: {relative}")
    return current


def discover_ast_test_inventory(
    root: pathlib.Path,
    test_roots: Sequence[str],
    *,
    excluded_markers: Sequence[str] = (),
    allow_async: bool = False,
    allow_empty: bool = False,
    max_files: int = MAX_TEST_FILES,
    max_entries: int = MAX_SCAN_ENTRIES,
    max_depth: int = MAX_SCAN_DEPTH,
    max_file_bytes: int = MAX_SOURCE_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_SOURCE_BYTES,
    max_ast_nodes: int = MAX_AST_NODES_PER_FILE,
    max_test_nodes: int = MAX_TEST_NODES,
) -> TestInventory:
    """Discover canonical expected test nodes via static AST parsing on the trusted host."""
    _validate_directory_not_link(root, label="repository root")
    try:
        resolved_root = root.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise InventoryError("repository root is unavailable") from error
    canonical_roots = _validate_test_roots(test_roots)
    canonical_markers = _validate_excluded_markers(excluded_markers)
    marker_set = frozenset(canonical_markers)

    file_sha256: dict[str, str] = {}
    nodes: dict[str, TestNodeSpec] = {}
    excluded_tests: list[str] = []
    seen_casefold_paths: set[str] = set()
    scanned_ancestor_dirs: set[pathlib.Path] = set()
    entries_seen = 0
    files_parsed = 0
    total_bytes = 0
    total_expected_cases = 0

    def _scan_conftest_file(conftest_path: pathlib.Path, conftest_rel: str) -> None:
        nonlocal files_parsed, total_bytes
        _validate_safe_rel_path(conftest_rel, label="conftest path")
        try:
            is_link = conftest_path.is_symlink()
            meta = os.lstat(conftest_path)
        except OSError as error:
            raise InventoryError(f"conftest file is unreadable: {conftest_rel}") from error
        if is_link or stat.S_ISLNK(meta.st_mode) or _is_reparse_point(meta):
            raise InventoryError(f"conftest file is a symlink or reparse point: {conftest_rel}")
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            raise InventoryError(f"conftest file is not a regular single-link file: {conftest_rel}")
        try:
            resolved_cf = conftest_path.resolve(strict=True)
        except (OSError, RuntimeError) as error:
            raise InventoryError(f"conftest file resolution failed: {conftest_rel}") from error
        if resolved_root not in resolved_cf.parents:
            raise InventoryError(f"conftest file escapes repository root: {conftest_rel}")
        files_parsed += 1
        if files_parsed > max_files:
            raise InventoryError("test tree exceeds maximum test file count")
        raw_cf = _read_bounded_regular_file(
            conftest_path,
            max_bytes=max_file_bytes,
            label=f"conftest module ({conftest_rel})",
            allow_empty=True,
            require_single_link=True,
        )
        total_bytes += len(raw_cf)
        if total_bytes > max_total_bytes:
            raise InventoryError("test tree exceeds maximum cumulative source byte limit")
        file_sha256[conftest_rel] = hashlib.sha256(raw_cf).hexdigest()
        _scan_conftest_ast(raw_cf, relative=conftest_rel, max_ast_nodes=max_ast_nodes)

    for rel_root in canonical_roots:
        start_dir = _verify_ancestor_chain(resolved_root, rel_root)
        # Scan root/conftest.py and any ancestor conftest.py along rel_root.
        parts = pathlib.PurePosixPath(rel_root).parts
        ancestor_dir = resolved_root
        for prefix_len in range(len(parts)):
            if prefix_len > 0:
                ancestor_dir = ancestor_dir / parts[prefix_len - 1]
            if ancestor_dir in scanned_ancestor_dirs:
                continue
            scanned_ancestor_dirs.add(ancestor_dir)
            candidate_cf = ancestor_dir / "conftest.py"
            try:
                os.lstat(candidate_cf)
            except FileNotFoundError:
                continue
            except OSError as error:
                raise InventoryError(f"ancestor conftest is unreadable: {candidate_cf.name}") from error
            cf_rel = candidate_cf.relative_to(resolved_root).as_posix()
            _scan_conftest_file(candidate_cf, cf_rel)

        pending: list[tuple[pathlib.Path, str, int]] = [(start_dir, rel_root, 0)]
        while pending:
            current_dir, current_rel, depth = pending.pop()
            if depth > max_depth:
                raise InventoryError("test tree exceeds maximum directory depth")
            _validate_directory_not_link(current_dir, label=f"test directory ({current_rel})")
            try:
                child_names = sorted(entry.name for entry in os.scandir(current_dir))
            except OSError as error:
                raise InventoryError(f"test directory is unreadable: {current_rel}") from error
            entries_seen += len(child_names)
            if entries_seen > max_entries:
                raise InventoryError("test tree exceeds maximum entry count")
            for name in child_names:
                if name in {".", ".."} or "\\" in name or "/" in name:
                    raise InventoryError(f"test directory contains unsafe entry name: {name!r}")
                child_path = current_dir / name
                child_rel = f"{current_rel}/{name}"
                folded = child_rel.lower()
                if folded in seen_casefold_paths:
                    raise InventoryError(f"case-folding path collision under test_roots: {child_rel}")
                seen_casefold_paths.add(folded)
                try:
                    is_link = child_path.is_symlink()
                    meta = os.lstat(child_path)
                except OSError as error:
                    raise InventoryError(f"test tree entry is unreadable: {child_rel}") from error
                if is_link or stat.S_ISLNK(meta.st_mode) or _is_reparse_point(meta):
                    raise InventoryError(f"test tree contains a symlink or reparse point: {child_rel}")
                if stat.S_ISDIR(meta.st_mode):
                    if name == "__pycache__":
                        continue
                    pending.append((child_path, child_rel, depth + 1))
                    continue
                if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
                    raise InventoryError(f"test tree contains a non-regular or hard-linked file: {child_rel}")
                try:
                    resolved_child = child_path.resolve(strict=True)
                except (OSError, RuntimeError) as error:
                    raise InventoryError(f"test file resolution failed: {child_rel}") from error
                if resolved_root not in resolved_child.parents:
                    raise InventoryError(f"test file escapes repository root: {child_rel}")
                if name == "conftest.py":
                    _scan_conftest_file(child_path, child_rel)
                    continue
                if not _is_test_filename(name):
                    continue
                _validate_safe_rel_path(child_rel, label="test module path")
                files_parsed += 1
                if files_parsed > max_files:
                    raise InventoryError("test tree exceeds maximum test file count")
                raw = _read_bounded_regular_file(
                    child_path,
                    max_bytes=max_file_bytes,
                    label=f"test module ({child_rel})",
                    allow_empty=True,
                    require_single_link=True,
                )
                total_bytes += len(raw)
                if total_bytes > max_total_bytes:
                    raise InventoryError("test tree exceeds maximum cumulative source byte limit")
                file_sha256[child_rel] = hashlib.sha256(raw).hexdigest()
                file_nodes, file_excluded = _parse_test_module_ast(
                    raw,
                    relative=child_rel,
                    excluded_markers=marker_set,
                    allow_async=allow_async,
                    max_ast_nodes=max_ast_nodes,
                    max_cases_per_test=max_test_nodes,
                )
                excluded_tests.extend(file_excluded)
                for spec in file_nodes:
                    if spec.node_id in nodes:
                        raise InventoryError(f"duplicate canonical test node ID: {spec.node_id}")
                    total_expected_cases += spec.expected_cases
                    if total_expected_cases > max_test_nodes:
                        raise InventoryError("discovered test nodes exceed maximum test node limit")
                    nodes[spec.node_id] = spec

    expected_tests_list: list[str] = []
    for base_id in sorted(nodes):
        spec = nodes[base_id]
        if spec.parametrized and spec.expected_case_ids is not None:
            expected_tests_list.extend(f"{spec.node_id}[{cid}]" for cid in spec.expected_case_ids)
        else:
            expected_tests_list.append(spec.node_id)

    expected_tests = tuple(sorted(expected_tests_list))
    excluded_sorted = tuple(sorted(set(excluded_tests)))
    if not expected_tests and not allow_empty:
        raise InventoryError("static AST inventory discovered zero expected test nodes")

    canonical_payload = {
        "excluded_markers": list(canonical_markers),
        "excluded_tests": list(excluded_sorted),
        "file_sha256": dict(sorted(file_sha256.items())),
        "nodes": {key: nodes[key].to_dict() for key in sorted(nodes)},
        "schema_version": SCHEMA_VERSION,
        "test_roots": list(canonical_roots),
    }
    inventory_sha256 = hashlib.sha256(_canonical_json_bytes(canonical_payload)).hexdigest()
    return TestInventory(
        test_roots=canonical_roots,
        excluded_markers=canonical_markers,
        file_sha256=dict(sorted(file_sha256.items())),
        nodes=dict(sorted(nodes.items())),
        expected_tests=expected_tests,
        excluded_tests=excluded_sorted,
        inventory_sha256=inventory_sha256,
    )


# ---------------------------------------------------------------------------
# Append-only host-observed event stream protocol & OS pipe receiver
# ---------------------------------------------------------------------------


def _split_node_id(node_id: str) -> tuple[str, str | None] | None:
    """Split canonical pytest node ID into (base_node_id, optional_param_suffix)."""
    if (
        not isinstance(node_id, str)
        or not node_id
        or len(node_id) > MAX_NODE_ID_LENGTH
        or any(ch in node_id for ch in "\r\n\x00")
        or "::" not in node_id
    ):
        return None
    base, bracket, rest = node_id.partition("[")
    if bracket:
        if not rest.endswith("]") or len(rest) < 2:
            return None
        param = rest[:-1]
        if any(ch in param for ch in "\r\n\x00"):
            return None
    else:
        param = None
    parts = base.split("::")
    if len(parts) < 2 or len(parts) > 3:
        return None
    rel_path = parts[0]
    if "\\" in rel_path or not SAFE_REL_PATH.fullmatch(rel_path) or not rel_path.endswith(".py"):
        return None
    if any(not SAFE_NODE_SEGMENT.fullmatch(segment) for segment in parts[1:]):
        return None
    return base, param


class _NodeRuntimeTracker:
    """Mutable per-node state with irreversible failure semantics."""

    __slots__ = ("complete_outcome", "failed_ever", "phase_outcomes", "started")

    def __init__(self) -> None:
        self.started = False
        self.complete_outcome: str | None = None
        self.phase_outcomes: dict[str, str] = {}
        self.failed_ever = False

    def is_finished(self) -> bool:
        if self.complete_outcome is not None:
            return True
        if self.failed_ever:
            return True
        return VALID_PHASES.issubset(self.phase_outcomes)

    def is_green(self) -> bool:
        if self.failed_ever or not self.started:
            return False
        if self.complete_outcome is not None:
            return self.complete_outcome == "passed"
        if set(self.phase_outcomes) != VALID_PHASES:
            return False
        return all(outcome == "passed" for outcome in self.phase_outcomes.values())


class HostEventStreamEvaluator:
    """Fail-closed state machine consuming append-only JSONL frames from the host stream."""

    def __init__(
        self,
        inventory: TestInventory,
        *,
        expected_run_id: str | None = None,
        max_line_bytes: int = MAX_LINE_BYTES,
        max_stream_bytes: int = MAX_STREAM_BYTES,
        max_events: int = MAX_STREAM_EVENTS,
    ) -> None:
        if expected_run_id is not None and not RUN_ID_RE.fullmatch(expected_run_id):
            raise SupervisorError("expected run_id is malformed")
        if max_line_bytes < 64 or max_stream_bytes < max_line_bytes or max_events < 3:
            raise SupervisorError("stream resource caps are invalid")
        self._inventory = inventory
        self._expected_run_id = expected_run_id
        self._max_line_bytes = max_line_bytes
        self._max_stream_bytes = max_stream_bytes
        self._max_events = max_events

        self._state = STATE_INITIAL
        self._run_id: str | None = None
        self._stream_inventory_sha256: str | None = None
        self._expected_seq = 1
        self._event_count = 0
        self._stream_bytes = 0
        self._trackers: dict[str, _NodeRuntimeTracker] = {}
        self._skipped_nodes: set[str] = set()
        self._coverage_commit: CoverageCommit | None = None
        self._reported_counts: dict[str, int] | None = None
        self._anomalies: list[tuple[str, str]] = []
        self._seen_anomaly_keys: set[tuple[str, str]] = set()
        self._aborted = False

    def _record(self, category: str, reason: str) -> None:
        entry = (category, _sanitize_reason(reason))
        if entry not in self._seen_anomaly_keys:
            self._seen_anomaly_keys.add(entry)
            self._anomalies.append(entry)

    def _in_flight_nodes(self) -> list[str]:
        return sorted(
            node_id for node_id, tracker in self._trackers.items() if tracker.started and not tracker.is_finished()
        )

    def _host_counts(self) -> tuple[int, int, int]:
        observed = 0
        passed = 0
        failed = 0
        for tracker in self._trackers.values():
            if not tracker.started and tracker.complete_outcome is None and not tracker.phase_outcomes:
                continue
            observed += 1
            if tracker.is_green():
                passed += 1
            else:
                failed += 1
        return observed, passed, failed

    def _node_allowed_by_inventory(self, node_id: str) -> tuple[bool, str | None]:
        split = _split_node_id(node_id)
        if split is None:
            return False, f"malformed_node_id:{node_id}"
        base, param = split
        if base in self._inventory.excluded_tests:
            return False, f"excluded_test_executed:{node_id}"
        spec = self._inventory.nodes.get(base)
        if spec is None:
            return False, f"unexpected_test_node:{node_id}"
        if spec.parametrized:
            if param is None:
                return False, f"unparametrized_frame_for_parametrized_test:{node_id}"
            if spec.expected_case_ids is not None and param not in spec.expected_case_ids:
                return False, f"unexpected_parametrize_case_id:{node_id}"
        elif param is not None:
            return False, f"unexpected_parametrize_suffix:{node_id}"
        return True, None

    def _process_frame_bytes(self, line: bytes) -> None:
        if self._state == STATE_ENDED:
            self._record("tamper_detected", "trailing_data_after_session_end")
            return
        if b"\r" in line:
            self._record("invalid_evidence", "non_lf_line_ending_in_event_stream")
            return
        self._event_count += 1
        if self._event_count > self._max_events:
            self._record("tamper_detected", "stream_event_limit_exceeded")
            self._aborted = True
            return
        try:
            frame = _strict_json_loads(
                line,
                label=f"event frame {self._event_count}",
                max_bytes=self._max_line_bytes,
                flat_object_only=True,
            )
        except SupervisorError as error:
            self._record("invalid_evidence", f"malformed_event_frame:{error}")
            return

        frame_type = frame.get("type")
        seq = frame.get("seq")
        if not isinstance(frame_type, str) or not frame_type:
            self._record("invalid_evidence", "event_frame_missing_type")
            return
        if not _is_exact_int(seq) or seq != self._expected_seq:
            self._record(
                "tamper_detected",
                f"out_of_order_or_replayed_sequence:expected={self._expected_seq}:got={seq!r}",
            )
            if _is_exact_int(seq) and seq > self._expected_seq:
                self._expected_seq = seq + 1
            return
        self._expected_seq += 1

        if frame_type == "session_start":
            self._handle_session_start(frame)
        elif frame_type == "test_start":
            self._handle_test_start(frame)
        elif frame_type == "test_outcome":
            self._handle_test_outcome(frame)
        elif frame_type == "collection_error":
            self._handle_collection_error(frame)
        elif frame_type == "coverage_digest":
            self._handle_coverage_digest(frame)
        elif frame_type == "session_end":
            self._handle_session_end(frame)
        else:
            self._record("invalid_evidence", f"unknown_event_frame_type:{frame_type}")

    def _handle_session_start(self, frame: Mapping[str, Any]) -> None:
        if self._state != STATE_INITIAL:
            self._record("tamper_detected", "duplicate_or_misplaced_session_start")
            return
        if set(frame) != _SESSION_START_KEYS:
            self._record("invalid_evidence", "session_start_schema_violation")
            return
        run_id = frame["run_id"]
        inv_sha = frame["inventory_sha256"]
        if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
            self._record("invalid_evidence", "session_start_invalid_run_id")
            return
        if self._expected_run_id is not None and not hmac.compare_digest(run_id, self._expected_run_id):
            self._record("tamper_detected", "session_start_run_id_mismatch")
            return
        if not isinstance(inv_sha, str) or not SHA256_HEX.fullmatch(inv_sha):
            self._record("invalid_evidence", "session_start_invalid_inventory_sha256")
            return
        if not hmac.compare_digest(inv_sha, self._inventory.inventory_sha256):
            self._record("tamper_detected", "session_start_inventory_sha256_mismatch")
            return
        self._run_id = run_id
        self._stream_inventory_sha256 = inv_sha
        self._state = STATE_SESSION_ACTIVE

    def _handle_test_start(self, frame: Mapping[str, Any]) -> None:
        if self._state != STATE_SESSION_ACTIVE:
            self._record("tamper_detected", f"test_start_in_invalid_state:{self._state}")
            return
        if set(frame) != _TEST_START_KEYS:
            self._record("invalid_evidence", "test_start_schema_violation")
            return
        node_id = frame["node_id"]
        if not isinstance(node_id, str):
            self._record("invalid_evidence", "test_start_invalid_node_id")
            return
        allowed, err = self._node_allowed_by_inventory(node_id)
        if not allowed and err is not None:
            self._record("tamper_detected", err)
        tracker = self._trackers.setdefault(node_id, _NodeRuntimeTracker())
        if tracker.started:
            self._record("tamper_detected", f"duplicate_test_start:{node_id}")
            return
        tracker.started = True

    def _handle_test_outcome(self, frame: Mapping[str, Any]) -> None:
        if self._state != STATE_SESSION_ACTIVE:
            self._record("tamper_detected", f"test_outcome_in_invalid_state:{self._state}")
            return
        keys = set(frame)
        if not _TEST_OUTCOME_REQUIRED_KEYS.issubset(keys) or not keys.issubset(_TEST_OUTCOME_ALLOWED_KEYS):
            self._record("invalid_evidence", "test_outcome_schema_violation")
            return
        node_id = frame["node_id"]
        outcome = frame["outcome"]
        phase = frame.get("phase")
        if not isinstance(node_id, str):
            self._record("invalid_evidence", "test_outcome_invalid_node_id")
            return
        if not isinstance(outcome, str) or outcome not in VALID_OUTCOMES:
            self._record("invalid_evidence", f"invalid_test_outcome:{outcome!r}")
            return
        if phase is not None and (not isinstance(phase, str) or phase not in VALID_PHASES):
            self._record("invalid_evidence", f"invalid_test_phase:{phase!r}")
            return
        allowed, err = self._node_allowed_by_inventory(node_id)
        if not allowed and err is not None:
            self._record("tamper_detected", err)

        tracker = self._trackers.setdefault(node_id, _NodeRuntimeTracker())
        if not tracker.started:
            self._record("tamper_detected", f"outcome_without_test_start:{node_id}")

        if phase is None:
            if tracker.phase_outcomes:
                self._record("tamper_detected", f"conflicting_phase_framing:{node_id}")
                return
            if tracker.complete_outcome is not None:
                if tracker.complete_outcome != "passed" and outcome == "passed":
                    self._record("tamper_detected", f"retroactive_overwrite_after_failure:{node_id}")
                else:
                    self._record("tamper_detected", f"duplicate_test_outcome:{node_id}")
                return
            if tracker.failed_ever and outcome == "passed":
                self._record("tamper_detected", f"retroactive_overwrite_after_failure:{node_id}")
                return
            tracker.complete_outcome = outcome
        else:
            if tracker.complete_outcome is not None:
                self._record("tamper_detected", f"conflicting_phase_framing:{node_id}")
                return
            if phase in tracker.phase_outcomes:
                if tracker.phase_outcomes[phase] != "passed" and outcome == "passed":
                    self._record("tamper_detected", f"retroactive_overwrite_after_failure:{node_id}:{phase}")
                else:
                    self._record("tamper_detected", f"duplicate_test_outcome:{node_id}:{phase}")
                return
            # In pytest, teardown still runs and can legitimately pass after setup/call fails.
            # Keep failed_ever=True while rejecting any non-teardown pass after failure as tamper.
            if tracker.failed_ever and outcome == "passed" and phase != "teardown":
                self._record("tamper_detected", f"retroactive_overwrite_after_failure:{node_id}:{phase}")
                return
            tracker.phase_outcomes[phase] = outcome

        if outcome in SKIP_OUTCOMES:
            tracker.failed_ever = True
            self._skipped_nodes.add(node_id)
            self._record("test_failure", f"unexpected_skip:{node_id}:{outcome}")
        elif outcome != "passed":
            tracker.failed_ever = True
            self._record("test_failure", f"test_failed:{node_id}:{outcome}")

    def _handle_collection_error(self, frame: Mapping[str, Any]) -> None:
        if self._state != STATE_SESSION_ACTIVE:
            self._record("tamper_detected", f"collection_error_in_invalid_state:{self._state}")
            return
        if set(frame) != _COLLECTION_ERROR_KEYS:
            self._record("invalid_evidence", "collection_error_schema_violation")
            return
        target = frame["target"]
        reason = frame["reason"]
        if not isinstance(target, str) or not target or not isinstance(reason, str) or not reason:
            self._record("invalid_evidence", "collection_error_invalid_fields")
            return
        self._record("test_failure", f"collection_error:{target}:{reason}")

    def _handle_coverage_digest(self, frame: Mapping[str, Any]) -> None:
        if self._state != STATE_SESSION_ACTIVE:
            if self._coverage_commit is not None:
                self._record("tamper_detected", "duplicate_coverage_digest")
            else:
                self._record("tamper_detected", f"coverage_digest_in_invalid_state:{self._state}")
            return
        if set(frame) != _COVERAGE_DIGEST_KEYS:
            self._record("invalid_evidence", "coverage_digest_schema_violation")
            return
        in_flight = self._in_flight_nodes()
        if in_flight:
            self._record("tamper_detected", f"coverage_committed_with_incomplete_tests:{in_flight[0]}")
        artifact = frame["artifact"]
        digest = frame["sha256"]
        size_bytes = frame["size_bytes"]
        if not isinstance(artifact, str) or artifact not in ALLOWED_COVERAGE_ARTIFACTS:
            self._record("invalid_evidence", f"invalid_coverage_artifact_name:{artifact!r}")
            return
        if not isinstance(digest, str) or not SHA256_HEX.fullmatch(digest):
            self._record("invalid_evidence", "invalid_coverage_digest_hex")
            return
        if not _is_exact_int(size_bytes) or not 1 <= size_bytes <= MAX_COVERAGE_BYTES:
            self._record("invalid_evidence", "invalid_coverage_size_bytes")
            return
        self._coverage_commit = CoverageCommit(artifact=artifact, sha256=digest, size_bytes=size_bytes)
        self._state = STATE_COVERAGE_COMMITTED

    def _handle_session_end(self, frame: Mapping[str, Any]) -> None:
        if self._state != STATE_COVERAGE_COMMITTED:
            self._record("tamper_detected", f"session_end_in_invalid_state:{self._state}")
            return
        if set(frame) != _SESSION_END_KEYS:
            self._record("invalid_evidence", "session_end_schema_violation")
            return
        run_id = frame["run_id"]
        if not isinstance(run_id, str) or self._run_id is None or not hmac.compare_digest(run_id, self._run_id):
            self._record("tamper_detected", "session_end_run_id_mismatch")
            return
        reported: dict[str, int] = {}
        for key in ("reported_total", "reported_passed", "reported_failed"):
            value = frame[key]
            if not _is_exact_int(value) or value < 0:
                self._record("invalid_evidence", f"session_end_invalid_{key}")
                return
            reported[key] = value
        self._reported_counts = reported
        host_total, host_passed, host_failed = self._host_counts()
        if (
            reported["reported_total"] != host_total
            or reported["reported_passed"] != host_passed
            or reported["reported_failed"] != host_failed
        ):
            self._record(
                "tamper_detected",
                f"summary_count_mismatch:reported={reported['reported_total']}/{reported['reported_passed']}/"
                f"{reported['reported_failed']}:host={host_total}/{host_passed}/{host_failed}",
            )
        self._state = STATE_ENDED

    def consume_bytes(self, stream: BinaryIO) -> StreamObservation:
        """Read and validate bounded JSONL frames until EOF without unbounded buffering."""
        pending = bytearray()
        while not self._aborted:
            remaining_stream = self._max_stream_bytes + 1 - self._stream_bytes
            if remaining_stream <= 0:
                self._record("tamper_detected", "stream_byte_limit_exceeded")
                self._aborted = True
                break
            chunk = stream.read(min(65_536, remaining_stream))
            if not chunk:
                break
            self._stream_bytes += len(chunk)
            if self._stream_bytes > self._max_stream_bytes:
                self._record("tamper_detected", "stream_byte_limit_exceeded")
                self._aborted = True
                break
            cursor = 0
            while not self._aborted:
                newline_pos = chunk.find(b"\n", cursor)
                if newline_pos == -1:
                    tail_len = len(chunk) - cursor
                    if len(pending) + tail_len > self._max_line_bytes:
                        self._record("tamper_detected", "event_line_byte_limit_exceeded")
                        self._aborted = True
                        break
                    pending.extend(chunk[cursor:])
                    break
                segment = chunk[cursor:newline_pos]
                if len(pending) + len(segment) > self._max_line_bytes:
                    self._record("tamper_detected", "event_line_byte_limit_exceeded")
                    self._aborted = True
                    break
                if pending:
                    pending.extend(segment)
                    line = bytes(pending)
                    pending.clear()
                else:
                    line = segment
                self._process_frame_bytes(line)
                cursor = newline_pos + 1

        if not self._aborted and pending:
            if self._state == STATE_ENDED:
                self._record("tamper_detected", "trailing_data_after_session_end")
            else:
                self._record("tamper_detected", "truncated_incomplete_final_frame")

        if self._state == STATE_ENDED and not self._aborted:
            self._state = STATE_EOF
        elif not self._aborted:
            self._record("tamper_detected", "truncated_stream_missing_session_end")
            if self._coverage_commit is None:
                self._record("tamper_detected", "missing_coverage_digest")

        incomplete = tuple(self._in_flight_nodes())
        if incomplete:
            for node_id in incomplete:
                self._record("tamper_detected", f"incomplete_started_test:{node_id}")

        started_tests = tuple(sorted(node_id for node_id, t in self._trackers.items() if t.started))
        observed_tests = tuple(sorted(self._trackers))
        passed_tests = tuple(sorted(node_id for node_id, t in self._trackers.items() if t.is_green()))
        failed_tests = tuple(sorted(node_id for node_id, t in self._trackers.items() if not t.is_green()))
        return StreamObservation(
            final_state=self._state,
            run_id=self._run_id,
            inventory_sha256=self._stream_inventory_sha256,
            event_count=self._event_count,
            stream_bytes=self._stream_bytes,
            started_tests=started_tests,
            observed_tests=observed_tests,
            passed_tests=passed_tests,
            failed_tests=failed_tests,
            skipped_tests=tuple(sorted(self._skipped_nodes)),
            incomplete_tests=incomplete,
            coverage_commit=self._coverage_commit,
            reported_counts=self._reported_counts,
            anomalies=tuple(self._anomalies),
        )


def _create_posix_read_selector(fd: int) -> selectors.BaseSelector:
    """Create a POSIX readiness selector without the select(2) FD_SETSIZE=1024 cap."""
    selector = selectors.DefaultSelector()
    try:
        selector.register(fd, selectors.EVENT_READ)
    except BaseException:
        with contextlib.suppress(OSError, ValueError):
            selector.close()
        raise
    return selector


class HostPipeReceiver:
    """Host-owned non-seekable OS pipe receiver with bounded concurrent draining."""

    def __init__(self, *, max_stream_bytes: int = MAX_STREAM_BYTES) -> None:
        if max_stream_bytes < 64:
            raise SupervisorError("pipe max_stream_bytes is invalid")
        self._max_stream_bytes = max_stream_bytes
        read_fd, write_fd = os.pipe()
        os.set_inheritable(read_fd, False)
        self._fd_lock = threading.Lock()
        self._read_fd: int | None = read_fd
        self._write_fd: int | None = write_fd
        self._buffer = bytearray()
        self._overflow = False
        self._read_error: str | None = None
        self._eof_reached = False
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._drain, name="ci-host-stream-drainer", daemon=True)
        self._thread.start()

    @property
    def max_stream_bytes(self) -> int:
        return self._max_stream_bytes

    @property
    def write_fd(self) -> int:
        with self._fd_lock:
            if self._write_fd is None:
                raise SupervisorError("pipe write descriptor is already closed")
            return self._write_fd

    @property
    def overflowed(self) -> bool:
        return self._overflow

    @property
    def eof_reached(self) -> bool:
        return self._eof_reached

    @property
    def read_error(self) -> str | None:
        return self._read_error

    def close_write_end(self) -> None:
        """Close the host's copy of the write end once the child process owns it."""
        with self._fd_lock:
            fd = self._write_fd
            self._write_fd = None
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)

    def _drain(self) -> None:
        with self._fd_lock:
            fd = self._read_fd
        if fd is None:
            return
        limit = self._max_stream_bytes + 1
        selector: selectors.BaseSelector | None = None
        try:
            if os.name == "posix":
                selector = _create_posix_read_selector(fd)
            while not self._stop_event.is_set():
                remaining = limit - len(self._buffer)
                if remaining <= 0:
                    self._overflow = True
                    break
                if selector is not None:
                    ready = selector.select(timeout=0.1)
                    if not ready:
                        continue
                chunk = os.read(fd, min(65_536, remaining))
                if not chunk:
                    self._eof_reached = True
                    break
                self._buffer.extend(chunk)
                if len(self._buffer) > self._max_stream_bytes:
                    self._overflow = True
                    break
        except (OSError, ValueError) as error:
            if not self._stop_event.is_set():
                self._read_error = f"pipe_read_error:{type(error).__name__}"
        finally:
            if selector is not None:
                with contextlib.suppress(OSError, ValueError):
                    selector.close()
            self._close_read_end()

    def _close_read_end(self) -> None:
        with self._fd_lock:
            fd = self._read_fd
            self._read_fd = None
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)

    def _shutdown_drainer(self) -> None:
        self._stop_event.set()
        if os.name == "posix":
            if self._thread.is_alive():
                self._thread.join(timeout=1.0)
            self._close_read_end()
        else:
            self._close_read_end()
            if self._thread.is_alive():
                self._thread.join(timeout=1.0)

    def finish(self, *, eof_timeout: float = 5.0) -> bytes:
        """Wait boundedly for independent EOF after child exit, then return captured bytes."""
        self.close_write_end()
        deadline = time.monotonic() + max(0.05, eof_timeout)
        while self._thread.is_alive() and time.monotonic() < deadline:
            self._thread.join(timeout=min(0.1, max(0.01, deadline - time.monotonic())))
        if self._thread.is_alive():
            self._shutdown_drainer()
        else:
            self._close_read_end()
        return bytes(self._buffer)

    def __enter__(self) -> HostPipeReceiver:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close_write_end()
        self._shutdown_drainer()


# ---------------------------------------------------------------------------
# Independent container exit inspection and coverage/output verification
# ---------------------------------------------------------------------------


def parse_container_exit_metadata(
    source: Mapping[str, Any] | bytes | pathlib.Path,
    *,
    expected_container_id: str | None = None,
) -> ContainerExitMetadata:
    """Parse Docker State JSON or normalized host container-exit metadata fail-closed."""
    if expected_container_id is not None and not CONTAINER_ID_HEX.fullmatch(expected_container_id):
        raise SupervisorError("expected container ID must be a 64-character lowercase hex string")
    if isinstance(source, pathlib.Path):
        raw = _read_bounded_regular_file(
            source,
            max_bytes=MAX_EXIT_METADATA_BYTES,
            label="container exit metadata",
        )
        mapping: Mapping[str, Any] = _strict_json_loads(
            raw,
            label="container exit metadata",
            max_bytes=MAX_EXIT_METADATA_BYTES,
        )
    elif isinstance(source, bytes):
        mapping = _strict_json_loads(
            source,
            label="container exit metadata",
            max_bytes=MAX_EXIT_METADATA_BYTES,
        )
    elif isinstance(source, Mapping):
        mapping = source
    else:
        raise SupervisorError("container exit metadata source is unsupported")

    # Support direct Docker `docker inspect` object (with nested `State`), raw `State`, or snake_case.
    # Reject mixed snake_case/PascalCase aliases to prevent contradictory exit fields.
    has_docker_state = "State" in mapping
    has_pascal_id = "Id" in mapping
    has_snake_id = "container_id" in mapping
    if has_pascal_id and has_snake_id:
        raise SupervisorError("container exit metadata mixes Id and container_id")
    container_id_val = mapping.get("container_id") if has_snake_id else mapping.get("Id")
    if has_docker_state:
        nested = mapping.get("State")
        if not isinstance(nested, Mapping):
            raise SupervisorError("container exit State field is malformed")
        state_obj: Mapping[str, Any] = nested
    else:
        state_obj = mapping

    if not isinstance(container_id_val, str) or not CONTAINER_ID_HEX.fullmatch(container_id_val):
        raise SupervisorError("container exit metadata is missing a valid 64-hex container_id")
    if expected_container_id is not None and not hmac.compare_digest(container_id_val, expected_container_id):
        raise SupervisorError("container exit metadata container_id disagrees with expected container")

    alias_pairs = (
        ("status", "Status"),
        ("exit_code", "ExitCode"),
        ("oom_killed", "OOMKilled"),
        ("running", "Running"),
        ("error", "Error"),
        ("signal", "Signal"),
        ("started_at", "StartedAt"),
        ("finished_at", "FinishedAt"),
    )
    for snake_key, pascal_key in alias_pairs:
        if snake_key in state_obj and pascal_key in state_obj:
            raise SupervisorError(f"container exit metadata mixes {snake_key} and {pascal_key}")

    for flag_key in ("Dead", "Paused", "Restarting", "dead", "paused", "restarting"):
        flag_val = state_obj.get(flag_key)
        if flag_val is not None:
            if type(flag_val) is not bool:
                raise SupervisorError(f"container exit metadata {flag_key} must be a boolean")
            if flag_val is True:
                raise SupervisorError(f"container exit metadata reports non-clean {flag_key}=true")

    status = state_obj.get("status") if "status" in state_obj else state_obj.get("Status")
    exit_code = state_obj.get("exit_code") if "exit_code" in state_obj else state_obj.get("ExitCode")
    oom_killed = state_obj.get("oom_killed") if "oom_killed" in state_obj else state_obj.get("OOMKilled")
    running = state_obj.get("running") if "running" in state_obj else state_obj.get("Running")
    if "error" in state_obj:
        error_text = state_obj["error"]
    elif "Error" in state_obj:
        error_text = state_obj["Error"]
    else:
        error_text = ""
    signal_num = state_obj.get("signal") if "signal" in state_obj else state_obj.get("Signal")
    started_at = state_obj.get("started_at") if "started_at" in state_obj else state_obj.get("StartedAt")
    finished_at = state_obj.get("finished_at") if "finished_at" in state_obj else state_obj.get("FinishedAt")

    if not isinstance(status, str) or not status:
        raise SupervisorError("container exit metadata is missing status")
    if not _is_exact_int(exit_code):
        raise SupervisorError("container exit metadata exit_code must be an integer")
    if type(oom_killed) is not bool:
        raise SupervisorError("container exit metadata oom_killed must be a boolean")
    if type(running) is not bool:
        raise SupervisorError("container exit metadata running must be a boolean")
    if not isinstance(error_text, str):
        raise SupervisorError("container exit metadata error must be a string")
    if signal_num is not None and not _is_exact_int(signal_num):
        raise SupervisorError("container exit metadata signal must be an integer or null")
    if started_at is not None and not isinstance(started_at, str):
        raise SupervisorError("container exit metadata started_at must be a string")
    if finished_at is not None and not isinstance(finished_at, str):
        raise SupervisorError("container exit metadata finished_at must be a string")

    return ContainerExitMetadata(
        container_id=container_id_val,
        status=status,
        exit_code=exit_code,
        oom_killed=oom_killed,
        running=running,
        error=error_text,
        signal=signal_num,
        started_at=started_at,
        finished_at=finished_at,
    )


def _verify_container_exit(
    metadata: ContainerExitMetadata | None,
    *,
    expected_container_id: str | None = None,
) -> tuple[bool, list[tuple[str, str]]]:
    issues: list[tuple[str, str]] = []
    if metadata is None:
        issues.append(("infrastructure_failure", "missing_container_exit_metadata"))
        return False, issues
    if not CONTAINER_ID_HEX.fullmatch(metadata.container_id):
        issues.append(("invalid_evidence", "invalid_container_id"))
    elif expected_container_id is not None and not hmac.compare_digest(metadata.container_id, expected_container_id):
        issues.append(("tamper_detected", "container_id_mismatch"))
    if metadata.status != "exited":
        issues.append(("infrastructure_failure", f"container_non_exited_status:{metadata.status}"))
    if metadata.running is not False:
        issues.append(("infrastructure_failure", "container_still_running"))
    if metadata.oom_killed is not False:
        issues.append(("infrastructure_failure", "container_oom_killed"))
    if metadata.error:
        issues.append(("infrastructure_failure", f"container_daemon_error:{metadata.error}"))
    if metadata.signal is not None and metadata.signal != 0:
        issues.append(("infrastructure_failure", f"container_terminated_by_signal:{metadata.signal}"))
    if metadata.exit_code != 0:
        if metadata.exit_code < 0 or metadata.exit_code >= 128:
            issues.append(("infrastructure_failure", f"container_signal_exit_code:{metadata.exit_code}"))
        else:
            issues.append(("test_failure", f"container_nonzero_exit_code:{metadata.exit_code}"))
    if metadata.finished_at is not None and (not metadata.finished_at or metadata.finished_at == ISO_UTC_ZERO):
        issues.append(("infrastructure_failure", "container_missing_finished_timestamp"))
    return not issues, issues


def _inspect_runtime_output_dir(runtime_output_dir: pathlib.Path) -> list[tuple[str, str]]:
    """Reject symlinks, hard links, or forbidden host-owned verdict files in runtime output."""
    issues: list[tuple[str, str]] = []
    try:
        _validate_directory_not_link(runtime_output_dir, label="runtime output directory")
        resolved_root = runtime_output_dir.resolve(strict=True)
    except (SupervisorError, OSError):
        issues.append(("invalid_evidence", "runtime_output_dir_unavailable"))
        return issues

    pending: list[tuple[pathlib.Path, str, int]] = [(resolved_root, "", 0)]
    scanned = 0
    while pending:
        current_dir, prefix, depth = pending.pop()
        if depth > 4:
            issues.append(("tamper_detected", "runtime_output_depth_limit_exceeded"))
            break
        try:
            entries = sorted(entry.name for entry in os.scandir(current_dir))
        except OSError:
            issues.append(("invalid_evidence", "runtime_output_dir_unreadable"))
            break
        scanned += len(entries)
        if scanned > 4_096:
            issues.append(("tamper_detected", "runtime_output_entry_limit_exceeded"))
            break
        for name in entries:
            entry_path = current_dir / name
            rel = f"{prefix}/{name}" if prefix else name
            try:
                is_link = entry_path.is_symlink()
                meta = os.lstat(entry_path)
            except OSError:
                issues.append(("invalid_evidence", f"runtime_output_entry_unreadable:{rel}"))
                continue
            if is_link or stat.S_ISLNK(meta.st_mode) or _is_reparse_point(meta):
                issues.append(("tamper_detected", f"runtime_output_contains_symlink:{rel}"))
                continue
            if stat.S_ISDIR(meta.st_mode):
                pending.append((entry_path, rel, depth + 1))
                continue
            if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
                issues.append(("tamper_detected", f"runtime_output_non_regular_entry:{rel}"))
                continue
            if name in FORBIDDEN_CONTAINER_FILES:
                issues.append(("tamper_detected", f"forged_host_verdict_file_present:{rel}"))
    return issues


def _verify_coverage_artifact(
    coverage_file: pathlib.Path | None,
    coverage_commit: CoverageCommit | None,
) -> tuple[bool, str | None, list[tuple[str, str]]]:
    issues: list[tuple[str, str]] = []
    if coverage_commit is None:
        issues.append(("tamper_detected", "missing_coverage_digest_commit"))
        return False, None, issues
    if coverage_file is None:
        issues.append(("invalid_evidence", "missing_coverage_artifact_path"))
        return False, None, issues
    if coverage_file.name != coverage_commit.artifact:
        issues.append(
            (
                "tamper_detected",
                f"coverage_artifact_name_mismatch:expected={coverage_commit.artifact}:got={coverage_file.name}",
            )
        )
        return False, None, issues
    try:
        raw = _read_bounded_regular_file(
            coverage_file,
            max_bytes=MAX_COVERAGE_BYTES,
            label="coverage artifact",
            allow_empty=False,
            require_single_link=True,
        )
    except SupervisorError as error:
        issues.append(("tamper_detected", f"invalid_coverage_artifact:{error}"))
        return False, None, issues
    actual_sha256 = hashlib.sha256(raw).hexdigest()
    if len(raw) != coverage_commit.size_bytes:
        issues.append(
            (
                "tamper_detected",
                f"coverage_size_mismatch:expected={coverage_commit.size_bytes}:actual={len(raw)}",
            )
        )
        return False, None, issues
    if not hmac.compare_digest(actual_sha256, coverage_commit.sha256):
        issues.append(("tamper_detected", "coverage_digest_mismatch"))
        return False, None, issues
    return True, actual_sha256, issues


def _reconcile_inventory(
    inventory: TestInventory,
    observation: StreamObservation,
) -> tuple[tuple[str, ...], tuple[str, ...], list[tuple[str, str]]]:
    """Reconcile expected static AST nodes against host-observed stream outcomes."""
    missing: list[str] = []
    unexpected: list[str] = []
    issues: list[tuple[str, str]] = []

    observed_set = set(observation.observed_tests)
    passed_set = set(observation.passed_tests)

    # Group observed parametrized nodes by base node ID.
    observed_by_base: dict[str, list[str]] = {}
    for node_id in sorted(observed_set):
        split = _split_node_id(node_id)
        if split is None:
            unexpected.append(node_id)
            continue
        base, param = split
        spec = inventory.nodes.get(base)
        if spec is None or base in inventory.excluded_tests:
            unexpected.append(node_id)
            continue
        if spec.parametrized:
            if param is None or (spec.expected_case_ids is not None and param not in spec.expected_case_ids):
                unexpected.append(node_id)
                continue
        elif param is not None:
            unexpected.append(node_id)
            continue
        observed_by_base.setdefault(base, []).append(node_id)

    for base_id in sorted(inventory.nodes):
        spec = inventory.nodes[base_id]
        if not spec.parametrized:
            if spec.node_id not in observed_set:
                missing.append(spec.node_id)
                issues.append(("tamper_detected", f"missing_expected_test:{spec.node_id}"))
            continue
        if spec.expected_case_ids is not None:
            for cid in spec.expected_case_ids:
                full_id = f"{spec.node_id}[{cid}]"
                if full_id not in observed_set:
                    missing.append(full_id)
                    issues.append(("tamper_detected", f"missing_expected_test:{full_id}"))
            continue
        matched_cases = observed_by_base.get(base_id, [])
        got = len(matched_cases)
        if got < spec.expected_cases:
            missing.append(spec.node_id)
            reason = f"missing_parametrized_cases:{spec.node_id}:expected={spec.expected_cases}:got={got}"
            issues.append(("tamper_detected", reason))
        elif got > spec.expected_cases:
            unexpected.extend(matched_cases[spec.expected_cases :])
            reason = f"excess_parametrized_cases:{spec.node_id}:expected={spec.expected_cases}:got={got}"
            issues.append(("tamper_detected", reason))
        elif any(case_id not in passed_set for case_id in matched_cases):
            # Already recorded as failed/incomplete by stream evaluator; keep accounting clear.
            pass

    for node_id in sorted(set(unexpected)):
        issues.append(("tamper_detected", f"unexpected_observed_test:{node_id}"))

    return tuple(sorted(set(missing))), tuple(sorted(set(unexpected))), issues


def evaluate_completion(
    *,
    inventory: TestInventory,
    event_stream: BinaryIO | bytes,
    container_exit: ContainerExitMetadata | None,
    coverage_file: pathlib.Path | None,
    runtime_output_dir: pathlib.Path | None = None,
    expected_run_id: str | None = None,
    expected_container_id: str | None = None,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_stream_bytes: int = MAX_STREAM_BYTES,
    max_events: int = MAX_STREAM_EVENTS,
    stream_eof_ok: bool = True,
    stream_overflowed: bool = False,
    stream_transport_error: str | None = None,
) -> CompletionVerdict:
    """Evaluate all host-side consistency checks and emit a fail-closed verdict."""
    stream_io: BinaryIO = io.BytesIO(event_stream) if isinstance(event_stream, bytes) else event_stream
    evaluator = HostEventStreamEvaluator(
        inventory,
        expected_run_id=expected_run_id,
        max_line_bytes=max_line_bytes,
        max_stream_bytes=max_stream_bytes,
        max_events=max_events,
    )
    observation = evaluator.consume_bytes(stream_io)

    all_issues: list[tuple[str, str]] = list(observation.anomalies)
    if stream_overflowed:
        all_issues.append(("tamper_detected", "stream_byte_limit_exceeded"))
    if not stream_eof_ok:
        all_issues.append(("infrastructure_failure", "stream_eof_timeout_or_fd_leak"))
    if stream_transport_error is not None:
        all_issues.append(("infrastructure_failure", stream_transport_error))

    exit_ok, exit_issues = _verify_container_exit(
        container_exit,
        expected_container_id=expected_container_id,
    )
    all_issues.extend(exit_issues)

    if runtime_output_dir is not None:
        all_issues.extend(_inspect_runtime_output_dir(runtime_output_dir))

    coverage_ok, verified_sha256, cov_issues = _verify_coverage_artifact(
        coverage_file,
        observation.coverage_commit,
    )
    all_issues.extend(cov_issues)

    missing_tests, unexpected_tests, reconcile_issues = _reconcile_inventory(inventory, observation)
    all_issues.extend(reconcile_issues)

    # Deduplicate while preserving deterministic order.
    deduped_reasons: list[str] = []
    seen_reasons: set[str] = set()
    categorized: dict[str, list[str]] = {category: [] for category in FAILURE_CATEGORIES}
    seen_by_category: dict[str, set[str]] = {category: set() for category in FAILURE_CATEGORIES}
    for category, reason in all_issues:
        cat = category if category in categorized else "invalid_evidence"
        clean = _sanitize_reason(reason)
        if clean not in seen_by_category[cat]:
            seen_by_category[cat].add(clean)
            categorized[cat].append(clean)
        if clean not in seen_reasons:
            seen_reasons.add(clean)
            deduped_reasons.append(clean)

    stream_protocol_errors = [
        reason
        for category, reason in observation.anomalies
        if category in {"invalid_evidence", "tamper_detected", "infrastructure_failure"}
    ]
    stream_complete = (
        observation.final_state == STATE_EOF
        and stream_eof_ok
        and not stream_overflowed
        and stream_transport_error is None
        and not observation.incomplete_tests
        and not stream_protocol_errors
    )
    inventory_complete = (
        not missing_tests and not unexpected_tests and not reconcile_issues and bool(inventory.expected_tests)
    )
    passed = (
        inventory_complete
        and stream_complete
        and exit_ok
        and coverage_ok
        and not observation.failed_tests
        and not deduped_reasons
    )

    return CompletionVerdict(
        schema_version=SCHEMA_VERSION,
        status="passed" if passed else "failed",
        assurance=ASSURANCE_LEVEL,
        execution_authenticated=False,
        coverage_authenticated=False,
        remaining_limits=(REMAINING_COMPLETION_LIMIT,),
        inventory_complete=inventory_complete,
        stream_complete=stream_complete,
        container_exit_verified=exit_ok,
        coverage_digest_verified=coverage_ok,
        run_id=observation.run_id,
        container_id=container_exit.container_id if container_exit is not None else None,
        inventory_sha256=inventory.inventory_sha256,
        expected_tests=inventory.expected_tests,
        observed_tests=observation.observed_tests,
        missing_tests=missing_tests,
        unexpected_tests=unexpected_tests,
        failed_tests=observation.failed_tests,
        tamper_reasons=tuple(deduped_reasons),
        failure_categories={cat: tuple(categorized[cat]) for cat in FAILURE_CATEGORIES},
        coverage_sha256=verified_sha256 if coverage_ok else None,
        event_count=observation.event_count,
        stream_bytes=observation.stream_bytes,
    )


def evaluate_pipe_receiver(
    *,
    inventory: TestInventory,
    receiver: HostPipeReceiver,
    container_exit: ContainerExitMetadata | None,
    coverage_file: pathlib.Path | None,
    runtime_output_dir: pathlib.Path | None = None,
    expected_run_id: str | None = None,
    expected_container_id: str | None = None,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_stream_bytes: int = MAX_STREAM_BYTES,
    max_events: int = MAX_STREAM_EVENTS,
    eof_timeout: float = 5.0,
) -> CompletionVerdict:
    """Drain a host-owned OS pipe receiver after child exit and produce a verdict."""
    captured = receiver.finish(eof_timeout=eof_timeout)
    effective_max_stream_bytes = min(max_stream_bytes, receiver.max_stream_bytes)
    effective_max_line_bytes = min(max_line_bytes, effective_max_stream_bytes)
    return evaluate_completion(
        inventory=inventory,
        event_stream=captured,
        container_exit=container_exit,
        coverage_file=coverage_file,
        runtime_output_dir=runtime_output_dir,
        expected_run_id=expected_run_id,
        expected_container_id=expected_container_id,
        max_line_bytes=effective_max_line_bytes,
        max_stream_bytes=effective_max_stream_bytes,
        max_events=max_events,
        stream_eof_ok=receiver.eof_reached or receiver.overflowed,
        stream_overflowed=receiver.overflowed,
        stream_transport_error=receiver.read_error,
    )


def _open_validated_regular_stream(path: pathlib.Path, *, label: str) -> BinaryIO:
    """Open one regular non-symlink single-link file as a binary stream without preloading it."""
    try:
        is_link = path.is_symlink()
        before = os.lstat(path)
    except OSError as error:
        raise SupervisorError(f"{label} is unavailable") from error
    if (
        is_link
        or stat.S_ISLNK(before.st_mode)
        or _is_reparse_point(before)
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
    ):
        raise SupervisorError(f"{label} is not a regular non-symlink single-link file")
    if not hasattr(os, "O_NOFOLLOW") and before.st_ino == 0:
        raise SupervisorError(f"{label} cannot be verified as a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno in {errno.ELOOP, errno.EISDIR}:
            raise SupervisorError(f"{label} is not a regular non-symlink file") from error
        raise SupervisorError(f"{label} is unavailable") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or not os.path.samestat(before, metadata) or metadata.st_nlink != 1:
            raise SupervisorError(f"{label} changed or is not a regular single-link file")
        return os.fdopen(descriptor, "rb")
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(descriptor)
        raise


def _write_json_output(path: pathlib.Path | None, payload: Mapping[str, Any]) -> None:
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if path is None:
        sys.stdout.write(rendered)
        return
    if path.exists() or path.is_symlink():
        raise SupervisorError(f"output path already exists: {path.name}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(rendered.encode("utf-8"))
        handle.flush()
        os.fsync(handle.fileno())


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Host-side static AST inventory and append-only test completion consistency supervisor.",
    )
    parser.add_argument("--root", type=pathlib.Path, required=True, help="Target checkout root directory.")
    parser.add_argument(
        "--test-root",
        action="append",
        dest="test_roots",
        required=True,
        help="Relative test root inside --root (repeatable).",
    )
    parser.add_argument(
        "--exclude-marker",
        action="append",
        default=[],
        dest="excluded_markers",
        help="Protected marker exclusion from the closed allowlist (repeatable).",
    )
    parser.add_argument("--allow-async", action="store_true", help="Permit async def test_* functions in inventory.")
    parser.add_argument(
        "--inventory-only",
        action="store_true",
        help="Emit static AST pre-execution inventory JSON and exit.",
    )
    parser.add_argument("--events", type=pathlib.Path, help="Path to captured JSONL event stream file.")
    parser.add_argument("--container-exit", type=pathlib.Path, help="Path to host-inspected container exit JSON.")
    parser.add_argument("--coverage-file", type=pathlib.Path, help="Path to host-extracted coverage artifact.")
    parser.add_argument(
        "--runtime-output-dir",
        type=pathlib.Path,
        help="Optional runtime output directory checked for symlinks or forged host verdict files.",
    )
    parser.add_argument("--run-id", help="Expected run identifier bound to session_start/session_end.")
    parser.add_argument("--container-id", help="Expected 64-hex container ID bound to exit metadata.")
    parser.add_argument("--max-stream-bytes", type=int, default=MAX_STREAM_BYTES)
    parser.add_argument("--max-events", type=int, default=MAX_STREAM_EVENTS)
    parser.add_argument("--output", type=pathlib.Path, help="Exclusive output path for JSON output.")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        inventory = discover_ast_test_inventory(
            args.root,
            args.test_roots,
            excluded_markers=args.excluded_markers,
            allow_async=args.allow_async,
        )
    except SupervisorError as error:
        print(f"Supervisor inventory failed: {error}", file=sys.stderr)
        return 1

    if args.inventory_only:
        try:
            _write_json_output(args.output, inventory.to_dict())
        except (OSError, SupervisorError) as error:
            print(f"Supervisor output failed: {error}", file=sys.stderr)
            return 1
        return 0

    if args.events is None or args.container_exit is None or args.coverage_file is None:
        print(
            "Supervisor requires --events, --container-exit, and --coverage-file unless --inventory-only",
            file=sys.stderr,
        )
        return 1

    try:
        event_stream_handle = _open_validated_regular_stream(args.events, label="event stream file")
    except SupervisorError as error:
        print(f"Supervisor event stream failed: {error}", file=sys.stderr)
        return 1

    exit_meta: ContainerExitMetadata | None = None
    exit_parse_error: str | None = None
    try:
        exit_meta = parse_container_exit_metadata(
            args.container_exit,
            expected_container_id=args.container_id,
        )
    except SupervisorError as error:
        exit_parse_error = f"invalid_container_exit_metadata:{error}"

    with event_stream_handle:
        verdict = evaluate_completion(
            inventory=inventory,
            event_stream=event_stream_handle,
            container_exit=exit_meta,
            coverage_file=args.coverage_file,
            runtime_output_dir=args.runtime_output_dir,
            expected_run_id=args.run_id,
            expected_container_id=args.container_id,
            max_stream_bytes=args.max_stream_bytes,
            max_events=args.max_events,
            stream_transport_error=exit_parse_error,
        )
    try:
        _write_json_output(args.output, verdict.to_dict())
    except (OSError, SupervisorError) as error:
        print(f"Supervisor output failed: {error}", file=sys.stderr)
        return 1
    return 0 if verdict.status == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
