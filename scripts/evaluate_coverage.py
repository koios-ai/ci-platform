"""Evaluate global, patch, critical-patch, and path-group coverage floors."""

from __future__ import annotations

import argparse
import ast
import importlib.util
import io
import json
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import tokenize
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Mapping, Sequence
from typing import Any, NamedTuple

import coverage
import yaml
from coverage.exceptions import NotPython
from coverage.parser import PythonParser

# At most this many files, and places in each file, are named for a missed floor.
MAX_SHOWN = 20
UNSHOWN = re.compile(r"[^A-Za-z0-9_./-]")
MAX_POLICY_BYTES = 256 * 1024
MAX_COVERAGE_JSON_BYTES = 10_000_000
MAX_COVERAGE_XML_BYTES = 10_000_000
MAX_YAML_EVENTS = 10_000
MAX_YAML_DEPTH = 16
DEFAULT_CRITICAL_PATHS: tuple[str, ...] = (
    "src/features/",
    "src/inference/",
    "src/training/",
    "src/validation/",
    "leakage",
    "lineage",
    "schema",
    "model_registry",
    "prediction",
)


class PathGroupPolicy(NamedTuple):
    floor: float
    target: float


class CoveragePolicy(NamedTuple):
    global_floor: float
    diff_floor: float
    critical_patch_floor: float
    critical_paths: tuple[str, ...]
    path_groups: dict[str, PathGroupPolicy]


def _percentage(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be a numeric percentage")
    parsed = float(value)
    if not 0 <= parsed <= 100:
        raise ValueError(f"{field} must be between 0 and 100")
    return parsed


def _normalise_path(value: str) -> str:
    return value.replace("\\", "/").removeprefix("./").strip("/")


def _coverage_policy(value: Any) -> CoveragePolicy:
    coverage: Mapping[str, Any] = {}
    if value is not None:
        if not isinstance(value, Mapping):
            raise ValueError("quality-debt registry must be a mapping")
        configured = value.get("coverage")
        if not isinstance(configured, Mapping):
            raise ValueError("quality-debt registry has no coverage mapping")
        coverage = configured

    global_floor = _percentage(
        coverage.get("global_floor", 50),
        "coverage.global_floor",
    )
    diff_floor = _percentage(
        coverage.get("diff_floor", 95),
        "coverage.diff_floor",
    )
    critical_floor = 95.0
    critical_paths = tuple(_normalise_path(item) for item in DEFAULT_CRITICAL_PATHS)
    if "critical_patch" in coverage:
        critical = coverage["critical_patch"]
        if not isinstance(critical, Mapping):
            raise ValueError("coverage.critical_patch must be a mapping")
        critical_floor = _percentage(
            critical.get("target"),
            "coverage.critical_patch.target",
        )
        paths = critical.get("paths")
        if (
            not isinstance(paths, list)
            or not paths
            or any(not isinstance(item, str) or not item.strip() for item in paths)
        ):
            raise ValueError("coverage.critical_patch.paths must be a non-empty string list")
        critical_paths = tuple(_normalise_path(item) for item in paths)

    path_groups: dict[str, PathGroupPolicy] = {}
    configured_groups = coverage.get("path_groups", {})
    if not isinstance(configured_groups, Mapping):
        raise ValueError("coverage.path_groups must be a mapping")
    for raw_prefix, config in configured_groups.items():
        if not isinstance(raw_prefix, str) or not raw_prefix.strip():
            raise ValueError("coverage.path_groups keys must be non-empty strings")
        if not isinstance(config, Mapping):
            raise ValueError(f"coverage.path_groups.{raw_prefix} must be a mapping")
        floor = _percentage(
            config.get("floor"),
            f"coverage.path_groups.{raw_prefix}.floor",
        )
        target = _percentage(
            config.get("target", 85),
            f"coverage.path_groups.{raw_prefix}.target",
        )
        if floor > target:
            raise ValueError(f"coverage.path_groups.{raw_prefix}.floor exceeds target")
        path_groups[_normalise_path(raw_prefix)] = PathGroupPolicy(floor, target)

    return CoveragePolicy(
        global_floor=global_floor,
        diff_floor=diff_floor,
        critical_patch_floor=critical_floor,
        critical_paths=critical_paths,
        path_groups=path_groups,
    )


class _UniqueSafeLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys and merge keys."""


def _construct_unique_mapping(
    loader: _UniqueSafeLoader,
    node: yaml.nodes.Node,
    deep: bool = False,
) -> dict[Any, Any]:
    if not isinstance(node, yaml.nodes.MappingNode):
        raise ValueError("quality-debt registry must be a YAML mapping")
    result: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            raise ValueError("quality-debt registry must not use YAML merge keys")
        key = loader.construct_object(key_node, deep=deep)
        if key == "<<":
            raise ValueError("quality-debt registry must not use YAML merge keys")
        try:
            duplicate = key in result
        except TypeError as error:
            raise ValueError("quality-debt registry contains an unhashable YAML key") from error
        if duplicate:
            raise ValueError(f"quality-debt registry contains a duplicate YAML key: {key}")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


_UniqueSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _is_reparse_point(metadata: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (getattr(metadata, "st_file_attributes", 0) & reparse_flag))


def _read_regular_file(
    path: pathlib.Path,
    *,
    max_bytes: int,
    label: str,
    allow_empty: bool = False,
) -> bytes:
    try:
        is_link = path.is_symlink()
        before = os.lstat(path)
    except OSError as error:
        raise ValueError(f"{label} is missing or unreadable") from error
    if is_link or stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode) or _is_reparse_point(before):
        raise ValueError(f"{label} is missing or not a regular file")
    if not hasattr(os, "O_NOFOLLOW") and before.st_ino == 0:
        raise ValueError(f"{label} cannot be verified as a non-symlink regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"{label} is missing or unreadable") from error
    close_error: OSError | None = None
    active_error: BaseException | None = None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or not os.path.samestat(before, metadata):
            raise ValueError(f"{label} is missing or not a regular file")
        if (not allow_empty and metadata.st_size <= 0) or metadata.st_size > max_bytes:
            raise ValueError(f"{label} is empty or oversized")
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
        active_error = ValueError(f"{label} is missing or unreadable")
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
        raise ValueError(f"{label} is missing or unreadable") from close_error
    if (not allow_empty and not raw) or len(raw) > max_bytes:
        raise ValueError(f"{label} is empty or oversized")
    if len(raw) != metadata.st_size:
        raise ValueError(f"{label} was truncated or modified during read")
    return raw


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"coverage JSON contains a non-standard constant: {token}")


def _git_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    return env


def load_policy_bytes(raw: bytes) -> CoveragePolicy:
    if not raw:
        raise ValueError("quality-debt registry is empty")
    if len(raw) > MAX_POLICY_BYTES:
        raise ValueError("quality-debt registry exceeds the size limit")
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("quality-debt registry is not valid UTF-8 YAML") from error
    depth = 0
    try:
        for count, event in enumerate(yaml.parse(decoded, Loader=yaml.SafeLoader)):
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
                raise ValueError("quality-debt registry must not use YAML anchors or aliases")
            if getattr(event, "tag", None):
                raise ValueError("quality-debt registry must not use explicit YAML tags")
            if count >= MAX_YAML_EVENTS:
                raise ValueError("quality-debt registry exceeds YAML event limit")
            if isinstance(event, yaml.events.CollectionStartEvent):
                depth += 1
            elif isinstance(event, yaml.events.CollectionEndEvent):
                depth -= 1
            if depth > MAX_YAML_DEPTH:
                raise ValueError("quality-debt registry exceeds YAML nesting limit")
        loader = _UniqueSafeLoader(decoded)
        try:
            value = loader.get_single_data()
        finally:
            dispose: Any = getattr(loader, "dispose", None)
            if callable(dispose):
                dispose()
    except (yaml.YAMLError, KeyError, TypeError, OverflowError) as error:
        raise ValueError("quality-debt registry is not valid UTF-8 YAML") from error
    if value is None:
        raise ValueError("quality-debt registry is empty")
    return _coverage_policy(value)


def load_policy(path: pathlib.Path | None) -> CoveragePolicy:
    if path is None:
        return _coverage_policy(None)
    try:
        os.lstat(path)
    except FileNotFoundError:
        return _coverage_policy(None)
    except OSError as error:
        raise ValueError("quality-debt registry is missing or unreadable") from error
    return load_policy_bytes(
        _read_regular_file(path, max_bytes=MAX_POLICY_BYTES, label="quality-debt registry", allow_empty=True)
    )


def load_policy_from_base(
    root: pathlib.Path,
    base_sha: str,
) -> CoveragePolicy:
    if not re.fullmatch(r"[0-9a-f]{40}", base_sha):
        raise ValueError("protected-base SHA is malformed")
    env = _git_env()
    try:
        kind = subprocess.check_output(
            ["git", "--no-replace-objects", "cat-file", "-t", base_sha],
            cwd=root,
            env=env,
            stderr=subprocess.PIPE,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as error:
        raise ValueError("protected-base commit is unavailable") from error
    if kind != b"commit\n":
        raise ValueError("protected-base SHA is not a commit")
    try:
        listing = subprocess.check_output(
            [
                "git",
                "--no-replace-objects",
                "--literal-pathspecs",
                "ls-tree",
                "-z",
                "--full-tree",
                "-l",
                base_sha,
                "--",
                "quality_debt.yml",
            ],
            cwd=root,
            env=env,
            stderr=subprocess.PIPE,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as error:
        raise ValueError("protected-base quality-debt registry lookup failed") from error
    if not listing:
        return _coverage_policy(None)
    if not listing.endswith(b"\0"):
        raise ValueError("protected-base quality-debt registry entry is truncated")
    records = listing[:-1].split(b"\0")
    if len(records) != 1 or b"\t" not in records[0]:
        raise ValueError("protected-base quality-debt registry entry is ambiguous")
    header, name = records[0].split(b"\t", 1)
    parts = header.decode("ascii").split()
    if (
        name != b"quality_debt.yml"
        or len(parts) != 4
        or parts[0] not in {"100644", "100755"}
        or parts[1] != "blob"
        or not parts[3].isdigit()
    ):
        raise ValueError("protected-base quality-debt registry must be a regular tracked file")
    size = int(parts[3])
    if size <= 0 or size > MAX_POLICY_BYTES:
        raise ValueError("protected-base quality-debt registry is empty or exceeds the size limit")
    try:
        raw = subprocess.check_output(
            ["git", "--no-replace-objects", "cat-file", "blob", parts[2]],
            cwd=root,
            env=env,
            stderr=subprocess.PIPE,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as error:
        raise ValueError("protected-base quality-debt registry is unreadable") from error
    if len(raw) != size:
        raise ValueError("protected-base quality-debt registry size disagrees with Git metadata")
    return load_policy_bytes(raw)


def _matches(path: str, marker: str) -> bool:
    normal_path = _normalise_path(path)
    normal_marker = _normalise_path(marker)
    return (
        normal_path == normal_marker
        or normal_path.startswith(f"{normal_marker}/")
        or ("/" not in normal_marker and normal_marker.lower() in normal_path.lower())
    )


def _entry_lines(
    entry: Mapping[str, Any],
    path: str,
) -> tuple[set[int], set[int], set[int]]:
    executed = entry.get("executed_lines")
    missing = entry.get("missing_lines")
    excluded = entry.get("excluded_lines")
    if (
        not isinstance(executed, list)
        or not isinstance(missing, list)
        or not isinstance(excluded, list)
        or any(isinstance(item, bool) or not isinstance(item, int) for item in executed)
        or any(isinstance(item, bool) or not isinstance(item, int) for item in missing)
        or any(isinstance(item, bool) or not isinstance(item, int) for item in excluded)
    ):
        raise ValueError(f"coverage entry has malformed line metadata: {path}")
    line_sets = (set(executed), set(missing), set(excluded))
    if (
        any(item < 1 for values in line_sets for item in values)
        or any(len(values) != len(raw) for values, raw in zip(line_sets, (executed, missing, excluded), strict=True))
        or line_sets[0] & line_sets[1]
        or line_sets[0] & line_sets[2]
        or line_sets[1] & line_sets[2]
    ):
        raise ValueError(f"coverage entry has inconsistent line metadata: {path}")
    return line_sets


def _entry_summary(entry: Mapping[str, Any], path: str) -> tuple[int, int]:
    summary = entry.get("summary")
    if not isinstance(summary, Mapping):
        raise ValueError(f"coverage entry has no summary: {path}")
    covered = summary.get("covered_lines")
    total = summary.get("num_statements")
    if (
        isinstance(covered, bool)
        or not isinstance(covered, int)
        or isinstance(total, bool)
        or not isinstance(total, int)
        or covered < 0
        or total < 0
        or covered > total
    ):
        raise ValueError(f"coverage entry has malformed summary: {path}")
    return covered, total


def _unique_items(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("ambiguous coverage JSON")
    return result


def _arcs(raw: Any) -> set[tuple[int, int]]:
    if not isinstance(raw, list):
        raise ValueError("missing branch data")
    arcs: set[tuple[int, int]] = set()
    for pair in raw:
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or not all(type(n) is int for n in pair)
            or pair[0] <= 0
            or pair[1] == 0
            or tuple(pair) in arcs
        ):
            raise ValueError("invalid branch arc")
        arcs.add((pair[0], pair[1]))
    return arcs


def _check_counts(summary: Any, counts: Mapping[str, int]) -> float:
    if not isinstance(summary, Mapping) or any(
        type(summary.get(k)) is not int or summary[k] != v for k, v in counts.items()
    ):
        raise ValueError("coverage counts disagree with measured data")
    total = counts["num_statements"] + counts["num_branches"]
    covered = counts["covered_lines"] + counts["covered_branches"]
    actual = 100.0 * covered / total if total else 100.0
    if abs(_percentage(summary.get("percent_covered"), "coverage percentage") - actual) > 1e-9:
        raise ValueError("coverage percentage disagrees with measured data")
    return actual


def _recount(report: Mapping[str, Any], files: Mapping[str, Mapping[str, Any]]) -> float:
    """Check all files, including those outside the patch and all path groups."""
    meta = report.get("meta")
    if not isinstance(meta, Mapping) or meta.get("branch_coverage") is not True:
        raise ValueError("expected branch coverage")
    totals: dict[str, int] = {}
    for path, entry in files.items():
        executed, missing, excluded = _entry_lines(entry, path)
        hits = _arcs(entry.get("executed_branches"))
        misses = _arcs(entry.get("missing_branches"))
        summary = entry.get("summary")
        branches = summary.get("num_branches") if isinstance(summary, Mapping) else None
        # Coverage.py can suppress missing arcs for a no-branch pragma.
        if (
            type(branches) is not int
            or branches < len(hits) + len(misses)
            or hits & misses
            or any(start not in executed for start, _ in hits)
        ):
            raise ValueError("inconsistent branch data")
        counts = {
            "num_statements": len(executed) + len(missing),
            "covered_lines": len(executed),
            "missing_lines": len(missing),
            "excluded_lines": len(excluded),
            "num_branches": branches,
            "covered_branches": branches - len(misses),
            "missing_branches": len(misses),
        }
        _check_counts(summary, counts)
        for key, value in counts.items():
            totals[key] = totals.get(key, 0) + value
    if not totals.get("num_statements"):
        raise ValueError("coverage contains no measured statements")
    return _check_counts(report["totals"], totals)


def _combined_percentage(files: Mapping[str, Mapping[str, Any]]) -> float:
    """Combine statements and branches like coverage.py. The counts were checked before."""
    summaries = [entry["summary"] for entry in files.values()]
    total = sum(item["num_statements"] + item["num_branches"] for item in summaries)
    if not total:
        raise ValueError("coverage contains no measured statements")
    return 100.0 * sum(item["covered_lines"] + item["covered_branches"] for item in summaries) / total


def _untested(missed: Mapping[str, set[int]]) -> str:
    """Name changed lines that never ran. A path is cleaned, so it cannot add a line to the log."""
    shown = []
    for path, lines in sorted(missed.items())[:MAX_SHOWN]:
        ranges: list[list[int]] = []
        for line in sorted(lines):
            if ranges and line == ranges[-1][1] + 1:
                ranges[-1][1] = line
            else:
                ranges.append([line, line])
        numbers = [str(first) if first == last else f"{first}-{last}" for first, last in ranges]
        more = f" and {len(numbers) - MAX_SHOWN} more places" if len(numbers) > MAX_SHOWN else ""
        shown.append(f"{UNSHOWN.sub('?', path)[:200]}:{','.join(numbers[:MAX_SHOWN])}{more}")
    if len(missed) > MAX_SHOWN:
        shown.append(f"{len(missed) - MAX_SHOWN} more files")
    return "; ".join(shown)


def _patch_coverage(
    files: Mapping[str, Mapping[str, Any]],
    changed: Mapping[str, set[int]],
    policy: CoveragePolicy,
    failure_lines: Mapping[str, set[int]],
) -> tuple[float, float]:
    """Hold the changed lines, and separately the critical ones, to their floors."""
    diff_hit = diff_total = critical_hit = critical_total = 0
    missed: dict[str, set[int]] = {}
    critical_missed: dict[str, set[int]] = {}
    for path, lines in changed.items():
        executed, missing, excluded = _entry_lines(files[path], path)
        excluded_changed = sorted(lines & excluded)
        if excluded_changed:
            sample = ",".join(str(line) for line in excluded_changed[:20])
            raise ValueError(f"coverage report contains excluded changed lines: {path}:{sample}")
        measurable = (lines & (executed | missing)) - failure_lines.get(path, set())
        diff_hit += len(measurable & executed)
        diff_total += len(measurable)
        if measurable - executed:
            missed[path] = measurable - executed
        if _is_critical(path, policy.critical_paths):
            critical_hit += len(measurable & executed)
            critical_total += len(measurable)
            if path in missed:
                critical_missed[path] = missed[path]
    diff_coverage = 100.0 if diff_total == 0 else diff_hit * 100.0 / diff_total
    critical_coverage = 100.0 if critical_total == 0 else critical_hit * 100.0 / critical_total
    if diff_coverage + 1e-9 < policy.diff_floor:
        raise ValueError(
            f"diff coverage {diff_coverage:.2f} is below floor {policy.diff_floor:.2f}. "
            f"Changed lines that never ran: {_untested(missed)}"
        )
    if critical_coverage + 1e-9 < policy.critical_patch_floor:
        raise ValueError(
            f"critical patch coverage {critical_coverage:.2f} is below floor {policy.critical_patch_floor:.2f}. "
            f"Changed lines that never ran: {_untested(critical_missed)}"
        )
    return diff_coverage, critical_coverage


def evaluate_report(
    report: Mapping[str, Any],
    *,
    changed_lines: Mapping[str, set[int]],
    existing_python_paths: set[str],
    policy: CoveragePolicy,
    test_roots: Sequence[str] = (),
    test_failure_lines: Mapping[str, set[int]] | None = None,
) -> dict[str, Any]:
    totals = report.get("totals")
    files = report.get("files")
    if not isinstance(totals, Mapping) or not isinstance(files, Mapping):
        raise ValueError("coverage report has no totals/files mapping")
    normal_files: dict[str, Mapping[str, Any]] = {}
    for raw_path, entry in files.items():
        if not isinstance(raw_path, str) or not isinstance(entry, Mapping):
            raise ValueError("coverage report contains malformed file metadata")
        path = _normalise_path(raw_path)
        if path in normal_files:
            raise ValueError(f"coverage report contains duplicate path: {path}")
        normal_files[path] = entry

    existing = {_normalise_path(path) for path in existing_python_paths}
    changed = {
        _normalise_path(path): lines for path, lines in changed_lines.items() if _normalise_path(path).endswith(".py")
    }
    absent = sorted((changed.keys() & existing) - normal_files.keys())
    if absent:
        raise ValueError(f"changed Python file is absent from coverage report: {absent[:20]!r}")
    _recount(report, normal_files)
    # Well-covered tests must not hide a gap in the product, or the reverse.
    product = {path: entry for path, entry in normal_files.items() if not _under(path, test_roots)}
    global_coverage = _combined_percentage(product)
    if global_coverage + 1e-9 < policy.global_floor:
        raise ValueError(f"global coverage {global_coverage:.2f} is below floor {policy.global_floor:.2f}")
    changed = {path: lines for path, lines in changed.items() if path in existing}
    diff_coverage, critical_coverage = _patch_coverage(
        product, {path: lines for path, lines in changed.items() if path in product}, policy, {}
    )
    test_diff_coverage, _ = _patch_coverage(
        normal_files,
        {path: lines for path, lines in changed.items() if path not in product},
        policy,
        test_failure_lines or {},
    )

    group_results: dict[str, dict[str, float | int]] = {}
    for prefix, group in policy.path_groups.items():
        covered = total = 0
        matched = False
        for path, entry in product.items():
            if not _matches(path, prefix):
                continue
            matched = True
            file_covered, file_total = _entry_summary(entry, path)
            covered += file_covered
            total += file_total
        if not matched or total == 0:
            raise ValueError(f"path group has no measured statements: {prefix}")
        percent = covered * 100.0 / total
        if percent + 1e-9 < group.floor:
            raise ValueError(f"path-group coverage {prefix} {percent:.2f} is below floor {group.floor:.2f}")
        group_results[prefix] = {
            "coverage": percent,
            "covered_lines": covered,
            "floor": group.floor,
            "target": group.target,
            "total_lines": total,
        }

    return {
        "critical_patch_coverage": critical_coverage,
        "critical_patch_coverage_floor": policy.critical_patch_floor,
        "diff_coverage": diff_coverage,
        "diff_coverage_floor": policy.diff_floor,
        "excluded_changed_lines": 0,
        "global_coverage": global_coverage,
        "global_coverage_floor": policy.global_floor,
        "path_groups": group_results,
        "test_diff_coverage": test_diff_coverage,
        "status": "passed",
    }


def _is_critical(path: str, markers: Sequence[str]) -> bool:
    return any(_matches(path, marker) for marker in markers)


def _measured_as(path: str, sources: Sequence[str], test_roots: Sequence[str]) -> str | None:
    if _under(path, [*sources, *(source + ".py" for source in sources)]):
        return "product"
    return "test" if _under(path, test_roots) else None


def _hidden_python(path: str, blob: bytes) -> bool:
    """Tell whether a changed file is a Python program that coverage does not recognize."""
    suffix = pathlib.PurePosixPath(path).suffix.lower()
    if suffix == ".pyw":
        return True
    if suffix:
        return False
    first = _source_git("cat-file", "blob", blob.decode("ascii")).split(b"\n", 1)[0]
    return re.match(rb"#!.*(?:python|pypy|\buv\b)", first) is not None


def _changed_entries(
    base: str, head: str, sources: Sequence[str], test_roots: Sequence[str], critical: Sequence[str]
) -> list[tuple[str, bytes | None, bytes]]:
    """List every Python file that the head adds or changes, as (path, old blob, new blob)."""
    ancestors = _source_git("merge-base", "--all", base, head).split()
    if len(ancestors) != 1:
        raise ValueError("changed files need exactly one merge base")
    raw = _source_git("diff-tree", "-r", "-z", "-M", "--raw", "--no-abbrev", ancestors[0].decode("ascii"), head)
    fields = raw.split(b"\0")
    if fields.pop() != b"":
        raise ValueError("changed file inventory is truncated")
    entries: list[tuple[str, bytes | None, bytes]] = []
    position = 0
    while position < len(fields):
        header = re.fullmatch(rb":(\d{6}) (\d{6}) ([0-9a-f]{40}) ([0-9a-f]{40}) ([ADMT]|R\d{3})", fields[position])
        if header is None:
            raise ValueError("changed file inventory is malformed")
        _, mode, old, new, status = header.groups()
        names = fields[position + 1 : position + (3 if status[:1] == b"R" else 2)]
        position += 1 + len(names)
        path = names[-1].decode("utf-8")
        if status == b"D":
            continue
        if not path.endswith(".py"):
            # A submodule has no file content to read here.
            if mode != b"160000" and _hidden_python(path, new):
                raise ValueError(f"changed Python program needs a .py ending: {path}")
            continue
        if mode not in {b"100644", b"100755"} or "\\" in path:
            raise ValueError("changed Python paths require ordinary tracked files")
        # Text that only now becomes a Python file is new code in full. So is a file
        # that moves into the product, the tests or a critical path, because its old lines
        # never met that floor.
        origin = names[0].decode("utf-8")
        fresh = (
            status == b"A"
            or not origin.endswith(".py")
            or fields[position - len(names) - 1][1:4] != b"100"
            or _measured_as(origin, sources, test_roots) != _measured_as(path, sources, test_roots)
            or (_is_critical(path, critical) and not _is_critical(origin, critical))
        )
        entries.append((path, None if fresh else old, new))
    return entries


def _lines(source: bytes) -> list[bytes]:
    """Split like Git: a final newline ends the last line and starts no new one."""
    lines = source.split(b"\n")
    return lines[:-1] if lines[-1] == b"" else lines


def _check_line_numbering(source: bytes) -> None:
    """Require Python and Git to number the lines of this file alike.

    Python also ends a line at a lone carriage return, and it decodes the file
    first. Some encodings then yield line breaks that Git does not see.
    """
    if b"\r" in source.replace(b"\r\n", b""):
        raise ValueError("changed Python file has ambiguous line endings")
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    except SyntaxError as error:
        raise ValueError("changed Python file has an unreadable encoding") from error
    if encoding.lower() not in {"utf-8", "utf-8-sig", "ascii", "us-ascii", "iso-8859-1"}:
        raise ValueError("changed Python file needs UTF-8, ASCII or Latin-1 encoding")


def _changed_lines(old: bytes, new: bytes, old_id: bytes, new_id: bytes) -> tuple[set[int], set[int]]:
    """Compare two exact blobs, then prove that all other lines are unchanged.

    Returns the new lines, and the lines after which something was only removed.
    """
    before, after = _lines(old), _lines(new)
    # Blobs have no path here, and --text overrides any attribute of the target.
    command = ("diff", "--unified=0", "--text", "--no-ext-diff", "--no-textconv", "--no-color")
    diff = _source_git(*command, old_id.decode("ascii"), new_id.decode("ascii"))
    removed: set[int] = set()
    added: set[int] = set()
    cuts: set[int] = set()
    for line in diff.split(b"\n"):
        if not line.startswith(b"@@"):
            continue
        match = re.match(rb"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
        if match is None:
            raise ValueError("changed line range is malformed")
        for target, start, count in ((removed, match[1], match[2]), (added, match[3], match[4])):
            target.update(range(int(start), int(start) + int(count or b"1")))
        if match[4] == b"0":
            cuts.add(int(match[3]))
    kept_before = [line for number, line in enumerate(before, 1) if number not in removed]
    kept_after = [line for number, line in enumerate(after, 1) if number not in added]
    if kept_before != kept_after:
        raise ValueError("changed lines do not reconcile with the exact files")
    return added, cuts


def _statement_starts(source: bytes, lines: set[int], cuts: set[int]) -> set[int]:
    """Find the first lines of the statements that a change touches on a later line.

    Coverage counts a statement on its first line only.
    """
    encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    parser = PythonParser(text=source.decode(encoding))
    try:
        parser.parse_source()
    except NotPython as error:
        raise ValueError("changed Python file does not parse") from error
    inside = {line for line in cuts if line and parser.first_line(line) == parser.first_line(line + 1)}
    return set(parser.first_lines(lines | inside))


def _blobs(identifiers: list[bytes]) -> dict[bytes, bytes]:
    request = b"".join(item + b"\n" for item in identifiers)
    sizes = [int(size) for size in _source_git("cat-file", "--batch-check=%(objectsize)", objects=request).split()]
    if len(sizes) != len(identifiers) or len(sizes) > 20_000 or sum(sizes) > 50_000_000:
        raise ValueError("changed Python files exceed verification limits")
    stream = io.BytesIO(_source_git("cat-file", "--batch", objects=request))
    result: dict[bytes, bytes] = {}
    for identifier in identifiers:
        header = stream.readline().split()
        if len(header) != 3 or header[:2] != [identifier, b"blob"]:
            raise ValueError("changed Python file is unreadable")
        result[identifier] = stream.read(int(header[2]))
        if stream.read(1) != b"\n":
            raise ValueError("changed Python file is truncated")
    return result


def changed_python_lines(
    base_sha: str,
    head_sha: str,
    sources: Sequence[str] = (),
    test_roots: Sequence[str] = (),
    critical: Sequence[str] = (),
) -> dict[str, set[int]]:
    """Map every added or changed Python file to its new line numbers.

    Paths and contents come from exact Git objects. Neither the target's
    attributes nor unusual file names can take a file or a line out.
    """
    if not re.fullmatch(r"[0-9a-f]{40}", base_sha) or not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        raise ValueError("base/head SHA is malformed")
    entries = _changed_entries(base_sha, head_sha, sources, test_roots, critical)
    blobs = _blobs(sorted({item for _, old, new in entries for item in (old, new) if item is not None}))
    changed: dict[str, set[int]] = {}
    for path, old, new in entries:
        source = blobs[new]
        _check_line_numbering(source)
        if old is None:
            lines = set(range(1, len(_lines(source)) + 1))
        elif old == new:
            lines = set()
        else:
            lines, cuts = _changed_lines(blobs[old], source, old, new)
            if _measured_as(path, sources, test_roots):
                lines |= _statement_starts(source, lines, cuts)
        if changed.setdefault(path, lines) is not lines:
            raise ValueError("changed file inventory repeats a path")
    return changed


def _failure_lines(source: bytes) -> set[int]:
    """Find the lines that only report a failed check and hold no other logic."""
    failures: set[int] = set()
    others: set[int] = set()
    lines = _lines(source)
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.stmt):
            continue
        error = node.exc if isinstance(node, ast.Raise) and node.cause is None else None
        if isinstance(error, ast.Call) and not error.keywords:
            # Anything but plain text could run code that no test reaches.
            plain = all(isinstance(value, ast.Constant) and isinstance(value.value, str) for value in error.args)
            error = error.func if plain else None
        reports = isinstance(error, ast.Name) and error.id == "AssertionError"
        # The line may start with other code, such as an except clause.
        reports = reports and not lines[node.lineno - 1][: node.col_offset].strip()
        (failures if reports else others).add(node.lineno)
    return failures - others


def _source_git(*args: str, objects: bytes = b"") -> bytes:
    return subprocess.check_output(["git", "--no-replace-objects", *args], env=_git_env(), input=objects, timeout=60)


def _source_entries(head: str, sources: list[str]) -> Iterator[tuple[str, bytes, bytes, int, set[str]]]:
    """List every tracked file that a protected source names, with the names it matches."""
    raw = _source_git("ls-tree", "-rzlt", "--full-tree", head)
    records = [line.split(b"\t", 1) for line in raw.split(b"\0") if line]
    exact = {name.decode("utf-8") for _, name in records}
    # A directory would silently replace a protected module of the same name.
    if any({src, src + ".py"} <= exact for src in sources):
        raise ValueError("coverage source names both a path and a module")
    fallbacks = set(sources) - exact
    for header, name in records:
        mode, kind, oid, size = header.split()
        path = name.decode("utf-8")
        matching = {src for src in sources if _under(path, [src]) or (src in fallbacks and path == src + ".py")}
        if kind != b"tree" and matching:
            yield path, mode, oid, int(size) if kind == b"blob" else -1, matching


def _tracked_sources(head: str, sources: list[str]) -> dict[str, tuple[str, int]]:
    files: dict[str, tuple[str, int]] = {}
    found: set[str] = set()
    total = 0
    for path, mode, oid, size, matching in _source_entries(head, sources):
        if size < 0 or mode not in {b"100644", b"100755"} or "\\" in path:
            raise ValueError("coverage sources require ordinary tracked files")
        if not path.endswith(".py"):
            continue
        total += size
        if total > 25_000_000 or size > 2_000_000 or len(files) >= 10_000:
            raise ValueError("coverage source inventory exceeds verification limits")
        files[path] = (oid.decode("ascii"), size)
        found.update(matching)
    if not files or found != set(sources):
        raise ValueError("coverage source contains no tracked Python files")
    return files


def _under(path: str, roots: Sequence[str]) -> bool:
    return any(path == root or path.startswith(root + "/") for root in roots)


def _check_source_inventory(report: Mapping[str, Any], head: str, sources: list[str], test_roots: list[str]) -> None:
    """Parse immutable blobs without importing them or using target configuration."""
    files = _tracked_sources(head, sources)
    tests = _tracked_sources(head, test_roots) if test_roots else {}
    rows = report["files"]
    by_path = {name.replace("\\", "/"): entry for name, entry in rows.items()}
    # The producer may leave out a helper or a data file that never ran. Pytest imports every
    # test file, so a missing one was not collected. A changed file must always be there.
    uncollected = sorted(
        path
        for path, (_, size) in tests.items()
        if size and path not in by_path and re.fullmatch(r"test_.*|.*_test", pathlib.PurePosixPath(path).stem)
    )
    if uncollected:
        raise ValueError(f"test file is missing from the coverage report: {uncollected[:20]!r}")
    if not files.keys() <= by_path.keys() <= files.keys() | tests.keys() or len(by_path) != len(rows):
        raise ValueError("coverage file inventory differs from protected sources")
    files.update({path: entry for path, entry in tests.items() if path in by_path})
    ids = "".join(oid + "\n" for oid, _ in files.values()).encode("ascii")
    blobs = io.BytesIO(_source_git("cat-file", "--batch", objects=ids))
    with tempfile.TemporaryDirectory() as scratch:
        # Keep the second report small. Generated names avoid trusting source paths.
        pending: dict[str, str] = {}
        for index, (path, (oid, size)) in enumerate(files.items(), 1):
            if blobs.readline() != f"{oid} blob {size}\n".encode("ascii"):
                raise ValueError("wrong coverage source object")
            source = blobs.read(size)
            if blobs.read(1) != b"\n":
                raise ValueError("truncated coverage source")
            temp = pathlib.Path(scratch) / f"module{index}.py"
            temp.write_bytes(source)
            pending[str(temp)] = path
            if len(pending) == 64 or index == len(files):
                _check_batch(pending, by_path, pathlib.Path(scratch) / "reference.json")
                pending.clear()


def _reference_files(paths: dict[str, str], output: pathlib.Path, *, all_exits: bool = False) -> dict[str, Any]:
    reference = coverage.Coverage(data_file=None, config_file=False, branch=True)
    if all_exits:
        # Keep the protected measurement unchanged. Discover destinations
        # suppressed by partial-branch annotations only in this static pass.
        reference.set_option("report:partial_branches", ["(?!)"])
        reference.set_option("report:partial_branches_always", ["(?!)"])
    reference.get_data().add_arcs({name: [] for name in paths})
    reference.json_report(morfs=list(paths), outfile=str(output))
    entries = json.loads(
        output.read_bytes(),
        object_pairs_hook=_unique_items,
        parse_constant=_reject_json_constant,
    )["files"]
    if len(entries) != len(paths):
        raise ValueError("incomplete coverage reference")
    return dict(entries)


def _check_batch(paths: dict[str, str], rows: Mapping[str, Any], output: pathlib.Path) -> None:
    entries = _reference_files(paths, output)
    expanded = None
    for name, expected in entries.items():
        path = paths[str(pathlib.Path(name).resolve())]
        entry = rows[path]
        executed, missing, excluded = _entry_lines(entry, path)
        known = _arcs(expected["missing_branches"])
        possible = known
        if len(known) != expected["summary"]["num_branches"]:
            if expanded is None:
                expanded = _reference_files(paths, output, all_exits=True)
            possible = _arcs(expanded[name]["missing_branches"])
        hits = _arcs(entry["executed_branches"])
        misses = _arcs(entry["missing_branches"])
        if (
            executed | missing != set(expected["missing_lines"])
            or excluded != set(expected["excluded_lines"])
            or entry["summary"]["num_branches"] != expected["summary"]["num_branches"]
            or not misses <= known <= hits | misses <= possible
        ):
            raise ValueError(f"coverage differs from tracked source: {path}")


def _xml_branches(item: ET.Element, row: Mapping[str, Any]) -> None:
    hits: dict[str, int] = {}
    missing: dict[str, list[str]] = {}
    for start, _ in row["executed_branches"]:
        hits[str(start)] = hits.get(str(start), 0) + 1
    for start, end in row["missing_branches"]:
        missing.setdefault(str(start), []).append("exit" if end < 0 else str(end))
    total = 0
    for line in item.findall("lines/line"):
        number = line.get("number", "")
        if "branch" not in line.attrib:
            if "condition-coverage" in line.attrib or "missing-branches" in line.attrib:
                raise ValueError("unexpected coverage XML branch detail")
            continue
        condition = line.get("condition-coverage", "")
        match = re.fullmatch(r"[0-9]+% \(([0-9]+)/([1-9][0-9]*)\)", condition)
        if line.get("branch") != "true" or not match:
            raise ValueError("malformed coverage XML branch")
        taken, possible = map(int, match.groups())
        destinations = missing.pop(number, [])
        actual = line.get("missing-branches")
        if (
            taken + len(destinations) != possible
            or taken < hits.pop(number, 0)
            or condition != f"{100 * taken // possible}% ({taken}/{possible})"
            or sorted(actual.split(",") if actual is not None else []) != sorted(destinations)
        ):
            raise ValueError("inconsistent coverage XML branch")
        total += possible
    if missing or hits or total != row["summary"]["num_branches"]:
        raise ValueError("incomplete coverage XML branches")


def _xml_agrees(item: ET.Element, row: Mapping[str, Any]) -> bool:
    lines = {(line.get("number"), line.get("hits")) for line in item.findall("lines/line")}
    wanted = {(str(n), "1") for n in row["executed_lines"]} | {(str(n), "0") for n in row["missing_lines"]}
    try:
        _xml_branches(item, row)
    except ValueError:
        return False
    return lines == wanted


class _NoDoctype(ET.TreeBuilder):
    """Refuse a document type in the parser, because a text search misses other encodings."""

    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise ValueError("coverage XML declares a document type")


def _xml_source_prefixes(head: str, sources: list[str], test_roots: list[str]) -> list[str]:
    """Derive exact allowed XML <source> roots from immutable tracked entries at head."""
    single_file_parents: dict[str, str] = {}
    for path, _mode, _oid, _size, matching in _source_entries(head, sources):
        if not path.endswith(".py"):
            continue
        for src in matching:
            if path == src or path == src + ".py":
                single_file_parents[src] = pathlib.PurePosixPath(path).parent.as_posix()
    allowed: list[str] = []
    for src in sources:
        prefix = single_file_parents.get(src, src)
        if prefix != "." and prefix not in allowed:
            allowed.append(prefix)
    for test_root in test_roots:
        if test_root not in allowed:
            allowed.append(test_root)
    return allowed


def _assign_xml_classes(
    ambiguous: list[tuple[ET.Element, list[str]]],
) -> list[tuple[ET.Element, str]]:
    """Find a deterministic 1-to-1 bijection between ambiguous XML classes and agreeing rows."""
    row_to_item: dict[str, int] = {}
    item_to_row: dict[int, str] = {}
    for index in range(len(ambiguous)):
        parent_item: dict[str, int] = {}
        queue = [index]
        head = 0
        found_row: str | None = None
        while head < len(queue) and found_row is None:
            current = queue[head]
            head += 1
            for path in ambiguous[current][1]:
                if path in parent_item:
                    continue
                parent_item[path] = current
                owner = row_to_item.get(path)
                if owner is None:
                    found_row = path
                    break
                queue.append(owner)
        if found_row is None:
            raise ValueError("ambiguous coverage XML filename")
        path = found_row
        while True:
            owner = parent_item[path]
            previous_row = item_to_row.get(owner)
            row_to_item[path] = owner
            item_to_row[owner] = path
            if previous_row is None:
                break
            path = previous_row
    return [(ambiguous[index][0], item_to_row[index]) for index in range(len(ambiguous))]


def _validate_xml_class_lines(item: ET.Element, row: Mapping[str, Any]) -> int:
    """Validate one matched XML class's branch arcs and line hits, returning line count."""
    _xml_branches(item, row)
    expected = {
        str(number): hits for hits, field in (("1", "executed_lines"), ("0", "missing_lines")) for number in row[field]
    }
    count = 0
    for line in item.findall("lines/line"):
        count += 1
        if expected.pop(line.get("number", ""), None) != line.get("hits", ""):
            raise ValueError("coverage XML line data disagrees")
    if expected:
        raise ValueError("incomplete coverage XML lines")
    return count


def _check_xml(report: Mapping[str, Any], raw: bytes, sources: list[str]) -> None:
    """Compare the companion upload's inventory, line hits and totals to the JSON."""
    if len(raw) > 10_000_000 or b"\0" in raw or b"<!DOCTYPE" in raw.upper():
        raise ValueError("invalid coverage XML")
    try:
        text = raw.decode("utf-8")
        root = ET.fromstring(text, parser=ET.XMLParser(target=_NoDoctype()))  # nosec B314 # bounded XML, no doctype
    except (UnicodeError, ET.ParseError, ValueError) as error:
        raise ValueError("invalid coverage XML") from error
    keys = {
        "lines-valid": "num_statements",
        "lines-covered": "covered_lines",
        "branches-valid": "num_branches",
        "branches-covered": "covered_branches",
    }
    if root.tag != "coverage" or any(root.get(attr) != str(report["totals"][key]) for attr, key in keys.items()):
        raise ValueError("coverage XML totals disagree")
    # pytest-cov can strip a configured source root from each class filename.
    # Treat XML paths strictly as labels, never as filesystem inputs.
    prefixes = set()
    allowed = {
        base + suffix: suffix.lstrip("/")
        for base in ("/workspace/target", pathlib.Path.cwd().as_posix())
        for suffix in ["", *("/" + src for src in sources)]
    }
    for node in root.findall("sources/source"):
        prefix = allowed.get((node.text or "").replace("\\", "/"))
        if prefix is None or prefix in prefixes:
            raise ValueError("unexpected coverage XML source")
        prefixes.add(prefix)
    rows = {name.replace("\\", "/"): entry for name, entry in report["files"].items()}
    seen: set[str] = set()
    count = 0
    classes = root.findall("packages/package/classes/class")
    # Pass 1: lock unambiguous path matches first so parent/child <source> combinations
    # cannot let a multi-candidate entry steal a uniquely named entry's row.
    pending: list[tuple[ET.Element, set[str]]] = []
    for item in classes:
        filename = item.get("filename", "")
        raw_matches = {f"{prefix}/{filename}" if prefix else filename for prefix in prefixes} & rows.keys()
        if not raw_matches:
            raise ValueError("ambiguous coverage XML filename")
        if len(raw_matches) == 1:
            path = next(iter(raw_matches))
            if path in seen:
                raise ValueError("ambiguous coverage XML filename")
            seen.add(path)
            count += _validate_xml_class_lines(item, rows[path])
        else:
            pending.append((item, raw_matches))
    # Pass 2: assign remaining multi-candidate classes via exact agreeing bipartite matching.
    if pending:
        ambiguous: list[tuple[ET.Element, list[str]]] = []
        for item, raw_matches in pending:
            agreeing = sorted(path for path in raw_matches - seen if _xml_agrees(item, rows[path]))
            if not agreeing:
                raise ValueError("ambiguous coverage XML filename")
            ambiguous.append((item, agreeing))
        for item, path in _assign_xml_classes(ambiguous):
            seen.add(path)
            count += _validate_xml_class_lines(item, rows[path])
    if seen != rows.keys() or count != len(root.findall(".//line")) or len(classes) != len(root.findall(".//class")):
        raise ValueError("coverage XML file inventory differs")


def _protected_paths(base: str, profile: str) -> tuple[list[str], list[str]]:
    path = pathlib.Path(__file__).with_name("test_policy.py")
    spec = importlib.util.spec_from_file_location("_coverage_policy_source", path)
    if spec is None or spec.loader is None:
        raise ValueError("missing protected test policy reader")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    policy, _ = module.load_policy_from_base(pathlib.Path.cwd(), base)
    module.validate_profile_policy(policy, profile)
    return list(policy["coverage_sources"]), list(policy["test_roots"])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--coverage-json", type=pathlib.Path, required=True)
    parser.add_argument("--base-sha", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument(
        "--profile",
        choices=("baseline", "python", "node", "powershell", "critical-ml"),
        required=True,
    )
    parser.add_argument("--output", type=pathlib.Path, required=True)
    arguments = parser.parse_args()

    raw_report = _read_regular_file(
        arguments.coverage_json,
        max_bytes=MAX_COVERAGE_JSON_BYTES,
        label="coverage JSON",
    )
    try:
        report = json.loads(
            raw_report.decode("utf-8"),
            object_pairs_hook=_unique_items,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("coverage JSON is malformed") from error
    if not isinstance(report, Mapping):
        raise ValueError("coverage JSON root must be a mapping")
    sources: list[str] = []
    test_roots: list[str] = []
    if arguments.profile in {"python", "critical-ml"}:
        sources, test_roots = _protected_paths(arguments.base_sha, arguments.profile)
    policy = load_policy_from_base(pathlib.Path.cwd(), arguments.base_sha)
    changed = changed_python_lines(
        arguments.base_sha, arguments.head_sha, sources, test_roots, tuple(policy.critical_paths)
    )
    test_failure_lines = {
        path: _failure_lines(_source_git("cat-file", "blob", f"{arguments.head_sha}:{path}"))
        for path in changed
        if _measured_as(path, sources, test_roots) == "test"
    }
    if arguments.profile == "baseline":
        summary = {
            "applicability": "not-applicable",
            "critical_patch_coverage": 100.0,
            "critical_patch_coverage_floor": policy.critical_patch_floor,
            "diff_coverage": 100.0,
            "diff_coverage_floor": policy.diff_floor,
            "global_coverage": 100.0,
            "global_coverage_floor": policy.global_floor,
            "path_groups": {},
            "status": "passed",
        }
    else:
        summary = evaluate_report(
            report,
            changed_lines=changed,
            existing_python_paths=set(changed),
            policy=policy,
            test_roots=test_roots,
            test_failure_lines=test_failure_lines,
        )
        if sources:
            _check_source_inventory(report, arguments.head_sha, sources, test_roots)
            xml_path = arguments.coverage_json.with_name("coverage.xml")
            raw_xml = _read_regular_file(
                xml_path,
                max_bytes=MAX_COVERAGE_XML_BYTES,
                label="coverage XML",
            )
            _check_xml(report, raw_xml, _xml_source_prefixes(arguments.head_sha, sources, test_roots))
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
