"""Execute the closed deterministic-quality replacement canaries."""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

MAX_MAP_BYTES = 256 * 1024

PRODUCTION_STATIC_POLICY = {
    "ruff": {
        "command": "python -m ruff check --config contract/ruff-v1.toml",
        "config": "contract/ruff-v1.toml",
    },
    "strict-mypy": {
        "command": "python -m mypy --config-file contract/mypy-v1.ini",
        "config": "contract/mypy-v1.ini",
    },
}
DIAGNOSTIC_EXIT_CODES: dict[str, int] = {
    "ruff": 1,
    "strict-mypy": 1,
}


def _is_reparse_point(metadata: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (getattr(metadata, "st_file_attributes", 0) & reparse_flag))


def _read_regular_file(path: Path, *, max_bytes: int, label: str) -> bytes:
    try:
        is_link = path.is_symlink()
        before = os.lstat(path)
    except OSError as error:
        raise ValueError(f"{label} is unavailable") from error
    if is_link or stat.S_ISLNK(before.st_mode) or _is_reparse_point(before) or not stat.S_ISREG(before.st_mode):
        raise ValueError(f"{label} is not a regular file")
    if not hasattr(os, "O_NOFOLLOW") and before.st_ino == 0:
        raise ValueError(f"{label} cannot be verified as a non-symlink regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"{label} is unavailable") from error
    close_error: OSError | None = None
    active_error: BaseException | None = None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or not os.path.samestat(before, metadata):
            raise ValueError(f"{label} is not a regular file")
        if metadata.st_size <= 0 or metadata.st_size > max_bytes:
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
        active_error = ValueError(f"{label} is unavailable")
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
        raise ValueError(f"{label} is unavailable") from close_error
    if not raw or len(raw) > max_bytes:
        raise ValueError(f"{label} is empty or oversized")
    if len(raw) != metadata.st_size:
        raise ValueError(f"{label} was truncated or modified during read")
    return raw


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"quality map contains duplicate JSON key: {key}")
        value[key] = item
    return value


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"quality map contains a non-standard JSON constant: {token}")


def _resolve_contained_regular_file(root: Path, relative: str, *, unavailable_message: str) -> Path:
    if not relative or "\\" in relative or Path(relative).is_absolute() or PurePosixPath(relative).is_absolute():
        raise ValueError(unavailable_message)
    parts = PurePosixPath(relative).parts
    if not parts or any(part in {"", ".", ".."} or ":" in part for part in parts):
        raise ValueError(unavailable_message)
    try:
        resolved_root = root.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError(unavailable_message) from error
    current = resolved_root
    metadata: os.stat_result | None = None
    for part in parts:
        current = current / part
        try:
            is_link = current.is_symlink()
            metadata = current.lstat()
        except OSError as error:
            raise ValueError(unavailable_message) from error
        if is_link or stat.S_ISLNK(metadata.st_mode) or _is_reparse_point(metadata):
            raise ValueError(unavailable_message)
    if metadata is None or not stat.S_ISREG(metadata.st_mode):
        raise ValueError(unavailable_message)
    try:
        resolved = current.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError(unavailable_message) from error
    if resolved != current or resolved_root not in resolved.parents:
        raise ValueError(unavailable_message)
    return resolved


def command_for_batch(
    records: list[tuple[str, dict[str, Any], Path]],
    cache_dir: Path,
    root: Path,
) -> list[str]:
    if not records:
        raise ValueError("quality canary batch is empty")
    tool = records[0][1]["tool"]
    policy = PRODUCTION_STATIC_POLICY.get(tool)
    if policy is None:
        raise ValueError(f"unapproved executable quality owner: {tool}")
    for _, owner, _ in records:
        if (
            owner.get("tool") != tool
            or owner.get("command") != policy["command"]
            or owner.get("config") != policy["config"]
        ):
            raise ValueError(f"quality owner {tool} is not bound to its production command and config")
    config = _resolve_contained_regular_file(
        root,
        policy["config"],
        unavailable_message=f"quality owner {tool} production config is unavailable: {policy['config']}",
    )
    fixtures = [str(fixture) for _, _, fixture in records]
    if tool == "ruff":
        rules = sorted({str(owner["rule"]) for _, owner, _ in records})
        return [
            sys.executable,
            "-I",
            "-m",
            "ruff",
            "check",
            "--config",
            str(config),
            "--no-cache",
            "--select",
            ",".join(rules),
            *fixtures,
        ]
    if tool == "strict-mypy":
        return [
            sys.executable,
            "-I",
            "-m",
            "mypy",
            "--config-file",
            str(config),
            "--cache-dir",
            str(cache_dir),
            *fixtures,
        ]
    raise ValueError(f"closed production static policy is incomplete for tool: {tool}")


def diagnostic_token(owner: dict[str, Any]) -> str:
    rule = owner["rule"]
    return rule if owner["tool"] == "ruff" else f"[{rule}]"


def fixture_has_diagnostic(
    output: str,
    *,
    fixture: Path,
    root: Path,
    diagnostic: str,
    tool: str,
) -> bool:
    normalized = output.replace("\\", "/").casefold()
    try:
        resolved_root = root.resolve()
        resolved_fixture = fixture.resolve()
    except (OSError, RuntimeError) as error:
        raise ValueError("quality canary path is unavailable") from error
    aliases = {
        resolved_fixture.as_posix().casefold(),
        resolved_fixture.relative_to(resolved_root).as_posix().casefold(),
    }
    records = normalized.splitlines() if tool == "strict-mypy" else re.split(r"\n\s*\n", normalized)
    token = diagnostic.casefold()
    return any(token in record and any(alias in record for alias in aliases) for record in records)


def run(
    root: Path,
    map_path: Path,
    *,
    version_resolver: Any = importlib.metadata.version,
) -> dict[str, list[str]]:
    raw_map = _read_regular_file(map_path, max_bytes=MAX_MAP_BYTES, label="quality map")
    try:
        quality = json.loads(
            raw_map.decode("utf-8"),
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("quality map is not valid UTF-8 JSON") from error
    if not isinstance(quality, dict):
        raise ValueError("quality map root must be an object")
    schema_version = quality.get("schema_version")
    if type(schema_version) is not int or schema_version != 2:
        raise ValueError("quality map schema version must be 2")
    classes = quality.get("classes")
    if not isinstance(classes, dict) or len(classes) != 9:
        raise ValueError("quality map must contain exactly nine classes")
    executed: list[str] = []
    verified_versions: set[tuple[str, str]] = set()
    batches: dict[tuple[str, str], list[tuple[str, dict[str, Any], Path]]] = {}
    for name, entry in classes.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("owner"), dict):
            raise ValueError(f"quality class {name} is malformed")
        owner = entry["owner"]
        package = owner.get("package")
        pinned_version = owner.get("version")
        if not isinstance(package, str) or not isinstance(pinned_version, str):
            raise ValueError(f"quality class {name} has no pinned owner version")
        version_key = (package, pinned_version)
        if version_key not in verified_versions:
            installed_version = version_resolver(package)
            if installed_version != pinned_version:
                raise ValueError(f"installed {package} version {installed_version!r} does not match {pinned_version}")
            verified_versions.add(version_key)
        tool = owner.get("tool")
        if not isinstance(tool, str):
            raise ValueError(f"quality class {name} has no executable owner")
        for key in ("positive_canary", "negative_canary"):
            relative = entry.get(key)
            if not isinstance(relative, str):
                raise ValueError(f"quality class {name} lacks {key}")
            fixture = _resolve_contained_regular_file(
                root,
                relative,
                unavailable_message=f"quality class {name} fixture is unavailable: {relative}",
            )
            batches.setdefault((tool, key), []).append((name, owner, fixture))
        executed.append(name)

    try:
        temp_dir_context = tempfile.TemporaryDirectory(prefix="koios-quality-canaries-")
    except OSError as error:
        raise ValueError("quality canary temporary directory is unavailable") from error
    active_error: BaseException | None = None
    cleanup_error: OSError | None = None
    try:
        temporary = temp_dir_context.name
        for (tool, key), records in sorted(batches.items()):
            cache_dir = Path(temporary) / f"{tool}-{key}-cache"
            try:
                completed = subprocess.run(
                    command_for_batch(records, cache_dir, root),
                    cwd=root,
                    check=False,
                    capture_output=True,
                    text=True,
                )
            except OSError as error:
                raise ValueError(f"quality canary batch {tool} {key} failed to execute") from error
            positive = key == "positive_canary"
            expected_returncode = 0 if positive else DIAGNOSTIC_EXIT_CODES[tool]
            if completed.returncode != expected_returncode:
                names = ", ".join(name for name, _, _ in records)
                raise ValueError(
                    f"quality canary batch {tool} {key} ({names}) did not produce the required result "
                    f"(exit code {completed.returncode}, expected {expected_returncode}): "
                    f"{completed.stdout}{completed.stderr}"
                )
            output = f"{completed.stdout}\n{completed.stderr}"
            for name, owner, fixture in records:
                diagnostic = diagnostic_token(owner)
                observed = fixture_has_diagnostic(
                    output,
                    fixture=fixture,
                    root=root,
                    diagnostic=diagnostic,
                    tool=tool,
                )
                if not positive and not observed:
                    raise ValueError(
                        f"quality class {name} {key} lacks fixture-specific diagnostic {diagnostic}: {output}"
                    )
                if positive and observed:
                    raise ValueError(f"quality class {name} {key} unexpectedly emitted {diagnostic}")
    except BaseException as error:
        active_error = error
        raise
    finally:
        try:
            temp_dir_context.cleanup()
        except OSError as error:
            cleanup_error = error
            if active_error is not None:
                active_error.add_note(f"quality canary temporary directory cleanup failed: {error}")
    if cleanup_error is not None:
        raise ValueError("quality canary temporary directory cleanup failed") from cleanup_error
    return {"executed": sorted(executed)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--map", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.root, args.map), sort_keys=True))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
