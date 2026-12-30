"""Pinned, read-only high-confidence secret scanner for untrusted repositories."""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

SHA256 = re.compile(r"^[0-9a-f]{64}$")
MAX_CONFIG_BYTES = 256 * 1024
MAX_JSON_INT_DIGITS = 100


class _DuplicateKeyError(ValueError):
    pass


def _bounded_int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_JSON_INT_DIGITS:
        raise ValueError("secret-scan config integer exceeds digit limit")
    return int(text)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _DuplicateKeyError("secret-scan config repeats a JSON key")
    return result


def _read_regular_file(path: Path, limit: int, *, label: str) -> bytes:
    """Read one bounded regular file without following symlinks or blocking on FIFOs."""
    if not hasattr(os, "O_NOFOLLOW"):
        try:
            pre = path.lstat()
        except OSError as error:
            raise ValueError(f"{label} is unavailable") from error
        if path.is_symlink() or not stat.S_ISREG(pre.st_mode):
            raise ValueError(f"{label} is not a regular non-symlink file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno in {errno.ELOOP, errno.EISDIR}:
            raise ValueError(f"{label} is not a regular non-symlink file") from error
        raise ValueError(f"{label} is unavailable") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"{label} is not a regular non-symlink file")
        if metadata.st_size > limit:
            raise ValueError(f"{label} is oversized")
        chunks: list[bytes] = []
        total = 0
        while total <= limit:
            chunk = os.read(descriptor, min(65_536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            raise ValueError(f"{label} is oversized")
        if total != metadata.st_size:
            raise ValueError(f"{label} changed during read")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def canonical_config_sha256(value: object) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(payload).hexdigest()


def load_config(path: Path, expected_sha256: str) -> tuple[int, list[tuple[str, re.Pattern[str]]]]:
    if not SHA256.fullmatch(expected_sha256):
        raise ValueError("expected secret-scan config SHA-256 is malformed")
    payload = _read_regular_file(path, MAX_CONFIG_BYTES, label="secret-scan config")
    try:
        value = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object, parse_int=_bounded_int)
    except _DuplicateKeyError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise ValueError("secret-scan config is malformed") from error
    if canonical_config_sha256(value) != expected_sha256:
        raise ValueError("secret-scan canonical config digest does not match the pinned contract")
    if not isinstance(value, dict) or set(value) != {
        "schema_version",
        "tool_version",
        "max_file_bytes",
        "patterns",
    }:
        raise ValueError("secret-scan config shape is invalid")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1 or value["tool_version"] != "1.0.0":
        raise ValueError("secret-scan tool/config version is unsupported")
    max_bytes = value["max_file_bytes"]
    if type(max_bytes) is not int or not 1 <= max_bytes <= 10_000_000:
        raise ValueError("secret-scan max_file_bytes is invalid")
    patterns = value["patterns"]
    if not isinstance(patterns, list) or not patterns:
        raise ValueError("secret-scan pattern inventory is empty")
    compiled: list[tuple[str, re.Pattern[str]]] = []
    names: set[str] = set()
    for entry in patterns:
        if not isinstance(entry, dict) or set(entry) != {"name", "regex"}:
            raise ValueError("secret-scan pattern is malformed")
        name, expression = entry["name"], entry["regex"]
        if not isinstance(name, str) or not name or name in names or not isinstance(expression, str):
            raise ValueError("secret-scan pattern identity is invalid")
        names.add(name)
        compiled.append((name, re.compile(expression, flags=re.ASCII)))
    return max_bytes, compiled


def _tracked_paths(root: Path) -> list[Path]:
    completed = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        check=True,
        capture_output=True,
        timeout=60,
    )
    return [root / item.decode("utf-8") for item in completed.stdout.split(b"\0") if item]


def _lossless_content_views(content: bytes) -> tuple[str, ...]:
    """Expose raw bytes and both UTF-16 code-unit orders without dropping input."""
    views = [content.decode("latin-1")]
    for offset in range(2):
        aligned = content[offset:]
        complete_code_units = aligned[: len(aligned) - (len(aligned) % 2)]
        if complete_code_units:
            views.extend(
                complete_code_units.decode(encoding, errors="surrogatepass") for encoding in ("utf-16-le", "utf-16-be")
            )
    return tuple(views)


def _open_under_root(root: Path, relative_path: Path, open_flags: int) -> int:
    """Open one target path beneath root without traversing symlinked parents."""
    if not relative_path.parts:
        raise ValueError("secret-scan path is not a regular non-symlink file")
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if o_directory and o_nofollow:
        dir_flags = os.O_RDONLY | o_directory | o_nofollow
        try:
            dir_fd = os.open(root, os.O_RDONLY | o_directory)
        except OSError as error:
            raise ValueError("secret-scan path is unavailable or escapes repository root") from error
        try:
            for part in relative_path.parts[:-1]:
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                except OSError as error:
                    if error.errno == errno.ELOOP:
                        raise ValueError("secret-scan path escapes repository root") from error
                    raise ValueError("secret-scan path is unavailable or escapes repository root") from error
                os.close(dir_fd)
                dir_fd = next_fd
            try:
                return os.open(relative_path.parts[-1], open_flags, dir_fd=dir_fd)
            except OSError as error:
                if error.errno in {errno.ELOOP, errno.EISDIR}:
                    raise ValueError("secret-scan path is not a regular non-symlink file") from error
                raise ValueError("secret-scan path is unavailable or escapes repository root") from error
        finally:
            os.close(dir_fd)
    lexical = root / relative_path
    try:
        pre = lexical.lstat()
    except OSError as error:
        raise ValueError("secret-scan path is unavailable or escapes repository root") from error
    if not stat.S_ISREG(pre.st_mode):
        raise ValueError("secret-scan path is not a regular non-symlink file")
    try:
        return os.open(lexical, open_flags)
    except OSError as error:
        if error.errno in {errno.ELOOP, errno.EISDIR}:
            raise ValueError("secret-scan path is not a regular non-symlink file") from error
        raise ValueError("secret-scan path is unavailable or escapes repository root") from error


def scan(
    root: Path,
    *,
    config: Path,
    expected_config_sha256: str,
    paths: list[Path] | None = None,
) -> list[tuple[str, str]]:
    """Return redacted ``(relative path, rule name)`` findings."""
    root = root.resolve()
    max_bytes, patterns = load_config(config, expected_config_sha256)
    candidates = paths if paths is not None else _tracked_paths(root)
    findings: list[tuple[str, str]] = []
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    for candidate in candidates:
        lexical = candidate if candidate.is_absolute() else root / candidate
        try:
            relative_path = lexical.relative_to(root)
        except ValueError as error:
            raise ValueError("secret-scan path is unavailable or escapes repository root") from error
        if ".." in relative_path.parts:
            raise ValueError("secret-scan path escapes repository root")
        parent = root
        for part in relative_path.parts[:-1]:
            parent = parent / part
            if parent.is_symlink():
                raise ValueError("secret-scan path escapes repository root")
        if lexical.is_symlink():
            raise ValueError("secret-scan path is not a regular non-symlink file")
        descriptor = _open_under_root(root, relative_path, open_flags)
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise ValueError("secret-scan path is not a regular non-symlink file")
            try:
                path = lexical.resolve(strict=True)
                resolved_stat = os.stat(path)
            except OSError as error:
                raise ValueError("secret-scan path is unavailable or escapes repository root") from error
            if root != path and root not in path.parents:
                raise ValueError("secret-scan path escapes repository root")
            if (resolved_stat.st_dev, resolved_stat.st_ino) != (metadata.st_dev, metadata.st_ino):
                raise ValueError("secret-scan path changed during scan")
            relative = lexical.relative_to(root).as_posix()
            if metadata.st_size > max_bytes:
                findings.append((relative, "oversize-unscanned"))
                continue
            chunks: list[bytes] = []
            total = 0
            while total <= max_bytes:
                chunk = os.read(descriptor, min(65_536, max_bytes + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > max_bytes:
                findings.append((relative, "oversize-unscanned"))
                continue
            if total != metadata.st_size:
                raise ValueError("secret-scan path changed during scan")
            content = b"".join(chunks)
        finally:
            os.close(descriptor)
        content_views = _lossless_content_views(content)
        for name, pattern in patterns:
            if any(pattern.search(view) for view in content_views):
                findings.append((relative, name))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--expected-config-sha256", required=True)
    parser.add_argument("--path", type=Path, action="append")
    args = parser.parse_args()
    try:
        findings = scan(
            args.root,
            config=args.config,
            expected_config_sha256=args.expected_config_sha256,
            paths=args.path,
        )
    except (OSError, ValueError, json.JSONDecodeError, re.error, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1
    if findings:
        print("high-confidence secret material detected:", file=sys.stderr)
        for relative, rule in findings:
            print(f"{relative}: {rule}", file=sys.stderr)
        return 2
    print("secret scan passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
