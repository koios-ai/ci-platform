"""Hold every inline Bandit exception to one strict form and point at the new ones.

Bandit reads a bare exception, or one with a misspelled rule, as "ignore every rule
here". It also takes any rule name in the text after it as one more rule to ignore,
up to the next "#". The strict form leaves no room for either.
"""

from __future__ import annotations

import argparse
import collections
import io
import os
import pathlib
import re
import stat
import subprocess
import sys
import tokenize
from typing import NamedTuple

from bandit.core import config, extension_loader, manager

# Bandit reads only the lower-case spelling. Another one is refused here, because it does nothing.
MARKER = re.compile(r"#\s*nosec", re.IGNORECASE)
STRICT = re.compile(r"# nosec (B[0-9]{3}(?:, B[0-9]{3})*) # (.+)")
WORD = re.compile(r"[^\W\d_]{2,}")
FORM = "Write '# nosec B603 # fixed command, no input' with existing rule numbers and a reason of at least two words."
# GitHub shows at most ten annotations of one kind for a step.
MAX_ANNOTATIONS = 10
MAX_PATH = 200
MAX_SOURCE_BYTES = 10_000_000


class Marker(NamedTuple):
    """One exception. The statement around it is kept, so that a reused comment is noticed."""

    line: int
    comment: str
    statement: str


def read_markers(source: bytes) -> list[Marker]:
    """Collect the comments that Bandit would read. Text inside a string is none of them."""
    found: list[Marker] = []
    statement: list[str] = []
    comments: list[tuple[int, str]] = []

    def finish() -> None:
        text = " ".join(statement)
        found.extend(Marker(line, comment, text) for line, comment in comments)
        statement.clear()
        comments.clear()

    try:
        for token in tokenize.tokenize(io.BytesIO(source).readline):
            if token.type == tokenize.COMMENT:
                if MARKER.search(token.string):
                    comments.append((token.start[0], token.string))
            elif token.type == tokenize.NEWLINE:
                finish()
            elif token.type not in {tokenize.NL, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING}:
                statement.append(token.string)
    except (tokenize.TokenError, SyntaxError, ValueError):
        # Like Bandit, keep what came before the unreadable part.
        pass
    finish()
    return found


def allowed_rules(comment: str) -> list[str] | None:
    """Return the rules that a well-formed exception names, or None."""
    marker = MARKER.search(comment)
    strict = STRICT.fullmatch(comment, marker.start()) if marker else None
    if strict is None or not comment.isprintable() or len(WORD.findall(strict[2])) < 2:
        return None
    rules = strict[1].split(", ")
    return rules if all(extension_loader.MANAGER.check_id(rule) for rule in rules) else None


def scanned_files(root: pathlib.Path | None = None) -> list[str]:
    """Ask Bandit itself which files the scan reads."""
    excluded = os.path.join(".", ".git") + os.sep
    if root is None:
        try:
            scan = manager.BanditManager(config.BanditConfig(), "file")
            scan.discover_files(["."], recursive=True, excluded_paths=excluded)
        except OSError as error:
            raise ValueError("source file discovery failed") from error
        return [pathlib.Path(path).as_posix() for path in scan.files_list]
    try:
        previous = os.getcwd()
    except OSError as error:
        raise ValueError("current working directory is unavailable") from error
    try:
        os.chdir(root)
    except OSError as error:
        raise ValueError("repository checkout root is unavailable") from error
    discovery_error: OSError | None = None
    restore_error: OSError | None = None
    files: list[str] = []
    try:
        scan = manager.BanditManager(config.BanditConfig(), "file")
        scan.discover_files(["."], recursive=True, excluded_paths=excluded)
        files = [pathlib.Path(path).as_posix() for path in scan.files_list]
    except OSError as error:
        discovery_error = error
    finally:
        try:
            os.chdir(previous)
        except OSError as error:
            restore_error = error
    if discovery_error is not None and restore_error is not None:
        raise ValueError("source file discovery failed and current working directory could not be restored") from (
            discovery_error
        )
    if discovery_error is not None:
        raise ValueError("source file discovery failed") from discovery_error
    if restore_error is not None:
        raise ValueError("current working directory could not be restored") from restore_error
    return files


def _is_reparse_point(metadata: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (getattr(metadata, "st_file_attributes", 0) & reparse_flag))


def _read_regular_source(root: pathlib.Path, relative: str) -> bytes:
    parts = pathlib.PurePosixPath(relative).parts
    if not parts or pathlib.PurePosixPath(relative).is_absolute() or any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"scanned source path is invalid: {relative}")
    path = root / pathlib.PurePosixPath(relative)
    current = root
    leaf_metadata: os.stat_result | None = None
    for part in parts:
        current = current / part
        try:
            part_is_link = current.is_symlink()
            part_metadata = current.lstat()
        except OSError as error:
            raise ValueError(f"scanned source file is missing or unreadable: {relative}") from error
        if part_is_link or stat.S_ISLNK(part_metadata.st_mode) or _is_reparse_point(part_metadata):
            raise ValueError(f"scanned source file must not traverse a link or reparse point: {relative}")
        leaf_metadata = part_metadata
    if leaf_metadata is None or not stat.S_ISREG(leaf_metadata.st_mode):
        raise ValueError(f"scanned source file is not a regular file: {relative}")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError(f"scanned source file is missing or unreadable: {relative}") from error
    if resolved != path or root not in resolved.parents:
        raise ValueError(f"scanned source file escapes the checkout root: {relative}")
    try:
        is_link = path.is_symlink()
        before = os.lstat(path)
    except OSError as error:
        raise ValueError(f"scanned source file is missing or unreadable: {relative}") from error
    if (
        is_link
        or stat.S_ISLNK(before.st_mode)
        or _is_reparse_point(before)
        or not stat.S_ISREG(before.st_mode)
        or not os.path.samestat(leaf_metadata, before)
    ):
        raise ValueError(f"scanned source file is not a regular file: {relative}")
    if not hasattr(os, "O_NOFOLLOW") and before.st_ino == 0:
        raise ValueError(f"scanned source file cannot be verified as a non-symlink regular file: {relative}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"scanned source file is missing or unreadable: {relative}") from error
    close_error: OSError | None = None
    active_error: BaseException | None = None
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or not os.path.samestat(leaf_metadata, metadata)
            or not os.path.samestat(before, metadata)
        ):
            raise ValueError(f"scanned source file is not a regular file: {relative}")
        if metadata.st_size > MAX_SOURCE_BYTES:
            raise ValueError(f"scanned source file exceeds the size limit: {relative}")
        chunks: list[bytes] = []
        remaining = MAX_SOURCE_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 65_536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError as error:
        active_error = ValueError(f"scanned source file is missing or unreadable: {relative}")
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
        raise ValueError(f"scanned source file is missing or unreadable: {relative}") from close_error
    if len(raw) > MAX_SOURCE_BYTES:
        raise ValueError(f"scanned source file exceeds the size limit: {relative}")
    if len(raw) != metadata.st_size:
        raise ValueError(f"scanned source file was truncated or modified during read: {relative}")
    return raw


def _git_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    return env


def _git(*args: str, cwd: pathlib.Path | None = None) -> bytes:
    return subprocess.run(
        ["git", "--no-replace-objects", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        env=_git_env(),
        timeout=60,
    ).stdout


def _repo_root() -> pathlib.Path:
    try:
        raw = _git("rev-parse", "--show-toplevel")
        if sys.platform == "win32" and raw.endswith(b"\r\n"):
            raw = raw[:-2]
        elif raw.endswith(b"\n"):
            raw = raw[:-1]
        decoded = os.fsdecode(raw)
        if not decoded:
            raise ValueError("repository checkout root is unavailable")
        root = pathlib.Path(decoded).resolve(strict=True)
        is_dir = root.is_dir()
    except (subprocess.SubprocessError, OSError, RuntimeError) as error:
        raise ValueError("repository checkout root is unavailable") from error
    if not is_dir:
        raise ValueError("repository checkout root is unavailable")
    return root


def _verify_base_commit(base_sha: str, *, root: pathlib.Path | None = None) -> None:
    try:
        kind = _git("cat-file", "-t", base_sha, cwd=root)
    except (subprocess.SubprocessError, OSError) as error:
        raise ValueError("protected-base commit is unavailable") from error
    if kind != b"commit\n":
        raise ValueError("protected-base SHA is not a commit")


def _base_markers(
    base_sha: str,
    path: str,
    *,
    root: pathlib.Path | None = None,
) -> collections.Counter[tuple[str, str]]:
    try:
        listing = _git(
            "--literal-pathspecs",
            "ls-tree",
            "-z",
            "--full-tree",
            "-l",
            base_sha,
            "--",
            path,
            cwd=root,
        )
    except (subprocess.SubprocessError, OSError) as error:
        raise ValueError("protected-base entry lookup failed") from error
    if not listing:
        return collections.Counter()
    if not listing.endswith(b"\0"):
        raise ValueError("protected-base entry listing is truncated")
    records = listing[:-1].split(b"\0")
    if len(records) != 1 or b"\t" not in records[0]:
        raise ValueError("protected-base entry is ambiguous")
    header, name = records[0].split(b"\t", 1)
    parts = header.decode("ascii").split()
    if name != os.fsencode(path) or len(parts) != 4:
        raise ValueError("protected-base entry metadata is malformed")
    mode, kind, oid, size_text = parts
    if mode not in {"100644", "100755"} or kind != "blob":
        return collections.Counter()
    if not size_text.isdigit():
        raise ValueError("protected-base entry size is malformed")
    size = int(size_text)
    if size > MAX_SOURCE_BYTES:
        raise ValueError(f"protected-base source file exceeds the size limit: {path}")
    try:
        source = _git("cat-file", "blob", oid, cwd=root)
    except (subprocess.SubprocessError, OSError) as error:
        raise ValueError(f"protected-base source file is unreadable: {path}") from error
    if len(source) != size:
        raise ValueError(f"protected-base source file size disagrees with Git metadata: {path}")
    return collections.Counter((marker.comment, marker.statement) for marker in read_markers(source))


def _annotate(kind: str, entries: list[tuple[str, int, str]], summary: str) -> None:
    """Show the first entries in the diff and the rest in the log. A path cannot add a command."""
    if not entries:
        return
    print(f"::{kind}::{summary}")
    for index, (path, line, text) in enumerate(entries, start=2):
        shown = re.sub(r"[^A-Za-z0-9_./-]", "?", path)[:MAX_PATH]
        if index <= MAX_ANNOTATIONS:
            print(f"::{kind} file={shown},line={line}::{text}")
        print(f"{shown}:{line}: {text}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-sha", required=True)
    base_sha = parser.parse_args().base_sha
    if not re.fullmatch(r"[0-9a-f]{40}", base_sha):
        raise ValueError("security exceptions require the protected-base SHA")
    root = _repo_root()
    _verify_base_commit(base_sha, root=root)
    refused: list[tuple[str, int, str]] = []
    added: list[tuple[str, int, str]] = []
    for path in scanned_files(root):
        markers = read_markers(_read_regular_source(root, path))
        known = _base_markers(base_sha, path, root=root) if markers else collections.Counter()
        for marker in markers:
            rules = allowed_rules(marker.comment)
            if rules is None:
                refused.append((path, marker.line, FORM))
                continue
            key = (marker.comment, marker.statement)
            if known[key]:
                known[key] -= 1
            else:
                added.append((path, marker.line, f"New security exception for {', '.join(rules)}. Check the reason."))
    _annotate("error", refused, f"Security exceptions in the wrong form: {len(refused)}.")
    _annotate("warning", added, f"New or changed security exceptions: {len(added)}. Each one hides a finding.")
    return 1 if refused else 0


if __name__ == "__main__":
    raise SystemExit(main())
