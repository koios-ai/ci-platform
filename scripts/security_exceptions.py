"""Hold every inline Bandit exception to one strict form and point at the new ones.

Bandit reads a bare exception, or one with a misspelled rule, as "ignore every rule
here". It also takes any rule name in the text after it as one more rule to ignore,
up to the next "#". The strict form leaves no room for either.
"""

from __future__ import annotations

import argparse
import collections
import io
import pathlib
import re
import subprocess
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


def scanned_files() -> list[str]:
    """Ask Bandit itself which files the scan reads."""
    scan = manager.BanditManager(config.BanditConfig(), "file")
    scan.discover_files(["."], recursive=True, excluded_paths="./.git/")
    return [pathlib.Path(path).as_posix() for path in scan.files_list]


def _base_markers(base_sha: str, path: str) -> collections.Counter[tuple[str, str]]:
    listing = subprocess.run(
        ["git", "--literal-pathspecs", "ls-tree", "-z", base_sha, "--", path], check=True, capture_output=True
    ).stdout
    if not listing:
        return collections.Counter()
    source = subprocess.run(["git", "cat-file", "blob", f"{base_sha}:{path}"], check=True, capture_output=True).stdout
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
    refused: list[tuple[str, int, str]] = []
    added: list[tuple[str, int, str]] = []
    for path in scanned_files():
        markers = read_markers(pathlib.Path(path).read_bytes())
        known = _base_markers(base_sha, path) if markers else collections.Counter()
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
