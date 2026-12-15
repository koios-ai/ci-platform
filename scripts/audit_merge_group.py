"""Audit an ordered MERGE queue against local Git history. No admission authority."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

HISTORY_LIMIT = 4096


def _commit(value: str) -> str:
    if not re.fullmatch("[0-9a-f]{40}", value) or value == "0" * 40:
        raise ValueError("expected a full nonzero commit ID")
    return value


def _history(repo: Path, main: str, expected: set[str]) -> dict[str, list[str]]:
    """Read a bounded first-parent history from an operator-trusted local clone."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env["GIT_NO_LAZY_FETCH"] = "1"

    def git(*args: str, data: bytes = b"") -> bytes:
        try:
            return subprocess.check_output(
                ["git", "--no-replace-objects", "-c", "core.commitGraph=false", *args],
                cwd=repo,
                env=env,
                input=data,
                stderr=subprocess.PIPE,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise ValueError("cannot read the local commit history") from error

    if (
        git("rev-parse", "--show-prefix").rstrip(b"\r\n")
        or git("rev-parse", "--is-shallow-repository").strip() != b"false"
    ):
        raise ValueError("use the root of a complete local repository")
    grafts = git("rev-parse", "--git-path", "info/grafts").rstrip(b"\r\n")
    if os.path.lexists(repo / os.fsdecode(grafts)):
        raise ValueError("cannot compare rewritten history")
    # Reject tags even when revision walking would peel them to commits.
    objects = sorted(expected)
    kinds = git("cat-file", "--batch-check=%(objectname) %(objecttype)", data=("\n".join(objects) + "\n").encode())
    if kinds.decode("ascii").splitlines() != [f"{oid} commit" for oid in objects]:
        raise ValueError("missing or non-commit object")
    raw = git("rev-list", "--first-parent", "--parents", f"--max-count={HISTORY_LIMIT}", main, "--")
    history = {}
    for row in raw.decode("ascii").splitlines():
        oid, *parents = row.split()
        history[oid] = parents
    return history


def compare(repo: Path, main: str, base: str, group: str, members: list[str]) -> None:
    """Compare independently recorded identities, without inferring which checks ran."""
    _commit(main)
    _commit(base)
    _commit(group)
    if not 1 <= len(members) <= 100:
        raise ValueError("expected 1 to 100 ordered members")

    numbers: set[str] = set()
    heads: set[str] = set()
    merges: set[str] = set()
    previous = base
    chain = []
    for member in members:
        parts = member.split(":")
        if len(parts) != 4 or not re.fullmatch("[1-9][0-9]{0,15}", parts[0]):
            raise ValueError("expected member NUMBER:TESTED:OBSERVED:MERGED")
        number = parts[0]
        tested, observed, merged = map(_commit, parts[1:])
        if tested != observed:
            raise ValueError(f"PR {number} observed head differs from tested revision")
        if number in numbers or tested in heads or merged in merges:
            raise ValueError("ambiguous or repeated member")
        numbers.add(number)
        heads.add(tested)
        merges.add(merged)
        chain.append((number, previous, tested, merged))
        previous = merged
    if previous != group or base in heads | merges or heads & merges:
        raise ValueError("inconsistent group endpoints or member identities")

    history = _history(repo, main, {base, main} | heads | merges)
    for number, parent, tested, merged in chain:
        if merged not in history:
            raise ValueError(f"PR {number} merge is outside the first-parent history window")
        if history[merged] != [parent, tested]:
            raise ValueError(f"PR {number} merge parents differ from the expected queue order or tested revision")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repo", type=Path, required=True, action="append")
    for field in ("main", "base", "group"):
        parser.add_argument(f"--{field}", required=True, action="append", metavar="SHA")
    parser.add_argument("--member", required=True, action="append", metavar="NUMBER:TESTED:OBSERVED:MERGED")
    args = parser.parse_args()
    if any(len(values) != 1 for values in (args.repo, args.main, args.base, args.group)):
        parser.error("only --member may be repeated")
    try:
        compare(args.repo[0], args.main[0], args.base[0], args.group[0], args.member)
    except ValueError as error:
        print(f"Queue history unconfirmed. {error}", file=sys.stderr)
        return 1
    print("Queue revisions match the supplied history. Diagnostic only.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
