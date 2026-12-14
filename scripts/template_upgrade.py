"""Compare two immutable template sets offline. Never install or authorize a revision."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from validate_consumer import CODERABBIT_CONFIG_PATH, MANAGED_WORKFLOWS

FILES = frozenset(MANAGED_WORKFLOWS) | {
    CODERABBIT_CONFIG_PATH,
    ".github/ci-platform-deepsource-parity.json",
    ".github/ci-platform-test-policy.json",
    ".github/ci/evaluate_ai_provider.py",
}
PREFIX = "templates/consumer/"
TOKEN = b"__CI_PLATFORM_FULL_SHA__"
LIMIT = 16_384


def _revision(pin: str) -> str:
    if not re.fullmatch("[a-f0-9]{40}", pin) or pin == "0" * 40:
        raise ValueError("expected a full nonzero commit ID")
    return pin


def read_templates(root: Path, pin: str) -> dict[str, bytes]:
    """Read from a trusted local platform clone, never execute a selected revision."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env["GIT_NO_LAZY_FETCH"] = "1"

    def git(*args: str) -> bytes:
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args], env=env, timeout=30)

    if git("cat-file", "-t", _revision(pin)) != b"commit\n":
        raise ValueError("expected a commit object")
    result: dict[str, bytes] = {}
    listing = git("ls-tree", "-rlz", pin, "--", PREFIX)
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        metadata, path = entry.decode("ascii").split("\t", 1)
        mode, kind, oid, size = metadata.split()
        name = path.removeprefix(PREFIX)
        if (
            not path.startswith(PREFIX)
            or name not in FILES
            or name in result
            or mode != "100644"
            or kind != "blob"
            or not 0 < int(size) <= 1_000_000
        ):
            raise ValueError("unexpected template tree entry")
        result[name] = git("cat-file", "blob", oid)
    if set(result) != FILES:
        raise ValueError("incomplete template tree")
    return result


def _render(pin: str, files: dict[str, bytes]) -> dict[str, bytes]:
    value = _revision(pin).encode()
    if set(files) != FILES:
        raise ValueError("unexpected template inventory")
    for name, body in files.items():
        if not 0 < len(body) <= 1_000_000 or (TOKEN in body) != (name in MANAGED_WORKFLOWS):
            raise ValueError("invalid template size or revision placeholder")
    return {name: body.replace(TOKEN, value) for name, body in files.items()}


def _digests(pin: str, files: dict[str, bytes]) -> dict[str, dict[str, str]]:
    return {
        name: {"raw": hashlib.sha256(files[name]).hexdigest(), "rendered": hashlib.sha256(body).hexdigest()}
        for name, body in _render(pin, files).items()
    }


def propose(old: str, previous: dict[str, bytes], new: str, candidate: dict[str, bytes]) -> bytes:
    if old == new:
        raise ValueError("expected two distinct commits")
    revisions = {old: _digests(old, previous), new: _digests(new, candidate)}
    return (json.dumps({"version": 1, "revisions": revisions}, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate manifest key")
    return result


def compare(raw: bytes, expected: str, pin: str, files: dict[str, bytes]) -> dict[str, bytes]:
    """Check a single revision against independently supplied manifest bytes and digest."""
    if len(raw) > LIMIT or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("manifest digest or size mismatch")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    if (
        not isinstance(data, dict)
        or set(data) != {"version", "revisions"}
        or type(data["version"]) is not int
        or data["version"] != 1
        or not isinstance(data["revisions"], dict)
        or len(data["revisions"]) != 2
        or pin not in data["revisions"]
    ):
        raise ValueError("expected exactly two revisions including the requested pin")
    for revision, entries in data["revisions"].items():
        _revision(revision)
        if not isinstance(entries, dict) or set(entries) != FILES:
            raise ValueError("manifest template inventory mismatch")
        for pair in entries.values():
            if (
                not isinstance(pair, dict)
                or set(pair) != {"raw", "rendered"}
                or any(not isinstance(d, str) or not re.fullmatch("[0-9a-f]{64}", d) for d in pair.values())
            ):
                raise ValueError("expected two SHA-256 digests per file")
    if _digests(pin, files) != data["revisions"][pin]:
        raise ValueError("template digest mismatch")
    return _render(pin, files)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous")
    parser.add_argument("candidate")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--propose", action="store_true", help="print unapproved JSON to stdout")
    mode.add_argument("--check", metavar="SHA256", help="read manifest from stdin and compare both revisions")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    old, new = args.previous, args.candidate
    if old == new:
        parser.error("two distinct commits required")
    previous = read_templates(root, old)
    candidate = read_templates(root, new)
    if args.propose:
        sys.stdout.buffer.write(propose(old, previous, new, candidate))
        return
    raw = sys.stdin.buffer.read(LIMIT + 1)
    before = compare(raw, args.check, old, previous)
    after = compare(raw, args.check, new, candidate)
    print(
        f"Offline comparison only. {sum(before[k] != after[k] for k in FILES)} of {len(FILES)} rendered files differ."
    )


if __name__ == "__main__":
    main()
