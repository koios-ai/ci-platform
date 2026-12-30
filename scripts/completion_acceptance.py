"""Stop the coverage lane unless one authorized repository accepted in-process test completion.

Target code shares a process with the test runner, so it could forge its own
pass and its own coverage report. This check does not detect that. It proves
that the repository's protected base accepted the limit before the pull request
existed, and that the platform contract authorized exactly this repository.

The contract is public and must not name a consumer. It therefore holds only a
SHA-256 commitment to the repository ID and a random nonce. The nonce stays in
the consumer's own policy. The ID comes from the runner, so another repository
cannot reuse the entry.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import pathlib
import re
import stat
import sys
from collections.abc import Mapping
from typing import Any

from test_policy import IN_PROCESS_COMPLETION_LIMIT, load_policy_from_base, validate_profile_policy

CONTRACT = pathlib.Path(__file__).resolve().parents[1] / "contract" / "v1.json"
MAXIMUM_CONSUMERS = 1
MAX_CONTRACT_BYTES = 256 * 1024


def _is_reparse_point(metadata: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (getattr(metadata, "st_file_attributes", 0) & reparse_flag))


def _read_contract_json(contract: pathlib.Path) -> Mapping[str, Any]:
    if contract.is_symlink():
        raise ValueError("the platform contract is missing or not a regular file")
    try:
        before = os.lstat(contract)
    except OSError as error:
        raise ValueError("the platform contract is missing or unreadable") from error
    if not stat.S_ISREG(before.st_mode) or _is_reparse_point(before):
        raise ValueError("the platform contract is missing or not a regular file")
    if not hasattr(os, "O_NOFOLLOW") and before.st_ino == 0:
        raise ValueError("the platform contract cannot be verified as a non-symlink regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(contract, flags)
    except OSError as error:
        raise ValueError("the platform contract is missing or unreadable") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or not os.path.samestat(before, metadata):
            raise ValueError("the platform contract is missing or not a regular file")
        if metadata.st_size <= 0 or metadata.st_size > MAX_CONTRACT_BYTES:
            raise ValueError("the platform contract is empty or exceeds the size limit")
        chunks: list[bytes] = []
        remaining = MAX_CONTRACT_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 65_536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError as error:
        raise ValueError("the platform contract is missing or unreadable") from error
    finally:
        os.close(descriptor)
    if not raw or len(raw) > MAX_CONTRACT_BYTES:
        raise ValueError("the platform contract is empty or exceeds the size limit")

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError(f"the platform contract contains a duplicate JSON key: {key}")
            value[key] = item
        return value

    def reject_constant(token: str) -> Any:
        raise ValueError(f"the platform contract contains a non-standard JSON constant: {token}")

    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("the platform contract is not valid UTF-8 JSON") from error
    if not isinstance(parsed, Mapping):
        raise ValueError("the platform contract root must be an object")
    return parsed


def commitment(repository_id: str, nonce: str) -> str:
    """Bind one authorization to one repository without naming it."""
    text = f"koios-ci-accepted-limit:v1:{IN_PROCESS_COMPLETION_LIMIT}:{repository_id}:{nonce}"
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def authorized_commitments(contract: pathlib.Path = CONTRACT) -> list[str]:
    payload = _read_contract_json(contract)
    first_release = payload.get("x-first-release")
    if not isinstance(first_release, Mapping):
        raise ValueError("the platform contract has no x-first-release section")
    limits = first_release.get("accepted_limits")
    if not isinstance(limits, list):
        raise ValueError("the platform contract authorizes no closed set of consumers")
    for item in limits:
        if not isinstance(item, Mapping) or not isinstance(item.get("id"), str) or not item["id"]:
            raise ValueError("the platform contract holds a malformed accepted_limits entry")
    entries = [item for item in limits if item["id"] == IN_PROCESS_COMPLETION_LIMIT]
    if len(entries) != 1:
        raise ValueError("the platform contract authorizes no closed set of consumers")
    entry = entries[0]
    maximum_consumers = entry.get("maximum_consumers")
    if type(maximum_consumers) is not int or maximum_consumers != MAXIMUM_CONSUMERS:
        raise ValueError("the platform contract maximum_consumers does not match the closed limit")
    commitments = entry.get("authorized_commitments")
    if not isinstance(commitments, list) or len(commitments) > maximum_consumers:
        raise ValueError("the platform contract authorizes no closed set of consumers")
    if not all(isinstance(item, str) and re.fullmatch(r"[0-9a-f]{64}", item) for item in commitments):
        raise ValueError("the platform contract holds a malformed authorization")
    return list(commitments)


def require_accepted_completion_limit(root: pathlib.Path, base_sha: str, profile: str, repository_id: str) -> str:
    """Return the protected policy digest, or raise when the limit is not accepted and authorized."""
    if profile != "python":
        raise ValueError("in-process test completion can be accepted only for the python profile")
    if not re.fullmatch(r"[1-9][0-9]{0,19}", repository_id):
        raise ValueError("the runner's repository identity is malformed")
    policy, digest = load_policy_from_base(root, base_sha)
    validate_profile_policy(policy, profile)
    accepted = policy.get("accepted_limits", [])
    if not accepted:
        raise ValueError("the protected base has not accepted forgeable in-process test completion")
    expected = commitment(repository_id, accepted[0]["authorization"])
    if not any(hmac.compare_digest(expected, item) for item in authorized_commitments()):
        raise ValueError("the platform contract does not authorize this repository to accept the limit")
    return digest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, required=True)
    parser.add_argument("--base-sha", required=True)
    parser.add_argument("--profile", required=True)
    args = parser.parse_args()
    try:
        repository_id = os.environ.get("GITHUB_REPOSITORY_ID", "")
        digest = require_accepted_completion_limit(args.root, args.base_sha, args.profile, repository_id)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Coverage blocked: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"accepted_limit": IN_PROCESS_COMPLETION_LIMIT, "policy_digest": digest}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
