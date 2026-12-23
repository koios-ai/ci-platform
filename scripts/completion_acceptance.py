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
import sys

from test_policy import IN_PROCESS_COMPLETION_LIMIT, load_policy_from_base, validate_profile_policy

CONTRACT = pathlib.Path(__file__).resolve().parents[1] / "contract" / "v1.json"
MAXIMUM_CONSUMERS = 1


def commitment(repository_id: str, nonce: str) -> str:
    """Bind one authorization to one repository without naming it."""
    text = f"koios-ci-accepted-limit:v1:{IN_PROCESS_COMPLETION_LIMIT}:{repository_id}:{nonce}"
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def authorized_commitments(contract: pathlib.Path = CONTRACT) -> list[str]:
    limits = json.loads(contract.read_text(encoding="utf-8"))["x-first-release"]["accepted_limits"]
    values = [item["authorized_commitments"] for item in limits if item["id"] == IN_PROCESS_COMPLETION_LIMIT]
    if len(values) != 1 or not isinstance(values[0], list) or len(values[0]) > MAXIMUM_CONSUMERS:
        raise ValueError("the platform contract authorizes no closed set of consumers")
    if not all(isinstance(item, str) and re.fullmatch(r"[0-9a-f]{64}", item) for item in values[0]):
        raise ValueError("the platform contract holds a malformed authorization")
    return list(values[0])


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
