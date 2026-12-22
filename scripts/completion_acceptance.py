"""Stop the coverage lane unless the protected base accepts in-process test completion.

Target code shares a process with the test runner, so it could forge its own
pass. This check does not detect that. It only proves that the repository's
protected base accepted the limit before the pull request existed.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from test_policy import IN_PROCESS_COMPLETION_LIMIT, load_policy_from_base, validate_profile_policy


def require_accepted_completion_limit(root: pathlib.Path, base_sha: str, profile: str) -> str:
    """Return the protected policy digest, or raise when the limit is not accepted there."""
    if profile != "python":
        raise ValueError("in-process test completion can be accepted only for the python profile")
    policy, digest = load_policy_from_base(root, base_sha)
    validate_profile_policy(policy, profile)
    if IN_PROCESS_COMPLETION_LIMIT not in policy.get("accepted_limits", []):
        raise ValueError("the protected base has not accepted forgeable in-process test completion")
    return digest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, required=True)
    parser.add_argument("--base-sha", required=True)
    parser.add_argument("--profile", required=True)
    args = parser.parse_args()
    try:
        digest = require_accepted_completion_limit(args.root, args.base_sha, args.profile)
    except (OSError, ValueError) as error:
        print(f"Coverage blocked: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"accepted_limit": IN_PROCESS_COMPLETION_LIMIT, "policy_digest": digest}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
