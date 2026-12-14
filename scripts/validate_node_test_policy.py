"""Validate the protected-base Node test manifest against the candidate head."""

from __future__ import annotations

import argparse
import importlib.util
import pathlib


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, required=True)
    parser.add_argument("--base-sha", required=True)
    args = parser.parse_args()
    # The profile runs with -I. Load the verifier beside this trusted script,
    # without adding the project working directory or PYTHONPATH to the search path.
    path = pathlib.Path(__file__).resolve().with_name("verify_runtime_evidence.py")
    spec = importlib.util.spec_from_file_location("_ci_runtime_verifier", path)
    if spec is None or spec.loader is None:
        raise ValueError("runtime verifier is unavailable")
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    verifier.load_node_policy_from_base(args.root.resolve(), args.base_sha)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
