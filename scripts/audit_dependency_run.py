"""Read back one current, signed Dependabot update. No event replay or admission."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_schedule import Reader, _get, _id, _page
from merge_gate_policy import _changed_files, _exact_dependabot, dependency_paths


class Rejected(ValueError):
    """Only fixed reason codes may leave the reader."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise Rejected(reason)


def sha(value: str) -> str:
    require(bool(re.fullmatch("[0-9a-f]{40}", value)) and value != "0" * 40, "invalid_sha")
    return value


def audit(
    *,
    repo: Path,
    repository: str,
    repository_id: int,
    pr: int,
    base: str,
    head: str,
    workflow: str,
    run: int,
    attempt: int,
    jobs: list[str],
    pnpm_patch: list[str] | None = None,
    read: Reader = _get,
) -> dict[str, Any]:
    """Inputs come from the trusted operator, never from a pull request checkout."""
    for number in (repository_id, pr, run, attempt):
        _id(number)
    require(
        bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", repository))
        and repository.split("/")[1] not in {".", ".."}
        and bool(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ya?ml", workflow))
        and sha(head) != sha(base)
        and bool(jobs)
        and len(set(jobs)) == len(jobs)
        and all(isinstance(name, str) and name.strip() for name in jobs),
        "invalid_input",
    )
    root = f"repos/{repository}"

    def same_repo(obj: dict[str, Any]) -> bool:
        return _id(obj["id"]) == repository_id and obj["full_name"] == repository

    def current() -> dict[str, Any]:
        p = read(f"{root}/pulls/{pr}")
        branch = read(f"{root}/branches/main")
        require(
            _id(p["number"]) == pr
            and p["state"] == "open"
            and p["draft"] is False
            and p["merged"] is False
            and _id(p["commits"]) == 1
            and _exact_dependabot(p["user"])
            and all(same_repo(p[k]["repo"]) for k in ("head", "base"))
            and p["head"]["sha"] == head
            and p["base"]["sha"] == base
            and p["base"]["ref"] == branch["name"] == "main"
            and branch["protected"] is True
            and branch["commit"]["sha"] == base
            and p["head"]["ref"].startswith("dependabot/"),
            "not_current_pr",
        )
        return p

    pull = current()
    ref = pull["head"]["ref"]
    commit = read(f"{root}/commits/{head}")
    signature = commit["commit"]["verification"]
    require(
        commit["sha"] == head
        and _exact_dependabot(commit["author"])
        and _id(commit["committer"]["id"]) == 19864447
        and commit["committer"]["login"] == "web-flow"
        and signature["verified"] is True
        and signature["reason"] == "valid",
        "unverified_signature_or_author",
    )
    require([p["sha"] for p in commit["parents"]] == [base], "not_direct_update")
    paths = _changed_files(repo, "pull_request", {"pull_request": pull})
    evidence = {}
    if pnpm_patch is None:
        require(bool(dependency_paths(paths)), "outside_dependency_scope")
    else:
        from verify_pnpm_workspace import verify_member_patch

        require(len(pnpm_patch) == 4, "invalid_patch_request")
        member, package, release, digest = pnpm_patch
        require(sorted(paths) == sorted([f"{member}/package.json", "pnpm-lock.yaml"]), "unexpected_patch_paths")
        verify_member_patch(repo, base, head, member, package, release, digest)
        evidence["lock_sha256"] = digest
    tree = sha(commit["commit"]["tree"]["sha"])
    preview = sha(pull["merge_commit_sha"])
    merge = read(f"{root}/git/commits/{preview}")
    require(
        merge["sha"] == preview
        and merge["tree"]["sha"] == tree
        and [p["sha"] for p in merge["parents"]] == [base, head],
        "preview_mismatch",
    )

    def current_run() -> str:
        endpoint = f"{root}/actions/workflows/{workflow}/runs?event=pull_request&head_sha={head}&per_page=100"
        runs = _page(read(endpoint), "workflow_runs")
        require(len(runs) == 1, "ambiguous_run")
        item = runs[0]
        require(
            item["id"] == run
            and _id(item["run_attempt"]) == attempt
            and same_repo(item["repository"])
            and same_repo(item["head_repository"])
            and item["path"] == f".github/workflows/{workflow}"
            and item["event"] == "pull_request"
            and item["head_branch"] == ref
            and item["head_sha"] == item["head_commit"]["id"] == head
            and item["head_commit"]["tree_id"] == tree
            and _exact_dependabot(item["actor"])
            and _exact_dependabot(item["triggering_actor"]),
            "run_identity_mismatch",
        )
        (linked,) = item["pull_requests"]
        require(
            _id(linked["number"]) == pr
            and all(
                _id(linked[k]["repo"]["id"]) == repository_id
                and linked[k]["sha"] == pull[k]["sha"]
                and linked[k]["ref"] == pull[k]["ref"]
                for k in ("base", "head")
            ),
            "run_pr_mismatch",
        )
        require(item["status"] == "completed" and item["conclusion"] == "success", "run_not_successful")
        return str(item["name"])

    name = current_run()
    rows = _page(read(f"{root}/actions/runs/{run}/attempts/{attempt}/jobs?per_page=100"), "jobs")
    found = {}
    for row in rows:
        require(
            _id(row["run_id"]) == run
            and _id(row["run_attempt"]) == attempt
            and row["head_sha"] == head
            and row["head_branch"] == ref
            and row["workflow_name"] == name,
            "job_identity_mismatch",
        )
        if row["name"] in jobs:
            require(
                row["name"] not in found and row["status"] == "completed" and row["conclusion"] == "success",
                "ambiguous_or_unsuccessful_job",
            )
            found[row["name"]] = row["id"]
    require(set(found) == set(jobs), "missing_job")
    require(current_run() == name, "run_changed")
    final = current()
    require(final["merge_commit_sha"] == preview and final["head"]["ref"] == ref, "pr_changed")
    return dict(
        observation="signed_member_patch_and_selected_jobs" if evidence else "signed_update_and_selected_jobs",
        **evidence,
        repository_id=repository_id,
        pr=pr,
        base=base,
        head=head,
        preview=preview,
        tree=tree,
        run=run,
        attempt=attempt,
        workflow=workflow,
        job_ids=found,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True, help="Trusted local Git object store")
    for option in ("repository", "workflow", "base", "head"):
        parser.add_argument("--" + option, required=True)
    for option in ("repository-id", "pr", "run", "attempt"):
        parser.add_argument("--" + option, type=int, required=True)
    parser.add_argument("--job", dest="jobs", action="append", required=True)
    parser.add_argument(
        "--pnpm-patch",
        nargs=4,
        metavar=("MEMBER", "PACKAGE", "VERSION", "LOCK_SHA256"),
        help="separate workspace observation with an independently regenerated lock digest",
    )
    try:
        result = audit(**vars(parser.parse_args()))
    except Rejected as exc:
        print(json.dumps({"rejected": str(exc)}))
        return 1
    except (
        AttributeError,
        ImportError,
        KeyError,
        TypeError,
        ValueError,
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
    ):
        print(json.dumps({"rejected": "incomplete_evidence"}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
