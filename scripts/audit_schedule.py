"""Read scheduled job history from GitHub. Operator diagnostic only, never a gate."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

Reader = Callable[[str], dict[str, Any]]


def _get(endpoint: str) -> dict[str, Any]:
    raw = subprocess.check_output(
        ["gh", "api", "--hostname", "github.com", "--method", "GET", endpoint],
        stdin=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=30,
    )
    return json.loads(raw)


def _page(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    rows = data[key]
    if not isinstance(rows, list) or type(data["total_count"]) is not int or len(rows) != data["total_count"]:
        raise ValueError("incomplete page")
    if len(rows) > 100 or len({_id(row["id"]) for row in rows}) != len(rows):
        raise ValueError("oversized or repeated results")
    return rows


def _id(value: Any) -> int:
    if type(value) is not int or value < 1:
        raise ValueError("invalid identifier")
    return value


def _utc(value: str) -> datetime:
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value):
        raise ValueError("expected a UTC timestamp")
    return datetime.fromisoformat(value)


def audit(
    repo: str, workflow: str | None, job: str, minutes: int, *, now: datetime, read: Reader = _get
) -> dict[str, Any]:
    if (
        not re.fullmatch(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}", repo)
        or repo.split("/")[1] in (".", "..")
        or (workflow is not None and not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,125}\.ya?ml", workflow))
        or now.tzinfo != UTC
        or not job.strip()
        or not 1 <= minutes <= 31 * 24 * 60
    ):
        raise ValueError("invalid audit request")
    root = f"repos/{repo}"
    project = read(root)
    branch = project["default_branch"]
    if project["full_name"] != repo or not branch or project["archived"] is not False:
        raise ValueError("unexpected project")
    event = "schedule"
    if workflow is None:
        setup = read(f"{root}/code-scanning/default-setup")
        if setup["state"] != "configured" or setup.get("schedule") != "weekly":
            return {"status": "inactive"}
        event = "dynamic"
        workflows = _page(read(f"{root}/actions/workflows?per_page=100"), "workflows")
        (policy,) = [item for item in workflows if item["path"] == "dynamic/github-code-scanning/codeql"]
    else:
        policy = read(f"{root}/actions/workflows/{workflow}")
        if policy["path"] != f".github/workflows/{workflow}":
            raise ValueError("wrong workflow")
    if policy["state"] != "active":
        return {"status": "inactive"}
    workflow_id = _id(policy["id"])
    since = now - timedelta(minutes=minutes)
    query = urlencode(
        {
            "event": event,
            "branch": branch,
            "created": f"{since:%Y-%m-%dT%H:%M:%SZ}..{now:%Y-%m-%dT%H:%M:%SZ}",
            "per_page": 100,
        }
    )
    history = f"{root}/actions/workflows/{workflow_id}/runs?{query}"
    runs = _page(read(history), "workflow_runs")
    for run in runs:
        if (
            run["event"] != event
            or run["path"] != policy["path"]
            or _id(run["workflow_id"]) != workflow_id
            or run["repository"]["full_name"] != repo
            or _id(run["repository"]["id"]) != _id(project["id"])
            or run["head_branch"] != branch
            or not re.fullmatch(r"[0-9a-f]{40}", run["head_sha"])
            or run["head_sha"] == "0" * 40
            or not since <= _utc(run["created_at"]) <= now
        ):
            raise ValueError("inconsistent schedule history")
        if workflow is None and (run["name"] == "Scheduled") != (run["display_title"] == "Scheduled"):
            raise ValueError("ambiguous trigger")
    if workflow is None:
        runs = [run for run in runs if run["name"] == "Scheduled"]
    # Order by original dispatch, not retry time or completion time.
    for run in sorted(runs, key=lambda x: (x["created_at"], x["id"]), reverse=True):
        rid = run["id"]
        info = {"run_id": rid, "attempt": _id(run["run_attempt"]), "created_at": run["created_at"]}
        if run["status"] in {"queued", "requested", "waiting", "pending", "in_progress"}:
            return {"status": "in-progress", **info}
        if run["status"] != "completed" or run["conclusion"] != "success":
            return {"status": "run-not-successful", **info}
        url = f"{root}/actions/runs/{rid}/attempts/{run['run_attempt']}/jobs?per_page=100"
        matches = [row for row in _page(read(url), "jobs") if row["name"] == job]
        if len(matches) != 1:
            raise ValueError("missing or ambiguous job")
        row = matches[0]
        if (
            _id(row["run_id"]) != rid
            or _id(row["run_attempt"]) != run["run_attempt"]
            or row["head_sha"] != run["head_sha"]
            or row["head_branch"] != branch
            or row["status"] != "completed"
        ):
            raise ValueError("unexpected job identity")
        if _utc(row["completed_at"]) > now:
            return {"status": "in-progress", **info}
        if row["conclusion"] == "skipped":
            continue
        if row["conclusion"] != "success":
            return {"status": "job-not-successful", **info}
        if not _utc(run["created_at"]) <= _utc(row["started_at"]) <= _utc(row["completed_at"]):
            raise ValueError("unexpected job timing")
        return {"status": "observed", **info}
    return {"status": "no-execution", "scheduled_runs": len(runs)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--workflow")
    source.add_argument("--managed-codeql", action="store_true", help="inspect weekly GitHub default setup")
    parser.add_argument("--job", required=True)
    parser.add_argument("--max-age-minutes", required=True, type=int)
    args = parser.parse_args()
    try:
        result = audit(
            args.repo, args.workflow, args.job, args.max_age_minutes, now=datetime.now(UTC).replace(microsecond=0)
        )
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("Incomplete or inconsistent schedule data. Check repository access and the time window.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "observed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
