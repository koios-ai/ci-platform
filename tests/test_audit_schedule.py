"""Synthetic schedule observations with distinct cadences and exact attempts."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

spec = importlib.util.spec_from_file_location(
    "schedule", Path(__file__).resolve().parents[1] / "scripts/audit_schedule.py"
)
assert spec and spec.loader
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)
NOW = datetime(2026, 1, 13, 3, tzinfo=UTC)
REPO = "example/demo"
FILE = "scheduled.yml"
JOB = "Weekly / checks"
SOURCE = f"repos/{REPO}/actions/workflows/{FILE}"


def history(count: int = 1) -> dict[str, Any]:
    project = {"full_name": REPO, "id": 9, "archived": False, "default_branch": "main"}
    source = {"path": ".github/workflows/" + FILE, "id": 80, "state": "active"}
    runs = []
    data = {f"repos/{REPO}": project, SOURCE: source}
    for rid in range(1, count + 1):
        stamp = (NOW - timedelta(days=rid)).strftime("%Y-%m-%dT%H:%M:%SZ")
        run = dict(
            id=rid,
            repository=project.copy(),
            event="schedule",
            path=source["path"],
            workflow_id=80,
            run_attempt=2,
            head_branch="main",
            head_sha="1" * 40,
            status="completed",
            conclusion="success",
            created_at=stamp,
        )
        runs.insert(0, run)
        job = dict(
            name=JOB,
            run_id=rid,
            id=rid + 100,
            run_attempt=2,
            head_sha=run["head_sha"],
            head_branch="main",
            status="completed",
            conclusion="success",
            started_at=stamp,
            completed_at=stamp,
        )
        data[jobs(rid)] = dict(total_count=1, jobs=[job])
    data["runs"] = dict(total_count=count, workflow_runs=runs)
    return data


def jobs(rid: int) -> str:
    return f"repos/{REPO}/actions/runs/{rid}/attempts/2/jobs?per_page=100"


def inspect(data: dict[str, Any]) -> dict[str, Any]:
    def get(path: str) -> dict[str, Any]:
        if path.startswith(f"repos/{REPO}/actions/workflows/80/runs?"):
            branch = data[f"repos/{REPO}"]["default_branch"]
            assert f"event=schedule&branch={branch}&created=2026-01-03T03%3A00%3A00Z..2026-01-13T03%3A00%3A00Z" in path
            return data["runs"]
        return data[path]

    return audit.audit(REPO, FILE, JOB, 14400, now=NOW, read=get)


def test_ten_successful_days_do_not_prove_a_weekly_job_ran() -> None:
    data = history(10)
    for rid in range(1, 11):
        data[jobs(rid)]["jobs"][0]["conclusion"] = "skipped"
    assert inspect(data) == {"status": "no-execution", "scheduled_runs": 10}
    data[jobs(10)]["jobs"][0]["conclusion"] = "success"
    assert inspect(data) == {"status": "observed", "run_id": 10, "attempt": 2, "created_at": "2026-01-03T03:00:00Z"}
    data[SOURCE]["state"] = "disabled_manually"
    assert inspect(data) == {"status": "inactive"}


def test_empty_history_and_newer_failure_do_not_reuse_success() -> None:
    assert inspect(history(0))["status"] == "no-execution"
    data = history(2)
    assert inspect(data)["run_id"] == 1
    for result in ("cancelled", "failure", "neutral", "timed_out"):
        data[jobs(1)]["jobs"][0]["conclusion"] = result
        assert inspect(data)["status"] == "job-not-successful"
    del data[jobs(1)]
    for state, result in [("completed", "startup_failure"), ("in_progress", None), ("completed", "cancelled")]:
        data["runs"]["workflow_runs"][-1].update(status=state, conclusion=result)
        assert inspect(data)["status"] == ("in-progress" if result is None else "run-not-successful")


@pytest.mark.parametrize(
    ("scope", "key", "value"),
    [
        ("project", "archived", True),
        ("project", "default_branch", "previous"),
        ("workflow", "path", ".github/workflows/other.yml"),
        ("run", "created_at", "2026-01-03T02:59:59Z"),
        ("run", "created_at", "2026-01-13T04:00:00Z"),
        ("run", "workflow_id", 81),
        ("run", "run_attempt", False),
        ("run", "event", "workflow_dispatch"),
        ("run", "repository", {"full_name": REPO, "id": 99}),
        ("run", "path", "other"),
        ("run", "head_sha", "0" * 40),
        ("run", "head_branch", "old"),
        ("run", "id", 0),
        ("job", "head_sha", "a" * 40),
        ("job", "run_id", 2),
        ("job", "run_attempt", 1),
        ("job", "head_branch", "old"),
        ("job", "status", "queued"),
        ("job", "name", "Other"),
        ("job", "started_at", "2026-01-01T04:00:00Z"),
        ("job", "completed_at", "2026-01-10T03:00:00Z"),
    ],
)
def test_unrelated_or_inconsistent_data_stops(scope: str, key: str, value: Any) -> None:
    data = history()
    target = {
        "project": data[f"repos/{REPO}"],
        "workflow": data[SOURCE],
        "run": data["runs"]["workflow_runs"][0],
        "job": data[jobs(1)]["jobs"][0],
    }[scope]
    target[key] = value
    with pytest.raises(ValueError):
        inspect(data)


@pytest.mark.parametrize("runs", [True, False])
def test_counts_and_ambiguity(runs: bool) -> None:
    data = history()
    page = data["runs" if runs else jobs(1)]
    key = "workflow_runs" if runs else "jobs"
    page["total_count"] = 2
    with pytest.raises(ValueError):
        inspect(data)
    page[key].append(page[key][0].copy())
    with pytest.raises(ValueError):
        inspect(data)
    if not runs:
        page[key][-1]["id"] += 1
        with pytest.raises(ValueError):
            inspect(data)


@pytest.mark.parametrize(
    ("repo", "file", "minutes"),
    [
        ("a/..", FILE, 1),
        ("a/b/c", FILE, 1),
        (REPO, "../x.yml", 60),
        (REPO, "x.yml?foo", 60),
        (REPO, FILE, 0),
        (REPO, FILE, 44641),
    ],
)
def test_invalid_scope_never_contacts_github(repo: str, file: str, minutes: int) -> None:
    with pytest.raises(ValueError):
        audit.audit(repo, file, JOB, minutes, now=NOW, read=lambda _: pytest.fail("unexpected request"))


def test_cli_read_only_and_no_error_body(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    args = ["audit", "--repo", REPO, "--workflow", FILE, "--job", JOB, "--max-age-minutes", "120"]
    monkeypatch.setattr(sys, "argv", args)

    def denied(command: list[str], **kwargs: Any) -> bytes:
        assert command == ["gh", "api", "--hostname", "github.com", "--method", "GET", f"repos/{REPO}"]
        assert kwargs["stderr"] == subprocess.PIPE and kwargs["timeout"] == 30
        raise subprocess.CalledProcessError(1, command, stderr=b"private response")

    monkeypatch.setattr(subprocess, "check_output", denied)
    assert audit.main() == 2
    assert "private" not in capsys.readouterr().err
    monkeypatch.setattr(audit, "audit", lambda *a, **kw: {"status": "inactive"})
    assert audit.main() == 1
    assert json.loads(capsys.readouterr().out) == {"status": "inactive"}


def test_job_finished_after_the_snapshot_cannot_prove_success() -> None:
    data = history(2)
    data[jobs(1)]["jobs"][0]["completed_at"] = "2026-01-13T03:00:01Z"
    assert inspect(data)["status"] == "in-progress"


def test_managed_weekly_scan_distinguishes_pushes_and_retired_configuration() -> None:
    data = history(2)
    workflow = {"id": 80, "state": "active", "path": "dynamic/github-code-scanning/codeql"}
    setup = {"state": "configured", "schedule": "weekly"}
    root = f"repos/{REPO}"
    data[root + "/code-scanning/default-setup"] = setup
    data[root + "/actions/workflows?per_page=100"] = dict(total_count=1, workflows=[workflow])
    older, newer = data["runs"]["workflow_runs"]
    for row in (older, newer):
        row.update(event="dynamic", path=workflow["path"], name="Push on main", display_title="Push on main")

    def read(path: str) -> dict[str, Any]:
        if path.startswith(root + "/actions/workflows/80/runs?"):
            assert "event=dynamic&branch=main" in path
            return data["runs"]
        return data[path]

    def check() -> dict[str, Any]:
        return audit.audit(REPO, None, JOB, 4300, now=NOW, read=read)

    assert check() == {"status": "no-execution", "scheduled_runs": 0}
    older.update(name="Scheduled", display_title="Scheduled")
    assert check()["run_id"] == 2
    newer.update(name="Scheduled")
    with pytest.raises(ValueError):
        check()
    newer.update(display_title="Scheduled", conclusion="failure")
    assert check()["status"] == "run-not-successful"
    workflow["state"] = "disabled_manually"
    assert check()["status"] == "inactive"
    workflow["state"] = "active"
    setup["schedule"] = None
    assert check()["status"] == "inactive"
    setup.update(state="not-configured", schedule="weekly")
    assert check()["status"] == "inactive"
    setup["state"] = "configured"
    data[root + "/actions/workflows?per_page=100"] = dict(total_count=2, workflows=[workflow, {**workflow, "id": 81}])
    with pytest.raises(ValueError):
        check()


def managed_history() -> dict[str, Any]:
    data = history()
    root = f"repos/{REPO}"
    workflow = {"id": 80, "state": "active", "path": "dynamic/github-code-scanning/codeql"}
    data[root + "/code-scanning/default-setup"] = dict(state="configured", schedule="weekly", languages=["python"])
    data[root + "/actions/workflows?per_page=100"] = dict(total_count=1, workflows=[workflow])
    run = data["runs"]["workflow_runs"][0]
    run.update(event="dynamic", path=workflow["path"], name="Scheduled", display_title="Scheduled")
    job = data[jobs(1)]["jobs"][0]
    job.update(name="Analyze (python)", completed_at="2026-01-12T03:01:00Z")
    job["steps"] = [
        dict(
            name="Perform CodeQL Analysis",
            status="completed",
            conclusion="success",
            started_at="2026-01-12T03:00:10Z",
            completed_at="2026-01-12T03:00:50Z",
        )
    ]
    data["page1"] = [
        dict(
            id=10,
            ref="refs/heads/main",
            tool={"name": "CodeQL"},
            commit_sha=run["head_sha"],
            category="/language:python",
            analysis_key=workflow["path"] + ":analyze",
            created_at="2026-01-12T03:00:40Z",
            error="",
            warning="",
            rules_count=20,
            results_count=3,
        )
    ]
    return data


def verify(data: dict[str, Any], job: str = "Analyze (python)") -> dict[str, Any]:
    def read(path: str) -> Any:
        if path.startswith(f"repos/{REPO}/actions/workflows/80/runs?"):
            return data["runs"]
        if path.startswith(f"repos/{REPO}/code-scanning/analyses?"):
            assert "ref=refs%2Fheads%2Fmain&tool_name=CodeQL&sort=created&direction=desc&per_page=100&page=" in path
            return data["page" + path.split("=")[-1]]
        return data[path]

    return audit.audit(REPO, None, job, 4300, now=NOW, read=read, verify_upload=True)


def test_managed_upload_matches_step_and_reports_findings_without_leaking_details() -> None:
    data = managed_history()
    row = data["page1"][0]
    data["page1"].append({**row, "id": 9, "created_at": "2026-01-12T03:00:09Z"})
    assert verify(data) == dict(
        status="observed",
        run_id=1,
        attempt=2,
        created_at="2026-01-12T03:00:00Z",
        analysis_id=10,
        commit_sha="1" * 40,
        category="/language:python",
        analysis_created_at=row["created_at"],
        results_count=3,
    )
    for field in ("warning", "error"):
        row[field] = "private details"
        result = verify(data)
        assert result["status"] == "upload-not-clean"
        assert "private" not in json.dumps(result)
        row[field] = ""


@pytest.mark.parametrize(
    "change",
    [
        {"commit_sha": "2" * 40},
        {"analysis_key": "another:analyze"},
        {"category": "/language:actions"},
        {"created_at": "2026-01-12T03:00:09Z"},
        {"created_at": "2026-01-12T03:00:51Z"},
    ],
)
def test_unrelated_upload_cannot_prove_delivery(change: dict[str, Any]) -> None:
    data = managed_history()
    data["page1"][0].update(change)
    assert verify(data)["status"] == "upload-missing"


@pytest.mark.parametrize(
    "change",
    [
        {"id": True},
        {"ref": "refs/heads/other"},
        {"tool": {"name": "other"}},
        {"created_at": "invalid"},
        {"warning": None},
        {"results_count": False},
        {"rules_count": 0},
        {"results_count": -1},
    ],
)
def test_inconsistent_analysis_is_inconclusive(change: dict[str, Any]) -> None:
    data = managed_history()
    data["page1"][0].update(change)
    with pytest.raises(ValueError):
        verify(data)


def test_upload_requires_unique_successful_step_and_configured_language() -> None:
    data = managed_history()
    step = data[jobs(1)]["jobs"][0]["steps"][0]
    for steps in (
        [],
        [step, step],
        [{**step, "conclusion": "skipped"}],
        [{**step, "completed_at": "2026-01-12T03:01:01Z"}],
    ):
        data[jobs(1)]["jobs"][0]["steps"] = steps
        with pytest.raises(ValueError):
            verify(data)
    for job in ("Analyze (ruby)", "Other (python)", "Analyze (python) post"):
        with pytest.raises(ValueError):
            verify(managed_history(), job)
    with pytest.raises(ValueError):
        audit.audit(REPO, FILE, JOB, 4300, now=NOW, read=lambda _: pytest.fail(), verify_upload=True)


def test_upload_page_boundary_and_ambiguous_evidence() -> None:
    data = managed_history()
    row = data["page1"][0]
    data["page1"] = [{**row, "id": i + 20, "category": "/language:actions"} for i in range(100)]
    data["page2"] = [row]
    assert verify(data)["analysis_id"] == 10
    for extra in (row, {**row, "id": 8}, {**row, "id": 7, "created_at": "2026-01-12T03:00:45Z"}):
        data["page2"] = [row, extra]
        with pytest.raises(ValueError):
            verify(data)
    data["page1"][-1] = {**row, "created_at": "2026-01-12T03:00:09Z"}
    del data["page2"]
    assert verify(data)["status"] == "upload-missing"


def test_overlapping_push_cannot_stand_in_for_weekly_analysis() -> None:
    data = managed_history()
    runs = data["runs"]["workflow_runs"]
    runs.append({**runs[0], "id": 2, "name": "Push", "display_title": "Push", "updated_at": "2026-01-12T03:00:45Z"})
    data["runs"]["total_count"] = 2
    with pytest.raises(ValueError):
        verify(data)
    runs[1]["updated_at"] = "2026-01-12T03:00:09Z"
    assert verify(data)["analysis_id"] == 10


def test_full_lookback_requires_a_complete_analysis_window() -> None:
    data = managed_history()
    row = data["page1"][0]
    for page in range(1, 11):
        data[f"page{page}"] = [{**row, "id": 100 * page + i, "category": "/language:actions"} for i in range(100)]
    data["page1"][0] = row
    with pytest.raises(ValueError, match="too large"):
        verify(data)


def test_skipped_weekly_scan_cannot_borrow_previous_upload() -> None:
    data = managed_history()
    data[jobs(1)]["jobs"][0]["conclusion"] = "skipped"
    assert verify(data)["status"] == "job-not-successful"


def test_verify_upload_cli_excludes_diagnostics(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    data = managed_history()
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit",
            "--repo",
            REPO,
            "--job",
            "Analyze (python)",
            "--managed-codeql",
            "--verify-upload",
            "--max-age-minutes",
            "4300",
        ],
    )

    class Clock:
        @staticmethod
        def now(tz: object) -> datetime:
            return NOW

        fromisoformat = datetime.fromisoformat

    monkeypatch.setattr(audit, "datetime", Clock)

    def get(command: list[str], **kwargs: Any) -> bytes:
        assert command[4:6] == ["--method", "GET"]
        path = command[-1]
        if "/80/runs?" in path:
            path = "runs"
        if "/analyses?" in path:
            path = "page1"
        return json.dumps(data[path]).encode()

    monkeypatch.setattr(subprocess, "check_output", get)
    assert audit.main() == 0
    assert json.loads(capsys.readouterr().out)["analysis_id"] == 10
    data["page1"][0]["error"] = "private detail"
    assert audit.main() == 1
    assert "private" not in capsys.readouterr().out
    data["page1"] = {"message": "private detail"}
    assert audit.main() == 2
    assert "private" not in capsys.readouterr().err
