"""Exercise the inactive protected validation caller with two local Git checkouts."""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from string import Template

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("protected_validation", ROOT / "scripts/protected_validation.py")
assert spec and spec.loader
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def fixture_environment() -> dict[str, str]:
    # Hooks inherit Git's own checkout and index even across a subsequent git -C.
    return {
        **{key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")},
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], env=fixture_environment(), text=True).strip()


def test_fixture_ignores_hook_repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    outer = tmp_path / "outer"
    inner = tmp_path / "inner"
    for folder in (outer, inner):
        folder.mkdir()
        git(folder, "init", "-q", "-b", "main")
        (folder / "file").write_text(folder.name, encoding="utf-8")
    initial = commit(outer)
    (outer / "file").write_text("pending", encoding="utf-8")
    for key, path in {
        "GIT_DIR": outer / ".git",
        "GIT_WORK_TREE": outer,
        "GIT_INDEX_FILE": outer / ".git/index",
    }.items():
        monkeypatch.setenv(key, str(path))
    assert commit(inner) != initial
    assert git(inner, "show", "HEAD:file") == "inner"
    assert git(outer, "rev-parse", "HEAD") == initial
    assert git(outer, "diff", "--name-only") == "file"
    assert not git(outer, "diff", "--cached", "--name-only")
    assert not any(key in fixture_environment() for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"))


def commit(root: Path) -> str:
    git(root, "add", "-A")
    git(root, "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-qm", "fixture")
    return git(root, "rev-parse", "HEAD")


@pytest.fixture(scope="module")
def sample(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, str]]:
    workspace = tmp_path_factory.mktemp("protected")
    target = workspace / "target"
    platform = workspace / "platform"
    for folder in (target, platform):
        folder.mkdir()
        git(folder, "init", "-q", "-b", "main")
        git(folder, "config", "core.autocrlf", "false")
    for item in (
        "scripts/profile_runner.py",
        "scripts/protected_validation.py",
        "scripts/run_isolated_runtime.py",
        "scripts/secret_scan.py",
        "scripts/verify_runtime_evidence.py",
        "contract/secret-scan-v1.json",
        "contract/v1.json",
        "templates/pre-release/protected-validation-v1.yml",
    ):
        (platform / item).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / item, platform / item)
    pin = commit(platform)
    path = target / gate.CALLER
    path.parent.mkdir(parents=True)
    path.write_bytes(gate.render("baseline", pin))
    (target / ".github/ci-platform.lock.json").write_text(
        json.dumps({"contract_version": 1, "sha": pin}), encoding="utf-8"
    )
    before = commit(target)
    (target / "sample.json").write_text("{}", encoding="utf-8")
    head = commit(target)
    return workspace, {
        "GITHUB_REPOSITORY": "koios-ai/example",
        "GITHUB_REPOSITORY_ID": "22",
        "GITHUB_EVENT_NAME": "push",
        "DEFAULT_BRANCH": "main",
        "EVENT_REPOSITORY": "koios-ai/example",
        "EVENT_REPOSITORY_ID": "22",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_REF_PROTECTED": "true",
        "GITHUB_SHA": head,
        "GITHUB_WORKFLOW_SHA": head,
        "GITHUB_WORKFLOW_REF": f"koios-ai/example/{gate.CALLER}@refs/heads/main",
        "PLATFORM_SHA": pin,
        "CI_PROFILE": "baseline",
        "PUSH_REF": "refs/heads/main",
        "PUSH_BEFORE": before,
        "PUSH_AFTER": head,
        "CREATED": "false",
        "DELETED": "false",
        "FORCED": "false",
        "CRON": "",
    }


@pytest.mark.parametrize("event", ["push", "schedule"])
def test_protected_caller_end_to_end(sample: tuple[Path, dict[str, str]], tmp_path: Path, event: str) -> None:
    original, values = sample
    workspace = tmp_path / "job"
    shutil.copytree(original, workspace)
    env = {
        **fixture_environment(),
        **values,
        "GITHUB_OUTPUT": str(tmp_path / "out"),
        "GITHUB_EVENT_NAME": event,
        "RUNNER_TEMP": str(tmp_path),
        "HEAD_SHA": values["GITHUB_SHA"],
        "WORKFLOW_ATTEMPT": "1",
        "GITHUB_RUN_ID": "701",
        "GITHUB_RUN_ATTEMPT": "1",
    }
    if event == "schedule":
        env.update(CRON=gate.SCHEDULE, PUSH_BEFORE="", PUSH_AFTER="", PUSH_REF="")
    expected = values["PUSH_BEFORE"] if event == "push" else values["GITHUB_SHA"]
    jobs = yaml.safe_load(gate.render("baseline", values["PLATFORM_SHA"]))["jobs"]

    def execute(lane: str, *, ok: bool = True) -> None:
        command = next(
            step["run"]
            for step in jobs[lane]["steps"]
            if step.get("run", "").startswith("python -I") and "platform/scripts/" in step["run"]
        )
        args = shlex.split(command)
        assert args[0] == "python"
        params = [Template(value).substitute(env) for value in args[1:]]
        completed = subprocess.run(
            [sys.executable, *params], cwd=workspace, env=env, capture_output=True, text=True, timeout=60
        )
        assert (completed.returncode == 0) is ok, completed.stderr

    execute("bind")
    assert (tmp_path / "out").read_text(encoding="utf-8") == f"base_sha={expected}\n"
    env["BASE_SHA"] = expected
    execute("deterministic")
    execute("security")
    env["RUNTIME_STARTED_NS"] = "0"
    execute("runtime", ok=False)
    assert not (tmp_path / "ci-platform-runtime-evidence").exists()
    env["RUNTIME_STARTED_NS"] = str(time.monotonic_ns())
    execute("runtime")
    workspace = tmp_path / "fresh"
    shutil.copytree(original, workspace)
    downloaded = workspace / "runtime-evidence"
    shutil.copytree(tmp_path / "ci-platform-runtime-evidence", downloaded)
    execute("verify")
    for key, changed in (
        ("GITHUB_RUN_ID", "702"),
        ("GITHUB_REPOSITORY_ID", "23"),
        ("GITHUB_EVENT_NAME", "push" if event == "schedule" else "schedule"),
        ("GITHUB_RUN_ATTEMPT", "2"),
    ):
        previous = env[key]
        env[key] = changed
        execute("verify", ok=False)
        env[key] = previous
    execute("verify")
    env["WORKFLOW_ATTEMPT"] = env["GITHUB_RUN_ATTEMPT"] = "2"
    execute("verify", ok=False)
    env["WORKFLOW_ATTEMPT"] = env["GITHUB_RUN_ATTEMPT"] = "1"
    (downloaded / "runtime-not-applicable.json").write_text("{}", encoding="utf-8")
    execute("verify", ok=False)
    (workspace / "target" / "sample.json").write_text("{", encoding="utf-8")
    execute("deterministic", ok=False)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("GITHUB_EVENT_NAME", "pull_request"),
        ("GITHUB_EVENT_NAME", "merge_group"),
        ("GITHUB_EVENT_NAME", "workflow_dispatch"),
        ("GITHUB_EVENT_NAME", "schedule"),
        ("DEFAULT_BRANCH", "release"),
        ("GITHUB_REF", "refs/heads/feature"),
        ("GITHUB_REF_PROTECTED", "false"),
        ("GITHUB_WORKFLOW_SHA", "a" * 40),
        ("GITHUB_WORKFLOW_REF", "other"),
        ("EVENT_REPOSITORY_ID", "23"),
        ("EVENT_REPOSITORY", "koios-ai/elsewhere"),
        ("PUSH_REF", "refs/tags/example"),
        ("PUSH_AFTER", "1" * 40),
        ("PUSH_BEFORE", "0" * 40),
        ("FORCED", "true"),
        ("DELETED", "true"),
        ("CREATED", "true"),
        ("PLATFORM_SHA", "main"),
        ("PLATFORM_SHA", "a" * 40),
        ("CI_PROFILE", "node"),
        ("CI_PROFILE", "unknown"),
    ],
)
def test_invalid_event_stops_before_execution(sample: tuple[Path, dict[str, str]], key: str, value: str) -> None:
    workspace, values = sample
    with pytest.raises(ValueError):
        gate.bind({**values, key: value}, workspace / "platform", workspace / "target")


@pytest.mark.parametrize("change", ["lock", "oversized", "template", "ambiguous", "dirty", "unrelated"])
def test_protected_source_drift_blocks(sample: tuple[Path, dict[str, str]], tmp_path: Path, change: str) -> None:
    workspace, values = sample
    target = tmp_path / "target"
    shutil.copytree(workspace / "target", target)
    lock = target / ".github/ci-platform.lock.json"
    if change == "template":
        with (target / gate.CALLER).open("ab") as stream:
            stream.write(b"# drift\n")
    elif change == "oversized":
        lock.write_text(lock.read_text(encoding="utf-8") + " " * gate.LOCK_LIMIT, encoding="utf-8")
    elif change == "ambiguous":
        lock.write_text('{"sha":"other",' + lock.read_text(encoding="utf-8")[1:], encoding="utf-8")
    elif change in ("lock", "dirty"):
        lock.write_text("{}", encoding="utf-8")
    elif change == "unrelated":
        git(target, "checkout", "--orphan", "unrelated")
    head = commit(target) if change != "dirty" else values["GITHUB_SHA"]
    env = {**values, "GITHUB_SHA": head, "GITHUB_WORKFLOW_SHA": head, "PUSH_AFTER": head}
    with pytest.raises(subprocess.CalledProcessError if change == "unrelated" else ValueError):
        gate.bind(env, workspace / "platform", target)


@pytest.mark.parametrize("profile", gate.PROFILES)
def test_fixed_profile_and_read_only_jobs(profile: str) -> None:
    pin = "a" * 40
    raw = gate.render(profile, pin).decode()
    for forbidden in (
        "pull_request",
        "merge_group",
        "secrets.",
        "github.token",
        "id-token",
        "write",
        "vars.",
        "inputs.",
        "__CI_PLATFORM_",
        "continue-on-error",
    ):
        assert forbidden not in raw
    workflow = yaml.safe_load(raw)
    assert workflow["on"] == {"push": {"branches": ["main"]}, "schedule": [{"cron": gate.SCHEDULE}]}
    assert workflow["permissions"] == {}
    assert workflow["concurrency"]["cancel-in-progress"] is False
    jobs = workflow["jobs"]
    assert set(jobs) == {"bind", "deterministic", "security", "runtime", "verify", "report"}
    for name, job in jobs.items():
        assert job["permissions"] == ({} if name == "report" else {"contents": "read"})
        if name == "report":
            assert job["if"] == "always()" and job["steps"][0]["run"].strip().endswith("exit 1")
            assert set(job["needs"]) == set(jobs) - {"report"}
            continue
        steps = job["steps"]
        if name == "runtime":
            assert steps[0]["id"] == "runtime_clock"
            steps = steps[1:]
        platform, target = steps[:2]
        assert platform["with"]["repository"] == gate.SOURCE and platform["with"]["ref"] == pin
        assert target["with"]["ref"] == "${{ github.sha }}" and target["with"]["fetch-depth"] == 0
        assert platform["with"]["persist-credentials"] is target["with"]["persist-credentials"] is False
        for step in job["steps"]:
            if "uses" in step:
                assert step["uses"] in (ROOT / ".github/workflows/merge-gate-v1.yml").read_text(encoding="utf-8")
        if name != "bind":
            assert any("--require-hashes" in step.get("run", "") for step in job["steps"])
    assert jobs["runtime"]["needs"] == ["bind", "deterministic", "security"]
    assert jobs["verify"]["needs"] == ["bind", "runtime"]
    for lane in ("deterministic", "security"):
        assert f"--profile {profile} --lane {lane}" in jobs[lane]["steps"][-1]["run"]
    assert (
        jobs["runtime"]["steps"][-2]["env"]["CI_PROFILE"] == jobs["verify"]["steps"][-1]["env"]["CI_PROFILE"] == profile
    )
    upload = jobs["runtime"]["steps"][-1]["with"]
    assert upload["name"] == jobs["verify"]["steps"][2]["with"]["name"]
    assert "github.run_attempt" in upload["name"] and "github.run_id" in upload["name"]
    assert upload["retention-days"] == 1 and upload["if-no-files-found"] == "error"
