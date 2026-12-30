from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from queue import Queue
from types import ModuleType, SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "merge_gate_policy.py"
PLATFORM_SHA = "a" * 40
HEAD_SHA = "b" * 40
BASE_SHA = "c" * 40
DEPENDABOT_USER = {
    "login": "dependabot[bot]",
    "id": 49699333,
    "node_id": "MDM6Qm90NDk2OTkzMzM=",
    "type": "Bot",
}
PROFILE_WORKFLOWS = {
    "baseline": "merge-gate-v1.yml",
    "python": "merge-gate-python-v1.yml",
    "node": "merge-gate-node-v1.yml",
    "powershell": "merge-gate-powershell-v1.yml",
    "critical-ml": "merge-gate-critical-ml-v1.yml",
}


def load_policy() -> ModuleType:
    spec = importlib.util.spec_from_file_location("merge_gate_policy", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def pull_request_context(**overrides: object) -> dict[str, object]:
    profile = str(overrides.get("default_profile", "node"))
    workflow_path = PROFILE_WORKFLOWS[profile]
    value: dict[str, object] = {
        "event_name": "pull_request",
        "event": {
            "action": "synchronize",
            "number": 17,
            "pull_request": {
                "number": 17,
                "draft": False,
                "base": {"sha": BASE_SHA, "repo": {"id": 123, "full_name": "koios-ai/example"}},
                "head": {"sha": HEAD_SHA, "repo": {"id": 123, "full_name": "koios-ai/example"}},
                "user": {"login": "contributor", "id": 7, "node_id": "user-node", "type": "User"},
            },
            "repository": {"id": 123, "full_name": "koios-ai/example"},
            "sender": {"login": "contributor"},
        },
        "workflow_repository": "koios-ai/ci-platform",
        "workflow_sha": PLATFORM_SHA,
        "workflow_ref": f"koios-ai/ci-platform/.github/workflows/{workflow_path}@{PLATFORM_SHA}",
        "workflow_file_path": f".github/workflows/{workflow_path}",
        "default_profile": profile,
        "requested_profile": profile,
        "changed_files": ["package.json", "package-lock.json"],
    }
    value.update(overrides)
    return value


def test_policy_rejects_mutable_source_and_profile_downgrade() -> None:
    """Catches target-controlled workflow provenance or profile input weakening the gate."""
    module = load_policy()
    source = "koios-ai/ci-platform/.github/workflows/merge-gate-node-v1.yml"
    for reference in (
        f"{source}@main",
        f"{source}@refs/tags/v1",
        f"{source}@refs/pull/1/merge",
        f"{source}@refs/heads/",
        f"{source}@refs/heads/main\n",
        f"{source}@refs/heads/a@refs/heads/main",
        f"{source}@{HEAD_SHA}",
        source,
        f"koios-ai/example/.github/workflows/merge-gate-node-v1.yml@{PLATFORM_SHA}",
        "koios-ai/ci-platform/.github/workflows/merge-gate-v1.yml@refs/heads/main",
        None,
    ):
        with pytest.raises(ValueError, match="workflow"):
            module.evaluate(pull_request_context(workflow_ref=reference))
    with pytest.raises(ValueError, match="profile"):
        module.evaluate(pull_request_context(requested_profile="baseline"))


@pytest.mark.parametrize("branch", ["main", "claude/topic-1"])
def test_policy_accepts_the_reference_github_reports_for_a_ruleset_workflow(branch: str) -> None:
    """Catches the gate rejecting every hosted run because GitHub names the branch, not the pin."""
    context = pull_request_context(default_profile="python")
    source = context["workflow_ref"].partition("@")[0]
    context["workflow_ref"] = f"{source}@refs/heads/{branch}"
    assert load_policy().evaluate(context)["admitted"] is True
    context["workflow_sha"] = "main"
    with pytest.raises(ValueError, match="workflow SHA"):
        load_policy().evaluate(context)


def test_policy_explicitly_rejects_fork_pull_requests() -> None:
    """Catches ambiguous base-origin checkout behavior being advertised as fork support."""
    module = load_policy()
    context = pull_request_context()
    context["event"]["pull_request"]["head"]["repo"] = {
        "id": 999,
        "full_name": "outside/fork",
    }
    with pytest.raises(ValueError, match="fork pull requests are explicitly unsupported"):
        module.evaluate(context)


def test_policy_admits_and_reports_drafts_but_never_a_ready_transition() -> None:
    """Catches ready-for-review activity synthesizing admission or a malformed draft flag passing."""
    module = load_policy()
    context = pull_request_context(default_profile="python")
    for draft in (True, False):
        context["event"]["pull_request"]["draft"] = draft
        result = module.evaluate(context)
        assert result["admitted"] is True and result["blocker"] == ""
        assert result["draft"] is draft
    context["event"]["pull_request"]["draft"] = None
    result = module.evaluate(context)
    assert result["blocker"] == "draft-to-ready-hosted-rerun-canary" and result["draft"] is True
    context["event"]["pull_request"]["draft"] = False
    context["event"]["action"] = "ready_for_review"
    result = module.evaluate(context)
    assert result["admitted"] is False and result["blocker"] == "draft-to-ready-hosted-rerun-canary"


@pytest.mark.parametrize("profile", ["baseline", "node", "powershell", "critical-ml"])
def test_policy_admits_only_the_first_release_profile(profile: str) -> None:
    """Catches a deferred profile gaining admission before its release blockers are cleared."""
    result = load_policy().evaluate(pull_request_context(default_profile=profile))
    assert result["admitted"] is False and result["blocker"] == "profile-not-in-first-release"


def test_policy_rapid_multipush_cancels_by_pr_but_binds_each_head() -> None:
    """Catches concurrency that lets stale multipush finalization survive or loses exact-head binding."""
    module = load_policy()
    first = module.evaluate(pull_request_context())
    second_context = pull_request_context()
    second_context["event"]["pull_request"]["head"]["sha"] = "c" * 40
    second = module.evaluate(second_context)
    assert first["concurrency_group"] == second["concurrency_group"] == "merge-gate-v1-node-123-pr-17"
    assert first["head_sha"] == HEAD_SHA
    assert second["head_sha"] == "c" * 40


def test_policy_concurrency_is_profile_scoped() -> None:
    """Catches overlapping profile ruleset runs cancelling a different source workflow."""
    module = load_policy()
    node = module.evaluate(pull_request_context(default_profile="node"))
    python = module.evaluate(pull_request_context(default_profile="python"))
    assert node["concurrency_group"] != python["concurrency_group"]


@pytest.mark.parametrize(
    "claim",
    [
        {"providers": {"coderabbit": "success", "codex": "success"}},
        {"final_candidate": {"admitted": True, "head_sha": HEAD_SHA}},
    ],
)
def test_policy_rejects_caller_supplied_review_results(claim: dict[str, object]) -> None:
    """Catches review evidence entering the gate as an input instead of a live read."""
    with pytest.raises(ValueError, match="never a scope input"):
        load_policy().evaluate(pull_request_context(default_profile="python", **claim))


@pytest.mark.parametrize("profile", ["node", "powershell"])
def test_native_profiles_skip_python_dependency_test_security_and_coverage_lanes(profile: str) -> None:
    """Catches native repositories being routed through pip, Bandit, pytest, or Python coverage."""
    module = load_policy()
    lanes = module.execution_lanes(profile)
    assert lanes["native"] is True
    assert lanes["python_dependencies"] is False
    assert lanes["python_tests"] is False
    assert lanes["bandit"] is False
    assert lanes["python_coverage"] is False
    assert lanes["coverage_status"] == "not-applicable"
    assert lanes["coverage_reason"]
    assert lanes["security_status"] == "required"
    expected_extension = "required" if profile == "node" else "not-applicable"
    assert lanes["security_extension_status"] == expected_extension
    if expected_extension == "not-applicable":
        assert lanes["security_reason"]


@pytest.mark.parametrize("profile", ["baseline", "python", "critical-ml"])
def test_non_native_profiles_have_reachable_policy_valid_lanes(profile: str) -> None:
    """Catches baseline/Python/ML profiles remaining deliberate workflow failures."""
    module = load_policy()
    lanes = module.execution_lanes(profile)
    assert lanes["native"] is False
    assert lanes["deterministic_status"] == "required"
    assert lanes["security_status"] == "required"
    if profile == "baseline":
        assert lanes["coverage_status"] == "not-applicable"
        assert lanes["security_extension_status"] == "not-applicable"
        assert lanes["security_reason"] and lanes["coverage_reason"]
    else:
        assert lanes["security_extension_status"] == "required"
        assert lanes["coverage_status"] == "required"


def bot_context(profile: str = "node") -> dict:
    context = pull_request_context(default_profile=profile)
    context["checked_out_sha"] = HEAD_SHA
    context["event"]["pull_request"]["user"] = dict(DEPENDABOT_USER)
    context["event"]["sender"] = dict(DEPENDABOT_USER)
    context["runtime"] = {
        "GITHUB_ACTOR": DEPENDABOT_USER["login"],
        "GITHUB_ACTOR_ID": str(DEPENDABOT_USER["id"]),
        "GITHUB_TRIGGERING_ACTOR": DEPENDABOT_USER["login"],
        "GITHUB_REPOSITORY": "koios-ai/example",
        "GITHUB_REPOSITORY_ID": "123",
        "GITHUB_REF": "refs/pull/17/merge",
        "GITHUB_RUN_ID": "901",
        "GITHUB_RUN_ATTEMPT": "1",
    }
    return context


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("GITHUB_ACTOR", "maintainer"),
        ("GITHUB_ACTOR_ID", "01"),
        ("GITHUB_TRIGGERING_ACTOR", "maintainer"),
        ("GITHUB_REPOSITORY", "koios-ai/elsewhere"),
        ("GITHUB_REPOSITORY_ID", "124"),
        ("GITHUB_REF", "refs/pull/18/merge"),
        ("GITHUB_RUN_ID", "0"),
        ("GITHUB_RUN_ATTEMPT", "01"),
        ("GITHUB_RUN_ATTEMPT", "2.0"),
        ("GITHUB_RUN_ATTEMPT", 1),
    ],
)
def test_bot_runtime_requires_complete_matching_fields(field: str, value: object) -> None:
    module = load_policy()
    context = bot_context()
    for data in ({field: value}, {}):
        context["runtime"].pop(field, None)
        context["runtime"].update(data)
        result = module.evaluate(context)
        assert not result["admitted"]
        assert result["blocker"] == "dependabot-identity-or-scope-unverified"
        assert not result["dependabot_scope_digest"]


@pytest.mark.parametrize("field", ["GITHUB_ACTOR", "GITHUB_ACTOR_ID", "GITHUB_TRIGGERING_ACTOR"])
def test_bot_run_identity_cannot_fall_through_to_contributor_path(field: str) -> None:
    context = pull_request_context()
    context["runtime"] = {field: bot_context()["runtime"][field]}
    result = load_policy().evaluate(context)
    assert not result["admitted"]
    assert result["blocker"] == "dependabot-identity-or-scope-unverified"


def test_bot_digest_separates_events_attempts_and_platform_revisions() -> None:
    module = load_policy()
    context = bot_context()

    def digest(data: dict) -> str:
        result = module.evaluate(data)
        assert result["blocker"] == "dependabot-no-secret-finalization"
        assert not result["admitted"]
        return result["dependabot_scope_digest"]

    seen = {digest(context), digest(bot_context("python"))}
    context["runtime"]["GITHUB_RUN_ATTEMPT"] = "2"
    seen.add(digest(context))
    context["runtime"]["GITHUB_RUN_ID"] = "902"
    seen.add(digest(context))
    context["event"]["action"] = "opened"
    seen.add(digest(context))
    context["workflow_sha"] = "d" * 40
    context["workflow_ref"] = context["workflow_ref"].replace(PLATFORM_SHA, context["workflow_sha"])
    seen.add(digest(context))
    context["workflow_ref"] = context["workflow_ref"].partition("@")[0] + "@refs/heads/main"
    seen.add(digest(context))
    context["workflow_sha"] = "e" * 40
    seen.add(digest(context))
    assert len(seen) == 8
    context["event"]["action"] = "closed"
    assert not module.evaluate(context)["dependabot_scope_digest"]
    context["event"]["action"] = "synchronize"
    context["changed_files"] = [".github/dependabot.yml"]
    assert not module.evaluate(context)["dependabot_scope_digest"]


def test_policy_dependabot_is_closed_without_secrets_or_synthetic_pass() -> None:
    """Catches dependency updates bypassing exact-head finalization through unavailable credentials."""
    module = load_policy()
    context = bot_context()
    context["event"]["pull_request"]["user"] = {
        **DEPENDABOT_USER,
        "avatar_url": "https://avatars.githubusercontent.com/in/29110?v=4",
        "site_admin": False,
    }
    context["event"]["sender"] = dict(DEPENDABOT_USER)
    result = module.evaluate(context)
    assert result["admitted"] is False
    assert result["blocker"] == "dependabot-no-secret-finalization"
    assert result["dependabot_scope_digest"]


def test_policy_dependabot_identity_and_scope_are_bound_to_exact_head() -> None:
    """Catches sender-only detection or dependency PRs carrying arbitrary source changes."""
    module = load_policy()
    context = bot_context()
    context["event"]["pull_request"]["user"] = {**DEPENDABOT_USER, "html_url": "https://github.com/apps/dependabot"}
    context["event"]["sender"] = dict(DEPENDABOT_USER)
    context["changed_files"] = ["src/backdoor.py", "package-lock.json"]
    result = module.evaluate(context)
    assert result["admitted"] is False
    assert result["blocker"] == "dependabot-identity-or-scope-unverified"

    wrong_repository = pull_request_context()
    wrong_repository["event"]["pull_request"]["user"] = {**DEPENDABOT_USER, "extra": "real-shaped"}
    wrong_repository["event"]["pull_request"]["head"]["repo"]["id"] = 456
    with pytest.raises(ValueError, match="fork pull requests are explicitly unsupported"):
        module.evaluate(wrong_repository)

    mismatched_identity = pull_request_context()
    mismatched_identity["event"]["pull_request"]["user"] = {**DEPENDABOT_USER, "id": 1, "extra": "real-shaped"}
    assert module.evaluate(mismatched_identity)["blocker"] != "dependabot-no-secret-finalization"

    forged = pull_request_context()
    forged["event"]["sender"]["login"] = "dependabot[bot]"
    forged["event"]["pull_request"]["user"] = {
        "login": "attacker",
        "id": 99,
        "node_id": "fake",
        "type": "User",
    }
    for candidate in (forged, mismatched_identity):
        result = module.evaluate(candidate)
        assert result["blocker"] == "dependabot-identity-or-scope-unverified"
        assert not result["admitted"]
        assert not result["dependabot_scope_digest"]


@pytest.mark.parametrize(
    "defect",
    [
        "sender",
        "sender_type",
        "actor",
        "sender_id",
        "base_repo",
        "base_name",
        "number",
        "missing_number",
        "missing_checkout",
        "missing_repo",
        "repository_name",
        "alias",
        "duplicate",
        "traversal",
        "empty",
        "mixed",
    ],
)
def test_bot_scope_requires_consistent_event_and_paths(defect: str) -> None:
    module = load_policy()
    context = bot_context()
    event = context["event"]
    pr = event["pull_request"]
    pr["user"] = dict(DEPENDABOT_USER)
    event["sender"] = dict(DEPENDABOT_USER)
    if defect == "sender":
        event["sender"] = {"login": "maintainer"}
    elif defect == "sender_type":
        event["sender"]["type"] = "User"
    elif defect == "actor":
        del pr["user"]["node_id"]
    elif defect == "sender_id":
        event["sender"]["id"] = float(DEPENDABOT_USER["id"])
    elif defect == "base_repo":
        pr["base"]["repo"]["id"] += 1
    elif defect == "base_name":
        pr["base"]["repo"]["full_name"] = "koios-ai/other"
    elif defect == "number":
        event["number"] += 1
    elif defect == "missing_checkout":
        del context["checked_out_sha"]
    elif defect == "missing_number":
        del event["number"]
    elif defect == "missing_repo":
        del pr["base"]["repo"]
    elif defect == "repository_name":
        for repo in [event["repository"], pr["base"]["repo"], pr["head"]["repo"]]:
            repo["full_name"] = "invalid"
    elif defect == "alias":
        pr["head"]["repo"]["id"] = 123.0
    elif defect == "duplicate":
        context["changed_files"] = ["package.json", "package.json"]
    elif defect == "traversal":
        context["changed_files"] = ["requirements/../other.txt"]
    elif defect == "empty":
        context["changed_files"] = []
    else:
        context["changed_files"] = ["package.json", "src/other.js"]
    result = module.evaluate(context)
    assert result["blocker"] == "dependabot-identity-or-scope-unverified"
    assert not result["admitted"]
    assert not result["dependabot_scope_digest"]


def test_bot_digest_covers_both_revisions_repository_pull_and_paths() -> None:
    module = load_policy()
    context = bot_context()
    event = context["event"]
    pr = event["pull_request"]
    pr["user"] = dict(DEPENDABOT_USER)
    event["sender"] = dict(DEPENDABOT_USER)

    def digest() -> str:
        result = module.evaluate(context)
        assert not result["admitted"]
        assert result["blocker"] == "dependabot-no-secret-finalization"
        assert len(result["dependabot_scope_digest"]) == 64
        return result["dependabot_scope_digest"]

    seen = {digest()}
    context["changed_files"].reverse()
    assert digest() in seen
    pr["base"]["sha"] = "1" * 40
    seen.add(digest())
    context["checked_out_sha"] = pr["head"]["sha"] = "2" * 40
    seen.add(digest())
    event["number"] = pr["number"] = 22
    context["runtime"]["GITHUB_REF"] = "refs/pull/22/merge"
    seen.add(digest())
    context["changed_files"].pop()
    seen.add(digest())
    for repo in [event["repository"], pr["base"]["repo"], pr["head"]["repo"]]:
        repo["id"] = 789
    context["runtime"]["GITHUB_REPOSITORY_ID"] = "789"
    seen.add(digest())
    assert len(seen) == 6


def test_changed_paths_refuse_ambiguous_git_merge_base(tmp_path: Path) -> None:
    """Crisscross history must refuse before Git can choose one ancestor."""
    module = load_policy()
    subprocess.run(["git", "init", "--quiet", "--template="], cwd=tmp_path, check=True, capture_output=True)

    def git(*arguments: str, data: str | None = None) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", *arguments],
            cwd=tmp_path,
            input=data,
            text=True,
            stderr=subprocess.PIPE,
        ).strip()

    tree = git("mktree", data="")
    origin = git("commit-tree", tree, data="common")
    left = git("commit-tree", tree, "-p", origin, data="left")
    right = git("commit-tree", tree, "-p", origin, data="right")
    base = git("commit-tree", tree, "-p", left, "-p", right, data="base")
    head = git("commit-tree", tree, "-p", right, "-p", left, data="head")
    assert set(git("merge-base", "--all", base, head).splitlines()) == {left, right}
    event = {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}

    with pytest.raises(ValueError, match="unique merge base"):
        module._changed_files(tmp_path, "pull_request", event)


@pytest.mark.parametrize(
    ("program", "timeout", "error", "message"),
    [
        ("import sys; sys.stderr.write('x' * 9_000)", 5.0, ValueError, "stderr output exceeds"),
        ("import time; time.sleep(20)", 1.0, subprocess.TimeoutExpired, "timed out"),
    ],
    ids=["stderr-limit", "deadline"],
)
def test_bounded_git_reaps_child_on_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    program: str,
    timeout: float,
    error: type[Exception],
    message: str,
) -> None:
    module = load_policy()
    original_popen = subprocess.Popen
    children: list[subprocess.Popen[bytes]] = []

    def capture_child(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        child = original_popen(*args, **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(module.subprocess, "Popen", capture_child)

    with pytest.raises(error, match=message):
        module._bounded_git([sys.executable, "-I", "-B", "-c", program], cwd=tmp_path, timeout=timeout, stdout_limit=24)

    assert len(children) == 1
    assert children[0].poll() is not None


def test_bounded_git_reaps_after_second_reader_fails_to_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_policy()
    original_popen = subprocess.Popen
    original_start = threading.Thread.start
    children: list[subprocess.Popen[bytes]] = []
    started: list[threading.Thread] = []

    def capture_child(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        child = original_popen(*args, **kwargs)
        children.append(child)
        return child

    def refuse_second_reader(reader: threading.Thread) -> None:
        if started:
            raise RuntimeError("injected second reader start failure")
        original_start(reader)
        started.append(reader)

    monkeypatch.setattr(module.subprocess, "Popen", capture_child)
    monkeypatch.setattr(module.threading.Thread, "start", refuse_second_reader)
    try:
        with pytest.raises(RuntimeError, match="injected second reader start failure"):
            module._bounded_git(
                [sys.executable, "-I", "-B", "-c", "import time; time.sleep(20)"],
                cwd=tmp_path,
                timeout=5,
                stdout_limit=24,
            )

        assert len(started) == len(children) == 1
        assert children[0].poll() is not None
        assert children[0].stderr is not None and children[0].stderr.closed
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=2)
            if child.stderr is not None:
                child.stderr.close()
        for reader in started:
            reader.join(timeout=2)


def test_bounded_git_refuses_completed_child_after_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_policy()
    original_popen = subprocess.Popen
    children: list[subprocess.Popen[bytes]] = []
    queue: Queue[tuple[str, bytes]] = Queue()
    clock = 0.0
    reads = 0

    def capture_child(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        child = original_popen(*args, **kwargs)
        children.append(child)
        return child

    def late_queue_get(**kwargs: float) -> tuple[str, bytes]:
        nonlocal clock, reads
        value = queue.get(**kwargs)
        reads += 1
        if reads == 2:
            assert children[0].wait(timeout=2) == 0
            clock = 6.0
        return value

    monkeypatch.setattr(module.subprocess, "Popen", capture_child)
    monkeypatch.setattr(module, "Queue", lambda: SimpleNamespace(put=queue.put, get=late_queue_get))
    monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=lambda: clock))

    with pytest.raises(subprocess.TimeoutExpired):
        module._bounded_git(
            [sys.executable, "-I", "-B", "-c", "print('complete')"],
            cwd=tmp_path,
            timeout=5,
            stdout_limit=24,
        )

    assert reads == 2
    assert len(children) == 1 and children[0].poll() == 0


@pytest.mark.parametrize(
    ("limit_name", "limit", "message"),
    [
        ("MAX_DIFF_BYTES", 24, "output exceeds"),
        ("MAX_CHANGED_PATHS", 1, "too many changed paths"),
    ],
)
def test_changed_paths_refuse_overflow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limit_name: str,
    limit: int,
    message: str,
) -> None:
    module = load_policy()
    monkeypatch.setattr(module, limit_name, limit, raising=False)

    def git(*arguments: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", *arguments],
            cwd=tmp_path,
            text=True,
            stderr=subprocess.PIPE,
        ).strip()

    git("init", "--quiet", "--template=")
    git("commit", "--quiet", "--allow-empty", "-m", "base")
    base = git("rev-parse", "HEAD")
    for name in ("first_synthetic_module.py", "second_synthetic_module.py"):
        (tmp_path / name).write_text(name, encoding="utf-8")
    git("add", "--", ".")
    git("commit", "--quiet", "-m", "head")
    head = git("rev-parse", "HEAD")
    event = {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}

    with pytest.raises(ValueError, match=message):
        module._changed_files(tmp_path, "pull_request", event)


def test_dependabot_changed_files_include_deletions_and_both_rename_paths(tmp_path: Path) -> None:
    """Catches deleted or renamed source paths disappearing from dependency-only scope."""
    module = load_policy()
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "src").mkdir()
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    (tmp_path / "src" / "deleted.py").write_text("VALUE = 1\n", encoding="utf-8")
    (tmp_path / "src" / "renamed.py").write_text("VALUE = 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "--quiet", "-m", "base"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()

    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3, "packages": {}}\n', encoding="utf-8")
    (tmp_path / "src" / "deleted.py").unlink()
    subprocess.run(
        ["git", "mv", "src/renamed.py", "requirements.txt"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "add", "--all"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "--quiet", "-m", "head"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()
    context = bot_context()
    context["checked_out_sha"] = head_sha
    pull_request = context["event"]["pull_request"]
    pull_request["base"]["sha"] = base_sha
    pull_request["head"]["sha"] = head_sha
    changed_files = module._changed_files(tmp_path, "pull_request", context["event"])

    assert set(changed_files) == {
        "package-lock.json",
        "requirements.txt",
        "src/deleted.py",
        "src/renamed.py",
    }
    assert module.evaluate(context)["dependabot_scope_digest"]
    context["changed_files"] = changed_files
    assert module.evaluate(context)["blocker"] == "dependabot-identity-or-scope-unverified"


def test_dependabot_scope_includes_unchanged_source_of_a_copied_dependency_path(
    tmp_path: Path,
) -> None:
    """Catches copying unchanged source bytes onto an allowed manifest path to evade scope proof."""
    module = load_policy()
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "unchanged.py").write_text("VALUE = 1\n", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "--quiet", "-m", "base"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()

    (tmp_path / "requirements.txt").write_bytes((tmp_path / "src" / "unchanged.py").read_bytes())
    subprocess.run(["git", "add", "requirements.txt"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "--quiet", "-m", "head"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()
    context = bot_context()
    context["checked_out_sha"] = head_sha
    pull_request = context["event"]["pull_request"]
    pull_request["base"]["sha"] = base_sha
    pull_request["head"]["sha"] = head_sha
    changed_files = module._changed_files(tmp_path, "pull_request", context["event"])

    assert changed_files == ["requirements.txt", "src/unchanged.py"]
    assert module.evaluate(context)["dependabot_scope_digest"]
    context["changed_files"] = changed_files
    assert module.evaluate(context)["blocker"] == "dependabot-identity-or-scope-unverified"


def test_policy_merge_group_binds_synthetic_sha_and_never_copies_ai_pass() -> None:
    """Catches PR-head provider success being relabeled onto a merge-group SHA."""
    module = load_policy()
    context = pull_request_context(
        event_name="merge_group",
        event={
            "merge_group": {"head_sha": "d" * 40, "base_sha": "e" * 40},
            "repository": {"id": 123},
            "sender": {"login": "github-merge-queue[bot]"},
        },
    )
    result = module.evaluate(context)
    assert result["head_sha"] == "d" * 40
    assert result["admitted"] is False
    assert result["blocker"] == "merge-group-ai-mapping-canary"


@pytest.mark.parametrize("event_name", ["push", "schedule"])
def test_policy_rejects_main_and_schedule_events(event_name: str) -> None:
    """Catches non-required continuous validation impersonating PR merge admission."""
    module = load_policy()
    with pytest.raises(ValueError, match="event"):
        module.evaluate(pull_request_context(event_name=event_name))


def test_bot_cli_binds_real_git_checkout_and_runner_identity(tmp_path: Path) -> None:
    target = tmp_path / "target"

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "-c", "commit.gpgsign=false", *args],
            cwd=target,
            text=True,
        ).strip()

    target.mkdir()
    git("init", "-q", "--template=")
    package = target / "package.json"
    revisions = []
    for version in (1, 2):
        package.write_text(json.dumps({"version": f"{version}.0.0"}), encoding="utf-8")
        git("add", "package.json")
        git("commit", "-qm", "revision")
        revisions.append(git("rev-parse", "HEAD"))
    context = bot_context()
    pr = context["event"]["pull_request"]
    pr["base"]["sha"], pr["head"]["sha"] = revisions
    event = tmp_path / "event.json"
    event.write_text(json.dumps(context["event"]), encoding="utf-8")
    output = tmp_path / "output"

    def run() -> dict[str, str]:
        output.write_text("", encoding="utf-8")
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                str(SCRIPT),
                "--event-path",
                str(event),
                "--target-root",
                str(target),
                "--github-output",
                str(output),
                *[
                    argument
                    for field in (
                        "event_name",
                        "workflow_repository",
                        "workflow_sha",
                        "workflow_ref",
                        "workflow_file_path",
                        "default_profile",
                    )
                    for argument in ("--" + field.replace("_", "-"), context[field])
                ],
            ],
            cwd=tmp_path,
            env={**os.environ, **context["runtime"]},
            check=True,
            capture_output=True,
        )
        return dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())

    original = run()
    assert original["admitted"] == "false" and len(original["dependabot_scope_digest"]) == 64
    context["runtime"]["GITHUB_TRIGGERING_ACTOR"] = "maintainer"
    assert run()["dependabot_scope_digest"] == ""
    context["runtime"]["GITHUB_TRIGGERING_ACTOR"] = DEPENDABOT_USER["login"]
    git("switch", "--detach", "-q", revisions[0])
    assert run()["dependabot_scope_digest"] == ""

    def observe(head: str, *, valid: bool) -> None:
        git("switch", "--detach", "-q", head)
        pr["head"]["sha"] = head
        event.write_text(json.dumps(context["event"]), encoding="utf-8")
        observed = run()
        assert observed["admitted"] == "false"
        assert bool(observed["dependabot_scope_digest"]) is valid

    base, first = revisions
    tree = git("rev-parse", first + "^{tree}")
    observe(git("commit-tree", tree, "-p", first, "-m", "stacked"), valid=False)
    observe(git("commit-tree", tree, "-p", base, "-p", first, "-m", "merge"), valid=False)
    git("switch", "--detach", "-q", base)
    git("update-index", "--chmod=+x", "package.json")
    executable = git("commit-tree", git("write-tree"), "-p", base, "-m", "mode change")
    git("read-tree", base)
    observe(executable, valid=False)


@pytest.mark.parametrize("operation", ["add", "modify", "copy", "rename", "delete", "mode", "link", "gitlink", "mixed"])
def test_dependency_inventory_uses_both_regular_blob_sides(tmp_path: Path, operation: str) -> None:
    module = load_policy()

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", *args],
            cwd=tmp_path,
            text=True,
            stderr=subprocess.PIPE,
        ).strip()

    git("init", "--quiet", "--template=")
    source, dest = "requirements.txt", "requirements-extra.txt"
    (tmp_path / source).write_bytes(b"sample==1\n")
    git("add", source)
    base = git("commit-tree", git("write-tree"), "-m", "base")
    oid = git("rev-parse", base + ":" + source)
    if operation == "mixed":
        git("config", "diff.ignoreSubmodules", "all")
        git("update-index", "--add", "--cacheinfo", "160000", base, "vendor")
        base = git("commit-tree", git("write-tree"), "-p", base, "-m", "vendor")
        git("update-index", "--cacheinfo", "160000", base, "vendor")
    if operation in {"copy", "rename", "add"}:
        (tmp_path / dest).write_bytes(b"other==2\n" if operation == "add" else b"sample==1\n")
        git("add", dest)
    if operation in {"rename", "delete"}:
        git("update-index", "--force-remove", source)
    if operation in {"modify", "mixed"}:
        (tmp_path / source).write_bytes(b"sample==2\n")
        git("add", source)
    if operation in {"mode", "link", "gitlink"}:
        mode = {"mode": "100755", "link": "120000", "gitlink": "160000"}[operation]
        git("update-index", "--cacheinfo", mode, base if operation == "gitlink" else oid, source)
    head = git("commit-tree", git("write-tree"), "-p", base, "-m", operation)
    context = bot_context()
    context["checked_out_sha"] = head
    pr = context["event"]["pull_request"]
    pr["base"]["sha"], pr["head"]["sha"] = base, head
    paths = module._changed_files(tmp_path, "pull_request", context["event"])
    context["changed_files"] = paths
    result = module.evaluate(context)
    assert result["admitted"] is False
    if operation in {"mode", "link", "gitlink", "mixed"}:
        expected_paths = [source, "vendor"] if operation == "mixed" else [source]
        assert module.git_changed_files(tmp_path, base, head) == expected_paths
        assert not result["dependabot_scope_digest"]
    else:
        expected = {"add": [dest], "copy": [dest, source], "rename": [dest, source]}.get(operation, [source])
        assert paths == sorted(expected)
        assert result["dependabot_scope_digest"]


def test_read_event_json_rejects_non_regular_oversized_and_duplicate_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_policy()
    dup = tmp_path / "dup.json"
    dup.write_text('{"a": 1, "a": 2}', encoding="utf-8")
    with pytest.raises(ValueError, match="repeats a JSON key"):
        module._read_event_json(dup)

    huge = tmp_path / "huge-int.json"
    huge.write_text('{"n":' + "9" * 200 + "}", encoding="utf-8")
    with pytest.raises(ValueError, match="malformed"):
        module._read_event_json(huge)

    shrunk = tmp_path / "shrunk.json"
    shrunk.write_text("{}", encoding="utf-8")
    real_fstat = os.fstat

    class StaleStat:
        def __init__(self, real: os.stat_result) -> None:
            self.st_mode = real.st_mode
            self.st_size = 16

    monkeypatch.setattr(module.os, "fstat", lambda fd: StaleStat(real_fstat(fd)))
    with pytest.raises(ValueError, match="changed during read"):
        module._read_event_json(shrunk)
    monkeypatch.undo()

    non_obj = tmp_path / "list.json"
    non_obj.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="malformed"):
        module._read_event_json(non_obj)

    folder = tmp_path / "event-dir"
    folder.mkdir()
    with pytest.raises(ValueError, match=r"regular file|unavailable"):
        module._read_event_json(folder)

    big = tmp_path / "big.json"
    big.write_bytes(b"{" + b" " * 64 + b"}")
    monkeypatch.setattr(module, "MAX_EVENT_BYTES", 32)
    with pytest.raises(ValueError, match="oversized"):
        module._read_event_json(big)

    if sys.platform != "win32":
        import signal

        real = tmp_path / "real.json"
        real.write_text("{}", encoding="utf-8")
        link = tmp_path / "link.json"
        link.symlink_to(real)
        pipe = tmp_path / "pipe.json"
        os.mkfifo(pipe)
        with pytest.raises(ValueError, match=r"unavailable|regular file"):
            module._read_event_json(link)

        class _FifoBlockedError(BaseException):
            pass

        def _timeout(_signum: int, _frame: object) -> None:
            raise _FifoBlockedError("FIFO read blocked")

        previous = signal.signal(signal.SIGALRM, _timeout)
        signal.alarm(5)
        try:
            with pytest.raises(ValueError, match="regular file"):
                module._read_event_json(pipe)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)


def test_bounded_git_refuses_missing_pipes_without_assert(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_policy()

    class BrokenProcess:
        stdout = None
        stderr = None
        returncode = 0
        pid = 0

        def poll(self) -> int:
            return 0

        def wait(self, timeout: float | None = None) -> int:
            return 0

    monkeypatch.setattr(module.subprocess, "Popen", lambda *a, **k: BrokenProcess())
    with pytest.raises(RuntimeError, match="pipes are unavailable"):
        module._bounded_git(["git", "status"], cwd=tmp_path, timeout=5, stdout_limit=64)


@pytest.mark.parametrize("bad_value", ["ok\ninjected=true", "ok\rinjected=true"])
def test_main_rejects_multiline_github_output_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_value: str
) -> None:
    module = load_policy()
    event = tmp_path / "event.json"
    event.write_text("{}", encoding="utf-8")
    output = tmp_path / "github_output"
    monkeypatch.setattr(
        module,
        "evaluate",
        lambda _ctx: {
            "head_sha": HEAD_SHA,
            "base_sha": BASE_SHA,
            "profile": "python",
            "concurrency_group": "g",
            "admitted": False,
            "blocker": bad_value,
            "draft": False,
            "native": False,
            "deterministic_status": "required",
            "security_status": "required",
            "security_extension_status": "required",
            "coverage_status": "required",
            "security_reason": "",
            "coverage_reason": "",
            "dependabot_scope_digest": "",
        },
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "merge_gate_policy.py",
            "--event-path",
            str(event),
            "--event-name",
            "pull_request",
            "--workflow-repository",
            "koios-ai/ci-platform",
            "--workflow-sha",
            PLATFORM_SHA,
            "--workflow-ref",
            f"koios-ai/ci-platform/.github/workflows/merge-gate-python-v1.yml@{PLATFORM_SHA}",
            "--workflow-file-path",
            ".github/workflows/merge-gate-python-v1.yml",
            "--default-profile",
            "python",
            "--github-output",
            str(output),
        ],
    )
    with pytest.raises(ValueError, match="line break"):
        module.main()
    assert not output.exists()


def test_append_github_output_rejects_non_regular_target(tmp_path: Path) -> None:
    module = load_policy()
    folder = tmp_path / "out-dir"
    folder.mkdir()
    with pytest.raises(ValueError, match=r"regular file|unavailable"):
        module._append_github_output(folder, ["ok=true\n"])
    if sys.platform != "win32":
        real = tmp_path / "real-out"
        real.write_text("", encoding="utf-8")
        link = tmp_path / "link-out"
        link.symlink_to(real)
        with pytest.raises(ValueError, match=r"regular file|unavailable"):
            module._append_github_output(link, ["ok=true\n"])
        assert real.read_text(encoding="utf-8") == ""


def test_append_github_output_without_nofollow_uses_excl_and_verifies_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_policy()
    monkeypatch.delattr(module.os, "O_NOFOLLOW", raising=False)
    fresh = tmp_path / "fresh_output"
    seen_flags: list[int] = []
    real_open = os.open

    def capture_open(path: object, flags: int, *args: object) -> int:
        seen_flags.append(flags)
        return real_open(path, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(module.os, "open", capture_open)
    module._append_github_output(fresh, ["created=true\n"])
    assert seen_flags[-1] & os.O_EXCL
    assert fresh.read_bytes() == b"created=true\n"

    # Simulate file replacement between preliminary lstat() and os.open().
    real_fstat = os.fstat

    class ReplacedStat:
        def __init__(self, real: os.stat_result) -> None:
            self.st_mode = real.st_mode
            self.st_dev = real.st_dev
            self.st_ino = real.st_ino + 1
            self.st_size = real.st_size

    monkeypatch.setattr(module.os, "fstat", lambda fd: ReplacedStat(real_fstat(fd)))
    with pytest.raises(ValueError, match="changed during open"):
        module._append_github_output(fresh, ["after=true\n"])
    assert fresh.read_bytes() == b"created=true\n"


def test_append_github_output_handles_short_writes_and_closes_fd_on_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_policy()
    target = tmp_path / "github_output"
    target.write_bytes(b"")
    opened: list[int] = []
    closed: list[int] = []
    real_open = os.open
    real_write = os.write
    real_close = os.close

    def track_open(path: object, flags: int, *args: object) -> int:
        fd = real_open(path, flags, *args)  # type: ignore[arg-type]
        opened.append(fd)
        return fd

    def track_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    def short_write(fd: int, data: object) -> int:
        return real_write(fd, bytes(data)[:2])  # type: ignore[arg-type]

    monkeypatch.setattr(module.os, "open", track_open)
    monkeypatch.setattr(module.os, "close", track_close)
    monkeypatch.setattr(module.os, "write", short_write)
    module._append_github_output(target, ["a=1\n", "beta=two\n"])
    assert target.read_bytes() == b"a=1\nbeta=two\n"
    assert closed == opened

    calls = 0

    def zero_after_partial(fd: int, data: object) -> int:
        nonlocal calls
        calls += 1
        if calls == 1:
            return real_write(fd, bytes(data)[:3])  # type: ignore[arg-type]
        return 0

    monkeypatch.setattr(module.os, "write", zero_after_partial)
    with pytest.raises(ValueError, match="write failed"):
        module._append_github_output(target, ["gamma=three\n"])
    assert closed == opened
    assert target.read_bytes() == b"a=1\nbeta=two\n"

    calls = 0

    def error_after_partial(fd: int, data: object) -> int:
        nonlocal calls
        calls += 1
        if calls == 1:
            return real_write(fd, bytes(data)[:3])  # type: ignore[arg-type]
        raise OSError("simulated write error")

    monkeypatch.setattr(module.os, "write", error_after_partial)
    with pytest.raises(OSError, match="simulated write error"):
        module._append_github_output(target, ["delta=four\n"])
    assert closed == opened
    assert target.read_bytes() == b"a=1\nbeta=two\n"

    if sys.platform != "win32":
        assert module.fcntl is not None
        events: list[tuple[str, int]] = []
        real_flock = module.fcntl.flock
        real_fstat = os.fstat
        real_ftruncate = os.ftruncate

        def trace_flock(fd: int, operation: int) -> None:
            # Simulate another writer appending right before LOCK_EX is granted.
            with target.open("ab") as concurrent:
                concurrent.write(b"peer=1\n")
            events.append(("flock", operation))
            real_flock(fd, operation)

        def trace_fstat(fd: int) -> os.stat_result:
            result = real_fstat(fd)
            events.append(("fstat", result.st_size))
            return result

        def trace_ftruncate(fd: int, length: int) -> None:
            events.append(("ftruncate", length))
            real_ftruncate(fd, length)

        def trace_close(fd: int) -> None:
            events.append(("close", fd))
            track_close(fd)

        calls = 0
        monkeypatch.setattr(module.fcntl, "flock", trace_flock)
        monkeypatch.setattr(module.os, "fstat", trace_fstat)
        monkeypatch.setattr(module.os, "ftruncate", trace_ftruncate)
        monkeypatch.setattr(module.os, "close", trace_close)
        monkeypatch.setattr(module.os, "write", error_after_partial)

        with pytest.raises(OSError, match="simulated write error"):
            module._append_github_output(target, ["epsilon=five\n"])
        expected_after_peer = b"a=1\nbeta=two\npeer=1\n"
        assert target.read_bytes() == expected_after_peer
        names = [name for name, _ in events]
        assert names == ["fstat", "flock", "fstat", "ftruncate", "close"]
        assert events[1] == ("flock", module.fcntl.LOCK_EX)
        assert events[2] == ("fstat", len(expected_after_peer))
        assert events[3] == ("ftruncate", len(expected_after_peer))
