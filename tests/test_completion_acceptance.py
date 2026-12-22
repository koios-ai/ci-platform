"""The coverage lane opens only when the protected base accepted the known limit."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "completion_acceptance.py"
POLICY = ".github/ci-platform-test-policy.json"
LIMIT = "in-process-test-completion"
GATES = sorted((ROOT / ".github/workflows").glob("merge-gate*-v1.yml"))


def load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


def policy(*limits: object) -> dict[str, Any]:
    value: dict[str, Any] = {
        "version": 1,
        "test_roots": ["tests"],
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "coverage_sources": ["src"],
        "protected_support_files": [],
        "critical_tests": {key: [] for key in ("leakage", "lineage", "model", "parity", "schema")},
        "unexpected_skip_policy": "fail",
    }
    return {**value, "accepted_limits": list(limits)} if limits else value


def git(root: Path, *arguments: str) -> str:
    identity = ("-c", "user.name=CI", "-c", "user.email=ci@example.invalid")
    return subprocess.check_output(["git", *identity, *arguments], cwd=root, text=True).strip()


def commit(root: Path, value: dict[str, Any]) -> str:
    (root / POLICY).write_text(json.dumps(value), encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "--quiet", "--allow-empty", "-m", "policy")
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def target(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    for relative in (".github", "tests", "src"):
        (root / relative).mkdir(parents=True)
    (root / "tests/test_sample.py").write_text("def test_sample():\n    assert True\n", encoding="utf-8")
    (root / "src/sample.py").write_text("VALUE = 1\n", encoding="utf-8")
    git(root, "init", "--quiet")
    return root


def run(target: Path, base: str, profile: str = "python") -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-E", "-s", "-B", str(SCRIPT)]
    command += ["--root", str(target), "--base-sha", base, "--profile", profile]
    return subprocess.run(command, cwd=target, text=True, capture_output=True, check=False)


def test_coverage_stays_closed_until_the_protected_base_accepts_the_limit(target: Path) -> None:
    refused = commit(target, policy())
    # The pull request head adds the acceptance, but only the base counts.
    accepted = commit(target, policy(LIMIT))
    closed = run(target, refused)
    assert closed.returncode == 1
    assert "has not accepted" in closed.stderr
    opened = run(target, accepted)
    assert opened.returncode == 0, opened.stderr
    assert json.loads(opened.stdout)["accepted_limit"] == LIMIT


@pytest.mark.parametrize("profile", ["baseline", "node", "powershell", "critical-ml", "", "Python"])
def test_no_other_profile_can_accept_the_limit(target: Path, profile: str) -> None:
    result = run(target, commit(target, policy(LIMIT)), profile)
    assert result.returncode == 1
    assert "only for the python profile" in result.stderr
    if profile in {"baseline", "node", "powershell", "critical-ml"}:
        module = load("test_policy")
        with pytest.raises(ValueError, match="only the python profile"):
            module.validate_profile_policy(module.validate_test_policy(policy(LIMIT)), profile)


@pytest.mark.parametrize("base", ["", "main", "0" * 40, "--help"])
def test_an_unreadable_protected_base_stays_closed(target: Path, base: str) -> None:
    commit(target, policy(LIMIT))
    assert run(target, base).returncode != 0


@pytest.mark.parametrize("value", [True, LIMIT, None, {}, [True], ["other"], [LIMIT, LIMIT], [LIMIT, "other"]])
def test_malformed_acceptance_is_rejected(value: object) -> None:
    module = load("test_policy")
    with pytest.raises(ValueError, match="accepted"):
        module.validate_test_policy({**policy(), "accepted_limits": value})


def test_absent_and_empty_acceptance_keep_the_existing_digest() -> None:
    module = load("test_policy")
    plain = module.validate_test_policy(policy())
    assert "accepted_limits" not in plain
    assert module.validate_test_policy({**policy(), "accepted_limits": []}) == plain
    accepted = module.validate_test_policy(policy(LIMIT))
    assert module.canonical_policy_digest(accepted) != module.canonical_policy_digest(plain)


def test_a_pull_request_can_withdraw_but_never_add_the_acceptance(target: Path) -> None:
    module = load("policy_non_regression")
    plain, accepted = (json.dumps(policy(*limits)).encode() for limits in ((), (LIMIT,)))
    module.validate_test_policy_non_regression(accepted, plain, root=target)
    module.validate_test_policy_non_regression(accepted, accepted, root=target)
    with pytest.raises(ValueError, match="accepted_limits added weakening entries"):
        module.validate_test_policy_non_regression(plain, accepted, root=target)


def test_schema_offers_the_same_single_limit_as_the_reader() -> None:
    schema = json.loads((ROOT / "contract/test-policy-v1.schema.json").read_text(encoding="utf-8"))
    field = schema["properties"]["accepted_limits"]
    assert "accepted_limits" not in schema["required"]
    assert {field["items"]["const"]} == load("test_policy").ACCEPTED_LIMIT_ALLOWLIST
    assert (field["maxItems"], field["uniqueItems"]) == (1, True)


@pytest.mark.parametrize("gate", GATES, ids=lambda path: path.stem)
@pytest.mark.parametrize("mutation", ["remove", "ignore", "condition", "head", "shell", "trailing"])
def test_validator_rejects_a_weakened_acceptance_step(tmp_path: Path, gate: Path, mutation: str) -> None:
    validator = load("validate_ci_platform_v1")
    jobs = yaml.safe_load(gate.read_text(encoding="utf-8"))["jobs"]
    validator._check_runtime_lanes(jobs)
    steps = jobs["coverage"]["steps"]
    step = steps[-1]
    if mutation == "remove":
        steps.pop()
    elif mutation == "ignore":
        step["continue-on-error"] = True
    elif mutation == "condition":
        step["if"] = "false"
    elif mutation == "head":
        step["env"]["BASE_SHA"] = "${{ needs.fast-scope.outputs.head_sha }}"
    elif mutation == "shell":
        step["run"] += " || true"
    else:
        steps.append({"name": "Later", "run": "true"})
    with pytest.raises(ValueError, match="completion acceptance"):
        validator._check_runtime_lanes(jobs)


def test_the_limit_closes_no_blocker_and_names_one_consumer_at_most() -> None:
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))
    (limit,) = contract["x-first-release"]["accepted_limits"]
    assert (limit["id"], limit["maximum_consumers"], limit["closes_blockers"]) == (LIMIT, 1, [])
    assert "untrusted-runtime-evidence-hosted-canary" in contract["x-first-release"]["required_before_release"]
    load("first_release_scope").validate_first_release_scope(contract)
    limit["maximum_consumers"] = 2
    with pytest.raises(ValueError, match="first release scope"):
        load("first_release_scope").validate_first_release_scope(contract)


def test_acceptance_script_ignores_modules_in_the_target(target: Path) -> None:
    base = commit(target, policy())
    shutil.copy(SCRIPT, target / "completion_acceptance.py")
    (target / "test_policy.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    (target / "json.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    assert run(target, base).returncode == 1
