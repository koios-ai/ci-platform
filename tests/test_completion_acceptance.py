"""The coverage lane opens only when the protected base accepted the known limit."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "completion_acceptance.py"
POLICY = ".github/ci-platform-test-policy.json"
LIMIT = "in-process-test-completion"
NONCE = "5a" * 32
ENTRY = {"id": LIMIT, "authorization": NONCE}
REPOSITORY_ID = "42"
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
    """Build a target next to a platform copy that authorizes the synthetic repository."""
    platform = tmp_path / "platform"
    shutil.copytree(ROOT / "scripts", platform / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))
    commitment = load("completion_acceptance").commitment(REPOSITORY_ID, NONCE)
    contract["x-first-release"]["accepted_limits"][0]["authorized_commitments"] = [commitment]
    (platform / "contract").mkdir()
    (platform / "contract/v1.json").write_text(json.dumps(contract), encoding="utf-8")
    root = tmp_path / "target"
    for relative in (".github", "tests", "src"):
        (root / relative).mkdir(parents=True)
    (root / "tests/test_sample.py").write_text("def test_sample():\n    assert True\n", encoding="utf-8")
    (root / "src/sample.py").write_text("VALUE = 1\n", encoding="utf-8")
    git(root, "init", "--quiet")
    return root


def run(
    target: Path, base: str, profile: str = "python", repository_id: str = REPOSITORY_ID
) -> subprocess.CompletedProcess[str]:
    script = target.parent / "platform/scripts" / SCRIPT.name
    command = [sys.executable, "-E", "-s", "-B", str(script)]
    command += ["--root", str(target), "--base-sha", base, "--profile", profile]
    environment = {**os.environ, "GITHUB_REPOSITORY_ID": repository_id}
    return subprocess.run(command, cwd=target, text=True, capture_output=True, check=False, env=environment)


def test_coverage_stays_closed_until_the_protected_base_accepts_the_limit(target: Path) -> None:
    refused = commit(target, policy())
    # The pull request head adds the acceptance, but only the base counts.
    accepted = commit(target, policy(ENTRY))
    closed = run(target, refused)
    assert closed.returncode == 1
    assert "has not accepted" in closed.stderr
    opened = run(target, accepted)
    assert opened.returncode == 0, opened.stderr
    assert json.loads(opened.stdout)["accepted_limit"] == LIMIT


@pytest.mark.parametrize("profile", ["baseline", "node", "powershell", "critical-ml", "", "Python"])
def test_no_other_profile_can_accept_the_limit(target: Path, profile: str) -> None:
    result = run(target, commit(target, policy(ENTRY)), profile)
    assert result.returncode == 1
    assert "only for the python profile" in result.stderr
    if profile in {"baseline", "node", "powershell", "critical-ml"}:
        module = load("test_policy")
        with pytest.raises(ValueError, match="only the python profile"):
            module.validate_profile_policy(module.validate_test_policy(policy(ENTRY)), profile)


@pytest.mark.parametrize("base", ["", "main", "0" * 40, "--help"])
def test_an_unreadable_protected_base_stays_closed(target: Path, base: str) -> None:
    commit(target, policy(ENTRY))
    assert run(target, base).returncode != 0


@pytest.mark.parametrize("repository_id", ["43", "", "0", "042", "42 ", "main"])
def test_no_other_repository_can_use_the_authorization(target: Path, repository_id: str) -> None:
    """Catches a consumer that copies the policy entry of the authorized one."""
    result = run(target, commit(target, policy(ENTRY)), repository_id=repository_id)
    assert result.returncode == 1
    assert "authorize this repository" in result.stderr or "identity is malformed" in result.stderr


def test_another_nonce_or_an_empty_authorization_stays_closed(target: Path) -> None:
    base = commit(target, policy({**ENTRY, "authorization": "5b" * 32}))
    assert "does not authorize" in run(target, base).stderr
    base = commit(target, policy(ENTRY))
    assert run(target, base).returncode == 0
    path = target.parent / "platform/contract/v1.json"
    contract = json.loads(path.read_text(encoding="utf-8"))
    (limit,) = contract["x-first-release"]["accepted_limits"]
    for value in ([], None, ["x"], limit["authorized_commitments"] * 2):
        limit["authorized_commitments"] = value
        path.write_text(json.dumps(contract), encoding="utf-8")
        assert run(target, base).returncode == 1


@pytest.mark.parametrize(
    "value",
    [
        True,
        LIMIT,
        None,
        {},
        [True],
        [LIMIT],
        [ENTRY, ENTRY],
        [{**ENTRY, "id": "other"}],
        [{**ENTRY, "authorization": "5A" * 32}],
        [{**ENTRY, "authorization": None}],
        [{**ENTRY, "note": "x"}],
        [{"id": LIMIT}],
    ],
)
def test_malformed_acceptance_is_rejected(value: object) -> None:
    module = load("test_policy")
    with pytest.raises(ValueError, match="accepted"):
        module.validate_test_policy({**policy(), "accepted_limits": value})


def test_absent_and_empty_acceptance_keep_the_existing_digest() -> None:
    module = load("test_policy")
    plain = module.validate_test_policy(policy())
    assert "accepted_limits" not in plain
    assert module.validate_test_policy({**policy(), "accepted_limits": []}) == plain
    accepted = module.validate_test_policy(policy(ENTRY))
    assert module.canonical_policy_digest(accepted) != module.canonical_policy_digest(plain)


def test_a_pull_request_can_withdraw_but_never_add_the_acceptance(target: Path) -> None:
    module = load("policy_non_regression")
    plain, accepted = (json.dumps(policy(*limits)).encode() for limits in ((), (ENTRY,)))
    module.validate_test_policy_non_regression(accepted, plain, root=target)
    module.validate_test_policy_non_regression(accepted, accepted, root=target)
    with pytest.raises(ValueError, match="accepted_limits were added or changed"):
        module.validate_test_policy_non_regression(plain, accepted, root=target)


def test_schema_offers_the_same_single_limit_as_the_reader() -> None:
    schema = json.loads((ROOT / "contract/test-policy-v1.schema.json").read_text(encoding="utf-8"))
    field = schema["properties"]["accepted_limits"]
    assert "accepted_limits" not in schema["required"]
    assert field["items"]["properties"]["id"]["const"] == load("test_policy").IN_PROCESS_COMPLETION_LIMIT
    assert field["items"]["additionalProperties"] is False
    assert (field["maxItems"], field["uniqueItems"]) == (1, True)
    nonce = field["items"]["properties"]["authorization"]
    jsonschema.validate("5a" * 32, nonce)
    for value in ("5a" * 32 + "\n", "5a" * 31, "5A" * 32):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(value, nonce)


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
    assert len(limit["authorized_commitments"]) == 1
    for change in ({"maximum_consumers": 2}, {"authorized_commitments": [*limit["authorized_commitments"], "0" * 64]}):
        contract["x-first-release"]["accepted_limits"] = [{**limit, **change}]
        with pytest.raises(ValueError, match="first release scope"):
            load("first_release_scope").validate_first_release_scope(contract)


def test_acceptance_script_ignores_modules_in_the_target(target: Path) -> None:
    base = commit(target, policy())
    shutil.copy(SCRIPT, target / "completion_acceptance.py")
    (target / "test_policy.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    (target / "json.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    assert run(target, base).returncode == 1


@pytest.mark.parametrize("bad_max", [True, 1.0, 0, 2, None, "1"])
def test_authorized_commitments_requires_exact_integer_maximum_consumers(tmp_path: Path, bad_max: Any) -> None:
    module = load("completion_acceptance")
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))
    contract["x-first-release"]["accepted_limits"][0]["maximum_consumers"] = bad_max
    path = tmp_path / "v1.json"
    path.write_text(json.dumps(contract), encoding="utf-8")
    with pytest.raises(ValueError, match="maximum_consumers"):
        module.authorized_commitments(path)


@pytest.mark.parametrize("malformed_entry", [None, "bad", {}, {"id": ""}, {"id": 123}])
def test_authorized_commitments_rejects_malformed_sibling_limit_entries(
    tmp_path: Path,
    malformed_entry: Any,
) -> None:
    module = load("completion_acceptance")
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))
    contract["x-first-release"]["accepted_limits"].append(malformed_entry)
    path = tmp_path / "v1.json"
    path.write_text(json.dumps(contract), encoding="utf-8")
    with pytest.raises(ValueError, match="malformed accepted_limits entry"):
        module.authorized_commitments(path)


def test_authorized_commitments_rejects_duplicate_keys_non_regular_symlink_and_oversized_contract(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load("completion_acceptance")
    valid_path = tmp_path / "valid.json"
    valid_path.write_bytes((ROOT / "contract/v1.json").read_bytes())
    assert len(module.authorized_commitments(valid_path)) == 1

    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text(
        '{"x-first-release": {"accepted_limits": [{"id": "in-process-test-completion", '
        '"maximum_consumers": 1, "maximum_consumers": 1, "authorized_commitments": []}]} }',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate JSON key"):
        module.authorized_commitments(duplicate)

    nan_file = tmp_path / "nan.json"
    nan_file.write_text('{"x-first-release": NaN}', encoding="utf-8")
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        module.authorized_commitments(nan_file)

    empty = tmp_path / "empty.json"
    empty.write_bytes(b"")
    with pytest.raises(ValueError, match="empty or exceeds"):
        module.authorized_commitments(empty)

    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_CONTRACT_BYTES", 32)
        with pytest.raises(ValueError, match="empty or exceeds"):
            module.authorized_commitments(valid_path)

    directory = tmp_path / "contract_dir"
    directory.mkdir()
    with pytest.raises(ValueError, match=r"missing or (?:not a regular file|unreadable)"):
        module.authorized_commitments(directory)

    original_is_symlink = Path.is_symlink
    with monkeypatch.context() as patch:
        patch.setattr(Path, "is_symlink", lambda self: self == valid_path or original_is_symlink(self))
        with pytest.raises(ValueError, match="missing or not a regular file"):
            module.authorized_commitments(valid_path)

    if sys.platform != "win32":
        link = tmp_path / "link.json"
        link.symlink_to(valid_path)
        with pytest.raises(ValueError, match="missing or not a regular file"):
            module.authorized_commitments(link)
        with monkeypatch.context() as patch:
            patch.setattr(Path, "is_symlink", lambda _self: False)
            with pytest.raises(ValueError, match="missing or not a regular file"):
                module.authorized_commitments(link)

    # Reparse-point check and lstat/fstat swap check (also protects Windows where O_NOFOLLOW is absent).
    with monkeypatch.context() as patch:
        patch.setattr(module, "_is_reparse_point", lambda _meta: True)
        with pytest.raises(ValueError, match="missing or not a regular file"):
            module.authorized_commitments(valid_path)

    other_path = tmp_path / "other.json"
    other_path.write_bytes(valid_path.read_bytes())
    original_open = module.os.open
    closed_fds: list[int] = []
    original_close = module.os.close

    def swapped_open(path: Any, flags: int) -> int:
        return original_open(other_path if Path(path) == valid_path else path, flags)

    def tracking_close(fd: int) -> None:
        closed_fds.append(fd)
        original_close(fd)

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "open", swapped_open)
        patch.setattr(module.os, "close", tracking_close)
        with pytest.raises(ValueError, match="missing or not a regular file"):
            module.authorized_commitments(valid_path)
    assert len(closed_fds) == 1

    # Boundary-size acceptance and short-read chunking.
    exact_size = valid_path.stat().st_size
    original_read = module.os.read
    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_CONTRACT_BYTES", exact_size)
        patch.setattr(module.os, "read", lambda fd, count: original_read(fd, min(count, 17)))
        assert len(module.authorized_commitments(valid_path)) == 1
    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_CONTRACT_BYTES", exact_size - 1)
        with pytest.raises(ValueError, match="empty or exceeds"):
            module.authorized_commitments(valid_path)
