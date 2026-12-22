from __future__ import annotations

import copy
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "policy_non_regression.py"


def load_module(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(SCRIPT.parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


def sample_policy() -> dict[str, Any]:
    return {
        "version": 1,
        "test_roots": ["tests"],
        "marker_exclusions": ["slow"],
        "registered_markers": ["slow"],
        "disabled_plugins": ["benchmark"],
        "coverage_sources": ["src"],
        "protected_support_files": ["tests/conftest.py"],
        "critical_tests": {
            "leakage": ["tests/test_leakage.py"],
            "lineage": ["tests/test_lineage.py"],
            "model": ["tests/test_model.py"],
            "parity": ["tests/test_parity.py"],
            "schema": ["tests/test_schema.py"],
        },
        "unexpected_skip_policy": "fail",
    }


def materialize(root: Path) -> None:
    (root / "src").mkdir()
    (root / "tests").mkdir()
    (root / "tests" / "conftest.py").write_text("# protected support\n", encoding="utf-8")
    for relative in (
        "tests/test_leakage.py",
        "tests/test_lineage.py",
        "tests/test_model.py",
        "tests/test_parity.py",
        "tests/test_schema.py",
        "tests/test_new_schema.py",
    ):
        (root / relative).write_text(
            "def test_placeholder():\n    assert True\n",
            encoding="utf-8",
        )


def policy_bytes(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def quality_bytes(
    *,
    global_floor: int = 50,
    diff_floor: int = 95,
    critical_floor: int = 95,
    critical_paths: str = "[src/training/]",
    group_floor: int = 45,
) -> bytes:
    return f"""\
coverage:
  global_floor: {global_floor}
  diff_floor: {diff_floor}
  critical_patch:
    target: {critical_floor}
    paths: {critical_paths}
  path_groups:
    src/training: {{floor: {group_floor}, target: 85}}
data_quality:
  pull_request_fixture_required: true
docstrings: {{}}
""".encode()


def test_test_policy_rejects_root_source_and_critical_manifest_weakening(
    tmp_path: Path,
) -> None:
    module = load_module("policy_non_regression_test_manifest")
    materialize(tmp_path)
    base = sample_policy()

    for mutation, message in (
        ({"test_roots": []}, "test_roots|outside"),
        ({"coverage_sources": []}, "coverage_sources"),
        (
            {
                "critical_tests": {
                    **base["critical_tests"],
                    "schema": [],
                }
            },
            "critical_tests.schema",
        ),
        ({"marker_exclusions": ["slow", "external"]}, "marker_exclusions"),
        (
            {
                "marker_exclusions": [],
                "registered_markers": [],
            },
            "registered_markers",
        ),
        ({"protected_support_files": []}, "protected_support_files"),
    ):
        head = json.loads(json.dumps(base))
        head.update(mutation)
        with pytest.raises(ValueError, match=message):
            module.validate_test_policy_non_regression(
                policy_bytes(base),
                policy_bytes(head),
                root=tmp_path,
            )


def test_test_and_coverage_policy_ratchets_are_permitted(tmp_path: Path) -> None:
    module = load_module("policy_non_regression_ratchet")
    materialize(tmp_path)
    base = sample_policy()
    head = json.loads(json.dumps(base))
    head["critical_tests"]["schema"].append("tests/test_new_schema.py")
    head["marker_exclusions"] = []

    module.validate_test_policy_non_regression(
        policy_bytes(base),
        policy_bytes(head),
        root=tmp_path,
    )
    module.validate_quality_debt_non_regression(
        quality_bytes(),
        quality_bytes(
            global_floor=55,
            diff_floor=97,
            critical_floor=98,
            critical_paths="[src/training/, src/inference/]",
            group_floor=50,
        ),
    )


@pytest.mark.parametrize(
    ("head", "message"),
    [
        (quality_bytes(global_floor=49), "global_floor"),
        (quality_bytes(diff_floor=94), "diff_floor"),
        (quality_bytes(critical_floor=94), "critical_patch.target"),
        (quality_bytes(critical_paths="[src/inference/]"), "critical_patch.paths"),
        (quality_bytes(group_floor=44), "path_groups.src/training.floor"),
        (
            quality_bytes().replace(
                b"  pull_request_fixture_required: true",
                b"  pull_request_fixture_required: false",
            ),
            "pull_request_fixture_required",
        ),
    ],
)
def test_quality_debt_floor_and_hook_weakening_is_rejected(
    head: bytes,
    message: str,
) -> None:
    module = load_module(f"policy_non_regression_quality_{message}")
    with pytest.raises(ValueError, match=message):
        module.validate_quality_debt_non_regression(quality_bytes(), head)


def test_protected_pyproject_tool_configuration_is_compared_separately() -> None:
    module = load_module("policy_non_regression_pyproject")
    base = b"""\
[project]
name = "example"
dependencies = ["one"]
[tool.ruff.lint]
select = ["E", "F"]
"""
    dependency_only = base.replace(b'"one"', b'"two"')
    weakened = base.replace(b'["E", "F"]', b'["E"]')

    assert module._protected_pyproject_tools(base) == module._protected_pyproject_tools(dependency_only)
    assert module._protected_pyproject_tools(base) != module._protected_pyproject_tools(weakened)


def test_coderabbit_configuration_is_exact_protected_policy() -> None:
    module = load_module("policy_non_regression_coderabbit")
    assert ".coderabbit.yaml" in module.EXACT_PROTECTED_CONFIGS


@pytest.mark.parametrize("change", ["add", "delete", "replace"])
def test_npm_scope_changes_require_a_migration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    module = load_module("policy_non_regression_npm")
    name = ".github/ci-platform-deepsource-npm.toml"
    original = b'version = 1\n[targets]\n"package.json" = "demo1"\n'
    monkeypatch.setattr(
        module,
        "_git_blob",
        lambda root, sha, path, required: original if path == name and change != "add" else None,
    )
    if change != "delete":
        (tmp_path / name).parent.mkdir()
        (tmp_path / name).write_bytes(b"version = 1\n[targets]\n")
    with pytest.raises(ValueError, match="audited platform migration"):
        module.validate_protected_configs(tmp_path, "d" * 40)


def test_head_policy_behind_a_symbolic_link_is_rejected(tmp_path: Path) -> None:
    module = load_module("policy_non_regression_symlink")
    root = tmp_path.resolve()
    (root / "real").mkdir()
    (root / "real" / "ci-platform-test-policy.json").write_text("{}", encoding="utf-8")
    (root / ".github").symlink_to("real")
    (root / "ruff.toml").symlink_to("real/ci-platform-test-policy.json")
    for relative in (module.TEST_POLICY_PATH, "ruff.toml"):
        with pytest.raises(ValueError, match="symbolic link"):
            module._head_blob(root, relative, required=False)


@pytest.mark.parametrize("gate", sorted((ROOT / ".github/workflows").glob("merge-gate*-v1.yml")), ids=lambda p: p.stem)
@pytest.mark.parametrize("mutation", ["remove", "ignore", "condition", "head", "late", "shell"])
def test_every_gate_enforces_the_policy_floor_first(gate: Path, mutation: str) -> None:
    sys.path.insert(0, str(SCRIPT.parent))
    try:
        import validate_ci_platform_v1 as validator
    finally:
        sys.path.pop(0)
    jobs = yaml.safe_load(gate.read_text(encoding="utf-8"))["jobs"]
    validator._check_profile_lanes(jobs)
    steps = jobs["deterministic"]["steps"]
    index = steps.index(validator.POLICY_NON_REGRESSION_STEP)
    step = steps[index] = copy.deepcopy(steps[index])
    if mutation == "remove":
        steps.pop(index)
    elif mutation == "ignore":
        step["continue-on-error"] = True
    elif mutation == "condition":
        step["if"] = "false"
    elif mutation == "head":
        step["env"]["BASE_SHA"] = "${{ needs.fast-scope.outputs.head_sha }}"
    elif mutation == "late":
        steps.append(steps.pop(index))
    else:
        step["run"] += " || true"
    with pytest.raises(ValueError, match="policy floor"):
        validator._check_profile_lanes(jobs)


@pytest.mark.parametrize("weaken", [False, True])
def test_gate_command_compares_the_head_with_the_protected_base(tmp_path: Path, weaken: bool) -> None:
    """Run the exact command of the generated Python gate against a real checkout."""
    target = tmp_path / "target"
    (target / ".github").mkdir(parents=True)
    (tmp_path / "platform").symlink_to(ROOT)
    materialize(target)
    policy = sample_policy()
    environment = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}

    def commit() -> str:
        (target / ".github/ci-platform-test-policy.json").write_text(json.dumps(policy), encoding="utf-8")
        for arguments in (
            ["init", "--quiet"],
            ["add", "."],
            ["-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-qm", "x", "--allow-empty"],
        ):
            subprocess.run(["git", *arguments], cwd=target, check=True, env=environment)
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True, env=environment).strip()

    base = commit()
    if weaken:
        policy["critical_tests"]["leakage"] = []
    commit()
    gate = yaml.safe_load((ROOT / ".github/workflows/merge-gate-python-v1.yml").read_text(encoding="utf-8"))
    step = next(item for item in gate["jobs"]["deterministic"]["steps"] if "non-regression" in item.get("name", ""))
    environment |= {"BASE_SHA": base, "RUNNER_TEMP": str(tmp_path / "runner")}
    environment["PATH"] = f"{Path(sys.executable).parent}{os.pathsep}{environment['PATH']}"
    result = subprocess.run(["bash", "-c", step["run"]], cwd=target, capture_output=True, text=True, env=environment)
    assert (result.returncode != 0) is weaken, result.stderr
    if weaken:
        assert "critical_tests.leakage removed protected entries" in result.stderr
