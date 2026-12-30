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
        ({"test_roots": ["tests", "src"]}, "overlap"),
        ({"coverage_sources": [*base["coverage_sources"], "tests"]}, "overlap"),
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


FLOORS = "coverage:\n  global_floor: {0}\n  diff_floor: {1}\n  critical_patch: {{target: {1}, paths: {2}}}\n"


class Target:
    """A real repository checkout next to the platform, driven like the hosted gate."""

    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path / "target"
        (self.root / ".github").mkdir(parents=True)
        materialize(self.root)
        self.write(".github/ci-platform-test-policy.json", json.dumps(sample_policy()))
        clean = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
        self.environment = {**clean, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
        self.git("init", "--quiet")
        self.output = tmp_path / "runner/summary.json"

    def write(self, name: str, content: str | bytes) -> None:
        raw = content.encode() if isinstance(content, str) else content
        (self.root / name).write_bytes(raw)

    def git(self, *arguments: str) -> str:
        command = ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", *arguments]
        return subprocess.check_output(command, cwd=self.root, text=True, env=self.environment).strip()

    def commit(self) -> str:
        """Commit, then check out again so that the target's attributes apply."""
        self.git("add", "--all")
        self.git("commit", "--quiet", "--allow-empty", "-m", "x")
        self.git("rm", "-r", "--quiet", "--cached", ".")
        self.git("reset", "--quiet", "--hard")
        return self.git("rev-parse", "HEAD")

    def compare(self, base: str, head: str) -> subprocess.CompletedProcess[str]:
        command = [sys.executable, "-E", "-s", "-B", str(SCRIPT), "--base-sha", base, "--head-sha", head]
        return subprocess.run(
            [*command, "--output", str(self.output)],
            cwd=self.root,
            check=False,
            capture_output=True,
            text=True,
            env=self.environment,
        )


@pytest.fixture
def target(tmp_path: Path) -> Target:
    return Target(tmp_path)


@pytest.mark.parametrize(("floors", "accepted"), [((0, 0), False), ((49, 95), False), ((50, 95), True)])
def test_a_first_quality_file_must_not_fall_below_the_defaults(
    target: Target, floors: tuple[int, int], accepted: bool
) -> None:
    base = target.commit()
    paths = load_module("policy_non_regression_defaults").load_policy(None).critical_paths
    target.write("quality_debt.yml", FLOORS.format(*floors, json.dumps(paths)))
    result = target.compare(base, target.commit())
    assert (result.returncode == 0) is accepted, result.stderr
    assert accepted or "decreased from" in result.stderr


@pytest.mark.parametrize(("tool", "accepted"), [("", True), ("[tool.example]\n", True), ("[tool.ruff]\n", False)])
def test_a_first_pyproject_may_hold_only_unprotected_sections(target: Target, tool: str, accepted: bool) -> None:
    base = target.commit()
    target.write("pyproject.toml", '[project]\nname = "example"\n' + tool)
    result = target.compare(base, target.commit())
    assert (result.returncode == 0) is accepted, result.stderr


@pytest.mark.parametrize("change", ["add", "edit", "remove"])
@pytest.mark.parametrize("name", ["ruff.toml", "setup.cfg"])
def test_a_protected_tool_file_may_not_change(target: Target, name: str, change: str) -> None:
    path = target.root / name
    if change == "add":
        path.unlink(missing_ok=True)
    else:
        target.write(name, "# before\n")
    base = target.commit()
    assert target.compare(base, base).returncode == 0
    if change == "remove":
        path.unlink()
    else:
        target.write(name, "# after\n")
    result = target.compare(base, target.commit())
    assert result.returncode != 0
    assert f"without an audited platform migration: {name}" in result.stderr


@pytest.mark.parametrize(
    "name",
    [
        "quality_debt.yml",
        "ruff.toml",
        ".github/ci-platform-test-policy.json",
        ".github/ci-platform-node-test-policy.json",
    ],
)
def test_policy_files_must_be_ordinary_files(target: Target, name: str) -> None:
    base = target.commit()
    (target.root / name).unlink(missing_ok=True)
    (target.root / name).symlink_to("elsewhere")
    result = target.compare(base, target.commit())
    assert result.returncode != 0
    assert "ordinary tracked file" in result.stderr


@pytest.mark.parametrize("name", ["quality_debt.yml", "tests/test_leakage.py", "src/data.txt"])
def test_a_checkout_that_differs_from_the_commit_is_rejected(target: Target, name: str) -> None:
    """Attributes can make the tested files differ from the reviewed ones."""
    base = target.commit()
    target.write(".gitattributes", f"{name} working-tree-encoding=UTF-16LE\n")
    target.write(name, "# text\n".encode("utf-16-le"))
    head = target.commit()
    assert target.git("show", f"HEAD:{name}") == "# text"
    result = target.compare(base, head)
    assert result.returncode != 0
    assert "checkout differs from the commit" in result.stderr


def test_line_ending_attributes_links_and_odd_names_stay_allowed(target: Target) -> None:
    base = target.commit()
    target.write(".gitattributes", "*.ps1 text eol=crlf\n")
    target.write("run.ps1", "one\ntwo\n")
    target.write("gr\u00f6\u00dfe \t.txt", "x")
    (target.root / "link").symlink_to("run.ps1")
    head = target.commit()
    assert (target.root / "run.ps1").read_bytes() == b"one\r\ntwo\r\n"
    result = target.compare(base, head)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("change", ["edited", "missing", "other-commit"])
def test_the_checkout_must_be_the_exact_head(target: Target, change: str) -> None:
    base = target.commit()
    head = target.commit()
    if change == "edited":
        target.write("tests/conftest.py", "# other\n")
    elif change == "missing":
        (target.root / "tests/conftest.py").unlink()
    else:
        head = base
    result = target.compare(base, head)
    assert result.returncode != 0
    assert "exact pull-request head" in result.stderr or "differs from the commit" in result.stderr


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


def test_a_new_test_folder_is_allowed_but_named_in_a_warning(target: Target) -> None:
    base = target.commit()
    assert "::warning" not in target.compare(base, base).stdout
    (target.root / "more_tests").mkdir()
    target.write("more_tests/test_more.py", "# more\n")
    target.write(
        ".github/ci-platform-test-policy.json", json.dumps({**sample_policy(), "test_roots": ["more_tests", "tests"]})
    )
    result = target.compare(base, target.commit())
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "::warning file=.github/ci-platform-test-policy.json::New test folders: more_tests. "
        "They must hold no product code, because their files count only towards the test coverage floor."
    ]


@pytest.mark.parametrize("weaken", [False, True])
def test_gate_command_compares_the_head_with_the_protected_base(target: Target, tmp_path: Path, weaken: bool) -> None:
    """Run the exact command of the generated Python gate against a real checkout."""
    (tmp_path / "platform").symlink_to(ROOT)
    base = target.commit()
    if weaken:
        policy = sample_policy()
        policy["critical_tests"]["leakage"] = []
        target.write(".github/ci-platform-test-policy.json", json.dumps(policy))
    head = target.commit()
    gate = yaml.safe_load((ROOT / ".github/workflows/merge-gate-python-v1.yml").read_text(encoding="utf-8"))
    (step,) = [item for item in gate["jobs"]["deterministic"]["steps"] if "non-regression" in item.get("name", "")]
    environment = {**target.environment, "BASE_SHA": base, "HEAD_SHA": head, "RUNNER_TEMP": str(tmp_path / "runner")}
    environment["PATH"] = f"{Path(sys.executable).parent}{os.pathsep}{environment['PATH']}"
    result = subprocess.run(
        ["bash", "-c", step["run"]], cwd=target.root, check=False, capture_output=True, text=True, env=environment
    )
    assert (result.returncode != 0) is weaken, result.stderr
    if weaken:
        assert "critical_tests.leakage removed protected entries" in result.stderr


def sample_node_v1_policy() -> dict[str, Any]:
    return {
        "version": 1,
        "adapter": "node-test",
        "test_files": ["tests/a.test.mjs"],
        "unexpected_skip_policy": "fail",
    }


def sample_node_v2_policy() -> dict[str, Any]:
    return {
        "version": 2,
        "adapter": "vitest",
        "test_files": ["tests/a.test.mjs"],
        "vitest_files": {"tests/unit.test.ts": 2},
        "unexpected_skip_policy": "fail",
    }


def materialize_node_tests(root: Path) -> None:
    (root / "tests").mkdir(exist_ok=True)
    for relative in (
        "tests/a.test.mjs",
        "tests/b.test.mjs",
        "tests/unit.test.ts",
        "tests/extra.spec.tsx",
    ):
        (root / relative).write_text("// synthetic test fixture\n", encoding="utf-8")


def test_node_policy_non_regression_allows_expansions_and_v1_to_v2_upgrade(tmp_path: Path) -> None:
    module = load_module("policy_non_regression_node_ratchet")
    materialize_node_tests(tmp_path)

    v1 = sample_node_v1_policy()
    v1_expanded = {**v1, "test_files": ["tests/a.test.mjs", "tests/b.test.mjs"]}
    module.validate_node_policy_non_regression(policy_bytes(v1), policy_bytes(v1), root=tmp_path)
    module.validate_node_policy_non_regression(policy_bytes(v1), policy_bytes(v1_expanded), root=tmp_path)

    v2 = sample_node_v2_policy()
    module.validate_node_policy_non_regression(policy_bytes(v1), policy_bytes(v2), root=tmp_path)

    v2_vitest_only = {**v2, "test_files": []}
    module.validate_node_policy_non_regression(
        policy_bytes(v2_vitest_only), policy_bytes(v2_vitest_only), root=tmp_path
    )
    module.validate_node_policy_non_regression(policy_bytes(v2_vitest_only), policy_bytes(v2), root=tmp_path)

    v2_expanded = {
        **v2,
        "test_files": ["tests/a.test.mjs", "tests/b.test.mjs"],
        "vitest_files": {"tests/unit.test.ts": 3, "tests/extra.spec.tsx": 1},
    }
    base_digest, head_digest = module.validate_node_policy_non_regression(
        policy_bytes(v2), policy_bytes(v2_expanded), root=tmp_path
    )
    assert base_digest != head_digest
    assert module.validate_head_node_policy(policy_bytes(v1), root=tmp_path)
    assert module.validate_head_node_policy(policy_bytes(v2), root=tmp_path)


@pytest.mark.parametrize(
    ("base_factory", "head_raw_builder", "message"),
    [
        (
            sample_node_v2_policy,
            lambda: policy_bytes(sample_node_v1_policy()),
            "version downgraded from 2 to 1",
        ),
        (
            sample_node_v1_policy,
            lambda: policy_bytes({**sample_node_v1_policy(), "test_files": ["tests/b.test.mjs"]}),
            "node_test_policy.test_files removed protected entries",
        ),
        (
            sample_node_v1_policy,
            lambda: policy_bytes({**sample_node_v2_policy(), "test_files": []}),
            "node_test_policy.test_files removed protected entries",
        ),
        (
            sample_node_v2_policy,
            lambda: policy_bytes({**sample_node_v2_policy(), "test_files": []}),
            "node_test_policy.test_files removed protected entries",
        ),
        (
            sample_node_v2_policy,
            lambda: policy_bytes({**sample_node_v2_policy(), "vitest_files": {"tests/extra.spec.tsx": 2}}),
            "node_test_policy.vitest_files removed protected entries",
        ),
        (
            sample_node_v2_policy,
            lambda: policy_bytes({**sample_node_v2_policy(), "vitest_files": {"tests/unit.test.ts": 1}}),
            "assertion minimum decreased from 2 to 1",
        ),
        (
            sample_node_v2_policy,
            lambda: policy_bytes({**sample_node_v2_policy(), "adapter": "node-test"}),
            "open or unsupported schema",
        ),
        (
            sample_node_v1_policy,
            lambda: policy_bytes({**sample_node_v1_policy(), "adapter": "vitest"}),
            "open or unsupported schema",
        ),
        (
            sample_node_v2_policy,
            lambda: policy_bytes({**sample_node_v2_policy(), "unexpected_skip_policy": "allow"}),
            "fail unexpected skips",
        ),
        (
            sample_node_v2_policy,
            lambda: policy_bytes({**sample_node_v2_policy(), "extra": True}),
            "open or unsupported schema",
        ),
        (
            sample_node_v2_policy,
            lambda: b'{"version": 2, "adapter": "vitest", "test_files": ["tests/a.test.mjs"], '
            b'"vitest_files": {"tests/unit.test.ts": 2, "tests/unit.test.ts": 1}, "unexpected_skip_policy": "fail"}',
            "duplicate JSON key",
        ),
        (
            sample_node_v2_policy,
            lambda: b'{"version": 2, "adapter": "vitest", "test_files": ["tests/a.test.mjs"], '
            b'"vitest_files": {"tests/unit.test.ts": NaN}, "unexpected_skip_policy": "fail"}',
            "non-standard JSON constant",
        ),
        (
            sample_node_v2_policy,
            lambda: b'{"version": 2.0, "adapter": "vitest", "test_files": ["tests/a.test.mjs"], '
            b'"vitest_files": {"tests/unit.test.ts": 2}, "unexpected_skip_policy": "fail"}',
            "version is unsupported",
        ),
        (
            sample_node_v2_policy,
            lambda: b'{"version": 2, "adapter": "vitest", "test_files": ["tests/a.test.mjs"], '
            b'"vitest_files": {"tests/unit.test.ts": true}, "unexpected_skip_policy": "fail"}',
            "invalid Vitest file inventory",
        ),
        (
            sample_node_v2_policy,
            lambda: b"{not-json",
            "not valid UTF-8 JSON",
        ),
        (
            sample_node_v2_policy,
            lambda: b"",
            "empty or exceeds the policy size limit",
        ),
        (
            sample_node_v2_policy,
            lambda: b"[]",
            "root must be an object",
        ),
    ],
)
def test_node_policy_non_regression_rejects_weakening_and_malformed_head(
    tmp_path: Path,
    base_factory: Any,
    head_raw_builder: Any,
    message: str,
) -> None:
    module = load_module("policy_non_regression_node_reject")
    materialize_node_tests(tmp_path)
    with pytest.raises(ValueError, match=message):
        module.validate_node_policy_non_regression(
            policy_bytes(base_factory()),
            head_raw_builder(),
            root=tmp_path,
        )


def test_node_policy_rejects_oversized_missing_directory_symlink_and_untracked_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module("policy_non_regression_node_files")
    materialize_node_tests(tmp_path)
    valid = sample_node_v2_policy()

    oversized = b" " * (module.MAX_POLICY_BYTES + 1)
    with pytest.raises(ValueError, match="exceeds the policy size limit"):
        module.validate_head_node_policy(oversized, root=tmp_path)

    (tmp_path / "tests/unit.test.ts").unlink()
    with pytest.raises(ValueError, match="absent or non-regular"):
        module.validate_head_node_policy(policy_bytes(valid), root=tmp_path)

    (tmp_path / "tests/unit.test.ts").mkdir()
    with pytest.raises(ValueError, match="absent or non-regular"):
        module.validate_head_node_policy(policy_bytes(valid), root=tmp_path)
    (tmp_path / "tests/unit.test.ts").rmdir()
    (tmp_path / "tests/unit.test.ts").write_text("// restored\n", encoding="utf-8")

    target_file = (tmp_path / "tests/unit.test.ts").resolve()
    original_is_symlink = Path.is_symlink
    with monkeypatch.context() as patch:
        patch.setattr(Path, "is_symlink", lambda self: self == target_file or original_is_symlink(self))
        with pytest.raises(ValueError, match="absent or non-regular"):
            module.validate_head_node_policy(policy_bytes(valid), root=tmp_path)

    if sys.platform != "win32":
        (tmp_path / "tests/unit.test.ts").unlink()
        (tmp_path / "tests/unit.test.ts").symlink_to(tmp_path / "tests/extra.spec.tsx")
        with pytest.raises(ValueError, match="absent or non-regular"):
            module.validate_head_node_policy(policy_bytes(valid), root=tmp_path)
        (tmp_path / "tests/unit.test.ts").unlink()
        (tmp_path / "tests/unit.test.ts").write_text("// restored\n", encoding="utf-8")

    with pytest.raises(ValueError, match="absent or non-regular"):
        module.validate_head_node_policy(
            policy_bytes(valid),
            root=tmp_path,
            head_tree={"tests/a.test.mjs": ("100644", "0" * 40)},
        )

    with pytest.raises(ValueError, match="absent or non-regular"):
        module.validate_head_node_policy(
            policy_bytes(valid),
            root=tmp_path,
            head_tree={
                "tests/a.test.mjs": ("100644", "0" * 40),
                "tests/unit.test.ts": ("120000", "0" * 40),
            },
        )


def test_repository_policy_end_to_end_node_policy_lifecycle(target: Target) -> None:
    materialize_node_tests(target.root)
    base_no_node = target.commit()

    # Absent in base and head stays green with absent digests.
    clean_absent = target.compare(base_no_node, base_no_node)
    assert clean_absent.returncode == 0, clean_absent.stderr
    summary_absent = json.loads(target.output.read_text(encoding="utf-8"))
    assert summary_absent["base_node_test_policy_digest"] == summary_absent["head_node_test_policy_digest"]

    # Newly added invalid head policy is rejected.
    target.write(".github/ci-platform-node-test-policy.json", json.dumps({"version": 1}))
    bad_first = target.compare(base_no_node, target.commit())
    assert bad_first.returncode != 0
    assert "open or unsupported schema" in bad_first.stderr

    # Newly added policy referencing an untracked file present only on disk is rejected.
    (target.root / "tests/untracked.mjs").write_text("// untracked\n", encoding="utf-8")
    target.write(
        ".github/ci-platform-node-test-policy.json",
        json.dumps({**sample_node_v1_policy(), "test_files": ["tests/a.test.mjs", "tests/untracked.mjs"]}),
    )
    target.git("add", ".github/ci-platform-node-test-policy.json")
    target.git("commit", "--quiet", "-m", "add policy without tracking new test file")
    untracked_head = target.git("rev-parse", "HEAD")
    bad_untracked = target.compare(base_no_node, untracked_head)
    assert bad_untracked.returncode != 0
    assert "absent or non-regular" in bad_untracked.stderr
    (target.root / "tests/untracked.mjs").unlink()

    # Newly added valid v1 policy passes.
    target.write(".github/ci-platform-node-test-policy.json", json.dumps(sample_node_v1_policy()))
    base_v1 = target.commit()
    ok_first_v1 = target.compare(base_no_node, base_v1)
    assert ok_first_v1.returncode == 0, ok_first_v1.stderr

    # Upgrading v1 -> v2 while keeping base test_files and adding tracked vitest_files passes.
    target.write(".github/ci-platform-node-test-policy.json", json.dumps(sample_node_v2_policy()))
    base_v2 = target.commit()
    ok_upgrade = target.compare(base_v1, base_v2)
    assert ok_upgrade.returncode == 0, ok_upgrade.stderr

    # Expanding v2 (adding test_files + vitest_files + raising minimum) passes.
    expanded_v2 = {
        **sample_node_v2_policy(),
        "test_files": ["tests/a.test.mjs", "tests/b.test.mjs"],
        "vitest_files": {"tests/unit.test.ts": 4, "tests/extra.spec.tsx": 1},
    }
    target.write(".github/ci-platform-node-test-policy.json", json.dumps(expanded_v2))
    ok_expand = target.compare(base_v2, target.commit())
    assert ok_expand.returncode == 0, ok_expand.stderr

    # Downgrading v2 -> v1 is rejected.
    target.write(".github/ci-platform-node-test-policy.json", json.dumps(sample_node_v1_policy()))
    bad_downgrade = target.compare(base_v2, target.commit())
    assert bad_downgrade.returncode != 0
    assert "version downgraded from 2 to 1" in bad_downgrade.stderr

    # Lowering Vitest assertion minimum is rejected.
    target.write(
        ".github/ci-platform-node-test-policy.json",
        json.dumps({**sample_node_v2_policy(), "vitest_files": {"tests/unit.test.ts": 1}}),
    )
    bad_min = target.compare(base_v2, target.commit())
    assert bad_min.returncode != 0
    assert "assertion minimum decreased from 2 to 1" in bad_min.stderr

    # Oversized head policy blob is rejected by _git_blob.
    target.write(".github/ci-platform-node-test-policy.json", " " * (256 * 1024 + 1))
    bad_size = target.compare(base_v2, target.commit())
    assert bad_size.returncode != 0
    assert "exceeds the policy size limit" in bad_size.stderr

    # Deleting a referenced test file while keeping policy unchanged is rejected.
    target.write(".github/ci-platform-node-test-policy.json", json.dumps(sample_node_v2_policy()))
    (target.root / "tests/unit.test.ts").unlink()
    bad_missing_file = target.compare(base_v2, target.commit())
    assert bad_missing_file.returncode != 0
    assert "absent or non-regular" in bad_missing_file.stderr
    (target.root / "tests/unit.test.ts").write_text("// restored\n", encoding="utf-8")

    # Removing Node test policy from head when present on base is rejected.
    (target.root / ".github/ci-platform-node-test-policy.json").unlink()
    bad_removed = target.compare(base_v2, target.commit())
    assert bad_removed.returncode != 0
    assert "Node test policy was removed" in bad_removed.stderr
