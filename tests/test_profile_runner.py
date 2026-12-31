from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "profile_runner.py"
PINNED_REQUIREMENTS = "ruff==0.14.14\nmypy==1.19.1\nbandit==1.9.4\npip-audit==2.10.0\n"


def load_runner() -> ModuleType:
    spec = importlib.util.spec_from_file_location("profile_runner", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def policy_bytes(*test_roots: str) -> bytes:
    policy = {
        "version": 1,
        "test_roots": list(test_roots),
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "coverage_sources": ["src"],
        "protected_support_files": [],
        "critical_tests": {name: [] for name in ("leakage", "lineage", "model", "parity", "schema")},
        "unexpected_skip_policy": "fail",
    }
    return json.dumps(policy).encode()


def commit_base(target: Path, *test_roots: str) -> str:
    """Commit the target with a protected test policy and return the commit."""
    policy = target / ".github" / "ci-platform-test-policy.json"
    policy.parent.mkdir(exist_ok=True)
    if test_roots:
        policy.write_bytes(policy_bytes(*test_roots))
        for folder in ("src", *test_roots):
            (target / folder).mkdir(parents=True, exist_ok=True)
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    git = ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid"]
    for command in (["init", "-q"], ["add", "--all"], ["commit", "-qm", "base"]):
        subprocess.run([*git, *command], cwd=target, env=env, check=True)
    return subprocess.check_output([*git, "rev-parse", "HEAD"], cwd=target, env=env, text=True).strip()


def write_security_platform(platform: Path) -> None:
    (platform / "contract").mkdir(parents=True, exist_ok=True)
    (platform / "scripts").mkdir(parents=True, exist_ok=True)
    config = b'{"pinned":"test"}\n'
    (platform / "contract" / "secret-scan-v1.json").write_bytes(config)
    (platform / "scripts" / "secret_scan.py").write_text("", encoding="utf-8")
    (platform / "scripts" / "run_module_isolated.py").write_text("", encoding="utf-8")
    (platform / "scripts" / "validate_node_test_policy.py").write_text("", encoding="utf-8")
    (platform / "scripts" / "security_exceptions.py").write_text("", encoding="utf-8")
    (platform / "contract" / "ruff-v1.toml").write_text(
        (ROOT / "contract" / "ruff-v1.toml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (platform / "contract" / "mypy-v1.ini").write_text(
        (ROOT / "contract" / "mypy-v1.ini").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (platform / "contract" / "bandit-v1.ini").write_text(
        (ROOT / "contract" / "bandit-v1.ini").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    contract = {
        "x-merge-gate-v1": {
            "common_security": {
                "status": "required-all-profiles",
                "tool": "scripts/secret_scan.py",
                "tool_version": "1.0.0",
                "config": "contract/secret-scan-v1.json",
                "config_sha256": hashlib.sha256(config).hexdigest(),
                "target_scope": "git-tracked-files",
                "target_code_execution": False,
            }
        }
    }
    (platform / "contract" / "v1.json").write_text(json.dumps(contract), encoding="utf-8")


@pytest.mark.parametrize("with_vitest", [False, True])
def test_node_plan_runs_isolated_validator_from_platform(tmp_path: Path, with_vitest: bool) -> None:
    """Run the exact planned command from a candidate checkout with an independent protected policy."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", *args],
            cwd=tmp_path,
            env=env,
            text=True,
            timeout=30,
        ).strip()

    git("init", "-q")
    policy = tmp_path / ".github" / "ci-platform-node-test-policy.json"
    policy.parent.mkdir()
    policy.write_text(
        json.dumps(
            {
                "version": 2 if with_vitest else 1,
                "adapter": "vitest" if with_vitest else "node-test",
                "test_files": ["tests/sample.test.mjs"],
                **({"vitest_files": {"tests/component.test.tsx": 1}} if with_vitest else {}),
                "unexpected_skip_policy": "fail",
            }
        ),
        encoding="utf-8",
    )
    sample = tmp_path / "tests" / "sample.test.mjs"
    sample.parent.mkdir()
    sample.write_text("// fixture", encoding="utf-8")
    if with_vitest:
        sample = tmp_path / "tests" / "component.test.tsx"
        sample.write_text("// component fixture", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"packageManager":"npm@10.9.2"}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion":3,"packages":{"":{}}}', encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "protected test manifest")
    base = git("rev-parse", "HEAD")
    policy.write_text("{}", encoding="utf-8")
    (tmp_path / "verify_runtime_evidence.py").write_text('raise RuntimeError("candidate module")', encoding="utf-8")
    env["PYTHONPATH"] = str(tmp_path)
    commands = load_runner().plan("node", tmp_path, platform_root=ROOT, base_sha=base)
    assert len(commands) == 1 and "-I" in commands[0]

    def invoke() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            commands[0], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30, check=False
        )

    accepted = invoke()
    assert accepted.returncode == 0, accepted.stderr
    sample.unlink()
    rejected = invoke()
    assert rejected.returncode != 0
    assert "declared Node test file is absent" in rejected.stderr


def test_node_profile_requires_exactly_one_supported_lockfile_and_uses_its_manager(tmp_path: Path) -> None:
    """Catches Node admission falling back to npm when a lockfile is missing or ambiguous."""
    module = load_runner()
    (tmp_path / "package.json").write_text(
        json.dumps({"packageManager": "pnpm@10.4.1", "scripts": {"test": "vitest run"}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="lockfile"):
        module.plan("node", tmp_path)

    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'", encoding="utf-8")
    platform = tmp_path / "platform"
    write_security_platform(platform)
    deterministic = module.plan(
        "node",
        tmp_path,
        platform_root=platform,
        base_sha="a" * 40,
    )
    assert len(deterministic) == 1
    assert "validate_node_test_policy.py" in deterministic[0][2]
    assert "pnpm" not in deterministic[0]
    security = module.plan("node", tmp_path, lane="security", platform_root=platform)
    assert "secret_scan.py" in security[0][1]
    assert len(security) == 1
    assert all("corepack" not in command and "pnpm" not in command for command in security)


@pytest.mark.parametrize("selector", ["pnpm@10.4.1", "pnpm@11.25.0"])
def test_node_profile_accepts_pinned_pnpm_versions(tmp_path: Path, selector: str) -> None:
    """Catches profile_runner drifting behind ECDSA-signed pnpm selectors."""
    module = load_runner()
    platform = tmp_path / "platform"
    write_security_platform(platform)
    (tmp_path / "package.json").write_text(json.dumps({"packageManager": selector}), encoding="utf-8")
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")

    assert module._node_configuration(tmp_path) == ("pnpm", selector)
    deterministic = module.plan("node", tmp_path, platform_root=platform, base_sha="a" * 40)
    assert len(deterministic) == 1
    assert "validate_node_test_policy.py" in deterministic[0][2]
    security = module.plan("node", tmp_path, lane="security", platform_root=platform)
    assert len(security) == 1
    assert "secret_scan.py" in security[0][1]


@pytest.mark.parametrize(
    "selector",
    ["pnpm@9.12.0", "pnpm@10.4.0", "pnpm@11.24.0", "pnpm@11.25.0+sha256.deadbeef", "pnpm@latest", "npm@10.9.2"],
)
def test_node_profile_rejects_unpinned_pnpm_versions(tmp_path: Path, selector: str) -> None:
    """Catches unpinned, hash-suffixed, or mismatched packageManager values on pnpm repos."""
    module = load_runner()
    platform = tmp_path / "platform"
    write_security_platform(platform)
    (tmp_path / "package.json").write_text(json.dumps({"packageManager": selector}), encoding="utf-8")
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")

    with pytest.raises(ValueError, match=r"exact packageManager pnpm@10\.4\.1 or pnpm@11\.25\.0"):
        module.plan("node", tmp_path, platform_root=platform, base_sha="a" * 40)


def test_powershell_profile_uses_pwsh_and_pester_not_pytest(tmp_path: Path) -> None:
    """Catches a PowerShell repository being routed through Python policy tooling."""
    module = load_runner()
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "Example.Tests.ps1").write_text("Describe 'x' {}", encoding="utf-8")

    assert module.plan("powershell", tmp_path) == []


def test_node_profile_ignores_package_script_but_rejects_unpinned_manager(tmp_path: Path) -> None:
    """Catches target package scripts becoming commands instead of the protected-base manifest."""
    module = load_runner()
    platform = tmp_path / "platform"
    write_security_platform(platform)
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    for package in ({"scripts": {"test": "node --test"}}, {"packageManager": "npm@latest"}):
        (tmp_path / "package.json").write_text(json.dumps(package), encoding="utf-8")
        with pytest.raises(ValueError):
            module.plan("node", tmp_path, platform_root=platform, base_sha="a" * 40)
    (tmp_path / "package.json").write_text(
        json.dumps({"packageManager": "npm@10.9.2", "scripts": {"test": "node --test --test-only"}}),
        encoding="utf-8",
    )
    command = module.plan("node", tmp_path, platform_root=platform, base_sha="a" * 40)[0]
    assert "test-only" not in command


def test_profile_runner_executes_only_allowlisted_native_commands_and_verifies_versions(tmp_path: Path) -> None:
    """Catches trusted deterministic routing executing target-owned Node package scripts."""
    module = load_runner()
    platform = tmp_path / "platform"
    write_security_platform(platform)
    (tmp_path / "package.json").write_text(
        json.dumps({"packageManager": "npm@10.9.2", "scripts": {"test": "node --test"}}),
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    commands: list[list[str]] = []

    def runner(command: list[str], *, cwd: Path, capture_output: bool) -> str:
        assert cwd == tmp_path
        commands.append(command)
        if command == ["node", "--version"]:
            return "v22.14.0\n"
        if command == ["npm", "--version"]:
            return "10.9.2\n"
        return ""

    module.execute(
        "node",
        tmp_path,
        platform_root=platform,
        base_sha="a" * 40,
        runner=runner,
    )

    assert len(commands) == 1
    assert "validate_node_test_policy.py" in commands[0][2]
    assert all("pytest" not in command and "coverage" not in command for command in commands)
    assert all("npm" not in command and "node" not in command for command in commands)


def test_profile_runner_never_runs_target_node_tooling_on_host(tmp_path: Path) -> None:
    """Catches the static host lane executing target package managers or dependency code."""
    module = load_runner()
    (tmp_path / "package.json").write_text(
        json.dumps({"packageManager": "npm@10.9.2", "scripts": {"test": "node --test"}}),
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    platform = tmp_path / "platform"
    write_security_platform(platform)

    commands: list[list[str]] = []

    def runner(command: list[str], *, cwd: Path, capture_output: bool) -> str:
        del capture_output
        assert cwd == tmp_path
        commands.append(command)
        return ""

    module.execute("node", tmp_path, lane="security", platform_root=platform, runner=runner)
    assert len(commands) == 1
    assert "secret_scan.py" in commands[0][1]
    assert all(command[0] not in {"corepack", "node", "npm", "pnpm", "yarn"} for command in commands)


def test_profile_runner_executes_pinned_pester_and_no_python_lane(tmp_path: Path) -> None:
    """Catches trusted host execution importing target PowerShell tests before isolation."""
    module = load_runner()
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "Example.Tests.ps1").write_text("Describe 'x' {}", encoding="utf-8")
    commands: list[list[str]] = []

    def runner(command: list[str], *, cwd: Path, capture_output: bool) -> str:
        assert cwd == tmp_path
        commands.append(command)
        return "5.7.1\n" if capture_output else ""

    module.execute("powershell", tmp_path, runner=runner)

    assert commands == []


@pytest.mark.parametrize("profile", ["python", "critical-ml"])
def test_python_profiles_execute_closed_static_security_and_coverage_commands(tmp_path: Path, profile: str) -> None:
    """Catches target dependencies entering the trusted interpreter or static policy being PR-owned."""
    module = load_runner()
    platform = tmp_path / "platform"
    target = tmp_path / "target"
    platform.mkdir()
    target.mkdir()
    write_security_platform(platform)
    (platform / "requirements-dev.txt").write_text(PINNED_REQUIREMENTS, encoding="utf-8")
    (platform / "scripts").mkdir(exist_ok=True)
    for script in ("run_test_policy.py", "evaluate_coverage.py", "validate_test_policy_manifest.py"):
        (platform / "scripts" / script).write_text("", encoding="utf-8")
    (target / "requirements.txt").write_text("example==1.0.0\n", encoding="utf-8")
    (target / "src").mkdir()
    (target / "src" / "example.py").write_text("value: int = 1\n", encoding="utf-8")
    (target / ".github").mkdir()
    (target / ".github" / "ci-platform-test-policy.json").write_text(
        json.dumps(
            {
                "critical_tests": {
                    category: [f"tests/{category}/test_hook.py"]
                    for category in ("leakage", "lineage", "model", "parity", "schema")
                }
            }
        ),
        encoding="utf-8",
    )
    commands: list[list[str]] = []

    def runner(command: list[str], *, cwd: Path, capture_output: bool) -> str:
        del capture_output
        assert cwd == target
        commands.append(command)
        return ""

    deterministic_options: dict[str, object] = {}
    if profile == "critical-ml":
        deterministic_options = {"base_sha": "a" * 40, "evidence_dir": tmp_path / "deterministic-evidence"}
    module.execute(
        profile,
        target,
        lane="deterministic",
        platform_root=platform,
        runner=runner,
        **deterministic_options,
    )
    serialized = ["\0".join(command) for command in commands]
    assert not any("\0pip\0install" in command or "\0pip\0check" in command for command in serialized)
    assert any("run_module_isolated.py" in command and "\0ruff\0" in command for command in serialized)
    assert all("-I\0-S" in command for command in serialized if "run_module_isolated.py" in command)
    assert any(str(platform / "contract" / "ruff-v1.toml") in command for command in commands)
    assert not any("\0mypy\0" in command for command in serialized)
    if profile == "critical-ml":
        assert any("validate_test_policy_manifest.py" in part for command in commands for part in command)
    assert not any(part == "pytest" or part.endswith("pytest.py") for command in commands for part in command)

    commands.clear()
    base = commit_base(target, "tests")
    module.execute(profile, target, lane="security", platform_root=platform, base_sha=base, runner=runner)
    assert any("secret_scan.py" in part for command in commands for part in command)
    assert any(
        any("run_module_isolated.py" in part for part in command) and "bandit" in command for command in commands
    )
    assert not any("pip_audit" in command or "\0pip\0" in command for command in map("\0".join, commands))

    commands.clear()
    module.execute(
        profile,
        target,
        lane="coverage",
        platform_root=platform,
        base_sha="a" * 40,
        head_sha="b" * 40,
        evidence_dir=tmp_path / "evidence",
        target_site=tmp_path,
        runner=runner,
    )
    assert any("run_test_policy.py" in part for command in commands for part in command)
    assert not any("evaluate_coverage.py" in part for command in commands for part in command)


def test_critical_ml_cannot_downgrade_to_ordinary_python_without_protected_hooks(tmp_path: Path) -> None:
    """Catches a critical-ML repository inheriting ordinary Python behavior without safety hooks."""
    module = load_runner()
    platform = tmp_path / "platform"
    target = tmp_path / "target"
    platform.mkdir()
    target.mkdir()
    write_security_platform(platform)
    (platform / "requirements-dev.txt").write_text(PINNED_REQUIREMENTS, encoding="utf-8")
    (platform / "scripts" / "run_test_policy.py").write_text("", encoding="utf-8")
    (platform / "scripts" / "validate_test_policy_manifest.py").write_text("", encoding="utf-8")
    (target / "requirements.txt").write_text("example==1.0.0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="critical-ml"):
        module.plan(
            "critical-ml",
            target,
            platform_root=platform,
            base_sha="a" * 40,
            evidence_dir=tmp_path / "evidence",
        )


@pytest.mark.parametrize("profile", ["python", "critical-ml"])
def test_python_test_policy_executes_only_once_in_coverage_lane(tmp_path: Path, profile: str) -> None:
    """Catches deterministic and coverage both running the full protected test suite."""
    module = load_runner()
    platform = tmp_path / "platform"
    target = tmp_path / "target"
    platform.mkdir()
    target.mkdir()
    write_security_platform(platform)
    (platform / "requirements-dev.txt").write_text(PINNED_REQUIREMENTS, encoding="utf-8")
    for name in ("run_test_policy.py", "evaluate_coverage.py", "validate_test_policy_manifest.py"):
        (platform / "scripts" / name).write_text("", encoding="utf-8")
    (target / "requirements.txt").write_text("example==1.0.0\n", encoding="utf-8")
    (target / ".github").mkdir()
    (target / ".github" / "ci-platform-test-policy.json").write_text(
        json.dumps(
            {
                "critical_tests": {
                    category: [f"tests/{category}/test_hook.py"]
                    for category in ("leakage", "lineage", "model", "parity", "schema")
                }
            }
        ),
        encoding="utf-8",
    )
    deterministic = module.plan(
        profile,
        target,
        platform_root=platform,
        base_sha="a" * 40,
        evidence_dir=tmp_path / "deterministic",
    )
    coverage = module.plan(
        profile,
        target,
        lane="coverage",
        platform_root=platform,
        base_sha="a" * 40,
        head_sha="b" * 40,
        evidence_dir=tmp_path / "coverage",
        target_site=tmp_path,
    )
    combined = deterministic + coverage
    assert sum("run_test_policy.py" in part for command in combined for part in command) == 1
    assert not any(command[1:4] == ["-I", "-m", "pytest"] for command in deterministic)


def test_python_tool_modules_are_isolated_from_untrusted_target_shadowing(tmp_path: Path) -> None:
    """Catches target-local modules replacing pip, Ruff, mypy, audit, Bandit, or pytest."""
    module = load_runner()
    platform = tmp_path / "platform"
    target = tmp_path / "target"
    platform.mkdir()
    target.mkdir()
    write_security_platform(platform)
    (platform / "requirements-dev.txt").write_text(PINNED_REQUIREMENTS, encoding="utf-8")
    for name in ("run_test_policy.py", "evaluate_coverage.py"):
        (platform / "scripts" / name).write_text("", encoding="utf-8")
    (target / "requirements.txt").write_text("example==1.0.0\n", encoding="utf-8")
    for name in ("ruff.py", "mypy.py", "pip_audit.py", "bandit.py", "pytest.py"):
        (target / name).write_text("raise SystemExit(0)\n", encoding="utf-8")
    (target / "pip").mkdir()
    (target / "pip" / "__main__.py").write_text("raise SystemExit(0)\n", encoding="utf-8")

    commands = module.plan("python", target, platform_root=platform)
    base = commit_base(target, "tests")
    commands += module.plan("python", target, lane="security", platform_root=platform, base_sha=base)
    module_commands = [command for command in commands if any("run_module_isolated.py" in part for part in command)]

    assert module_commands
    assert all(command[:3] == [module.sys.executable, "-I", "-S"] for command in module_commands)
    assert all(str(target) not in command[: command.index("--") + 1] for command in module_commands)


def test_pr_owned_ruff_config_cannot_hide_host_static_findings(tmp_path: Path) -> None:
    """Catches PR pyproject excludes weakening immutable host-side Ruff policy."""
    module = load_runner()
    target = tmp_path / "target"
    target.mkdir()
    (target / "requirements.txt").write_text("", encoding="utf-8")
    (target / "bad.py").write_text(
        "def broken(value: int) -> str:\n    return missing_name\n",
        encoding="utf-8",
    )
    (target / "pyproject.toml").write_text(
        '[tool.ruff]\nexclude = ["bad.py"]\n[tool.mypy]\nexclude = "bad.py"\n',
        encoding="utf-8",
    )
    commands = module.plan("python", target, platform_root=ROOT)
    ruff = next(command for command in commands if "ruff" in command)

    ruff_result = module.subprocess.run(ruff, cwd=target, check=False, capture_output=True, text=True)

    assert ruff_result.returncode != 0
    assert "bad.py" in ruff_result.stdout + ruff_result.stderr
    assert all("mypy" not in command for command in commands)


def test_pr_owned_bandit_config_cannot_hide_host_security_findings(tmp_path: Path) -> None:
    """Catches candidate .bandit auto-discovery suppressing an immutable security check."""
    module = load_runner()
    target = tmp_path / "target"
    target.mkdir()
    (target / "requirements.txt").write_text("", encoding="utf-8")
    (target / "bad.py").write_text(
        "def execute(user_input: str) -> object:\n    return eval(user_input)\n",
        encoding="utf-8",
    )
    # Bandit reads some of these by itself and the others only when it is told to.
    ini = "[bandit]\nskips = B307\nexclude = bad.py,./src\n"
    (target / "src").mkdir()
    (target / "src" / "bad.py").write_bytes((target / "bad.py").read_bytes())
    for name in (".bandit", "setup.cfg", "tox.ini", "bandit.ini", "src/.bandit"):
        (target / name).write_text(ini, encoding="utf-8")
    for name in ("bandit.yaml", "bandit.yml", ".bandit.yml"):
        (target / name).write_text('skips: ["B307"]\nexclude_dirs: ["src"]\n', encoding="utf-8")
    (target / "pyproject.toml").write_text(
        '[tool.bandit]\nskips = ["B307"]\nexclude_dirs = ["src"]\n', encoding="utf-8"
    )
    base = commit_base(target, "tests")
    commands = module.plan("python", target, lane="security", platform_root=ROOT, base_sha=base)
    bandit = next(command for command in commands if "bandit" in command)

    result = module.subprocess.run(bandit, cwd=target, check=False, capture_output=True, text=True)

    assert result.returncode != 0
    assert result.stdout.count("Issue: [B307") == 2
    assert "--ini" in bandit
    assert str(ROOT / "contract" / "bandit-v1.ini") in bandit


ASSERT = "assert True\n"
EVAL = "VALUE = eval('1')\n"


@pytest.mark.parametrize(
    ("path", "source", "finding"),
    [
        ("app.py", "VALUE = 1\n", None),
        # Only an assert in a protected test folder is allowed.
        ("tests/test_app.py", ASSERT, None),
        ("tests/unit/helper.py", ASSERT, None),
        ("app/tests/test_app.py", ASSERT, None),
        ("app.py", ASSERT, "B101"),
        ("src/app.py", ASSERT, "B101"),
        ("tests_helper.py", ASSERT, "B101"),
        ("src/tests/test_app.py", ASSERT, "B101"),
        ("src./tests/test_app.py", ASSERT, "B101"),
        ("src/.tox/app.py", ASSERT, "B101"),
        ("added/test_app.py", ASSERT, "B101"),
        # Every other rule applies to every path.
        ("tests/unit/test_app.py", EVAL, "B307"),
        ("tests/CVS/test_app.py", EVAL, "B307"),
        ("tests/my.github_helper.py", EVAL, "B307"),
        ("app/tests/test_app.py", EVAL, "B307"),
        ("src/contests/rank.py", EVAL, "B307"),
        ("src/venv_tools.py", EVAL, "B307"),
        ("venv/app.py", EVAL, "B307"),
        ("src/.tox/app.py", EVAL, "B307"),
        ("src/.git/app.py", EVAL, "B307"),
    ],
)
def test_security_scan_covers_every_python_path(tmp_path: Path, path: str, source: str, finding: str | None) -> None:
    """Catches code that escapes a rule because its path resembles an excluded one."""
    module = load_runner()
    target = tmp_path / "target"
    (target / "added").mkdir(parents=True)
    (target / "requirements.txt").write_text("", encoding="utf-8")
    base = commit_base(target, "app/tests", "tests")
    # The pull request may name another test folder, but only the base counts.
    (target / ".github/ci-platform-test-policy.json").write_bytes(policy_bytes("added", "app/tests", "tests"))
    (target / path).parent.mkdir(parents=True, exist_ok=True)
    (target / path).write_text(source, encoding="utf-8")
    plan = module.plan("python", target, lane="security", platform_root=ROOT, base_sha=base)

    results = [
        module.subprocess.run(command, cwd=target, check=False, capture_output=True, text=True)
        for command in plan
        if "bandit" in command
    ]

    assert len(results) == 2
    assert any(result.returncode for result in results) is (finding is not None)
    assert finding is None or finding in "".join(result.stdout for result in results)


@pytest.mark.parametrize("case", ["no base", "malformed base", "no policy", "malformed policy"])
def test_security_scan_needs_the_protected_test_folders(tmp_path: Path, case: str) -> None:
    module = load_runner()
    (tmp_path / "requirements.txt").write_text("", encoding="utf-8")
    if case == "malformed policy":
        (tmp_path / ".github").mkdir()
        (tmp_path / ".github/ci-platform-test-policy.json").write_text("{}", encoding="utf-8")
    base = commit_base(tmp_path)
    # A policy that only the pull request has must not count.
    (tmp_path / ".github/ci-platform-test-policy.json").write_bytes(policy_bytes("tests"))
    sha = {"no base": None, "malformed base": "main"}.get(case, base)
    with pytest.raises(ValueError, match=r"base|policy"):
        module.plan("python", tmp_path, lane="security", platform_root=ROOT, base_sha=sha)


@pytest.mark.parametrize("profile", ["baseline", "python", "node", "powershell", "critical-ml"])
def test_every_profile_security_lane_includes_common_pinned_secret_scan(tmp_path: Path, profile: str) -> None:
    """Catches baseline or PowerShell bypassing the all-repository secret floor."""
    module = load_runner()
    platform = tmp_path / "platform"
    target = tmp_path / "target"
    platform.mkdir()
    target.mkdir()
    write_security_platform(platform)
    if profile in {"python", "critical-ml"}:
        (platform / "requirements-dev.txt").write_text(PINNED_REQUIREMENTS, encoding="utf-8")
        (target / "requirements.txt").write_text("example==1.0.0\n", encoding="utf-8")
    if profile == "node":
        (target / "package.json").write_text(
            json.dumps({"packageManager": "npm@10.9.2", "scripts": {"test": "node --test"}}),
            encoding="utf-8",
        )
        (target / "package-lock.json").write_text("{}", encoding="utf-8")
    base = commit_base(target, "tests")
    commands = module.plan(profile, target, lane="security", platform_root=platform, base_sha=base)
    assert "secret_scan.py" in commands[0][1]


def test_baseline_profile_executes_structural_validation_and_rejects_malformed_data(tmp_path: Path) -> None:
    """Catches the baseline profile being an unconditional failure or empty synthetic pass."""
    module = load_runner()
    (tmp_path / "config.json").write_text('{"ok": true}\n', encoding="utf-8")
    module.execute("baseline", tmp_path, lane="deterministic", runner=lambda *args, **kwargs: "")
    (tmp_path / "config.json").write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match=r"config\.json"):
        module.execute("baseline", tmp_path, lane="deterministic", runner=lambda *args, **kwargs: "")


def test_powershell_deterministic_lane_enforces_pester_inventory_when_shas_supplied(tmp_path: Path) -> None:
    """Catches deleted base tests, symlinks, bad casing, and missing files in the fast lane."""
    module = load_runner()
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "-c", "commit.gpgsign=false", *args],
            cwd=tmp_path,
            env=env,
            text=True,
            timeout=30,
        ).strip()

    git("init", "-q")
    folder = tmp_path / "tests" / "sub"
    folder.mkdir(parents=True)
    first = folder / "A.Tests.ps1"
    first.write_text("Describe 'A' {}", encoding="utf-8")
    git("add", "tests")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")

    second = folder / "B.Tests.ps1"
    second.write_text("Describe 'B' {}", encoding="utf-8")
    git("add", "tests")
    git("commit", "-qm", "add second test")
    head = git("rev-parse", "HEAD")

    assert module.plan("powershell", tmp_path, base_sha=base, head_sha=head) == []
    module.execute("powershell", tmp_path, base_sha=base, head_sha=head, runner=lambda *a, **kw: "")

    with pytest.raises(ValueError, match="both base_sha and head_sha"):
        module.plan("powershell", tmp_path, base_sha=base)
    with pytest.raises(ValueError, match="both base_sha and head_sha"):
        module.plan("powershell", tmp_path, head_sha=head)
    with pytest.raises(ValueError, match="protected Pester"):
        module.plan("powershell", tmp_path, base_sha=head, head_sha=base)
    with pytest.raises(ValueError, match="revision"):
        module.plan("powershell", tmp_path, base_sha=base, head_sha="HEAD")

    # Deleting a committed head test on disk must fail closed before container launch.
    second.unlink()
    with pytest.raises(ValueError, match="unavailable"):
        module.plan("powershell", tmp_path, base_sha=base, head_sha=head)
    second.write_text("Describe 'B' {}", encoding="utf-8")

    # Ambiguous casing in committed head must be rejected.
    (folder / "other.tests.ps1").write_text("Describe 'bad' {}", encoding="utf-8")
    git("add", "tests")
    git("commit", "-qm", "bad casing")
    bad_case = git("rev-parse", "HEAD")
    with pytest.raises(ValueError, match="unsupported Pester"):
        module.plan("powershell", tmp_path, base_sha=base, head_sha=bad_case)

    # Tracked symlink under tests/*.Tests.ps1 must be rejected.
    git("reset", "--hard", head)
    oid = git("rev-parse", "HEAD:tests/sub/A.Tests.ps1")
    git("update-index", "--add", "--cacheinfo", f"120000,{oid},tests/sub/Link.Tests.ps1")
    git("commit", "-qm", "tracked symlink")
    symlink_head = git("rev-parse", "HEAD")
    with pytest.raises(ValueError, match="unsupported Pester"):
        module.plan("powershell", tmp_path, base_sha=base, head_sha=symlink_head)


def test_powershell_plan_without_shas_rejects_symlinks_and_bad_casing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Catches local fallback planning accepting symlinked or mis-cased PowerShell test files."""
    module = load_runner()
    test_file = tmp_path / "tests" / "Example.Tests.ps1"
    test_file.parent.mkdir()
    test_file.write_text("Describe 'x' {}", encoding="utf-8")
    original = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == test_file or original(self))
    with pytest.raises(ValueError, match="non-symlink"):
        module.plan("powershell", tmp_path)
    monkeypatch.setattr(Path, "is_symlink", original)

    # Mis-cased suffix must be rejected consistently on both Windows and Linux.
    bad_case = tmp_path / "tests" / "Other.tests.ps1"
    bad_case.write_text("Describe 'y' {}", encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported Pester test path"):
        module.plan("powershell", tmp_path)
    bad_case.unlink()

    # Mis-cased top-level Tests/ directory must be rejected even on case-insensitive filesystems.
    upper_root = tmp_path / "upper_case_repo"
    (upper_root / "Tests").mkdir(parents=True)
    (upper_root / "Tests" / "Example.Tests.ps1").write_text("Describe 'x' {}", encoding="utf-8")
    with pytest.raises(ValueError, match="under tests/"):
        module.plan("powershell", upper_root)

    # Case-insensitive collision on case-sensitive filesystems must be rejected.
    probe_lower = tmp_path / "case_probe_file"
    probe_lower.write_text("a", encoding="utf-8")
    case_sensitive = not (tmp_path / "CASE_PROBE_FILE").exists()
    probe_lower.unlink()
    if case_sensitive:
        collision = tmp_path / "tests" / "example.Tests.ps1"
        collision.write_text("Describe 'z' {}", encoding="utf-8")
        with pytest.raises(ValueError, match="case-insensitive path collision"):
            module.plan("powershell", tmp_path)
        collision.unlink()

    # Inaccessible nested directory alongside a valid test must fail closed, never be silently omitted.
    nested = tmp_path / "tests" / "restricted"
    nested.mkdir()
    real_iterdir = Path.iterdir

    def deny_nested(self: Path) -> object:
        if self == nested:
            raise PermissionError("simulated unreadable directory")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", deny_nested)
    with pytest.raises(ValueError, match="unreadable"):
        module.plan("powershell", tmp_path)
    monkeypatch.setattr(Path, "iterdir", real_iterdir)

    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
        nested.chmod(0o000)
        try:
            with pytest.raises(ValueError, match="unreadable"):
                module.plan("powershell", tmp_path)
        finally:
            nested.chmod(0o700)

    # Metadata lookup (lstat) failure on a nested entry alongside a valid test must fail closed.
    real_lstat = Path.lstat

    def deny_lstat(self: Path) -> os.stat_result:
        if self == nested:
            raise PermissionError("simulated metadata lookup failure")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", deny_lstat)
    with pytest.raises(ValueError, match="unreadable"):
        module.plan("powershell", tmp_path)
    monkeypatch.setattr(Path, "lstat", real_lstat)

    # Symlinked nested directory under tests/ must fail closed.
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == nested or original(self))
    with pytest.raises(ValueError, match="non-symlink"):
        module.plan("powershell", tmp_path)
    monkeypatch.setattr(Path, "is_symlink", original)
    nested.rmdir()

    # Windows directory junctions (root tests/ and nested tests/<dir>) must fail closed.
    junction_target = tmp_path / "external_ps_target"
    junction_target.mkdir()
    (junction_target / "Outside.Tests.ps1").write_text("Describe 'out' {}", encoding="utf-8")
    if sys.platform == "win32":
        root_junc_repo = tmp_path / "root_junc_repo"
        root_junc_repo.mkdir()
        root_junc = root_junc_repo / "tests"
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(root_junc), str(junction_target)],
            check=True,
            capture_output=True,
        )
        try:
            with pytest.raises(ValueError, match="non-junction"):
                module.plan("powershell", root_junc_repo)
        finally:
            os.rmdir(root_junc)

        nested_junc = tmp_path / "tests" / "linked_sub"
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(nested_junc), str(junction_target)],
            check=True,
            capture_output=True,
        )
        try:
            with pytest.raises(ValueError, match="non-junction"):
                module.plan("powershell", tmp_path)
        finally:
            os.rmdir(nested_junc)
    else:
        original_is_junction = getattr(Path, "is_junction", None)

        def fake_root_junction(self: Path) -> bool:
            if self == tmp_path / "tests":
                return True
            return bool(original_is_junction(self)) if original_is_junction is not None else False

        monkeypatch.setattr(Path, "is_junction", fake_root_junction, raising=False)
        with pytest.raises(ValueError, match="non-junction"):
            module.plan("powershell", tmp_path)
        sub_dir = tmp_path / "tests" / "linked_sub"
        sub_dir.mkdir()

        def fake_sub_junction(self: Path) -> bool:
            if self == sub_dir:
                return True
            return bool(original_is_junction(self)) if original_is_junction is not None else False

        monkeypatch.setattr(Path, "is_junction", fake_sub_junction, raising=False)
        with pytest.raises(ValueError, match="non-junction"):
            module.plan("powershell", tmp_path)
        if original_is_junction is not None:
            monkeypatch.setattr(Path, "is_junction", original_is_junction)
        else:
            monkeypatch.delattr(Path, "is_junction", raising=False)
        sub_dir.rmdir()

    # Incremental 512-file limit must fail closed as soon as the 513th test file is encountered.
    many_root = tmp_path / "many_tests"
    (many_root / "tests").mkdir(parents=True)
    for idx in range(513):
        (many_root / "tests" / f"T{idx:03d}.Tests.ps1").write_text("Describe 'x' {}", encoding="utf-8")
    with pytest.raises(ValueError, match="bounded non-empty"):
        module.plan("powershell", many_root)
