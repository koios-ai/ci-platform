from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_consumer_readiness.py"
VITEST_VERSION = "4.1.12"
VITEST_INTEGRITY = "sha512-5eWdz2yb3ajxWF3C8C4TjkXl7FGm3n2E/VlazALrQHzK7nYMSGFnCZto0bbPNl77AwkOZVLk0YnBAejUu0NiWA=="
SAMPLE_NONCE = "ab" * 32


def load_module(name: str = "check_consumer_readiness_test") -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def base_policy(**overrides: Any) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "version": 1,
        "test_roots": ["tests"],
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "coverage_sources": ["src"],
        "protected_support_files": ["tests/conftest.py"],
        "critical_tests": {
            "leakage": [],
            "lineage": [],
            "model": [],
            "parity": [],
            "schema": [],
        },
        "unexpected_skip_policy": "fail",
    }
    policy.update(overrides)
    return policy


class CandidateRepo:
    """Minimal Git repository fixture for read-only preflight tests."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        clean = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
        self.env = {**clean, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
        self.git("init", "--quiet", "--initial-branch=main")
        self.git("config", "core.autocrlf", "false")

    def git(self, *args: str) -> str:
        cmd = ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", *args]
        return subprocess.check_output(cmd, cwd=self.root, text=True, env=self.env).strip()

    def write(self, relative: str, content: str | bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8", newline="\n")
        return path

    def commit(self, message: str = "commit") -> str:
        self.git("add", "--all")
        self.git("commit", "--quiet", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def snapshot(self) -> dict[str, str]:
        """Hash every regular file in the working tree plus .git/index to detect any mutation."""
        state: dict[str, str] = {}
        for path in sorted(self.root.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(self.root).as_posix()
            if rel.startswith(".git/") and rel != ".git/index":
                continue
            state[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
        return state


def make_python_repo(tmp_path: Path, *, critical: bool = False) -> CandidateRepo:
    repo = CandidateRepo(tmp_path / "py_repo")
    # Module-level execution sentinels: importing/executing either file would immediately create side_effect_ran.
    repo.write(
        "src/app.py",
        'from pathlib import Path\n\nPath("side_effect_ran").write_text("app", encoding="utf-8")\n\n\n'
        "def add(left: int, right: int) -> int:\n    return left + right\n",
    )
    repo.write(
        "tests/conftest.py",
        '"""Test configuration fixture."""\n\nfrom pathlib import Path\n\n'
        'Path("side_effect_ran").write_text("conftest", encoding="utf-8")\n',
    )
    repo.write(
        "tests/test_app.py",
        "from app import add\n\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n",
    )
    policy = base_policy()
    if critical:
        for category in ("leakage", "lineage", "model", "parity", "schema"):
            rel = f"tests/test_{category}.py"
            repo.write(rel, f"def test_{category}() -> None:\n    assert True\n")
            policy["critical_tests"][category] = [rel]
    repo.write(".github/ci-platform-test-policy.json", json.dumps(policy, indent=2) + "\n")
    repo.write("requirements.txt", "pytest==9.1.1\n")
    repo.commit("initial")
    return repo


def make_node_repo(tmp_path: Path, *, vitest: bool = False, manager: str = "npm") -> CandidateRepo:
    repo = CandidateRepo(tmp_path / f"node_repo_{manager}_{vitest}")
    repo.write(
        ".github/ci-platform-test-policy.json",
        json.dumps(base_policy(test_roots=[], coverage_sources=[], protected_support_files=[]), indent=2) + "\n",
    )
    if manager == "pnpm":
        repo.write(
            "package.json",
            json.dumps({"name": "example-app", "version": "1.0.0", "packageManager": "pnpm@10.4.1"}, indent=2) + "\n",
        )
        repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {}\n")
        repo.write("tests/unit.mjs", "export const ok = true;\n")
        repo.write(
            ".github/ci-platform-node-test-policy.json",
            json.dumps(
                {
                    "version": 1,
                    "adapter": "node-test",
                    "test_files": ["tests/unit.mjs"],
                    "unexpected_skip_policy": "fail",
                },
                indent=2,
            )
            + "\n",
        )
        repo.commit("initial pnpm")
        return repo

    package_json: dict[str, Any] = {
        "name": "example-app",
        "version": "1.0.0",
        "packageManager": "npm@10.9.2",
        "devDependencies": {"vitest": VITEST_VERSION} if vitest else {},
    }
    packages: dict[str, Any] = {
        "": {
            "name": "example-app",
            "version": "1.0.0",
            "devDependencies": {"vitest": VITEST_VERSION} if vitest else {},
        }
    }
    if vitest:
        packages["node_modules/vitest"] = {
            "version": VITEST_VERSION,
            "resolved": f"https://registry.npmjs.org/vitest/-/vitest-{VITEST_VERSION}.tgz",
            "integrity": VITEST_INTEGRITY,
            "dev": True,
        }
    lock = {
        "name": "example-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": packages,
    }
    repo.write("package.json", json.dumps(package_json, indent=2) + "\n")
    repo.write("package-lock.json", json.dumps(lock, indent=2) + "\n")
    if vitest:
        repo.write("tests/unit.test.ts", "export const ok = true;\n")
        node_policy: dict[str, Any] = {
            "version": 2,
            "adapter": "vitest",
            "test_files": [],
            "vitest_files": {"tests/unit.test.ts": 1},
            "unexpected_skip_policy": "fail",
        }
    else:
        repo.write("tests/unit.mjs", "export const ok = true;\n")
        node_policy = {
            "version": 1,
            "adapter": "node-test",
            "test_files": ["tests/unit.mjs"],
            "unexpected_skip_policy": "fail",
        }
    repo.write(".github/ci-platform-node-test-policy.json", json.dumps(node_policy, indent=2) + "\n")
    repo.commit("initial node")
    return repo


def _check_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["name"]: item for item in report["checks"]}


def _stub_heavy_python_tools(module: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep policy/inventory tests fast while dedicated end-to-end tests exercise real tools."""
    monkeypatch.setattr(
        module,
        "_check_ruff",
        lambda *_a, **_kw: (
            module.CheckResult("ruff_lint", "pass", "stubbed"),
            module.CheckResult("ruff_format", "pass", "stubbed"),
        ),
    )
    monkeypatch.setattr(
        module,
        "_check_bandit",
        lambda *_a, **_kw: module.CheckResult("bandit", "pass", "stubbed"),
    )
    monkeypatch.setattr(
        module,
        "_check_mypy",
        lambda *_a, **_kw: module.CheckResult("mypy", "pass", "stubbed"),
    )


def test_clean_python_repo_passes_both_modes_without_mutating_tree_index_or_executing_code(tmp_path: Path) -> None:
    repo = make_python_repo(tmp_path)
    base_sha = repo.git("rev-parse", "HEAD")
    before = repo.snapshot()
    index_mtime_before = (repo.root / ".git" / "index").stat().st_mtime_ns

    for extra_args in ([], ["--base-sha", base_sha]):
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                str(SCRIPT),
                "--target",
                str(repo.root),
                "--profile",
                "python",
                *extra_args,
                "--json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=120,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        report = json.loads(proc.stdout)
        assert report["passed"] is True
        assert report["authority"] == "local-diagnostic-preflight-only"
        assert report["failed_checks"] == []
        checks = _check_map(report)
        assert checks["filesystem_safety"]["status"] == "pass"
        assert checks["profile_manifests"]["details"]["mode"] == "exact-pins"
        if extra_args:
            assert checks["protected_base_consistency"]["status"] == "pass"
        # Strict read-only & no-execution guarantees across working tree AND .git/index.
        assert repo.snapshot() == before
        assert (repo.root / ".git" / "index").stat().st_mtime_ns == index_mtime_before
        assert not (repo.root / "side_effect_ran").exists()


def test_python_wheel_lock_and_critical_ml_profile_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    _stub_heavy_python_tools(module, monkeypatch)
    repo = make_python_repo(tmp_path, critical=True)
    repo.write("requirements.txt", f"pytest==9.1.1 --hash=sha256:{'a' * 64}\n")
    repo.commit("wheel lock")

    report = module.evaluate_readiness(repo.root, profile="critical-ml")
    assert report["passed"] is True, report
    checks = _check_map(report)
    assert checks["profile_manifests"]["details"]["mode"] == "wheel-lock"
    rendered = module.format_report(report)
    assert "LOCAL DIAGNOSTIC PREFLIGHT ONLY" in rendered
    assert "Result: PASS" in rendered
    assert "Result: READY" not in rendered


def test_critical_ml_fails_when_critical_category_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    _stub_heavy_python_tools(module, monkeypatch)
    repo = make_python_repo(tmp_path, critical=False)

    report = module.evaluate_readiness(repo.root, profile="critical-ml")
    assert report["passed"] is False
    assert _check_map(report)["test_policy"]["status"] == "fail"
    assert "Result: FAIL" in module.format_report(report)


@pytest.mark.parametrize("vitest", [False, True])
def test_node_profile_passes_requires_tracked_tests_and_blocks_pnpm(tmp_path: Path, vitest: bool) -> None:
    module = load_module()
    repo = make_node_repo(tmp_path, vitest=vitest)
    base = repo.git("rev-parse", "HEAD")

    ok = module.evaluate_readiness(repo.root, profile="node", base_sha=base)
    assert ok["passed"] is True, ok
    checks = _check_map(ok)
    assert checks["profile_manifests"]["details"]["adapter"] == ("vitest" if vitest else "node-test")

    # Untracked declared test file must fail closed even if present on disk.
    target_rel = "tests/unit.test.ts" if vitest else "tests/unit.mjs"
    repo.git("rm", "--cached", target_rel)
    untracked = module.evaluate_readiness(repo.root, profile="node")
    assert untracked["passed"] is False
    assert _check_map(untracked)["profile_manifests"]["status"] == "fail"

    # pnpm isolated runtime is blocked and must fail rather than pass with a warning.
    pnpm_repo = make_node_repo(tmp_path, manager="pnpm")
    pnpm_res = module.evaluate_readiness(pnpm_repo.root, profile="node")
    assert pnpm_res["passed"] is False
    assert _check_map(pnpm_res)["profile_manifests"]["status"] == "fail"
    assert "blocked" in _check_map(pnpm_res)["profile_manifests"]["summary"]


def test_powershell_and_baseline_profiles(tmp_path: Path) -> None:
    module = load_module()

    ps_repo = CandidateRepo(tmp_path / "ps_repo")
    ps_repo.write(
        ".github/ci-platform-test-policy.json",
        json.dumps(base_policy(test_roots=[], coverage_sources=[], protected_support_files=[]), indent=2) + "\n",
    )
    ps_repo.write("tests/Sample.Tests.ps1", "Describe 'x' { It 'ok' { $true | Should -BeTrue } }\n")
    ps_base = ps_repo.commit("ps")
    ps_ok = module.evaluate_readiness(ps_repo.root, profile="powershell", base_sha=ps_base)
    assert ps_ok["passed"] is True, ps_ok

    # Tracked PowerShell test deleted from working tree must fail standalone preflight.
    (ps_repo.root / "tests/Sample.Tests.ps1").unlink()
    ps_missing = module.evaluate_readiness(ps_repo.root, profile="powershell")
    assert ps_missing["passed"] is False
    assert _check_map(ps_missing)["profile_manifests"]["status"] == "fail"
    ps_repo.write("tests/Sample.Tests.ps1", "Describe 'x' { It 'ok' { $true | Should -BeTrue } }\n")

    ps_repo.write("outside/Bad.Tests.ps1", "Describe 'x' {}\n")
    ps_repo.commit("bad pester path")
    ps_bad = module.evaluate_readiness(ps_repo.root, profile="powershell")
    assert ps_bad["passed"] is False
    assert _check_map(ps_bad)["profile_manifests"]["status"] == "fail"

    base_repo = CandidateRepo(tmp_path / "base_repo")
    base_repo.write(
        ".github/ci-platform-test-policy.json",
        json.dumps(base_policy(test_roots=[], coverage_sources=[], protected_support_files=[]), indent=2) + "\n",
    )
    base_repo.write("config.yaml", "key: value\n")
    base_repo.commit("baseline")
    assert module.evaluate_readiness(base_repo.root, profile="baseline")["passed"] is True

    base_repo.write("broken.json", "{not json\n")
    base_repo.commit("broken json")
    broken = module.evaluate_readiness(base_repo.root, profile="baseline")
    assert broken["passed"] is False
    assert _check_map(broken)["profile_manifests"]["status"] == "fail"


def test_test_policy_rejects_float_version_duplicate_keys_and_redacts_valid_and_malformed_nonces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = load_module()
    _stub_heavy_python_tools(module, monkeypatch)
    repo = make_python_repo(tmp_path)

    # Valid nonce must never be echoed in JSON or formatted text output.
    policy_with_limit = base_policy(
        accepted_limits=[{"id": "in-process-test-completion", "authorization": SAMPLE_NONCE}]
    )
    repo.write(".github/ci-platform-test-policy.json", json.dumps(policy_with_limit, indent=2) + "\n")
    repo.commit("with accepted limit")
    report = module.evaluate_readiness(repo.root, profile="python")
    assert report["passed"] is True, report
    assert SAMPLE_NONCE not in json.dumps(report)
    assert SAMPLE_NONCE not in module.format_report(report)
    assert _check_map(report)["test_policy"]["details"]["accepted_limits_configured"] is True

    # Malformed authorization token must never leak through schema errors, JSON, text, or stderr.
    malformed_nonce = "MALFORMED_SECRET_NONCE_TOKEN_99999"
    bad_limit = base_policy(accepted_limits=[{"id": "in-process-test-completion", "authorization": malformed_nonce}])
    repo.write(".github/ci-platform-test-policy.json", json.dumps(bad_limit, indent=2) + "\n")
    repo.commit("malformed nonce")
    assert module.main(["--target", str(repo.root), "--profile", "python", "--json"]) == 1
    out_json = capsys.readouterr()
    assert malformed_nonce not in out_json.out
    assert malformed_nonce not in out_json.err
    assert module.main(["--target", str(repo.root), "--profile", "python"]) == 1
    out_text = capsys.readouterr()
    assert malformed_nonce not in out_text.out
    assert malformed_nonce not in out_text.err

    # JSON float 1.0 passes numeric schema comparison but must still be rejected by test_policy.
    raw_float = json.dumps(base_policy(), indent=2).replace('"version": 1', '"version": 1.0') + "\n"
    repo.write(".github/ci-platform-test-policy.json", raw_float)
    bad_float = module.evaluate_readiness(repo.root, profile="python")
    assert bad_float["passed"] is False
    assert _check_map(bad_float)["test_policy"]["status"] == "fail"
    assert "integer 1" in _check_map(bad_float)["test_policy"]["summary"]

    # Duplicate JSON key must be rejected.
    repo.write(".github/ci-platform-test-policy.json", '{"version": 1, "version": 1}\n')
    bad_dup = module.evaluate_readiness(repo.root, profile="python")
    assert bad_dup["passed"] is False
    assert "duplicate" in _check_map(bad_dup)["test_policy"]["summary"]


def test_unprotected_conftest_source_inventory_and_changed_paths_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_module()
    _stub_heavy_python_tools(module, monkeypatch)
    repo = make_python_repo(tmp_path)
    base = repo.git("rev-parse", "HEAD")

    # Add an unprotected nested conftest.py.
    repo.write("tests/sub/conftest.py", '"""Nested fixture."""\n')
    repo.commit("unprotected conftest")
    res = module.evaluate_readiness(repo.root, profile="python")
    assert res["passed"] is False
    checks = _check_map(res)
    assert checks["protected_conftests"]["status"] == "fail"
    assert any("tests/sub/conftest.py" in f for f in checks["protected_conftests"]["findings"])

    # Restore clean conftest state, add an uncovered tracked script, verify warning + base-sha fail.
    (repo.root / "tests/sub/conftest.py").unlink()
    repo.write("scripts/helper.py", "def run() -> int:\n    return 1\n")
    repo.commit("uncovered script")
    standalone = module.evaluate_readiness(repo.root, profile="python")
    assert standalone["passed"] is True, standalone
    assert any("outside coverage_sources and test_roots" in w for w in standalone["warnings"])

    with_base = module.evaluate_readiness(repo.root, profile="python", base_sha=base)
    assert with_base["passed"] is False
    assert _check_map(with_base)["protected_base_consistency"]["status"] == "fail"

    # Shared source-resolution rule: module fallback only matches exact <src>.py, never prefix.
    _, fallbacks, ambiguous = module._source_resolution_sets(["tool.py", "src/app.py"], ["tool", "src"])
    assert ambiguous == []
    assert fallbacks == {"tool"}
    assert module._matching_coverage_sources("tool.py", ["tool", "src"], fallbacks) == {"tool"}
    assert module._matching_coverage_sources("tool.py/sub.py", ["tool", "src"], fallbacks) == set()


def test_large_hidden_shebang_invalid_utf8_and_empty_coverage_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_module()
    _stub_heavy_python_tools(module, monkeypatch)
    repo = make_python_repo(tmp_path)
    repo.write("empty_pkg/readme.txt", "no python here\n")
    # Extensionless Python script exceeding 4,096 bytes must still be detected as hidden Python.
    repo.write("bin/large_tool", "#!/usr/bin/env python3\n" + ("# padding\n" * 600))
    # Invalid UTF-8 bytes mid-file must fail strict full-file decoding.
    repo.write("src/bad_bytes.py", b"# coding: utf-8\nx = 1\n# \xff\xfe\n")
    repo.write(
        ".github/ci-platform-test-policy.json",
        json.dumps(base_policy(coverage_sources=["src", "empty_pkg"]), indent=2) + "\n",
    )
    repo.commit("empty source, large shebang, invalid utf8")

    report = module.evaluate_readiness(repo.root, profile="python")
    assert report["passed"] is False
    checks = _check_map(report)
    assert checks["python_source_inventory"]["status"] == "fail"
    findings = checks["python_source_inventory"]["findings"]
    assert any("empty_pkg" in f for f in findings)
    assert any("src/bad_bytes.py" in f for f in findings)
    assert any("bin/large_tool" in w for w in report["warnings"])


def test_quality_debt_tracked_requirement_validation_and_base_non_regression(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_module()
    _stub_heavy_python_tools(module, monkeypatch)
    repo = make_python_repo(tmp_path)
    base = repo.git("rev-parse", "HEAD")

    # Untracked quality_debt.yml must fail closed.
    repo.write("quality_debt.yml", "coverage:\n  global_floor: 60\n  diff_floor: 95\n")
    untracked = module.evaluate_readiness(repo.root, profile="python")
    assert untracked["passed"] is False
    assert _check_map(untracked)["quality_debt"]["status"] == "fail"

    # Duplicate YAML keys fail closed.
    repo.write("quality_debt.yml", "coverage:\n  global_floor: 60\n  global_floor: 70\n")
    repo.commit("dup yaml")
    dup = module.evaluate_readiness(repo.root, profile="python")
    assert dup["passed"] is False
    assert _check_map(dup)["quality_debt"]["status"] == "fail"

    # Below-default first quality_debt.yml warns standalone and fails against base.
    repo.write("quality_debt.yml", "coverage:\n  global_floor: 20\n  diff_floor: 95\n")
    repo.commit("below defaults")
    standalone = module.evaluate_readiness(repo.root, profile="python")
    assert standalone["passed"] is True, standalone
    assert any("below platform defaults" in w for w in standalone["warnings"])
    against_base = module.evaluate_readiness(repo.root, profile="python", base_sha=base)
    assert against_base["passed"] is False
    assert _check_map(against_base)["protected_base_consistency"]["status"] == "fail"

    # Tracked quality_debt.yml deleted from working tree must fail instead of looking absent.
    (repo.root / "quality_debt.yml").unlink()
    missing_tracked = module.evaluate_readiness(repo.root, profile="python")
    assert missing_tracked["passed"] is False
    assert _check_map(missing_tracked)["quality_debt"]["status"] == "fail"


def test_secret_scan_ruff_bandit_nosec_and_mypy_redact_raw_source_fragments(tmp_path: Path) -> None:
    module = load_module()
    repo = make_python_repo(tmp_path)

    prefix = (ROOT / "tests/canaries/secrets/token-prefix.txt").read_text(encoding="utf-8").strip()
    suffix = (ROOT / "tests/canaries/secrets/token-suffix.txt").read_text(encoding="utf-8").strip()
    token = prefix + suffix
    leaky_literal = "PRIVATE_SOURCE_FRAGMENT_7777"
    repo.write("secret.txt", token + "\n")
    repo.write(
        "pyproject.toml",
        '[tool.ruff]\nexclude = ["src/bad.py"]\n[tool.bandit]\nskips = ["B307", "B101"]\n',
    )
    repo.write(".bandit", "[bandit]\nskips = B307,B101\n")
    repo.write(
        "src/bad.py",
        (
            "def broken(user_input: str) -> int:\n"
            f'    tag = "{leaky_literal}"\n'
            "    assert user_input\n"
            "    x = eval(user_input)\n"
            "    y = 1+2  # nosec\n"
            "    return missing_symbol + x + y + len(tag)\n"
        ),
    )
    repo.commit("multiple defects")

    report = module.evaluate_readiness(repo.root, profile="python")
    assert report["passed"] is False
    serialized = json.dumps(report)
    rendered = module.format_report(report)
    assert token not in serialized
    assert leaky_literal not in serialized
    assert leaky_literal not in rendered
    checks = _check_map(report)
    assert checks["secret_scan"]["status"] == "fail"
    assert "secret.txt: github-token" in checks["secret_scan"]["findings"]
    assert checks["ruff_lint"]["status"] == "fail"
    assert any("src/bad.py:" in f and "[F821]" in f for f in checks["ruff_lint"]["findings"])
    assert checks["ruff_format"]["status"] == "fail"
    assert any("src/bad.py" in f for f in checks["ruff_format"]["findings"])
    assert checks["security_exceptions"]["status"] == "fail"
    assert checks["bandit"]["status"] == "fail"
    assert any("B307" in f for f in checks["bandit"]["findings"])
    assert any("B101" in f for f in checks["bandit"]["findings"])
    assert checks["mypy"]["status"] == "fail"
    assert any("src/bad.py:" in f and "[name-defined]" in f for f in checks["mypy"]["findings"])
    assert not (repo.root / ".ruff_cache").exists()
    assert not (repo.root / ".mypy_cache").exists()


def test_mypy_isolates_platform_venv_and_enforces_pep561_for_target_site(tmp_path: Path) -> None:
    module = load_module()
    repo = make_python_repo(tmp_path)

    repo.write("src/app.py", "import yaml\n\n\ndef load_name() -> str:\n    return str(yaml.__name__)\n")
    repo.commit("platform venv leak check")
    without_site = module.evaluate_readiness(repo.root, profile="python")
    assert without_site["passed"] is False
    assert _check_map(without_site)["mypy"]["status"] == "fail"
    assert any("--target-site" in w for w in without_site["warnings"])

    site = tmp_path / "target_site"
    (site / "typed_pkg").mkdir(parents=True)
    (site / "typed_pkg/__init__.py").write_text("VALUE: int = 42\n", encoding="utf-8")
    (site / "typed_pkg/py.typed").write_text("", encoding="utf-8")
    (site / "untyped_pkg").mkdir(parents=True)
    (site / "untyped_pkg/__init__.py").write_text("VALUE = 7\n", encoding="utf-8")

    repo.write(
        "src/app.py",
        "import typed_pkg\n\n\ndef add(left: int, right: int) -> int:\n    return left + right + typed_pkg.VALUE\n",
    )
    repo.write("tests/test_app.py", "from app import add\n\n\ndef test_add() -> None:\n    assert add(1, 2) == 45\n")
    repo.commit("typed third party")
    typed_ok = module.evaluate_readiness(repo.root, profile="python", target_site=site)
    assert typed_ok["passed"] is True, typed_ok

    repo.write(
        "src/app.py",
        (
            "import untyped_pkg\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    return left + right + int(untyped_pkg.VALUE)\n"
        ),
    )
    repo.commit("untyped third party")
    untyped_fail = module.evaluate_readiness(repo.root, profile="python", target_site=site)
    assert untyped_fail["passed"] is False
    assert _check_map(untyped_fail)["mypy"]["status"] == "fail"
    assert any("import-untyped" in f for f in _check_map(untyped_fail)["mypy"]["findings"])


def test_base_sha_rejects_policy_weakening_and_warns_on_new_nosec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_module()
    real_check_bandit = module._check_bandit
    _stub_heavy_python_tools(module, monkeypatch)
    monkeypatch.setattr(module, "_check_bandit", real_check_bandit)
    repo = make_python_repo(tmp_path)
    base = repo.git("rev-parse", "HEAD")

    # Add valid strict Bandit inline exceptions suppressing real B311 and B101 findings ->
    # both real Bandit passes (recording skipped_tests=1 each) and security_exceptions pass with warning.
    repo.write(
        "src/app.py",
        (
            "import random\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    _ = random.random()  # nosec B311 # non cryptographic sample\n"
            "    assert left + right >= 0  # nosec B101 # explicit runtime invariant\n"
            "    return left + right\n"
        ),
    )
    repo.commit("valid nosec")
    ok = module.evaluate_readiness(repo.root, profile="python", base_sha=base)
    assert ok["passed"] is True, ok
    assert _check_map(ok)["bandit"]["status"] == "pass"
    assert any("New or changed security exceptions" in w for w in ok["warnings"])

    # A bare nosec suppression must fail closed in real Bandit as well as security_exceptions.
    repo.write(
        "src/app.py",
        (
            "import random\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    _ = random.random()  # nosec\n"
            "    return left + right\n"
        ),
    )
    bare_bandit = real_check_bandit(repo.root, base_policy(), ROOT, [])
    assert bare_bandit.status == "fail" and "bare nosec" in bare_bandit.summary
    repo.git("checkout", "--", "src/app.py")

    weakened = base_policy(marker_exclusions=["slow"], registered_markers=["slow"])
    repo.write(".github/ci-platform-test-policy.json", json.dumps(weakened, indent=2) + "\n")
    repo.commit("weaken policy")
    bad = module.evaluate_readiness(repo.root, profile="python", base_sha=base)
    assert bad["passed"] is False
    assert _check_map(bad)["protected_base_consistency"]["status"] == "fail"


def test_filesystem_safety_rejects_unsafe_git_config_symlinks_and_reparse_points(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_module()
    repo = make_python_repo(tmp_path)

    # Disallowed Git helper directive in .git/config must fail before Git or tools run.
    git_config = repo.root / ".git" / "config"
    original_config = git_config.read_bytes()
    git_config.write_bytes(original_config + b"\n[core]\n\tfsmonitor = evil_helper.sh\n")
    unsafe_cfg = module.evaluate_readiness(repo.root, profile="python")
    assert unsafe_cfg["passed"] is False
    assert _check_map(unsafe_cfg)["filesystem_safety"]["status"] == "fail"
    assert _check_map(unsafe_cfg)["git_tracked_entries"]["summary"].startswith("blocked by failed filesystem_safety")
    git_config.write_bytes(original_config)

    # Real filesystem symlink inside target must fail across all profiles and base modes.
    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")
    link_path = repo.root / "bad_link.txt"
    try:
        link_path.symlink_to(outside)
    except OSError:
        # Unprivileged Windows may disallow creating symlinks; test reparse-point path below too.
        link_path = None
    if link_path is not None:
        base_sha = repo.git("rev-parse", "HEAD")
        for profile in ("baseline", "python"):
            res = module.evaluate_readiness(repo.root, profile=profile, base_sha=base_sha)
            assert res["passed"] is False
            assert _check_map(res)["filesystem_safety"]["status"] == "fail"
        link_path.unlink()

        # Ancestor directory symlink must be rejected by _validate_directory.
        parent_link = tmp_path / "parent_link"
        parent_link.symlink_to(repo.root, target_is_directory=True)
        with pytest.raises(ValueError, match="symlink/reparse"):
            module.evaluate_readiness(parent_link, profile="baseline")
        parent_link.unlink()

    # Simulated Windows reparse point on a working-tree entry must fail filesystem_safety.
    target_file = repo.root / "requirements.txt"
    orig_lstat = Path.lstat
    real_meta = target_file.lstat()

    def fake_lstat(path: Path) -> Any:
        if path == target_file:
            return SimpleNamespace(st_mode=real_meta.st_mode, st_file_attributes=0x400)
        return orig_lstat(path)

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    reparse_res = module.evaluate_readiness(repo.root, profile="baseline")
    assert reparse_res["passed"] is False
    assert _check_map(reparse_res)["filesystem_safety"]["status"] == "fail"


def test_tool_failure_modes_bandit_strict_json_ruff_exact_version_and_json_cli_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = load_module()
    repo = make_python_repo(tmp_path)

    # Exact Ruff version comparison rejects prefix-spoofed, multi-line, trailing-token, and stderr-bearing outputs.
    assert module._ruff_version_matches("ruff 0.14.14\n", "0.14.14", "") is True
    assert module._ruff_version_matches("ruff 0.14.140", "0.14.14") is False
    assert module._ruff_version_matches("other 0.14.14", "0.14.14") is False
    assert module._ruff_version_matches("ruff 0.14.14\nruff 0.99.0\n", "0.14.14") is False
    assert module._ruff_version_matches("ruff 0.14.14 extra", "0.14.14") is False
    assert module._ruff_version_matches("ruff 0.14.14\n", "0.14.14", "warning: stderr\n") is False

    def _bm(loc: int = 1, nosec: int = 0, **overrides: int) -> dict[str, int]:
        entry = {
            "loc": loc,
            "nosec": nosec,
            "skipped_tests": 0,
            "SEVERITY.LOW": 0,
            "SEVERITY.MEDIUM": 0,
            "SEVERITY.HIGH": 0,
            "SEVERITY.UNDEFINED": 0,
            "CONFIDENCE.LOW": 0,
            "CONFIDENCE.MEDIUM": 0,
            "CONFIDENCE.HIGH": 0,
            "CONFIDENCE.UNDEFINED": 0,
        }
        entry.update(overrides)
        return entry

    # Bandit strict JSON validation rejects empty, malformed, bad-metrics, missing/unexpected-file, and skipped outputs.
    expected_py = {"src/app.py", "tests/conftest.py", "tests/test_app.py"}
    for fake_out, expected_err in (
        ("", "empty"),
        ("{not json", "malformed"),
        ("{}", "malformed"),
        (json.dumps({"results": [], "errors": [], "metrics": {}}), "_totals"),
        (json.dumps({"results": [], "errors": [], "metrics": {"_totals": _bm(loc=0)}}), "inventory mismatch"),
        (
            json.dumps(
                {
                    "results": [],
                    "errors": [],
                    "metrics": {
                        "_totals": _bm(loc=2),
                        "./src/app.py": None,
                        "./tests/conftest.py": _bm(),
                        "./tests/test_app.py": _bm(),
                    },
                }
            ),
            "per-file metrics",
        ),
        (
            json.dumps(
                {
                    "results": [],
                    "errors": [],
                    "metrics": {
                        "_totals": _bm(loc=2),
                        "./src/app.py": {},
                        "./tests/conftest.py": _bm(),
                        "./tests/test_app.py": _bm(),
                    },
                }
            ),
            "per-file metrics",
        ),
        (
            json.dumps(
                {
                    "results": ["bad"],
                    "errors": [],
                    "metrics": {
                        "_totals": _bm(loc=3),
                        "./src/app.py": _bm(),
                        "./tests/conftest.py": _bm(),
                        "./tests/test_app.py": _bm(),
                    },
                }
            ),
            "malformed result",
        ),
        (
            json.dumps(
                {
                    "results": [],
                    "errors": [{"filename": "./src/bad.py", "reason": "syntax error"}],
                    "metrics": {
                        "_totals": _bm(loc=3),
                        "./src/app.py": _bm(),
                        "./tests/conftest.py": _bm(),
                        "./tests/test_app.py": _bm(),
                    },
                }
            ),
            "skipped",
        ),
        (
            json.dumps(
                {
                    "results": [],
                    "errors": [],
                    "metrics": {
                        "_totals": _bm(loc=4),
                        "./src/app.py": _bm(),
                        "./tests/conftest.py": _bm(),
                        "./tests/test_app.py": _bm(),
                        "./src/unexpected.py": _bm(),
                    },
                }
            ),
            "inventory mismatch",
        ),
        (
            (
                '{"results": [{"filename": "./src/app.py", "line_number": 1, "test_id": "B105", '
                '"issue_severity": "MEDIUM", "issue_confidence": "HIGH"}], "results": [], "errors": [], '
                '"metrics": '
                + json.dumps(
                    {
                        "_totals": _bm(loc=3),
                        "./src/app.py": _bm(),
                        "./tests/conftest.py": _bm(),
                        "./tests/test_app.py": _bm(),
                    }
                )
                + "}"
            ),
            "malformed JSON",
        ),
        (
            (
                '{"results": [], "errors": [], "metrics": '
                + json.dumps(
                    {
                        "_totals": _bm(loc=3),
                        "./src/app.py": _bm(),
                        "./tests/conftest.py": _bm(),
                        "./tests/test_app.py": _bm(),
                    }
                ).replace('"loc": 3', '"loc": NaN', 1)
                + "}"
            ),
            "malformed JSON",
        ),
    ):
        monkeypatch.setattr(module, "_run_tool", lambda *_a, out=fake_out, **_kw: module._ToolRun(0, out, "", None))
        ok, _findings, err = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_py)
        assert ok is False
        assert err is not None and expected_err in err

    # Unexpected file in pass 2 (non-test B101 pass) must also fail inventory reconciliation.

    extra_in_pass2 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=2),
                "./src/app.py": _bm(),
                "./tests/test_app.py": _bm(),
            },
        }
    )
    monkeypatch.setattr(module, "_run_tool", lambda *_a, **_kw: module._ToolRun(0, extra_in_pass2, "", None))
    ok_p2, findings_p2, err_p2 = module._run_bandit_pass(
        repo.root, ROOT, ("-x", "./.git/,./tests/", "-t", "B101"), {"src/app.py"}
    )
    assert ok_p2 is False and err_p2 is not None and any("unexpected" in f for f in findings_p2)

    # Duplicate normalized metrics filenames (e.g. src/app.py and ./src/app.py) must fail in both Bandit passes.
    dup_norm_p1 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=3),
                "src/app.py": _bm(),
                "./src/app.py": _bm(loc=9),
                "./tests/conftest.py": _bm(),
                "./tests/test_app.py": _bm(),
            },
        }
    )
    monkeypatch.setattr(module, "_run_tool", lambda *_a, out=dup_norm_p1, **_kw: module._ToolRun(0, out, "", None))
    ok_dup1, _f_dup1, err_dup1 = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_py)
    assert ok_dup1 is False and err_dup1 is not None and "duplicate normalized" in err_dup1

    dup_norm_p2 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(),
                "src/app.py": _bm(),
                "./src/app.py": _bm(loc=2),
            },
        }
    )
    monkeypatch.setattr(module, "_run_tool", lambda *_a, out=dup_norm_p2, **_kw: module._ToolRun(0, out, "", None))
    ok_dup2, _f_dup2, err_dup2 = module._run_bandit_pass(
        repo.root, ROOT, ("-x", "./.git/,./tests/", "-t", "B101"), {"src/app.py"}
    )
    assert ok_dup2 is False and err_dup2 is not None and "duplicate normalized" in err_dup2

    # Bandit _totals loc/nosec mismatch against per-file sums must fail in both passes even on exit 0.
    for bad_totals_p1 in (
        json.dumps(
            {
                "results": [],
                "errors": [],
                "metrics": {
                    "_totals": _bm(loc=0),
                    "./src/app.py": _bm(loc=10),
                    "./tests/conftest.py": _bm(),
                    "./tests/test_app.py": _bm(),
                },
            }
        ),
        json.dumps(
            {
                "results": [],
                "errors": [],
                "metrics": {
                    "_totals": _bm(loc=3, nosec=0),
                    "./src/app.py": _bm(loc=1, nosec=1),
                    "./tests/conftest.py": _bm(),
                    "./tests/test_app.py": _bm(),
                },
            }
        ),
        json.dumps(
            {
                "results": [],
                "errors": [],
                "metrics": {
                    "_totals": _bm(loc=3, skipped_tests=0),
                    "./src/app.py": _bm(loc=1, skipped_tests=1),
                    "./tests/conftest.py": _bm(),
                    "./tests/test_app.py": _bm(),
                },
            }
        ),
    ):
        monkeypatch.setattr(
            module, "_run_tool", lambda *_a, out=bad_totals_p1, **_kw: module._ToolRun(0, out, "", None)
        )
        ok_tot1, _f_tot1, err_tot1 = module._run_bandit_pass(
            repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_py
        )
        assert ok_tot1 is False and err_tot1 is not None and "does not match" in err_tot1

    bad_totals_p2 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=0),
                "./src/app.py": _bm(loc=10),
            },
        }
    )
    monkeypatch.setattr(module, "_run_tool", lambda *_a, out=bad_totals_p2, **_kw: module._ToolRun(0, out, "", None))
    ok_tot2, _f_tot2, err_tot2 = module._run_bandit_pass(
        repo.root, ROOT, ("-x", "./.git/,./tests/", "-t", "B101"), {"src/app.py"}
    )
    assert ok_tot2 is False and err_tot2 is not None and "does not match" in err_tot2

    # Bandit exit 0 with empty results but positive SEVERITY.HIGH metrics must fail closed in both passes.
    bad_sev_p1 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=3, **{"SEVERITY.HIGH": 1}),
                "./src/app.py": _bm(loc=1, **{"SEVERITY.HIGH": 1}),
                "./tests/conftest.py": _bm(),
                "./tests/test_app.py": _bm(),
            },
        }
    )
    monkeypatch.setattr(module, "_run_tool", lambda *_a, out=bad_sev_p1, **_kw: module._ToolRun(0, out, "", None))
    ok_sev1, _f_sev1, err_sev1 = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_py)
    assert ok_sev1 is False and err_sev1 is not None and "disagree with results" in err_sev1

    bad_sev_p2 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=1, **{"SEVERITY.HIGH": 1}),
                "./src/app.py": _bm(loc=1, **{"SEVERITY.HIGH": 1}),
            },
        }
    )
    monkeypatch.setattr(module, "_run_tool", lambda *_a, out=bad_sev_p2, **_kw: module._ToolRun(0, out, "", None))
    ok_sev2, _f_sev2, err_sev2 = module._run_bandit_pass(
        repo.root, ROOT, ("-x", "./.git/,./tests/", "-t", "B101"), {"src/app.py"}
    )
    assert ok_sev2 is False and err_sev2 is not None and "disagree with results" in err_sev2

    # Bandit exit 0 with valid reconciled JSON but non-empty stderr must fail in both passes.
    valid_p1 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=3),
                "./src/app.py": _bm(),
                "./tests/conftest.py": _bm(),
                "./tests/test_app.py": _bm(),
            },
        }
    )
    monkeypatch.setattr(
        module, "_run_tool", lambda *_a, out=valid_p1, **_kw: module._ToolRun(0, out, "error: bandit stderr\n", None)
    )
    ok_err1, _f_err1, err_msg1 = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_py)
    assert ok_err1 is False and err_msg1 is not None and "stderr" in err_msg1

    valid_p2 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(),
                "./src/app.py": _bm(),
            },
        }
    )
    monkeypatch.setattr(
        module, "_run_tool", lambda *_a, out=valid_p2, **_kw: module._ToolRun(0, out, "error: bandit stderr\n", None)
    )
    ok_err2, _f_err2, err_msg2 = module._run_bandit_pass(
        repo.root, ROOT, ("-x", "./.git/,./tests/", "-t", "B101"), {"src/app.py"}
    )
    assert ok_err2 is False and err_msg2 is not None and "stderr" in err_msg2

    # Mypy exit 0 with malformed, incomplete, duplicate-key, or NaN/Infinity JSON must fail closed.
    for fake_mypy in (
        "not-json-diagnostic\n",
        json.dumps(
            {
                "file": "src/app.py",
                "line": 1,
                "column": 0,
                "message": "bad severity",
                "hint": None,
                "code": "error",
                "severity": [],
            }
        )
        + "\n",
        '{"severity":"note","file":"","line":1,"message":[]}\n',
        json.dumps(
            {
                "file": "",
                "line": 1,
                "column": 0,
                "message": "note text",
                "hint": None,
                "code": None,
                "severity": "note",
            }
        )
        + "\n",
        json.dumps(
            {
                "file": "src/app.py",
                "line": 1,
                "column": 0,
                "message": [],
                "hint": None,
                "code": None,
                "severity": "note",
            }
        )
        + "\n",
        json.dumps(
            {
                "file": "src/app.py",
                "line": 1,
                "column": True,
                "message": "note text",
                "hint": None,
                "code": None,
                "severity": "note",
            }
        )
        + "\n",
        json.dumps(
            {
                "file": "src/app.py",
                "line": 1,
                "column": 0,
                "message": "note text",
                "hint": 123,
                "code": None,
                "severity": "note",
            }
        )
        + "\n",
        (
            '{"file": "src/app.py", "line": 1, "column": 0, "message": "x", "hint": null, '
            '"severity": "error", "severity": "note", "code": "arg-type"}\n'
        ),
        (
            '{"file": "src/app.py", "line": NaN, "column": 0, "message": "x", "hint": null, '
            '"severity": "note", "code": null}\n'
        ),
        (
            '{"file": "src/app.py", "line": Infinity, "column": 0, "message": "x", "hint": null, '
            '"severity": "note", "code": null}\n'
        ),
    ):
        monkeypatch.setattr(module, "_run_tool", lambda *_a, out=fake_mypy, **_kw: module._ToolRun(0, out, "", None))
        mypy_malformed = module._check_mypy(repo.root, ROOT, target_site=None, warnings=[])
        assert mypy_malformed.status == "fail" and "malformed" in mypy_malformed.summary

    # Well-formed exit-0 mypy note still passes shape validation cleanly.
    valid_note = (
        json.dumps(
            {
                "file": "src/app.py",
                "line": 1,
                "column": 0,
                "message": "Revealed type is 'builtins.int'",
                "hint": None,
                "code": None,
                "severity": "note",
            }
        )
        + "\n"
    )
    monkeypatch.setattr(module, "_run_tool", lambda *_a, out=valid_note, **_kw: module._ToolRun(0, out, "", None))
    assert module._check_mypy(repo.root, ROOT, target_site=None, warnings=[]).status == "pass"

    # Mypy exit 0 with stderr output (both empty-stdout and note-only-stdout branches) must fail closed.
    for fake_mypy_out in ("", valid_note):
        monkeypatch.setattr(
            module,
            "_run_tool",
            lambda *_a, out=fake_mypy_out, **_kw: module._ToolRun(0, out, "error: internal mypy failure\n", None),
        )
        mypy_stderr = module._check_mypy(repo.root, ROOT, target_site=None, warnings=[])
        assert mypy_stderr.status == "fail" and "stderr" in mypy_stderr.summary

    # Ruff lint exit 0 with stdout [] and stderr diagnostics must fail closed (format matches 3 files).
    def ruff_lint_stderr(cmd: list[str], *_a: Any, **_kw: Any) -> Any:
        if "--version" in cmd:
            return module._ToolRun(0, "ruff 0.14.14\n", "", None)
        if "format" in cmd:
            return module._ToolRun(0, "3 files already formatted\n", "", None)
        return module._ToolRun(0, "[]", "error: Failed to parse src/app.py\n", None)

    monkeypatch.setattr(module, "_run_tool", ruff_lint_stderr)
    ruff_stderr_lint, ruff_clean_fmt = module._check_ruff(repo.root, ROOT, "0.14.14")
    assert (
        ruff_stderr_lint.status == "fail" and "stderr" in ruff_stderr_lint.summary and ruff_clean_fmt.status == "pass"
    )

    # Ruff exit 0 with duplicate JSON keys or NaN constants must fail closed cleanly.
    for fake_ruff in (
        '[{"filename": "src/app.py", "code": "F401", "code": "F401", "location": {"row": 1}}]',
        '[{"filename": "src/app.py", "code": "F401", "location": {"row": NaN}}]',
    ):
        monkeypatch.setattr(
            module,
            "_run_tool",
            lambda cmd, *_a, out=fake_ruff, **_kw: (
                module._ToolRun(0, "ruff 0.14.14\n", "", None)
                if "--version" in cmd
                else module._ToolRun(0, out, "", None)
            ),
        )
        ruff_lint_bad, _ruff_fmt = module._check_ruff(repo.root, ROOT, "0.14.14")
        assert ruff_lint_bad.status == "fail" and "malformed" in ruff_lint_bad.summary

    # Ruff version mismatch, conflicting version lines, or exit-0 stderr on both direct and fallback probes fail closed.
    for bad_ver_out, bad_ver_err in (
        ("ruff 0.99.0\n", ""),
        ("ruff 0.14.14\nruff 0.99.0\n", ""),
        ("ruff 0.14.14\n", "warning: unexpected probe stderr\n"),
    ):
        monkeypatch.setattr(
            module,
            "_run_tool",
            lambda *_a, out=bad_ver_out, err=bad_ver_err, **_kw: module._ToolRun(0, out, err, None),
        )
        with pytest.raises(ValueError, match="pinned version"):
            module._ruff_command(repo.root, ROOT, "0.14.14", "check", ".")
        ruff_ver_lint, ruff_ver_fmt = module._check_ruff(repo.root, ROOT, "0.14.14")
        assert ruff_ver_lint.status == "fail" and "pinned version" in ruff_ver_lint.summary
        assert ruff_ver_fmt.status == "fail" and "pinned version" in ruff_ver_fmt.summary

    # Ruff format exit 0 with contradictory, empty, zero-file, undercount, overcount, or duplicate output fails closed.
    for fake_fmt in (
        "",
        "   \n\t\n",
        "0 files already formatted\n",
        "0 files left unchanged\n",
        "1 file already formatted\n",
        "2 files already formatted\n",
        "4 files already formatted\n",
        "1 file already formatted\n2 files already formatted\n",
        "Would reformat: src/app.py\n1 file would be reformatted\n",
        "Would reformat:\n",
        "Would reformat:   \n",
        "-->\n",
        "error: Failed to parse src/app.py\n",
        "unexpected ruff format output\n",
    ):

        def fake_ruff_runs(cmd: list[str], *_a: Any, out: str = fake_fmt, **_kw: Any) -> Any:
            if "--version" in cmd:
                return module._ToolRun(0, "ruff 0.14.14\n", "", None)
            if "format" in cmd:
                return module._ToolRun(0, out, "", None)
            return module._ToolRun(0, "[]", "", None)

        monkeypatch.setattr(module, "_run_tool", fake_ruff_runs)
        ruff_ok_lint, ruff_bad_fmt = module._check_ruff(repo.root, ROOT, "0.14.14")
        assert ruff_ok_lint.status == "pass" and ruff_bad_fmt.status == "fail"

    # security_exceptions exit 0 with error annotations or stderr-only output must fail closed.
    head_sha = repo.git("rev-parse", "HEAD")
    for fake_sec in (
        "::error file=src/app.py,line=3::bad exception form\n",
        "::error::Security exceptions in the wrong form: 1.\n",
        "::error malformed annotation\n",
    ):
        monkeypatch.setattr(module, "_run_tool", lambda *_a, out=fake_sec, **_kw: module._ToolRun(0, out, "", None))
        sec_contradict = module._check_security_exceptions(repo.root, ROOT, base_sha=head_sha, warnings=[])
        assert sec_contradict.status == "fail" and sec_contradict.details["refused_count"] >= 1
    monkeypatch.setattr(
        module, "_run_tool", lambda *_a, **_kw: module._ToolRun(0, "", "warning: unexpected stderr\n", None)
    )
    sec_stderr = module._check_security_exceptions(repo.root, ROOT, base_sha=head_sha, warnings=[])
    assert sec_stderr.status == "fail"

    # Real uncached TMPDIR/TEMP/TMP pointing inside target must fail without any transient write probe inside target.
    inner_tmp = repo.root / "nested_tmp"
    inner_tmp.mkdir()
    monkeypatch.setattr(module.tempfile, "tempdir", None)
    for var in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(var, str(inner_tmp))
    real_os_open = os.open
    writes_in_target: list[str] = []

    def watch_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        resolved_p = Path(os.path.abspath(os.fspath(path)))
        if (flags & (os.O_CREAT | os.O_WRONLY | os.O_RDWR)) and (
            resolved_p == inner_tmp or inner_tmp in resolved_p.parents
        ):
            writes_in_target.append(str(resolved_p))
        return real_os_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", watch_open)
    mypy_tmp = module._check_mypy(repo.root, ROOT, target_site=None, warnings=[])
    assert mypy_tmp.status == "fail" and "outside the target" in mypy_tmp.summary
    base_tmp = module._check_protected_base(repo.root, "python", repo.git("rev-parse", "HEAD"), ROOT)
    assert base_tmp.status == "fail"
    assert writes_in_target == []
    monkeypatch.undo()

    # Deeply nested JSON triggering RecursionError in Node or consumer policy returns structured JSON, never traceback.
    deep_json = ("[" * 2000) + ("]" * 2000)
    node_repo = make_node_repo(tmp_path, vitest=False)
    node_repo.write(".github/ci-platform-node-test-policy.json", deep_json)
    node_repo.commit("deeply nested node policy")
    assert module.main(["--target", str(node_repo.root), "--profile", "node", "--json"]) == 1
    deep_out = json.loads(capsys.readouterr().out)
    assert deep_out["passed"] is False
    assert _check_map(deep_out)["profile_manifests"]["status"] == "fail"

    # Timeout and missing executable convert cleanly into failed CheckResults, never tracebacks.
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, **_kw: (
            module._ToolRun(0, "ruff 0.14.14\n", "", None)
            if "--version" in cmd
            else module._ToolRun(None, "", "", "tool timed out after 180s")
        ),
    )
    lint_res, fmt_res = module._check_ruff(repo.root, ROOT, "0.14.14")
    assert lint_res.status == "fail" and "timed out" in lint_res.summary
    assert fmt_res.status == "fail" and "timed out" in fmt_res.summary
    mypy_res = module._check_mypy(repo.root, ROOT, target_site=None, warnings=[])
    assert mypy_res.status == "fail" and "timed out" in mypy_res.summary

    # git status failure must fail git_tracked_entries rather than pretending the tree is clean.
    real_git = module._git

    def failing_status(root: Path, *args: str) -> bytes:
        if args and args[0] == "status":
            raise ValueError("git status failed (exit 128)")
        return real_git(root, *args)

    monkeypatch.setattr(module, "_git", failing_status)
    status_res, tracked = module._check_git_tracked_entries(repo.root, [], base_sha=None)
    assert status_res.status == "fail" and tracked == []

    # Invalid CLI arguments AND argparse errors emit structured JSON when --json is passed and exit 2.
    for bad_argv in (
        ["--target", str(tmp_path / "missing"), "--profile", "python", "--json"],
        ["--profile", "python", "--json"],
        ["--target", str(repo.root), "--profile", "invalid", "--json"],
        ["--target", str(repo.root), "--profile", "python", "--unknown-flag", "--json"],
    ):
        assert module.main(bad_argv) == 2
        err_json = json.loads(capsys.readouterr().out)
        assert err_json["passed"] is False
        assert err_json["authority"] == "local-diagnostic-preflight-only"
        assert "error" in err_json


def test_rejects_tracked_symlink_truncated_diff_and_invalid_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = load_module()
    _stub_heavy_python_tools(module, monkeypatch)
    repo = make_python_repo(tmp_path)

    # Inject a tracked Git symlink entry (120000) via update-index.
    blob_sha = (
        subprocess.check_output(
            ["git", "hash-object", "-w", "--stdin"],
            cwd=repo.root,
            input=b"README.md",
            env=repo.env,
        )
        .decode("ascii")
        .strip()
    )
    repo.git("update-index", "--add", "--cacheinfo", "120000", blob_sha, "link.txt")
    res = module.evaluate_readiness(repo.root, profile="python")
    assert res["passed"] is False
    assert _check_map(res)["git_tracked_entries"]["status"] == "fail"
    repo.git("update-index", "--force-remove", "link.txt")

    # Subdirectory of a git repo fails filesystem_safety (no .git) and blocks downstream.
    sub = module.evaluate_readiness(repo.root / "src", profile="baseline")
    assert sub["passed"] is False
    assert _check_map(sub)["filesystem_safety"]["status"] == "fail"

    # Portable path validator rejects raw ./, repeated //, Windows-invalid chars, drive, ADS, reserved names, escapes.
    for bad_path in (
        "../escape.py",
        "./rel.py",
        "a//b.py",
        "a\\b.py",
        "C:drive.py",
        "file.txt:stream",
        "bad<name>.py",
        "bad?.py",
        "dir/CON.py",
        "dir/name ",
    ):
        with pytest.raises(ValueError, match="unsafe relative file path"):
            module._validate_relative_path(bad_path)

    # Bounded regular file reader rejects directories and oversized files.
    root = tmp_path / "reader_root"
    (root / "subdir").mkdir(parents=True)
    (root / "big.txt").write_bytes(b"x" * 32)
    with pytest.raises(ValueError, match=r"not a regular file|unreadable"):
        module._read_bounded_regular_file(root, "subdir", 64)
    with pytest.raises(ValueError, match="size limit"):
        module._read_bounded_regular_file(root, "big.txt", 16)

    # Truncated diff-tree rename record, ls-files -z, and ls-tree -z without terminal NUL must all fail closed.
    real_git = module._git

    def truncated_diff(root_dir: Path, *args: str) -> bytes:
        if args and args[0] == "diff-tree":
            return b":100644 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" R100\0only_one_name\0"
        return real_git(root_dir, *args)

    monkeypatch.setattr(module, "_git", truncated_diff)
    sha = repo.git("rev-parse", "HEAD")
    with pytest.raises(ValueError, match="truncated"):
        module._check_changed_python_paths(repo.root, sha, sha, ["src"], ["tests"])

    def truncated_ls_files(root_dir: Path, *args: str) -> bytes:
        if args and args[0] == "ls-files":
            return b"100644 " + b"a" * 40 + b" 0\tsrc/app.py"
        return real_git(root_dir, *args)

    monkeypatch.setattr(module, "_git", truncated_ls_files)
    trunc_tracked_res, trunc_tracked = module._check_git_tracked_entries(repo.root, [], base_sha=None)
    assert trunc_tracked_res.status == "fail" and "truncated" in trunc_tracked_res.summary and trunc_tracked == []

    # Duplicate stage-0 path and record-boundary truncation in ls-files --stage -z must fail closed.
    dup_stage = b"100644 " + b"a" * 40 + b" 0\tsrc/app.py\0" + b"100644 " + b"b" * 40 + b" 0\tsrc/app.py\0"
    monkeypatch.setattr(
        module,
        "_git",
        lambda r, *a: dup_stage if a[:2] == ("ls-files", "--stage") else real_git(r, *a),
    )
    dup_res, dup_tracked = module._check_git_tracked_entries(repo.root, [], base_sha=None)
    assert dup_res.status == "fail" and "duplicate" in dup_res.summary and dup_tracked == []

    real_stage = real_git(repo.root, "ls-files", "--stage", "-z")
    first_stage_record = real_stage.split(b"\0", 1)[0] + b"\0"
    monkeypatch.setattr(
        module,
        "_git",
        lambda r, *a: first_stage_record if a[:2] == ("ls-files", "--stage") else real_git(r, *a),
    )
    omitted_res, omitted_tracked = module._check_git_tracked_entries(repo.root, [], base_sha=None)
    assert omitted_res.status == "fail" and "inconsistent" in omitted_res.summary and omitted_tracked == []

    # Truncated ls-files --cached -z must also fail closed.
    monkeypatch.setattr(
        module,
        "_git",
        lambda r, *a: b"README.md" if a[:2] == ("ls-files", "--cached") else real_git(r, *a),
    )
    trunc_cached_res, trunc_cached = module._check_git_tracked_entries(repo.root, [], base_sha=None)
    assert trunc_cached_res.status == "fail" and "truncated" in trunc_cached_res.summary and trunc_cached == []

    def truncated_ls_tree(root_dir: Path, *args: str) -> bytes:
        if args and args[0] == "ls-tree":
            return b"100644 blob " + b"a" * 40 + b"\tsrc/app.py"
        return real_git(root_dir, *args)

    monkeypatch.setattr(module, "_git", truncated_ls_tree)
    with pytest.raises(ValueError, match="truncated"):
        module._tree_paths_at_commit(repo.root, sha)

    # Malformed OID / mode / stage in ls-files -z and malformed header / OID in ls-tree -z must fail closed.
    for bad_ls_files in (
        b"100644 not-a-sha 0\tsrc/app.py\0",
        b"100644 " + b"Z" * 40 + b" 0\tsrc/app.py\0",
        b"100644 " + b"0" * 40 + b" 0\tsrc/app.py\0",
        b"badmod " + b"a" * 40 + b" 0\tsrc/app.py\0",
        b"777777 " + b"a" * 40 + b" 0\tsrc/app.py\0",
        b"100644 " + b"a" * 40 + b" 9\tsrc/app.py\0",
    ):
        monkeypatch.setattr(
            module,
            "_git",
            lambda r, *a, out=bad_ls_files: out if (a and a[0] == "ls-files") else real_git(r, *a),
        )
        bad_res, bad_tracked = module._check_git_tracked_entries(repo.root, [], base_sha=None)
        assert bad_res.status == "fail" and "malformed" in bad_res.summary and bad_tracked == []

    for bad_ls_tree in (
        b"malformed header\tsrc/app.py\0",
        b"100644 blob not-a-sha\tsrc/app.py\0",
        b"100644 bogus " + b"a" * 40 + b"\tsrc/app.py\0",
        b"999999 blob " + b"a" * 40 + b"\tsrc/app.py\0",
        b"000000 blob " + b"a" * 40 + b"\tsrc/app.py\0",
        b"777777 blob " + b"a" * 40 + b"\tsrc/app.py\0",
        b"100644 commit " + b"a" * 40 + b"\tsrc/app.py\0",
        b"160000 blob " + b"a" * 40 + b"\tsrc/app.py\0",
        b"040000 blob " + b"a" * 40 + b"\tsrc/app.py\0",
        b"100644 blob " + b"0" * 40 + b"\tsrc/app.py\0",
    ):
        monkeypatch.setattr(
            module,
            "_git",
            lambda r, *a, out=bad_ls_tree: out if (a and a[0] == "ls-tree") else real_git(r, *a),
        )
        with pytest.raises(ValueError, match="malformed"):
            module._tree_paths_at_commit(repo.root, sha)

    # Truncated cat-file blob read on a changed .py file in _check_changed_python_paths must fail closed.
    monkeypatch.setattr(module, "_git", real_git)
    base_sha = repo.git("rev-parse", "HEAD")
    repo.write("src/app.py", "def add(a: int, b: int) -> int:\n    return a + b\n")
    repo.commit("update src/app.py for truncated blob test")
    head_sha = repo.git("rev-parse", "HEAD")

    def truncated_py_blob(root_dir: Path, *args: str) -> bytes:
        if len(args) >= 2 and args[0] == "cat-file" and args[1] == "blob":
            return b"def add"
        return real_git(root_dir, *args)

    monkeypatch.setattr(module, "_git", truncated_py_blob)
    with pytest.raises(ValueError, match="truncated"):
        module._check_changed_python_paths(repo.root, base_sha, head_sha, ["src"], ["tests"])
    trunc_base_res = module._check_protected_base(repo.root, "python", base_sha, ROOT)
    assert trunc_base_res.status == "fail"

    # Malformed diff-tree records (decimal mode, score > 100, inconsistent zero mode/OID) fail even for non-.py paths.
    zero = b"0" * 40
    for bad_diff in (
        b":999999 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0README.md\0",
        b":100644 999999 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0README.md\0",
        b":777777 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0README.md\0",
        b":100644 777777 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0README.md\0",
        b":000000 777777 " + zero + b" " + b"b" * 40 + b" A\0README.md\0",
        b":777777 000000 " + b"a" * 40 + b" " + zero + b" D\0README.md\0",
        b":100644 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" R999\0README.md\0README2.md\0",
        b":100644 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" R101\0README.md\0README2.md\0",
        b":100644 000000 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0README.md\0",
        b":000000 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" A\0README.md\0",
        b":000000 100644 " + zero + b" " + zero + b" A\0README.md\0",
        b":100644 000000 " + zero + b" " + zero + b" D\0README.md\0",
        b":100644 000000 " + b"a" * 40 + b" " + b"b" * 40 + b" D\0README.md\0",
        b":100644 100644 " + b"a" * 40 + b" " + zero + b" M\0README.md\0",
        b":100644 100644 " + zero + b" " + b"b" * 40 + b" M\0README.md\0",
        b":100644 100644 " + b"a" * 40 + b" " + zero + b" R100\0README.md\0README2.md\0",
        b":100644 100644 " + zero + b" " + b"b" * 40 + b" R100\0README.md\0README2.md\0",
        b":100644 100755 " + b"a" * 40 + b" " + b"b" * 40 + b" T\0README.md\0",
        b":100644 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" T\0README.md\0",
        b":100644 120000 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0README.md\0",
        b":100644 160000 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0README.md\0",
        b":100644 120000 " + b"a" * 40 + b" " + b"b" * 40 + b" R100\0README.md\0README2.md\0",
    ):
        monkeypatch.setattr(
            module,
            "_git",
            lambda r, *a, out=bad_diff: out if (a and a[0] == "diff-tree") else real_git(r, *a),
        )
        with pytest.raises(ValueError, match="malformed"):
            module._check_changed_python_paths(repo.root, base_sha, head_sha, ["src"], ["tests"])

    # Malformed deletion, rename-source, and destination paths (unsafe relative or non-UTF-8) fail closed.
    for bad_path_diff in (
        b":100644 000000 " + b"a" * 40 + b" " + zero + b" D\0../escape.txt\0",
        b":100644 000000 " + b"a" * 40 + b" " + zero + b" D\0\xffbad.txt\0",
        b":100644 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" R100\0../old.txt\0README.md\0",
        b":100644 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" R100\0\xffold.txt\0README.md\0",
        b":100644 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0a//b.txt\0",
        b":100644 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0\xffdest.txt\0",
    ):
        monkeypatch.setattr(
            module,
            "_git",
            lambda r, *a, out=bad_path_diff: out if (a and a[0] == "diff-tree") else real_git(r, *a),
        )
        with pytest.raises(ValueError, match=r"unsafe relative file path|non-UTF-8"):
            module._check_changed_python_paths(repo.root, base_sha, head_sha, ["src"], ["tests"])

    # Empty diff-tree or record-boundary truncation omitting a changed file must fail against tree inventories.
    monkeypatch.setattr(module, "_git", real_git)
    diff_base = repo.git("rev-parse", "HEAD")
    repo.write("README.md", "# updated\n")
    repo.write("extra/uncovered.py", "def sneaky() -> int:\n    return 1\n")
    repo.commit("change readme and add uncovered python file")
    diff_head = repo.git("rev-parse", "HEAD")
    full_diff = real_git(repo.root, "diff-tree", "-r", "-z", "-M", "--raw", "--no-abbrev", diff_base, diff_head)
    # Truncate right after the first complete NUL-terminated record (header + path + NUL).
    first_two = full_diff.split(b"\0")[:2]
    record_boundary_truncated = b"\0".join(first_two) + b"\0"
    for omitted_diff in (b"", record_boundary_truncated):
        monkeypatch.setattr(
            module,
            "_git",
            lambda r, *a, out=omitted_diff: out if (a and a[0] == "diff-tree") else real_git(r, *a),
        )
        with pytest.raises(ValueError, match="inconsistent"):
            module._check_changed_python_paths(repo.root, diff_base, diff_head, ["src"], ["tests"])
    # Syntactically valid diff record whose OID disagrees with the actual base/HEAD trees must also fail.
    wrong_oid_diff = b":100644 100644 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0README.md\0"
    monkeypatch.setattr(
        module,
        "_git",
        lambda r, *a, out=wrong_oid_diff: out if (a and a[0] == "diff-tree") else real_git(r, *a),
    )
    with pytest.raises(ValueError, match="inconsistent"):
        module._check_changed_python_paths(repo.root, diff_base, diff_head, ["src"], ["tests"])
    # Rename onto an existing unconsumed merge-base destination must fail closed even if reconciled == head_tree.
    monkeypatch.setattr(module, "_git", real_git)
    ren_base = repo.git("rev-parse", "HEAD")
    repo.write("notes.txt", "source note\n")
    repo.commit("add notes.txt for rename collision base")
    ren_base = repo.git("rev-parse", "HEAD")
    (repo.root / "notes.txt").unlink()
    repo.write("README.md", "source note\n")
    repo.commit("delete notes.txt and overwrite README.md")
    ren_head = repo.git("rev-parse", "HEAD")
    notes_oid = real_git(repo.root, "rev-parse", f"{ren_base}:notes.txt").strip()
    bad_rename = b":100644 100644 " + notes_oid + b" " + notes_oid + b" R100\0notes.txt\0README.md\0"
    monkeypatch.setattr(
        module,
        "_git",
        lambda r, *a, out=bad_rename: out if (a and a[0] == "diff-tree") else real_git(r, *a),
    )
    with pytest.raises(ValueError, match="inconsistent"):
        module._check_changed_python_paths(repo.root, ren_base, ren_head, ["src"], ["tests"])
    monkeypatch.setattr(module, "_git", real_git)

    # Empty CLI path arguments (--target "" and --target-site "") must fail with exit 2 and structured JSON.
    for empty_argv in (
        ["--target", "", "--profile", "python", "--json"],
        ["--target", "   ", "--profile", "python", "--json"],
        ["--target", str(repo.root), "--profile", "python", "--target-site", "", "--json"],
    ):
        assert module.main(empty_argv) == 2
        empty_err = json.loads(capsys.readouterr().out)
        assert empty_err["passed"] is False and "error" in empty_err

    # Target and target-site paths containing raw '..' segments must be rejected before normalization.
    with pytest.raises(ValueError, match=r"must not contain '\.\.'"):
        module._validate_directory(repo.root / "src" / "..", "target repository", check_ancestors=True)
    site_dir = tmp_path / "site_pkgs"
    site_dir.mkdir()
    assert module.main(["--target", str(repo.root / "src" / ".."), "--profile", "python", "--json"]) == 2
    assert (
        module.main(
            [
                "--target",
                str(repo.root),
                "--profile",
                "python",
                "--target-site",
                str(site_dir / ".." / "site_pkgs"),
                "--json",
            ]
        )
        == 2
    )


def test_linked_worktree_config_worktree_safe_git_env_and_blob_prefix_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_module()
    repo = make_python_repo(tmp_path)
    wt_dir = tmp_path / "linked_wt"
    repo.git("worktree", "add", "--quiet", "-b", "wt-branch", str(wt_dir), "HEAD")

    # Clean linked worktree (with legitimate '../..' commondir) passes filesystem_safety; unsafe config.worktree or
    # forward-then-parent commondir traversal must fail closed.
    assert module._check_filesystem_safety(wt_dir).status == "pass"
    gitdir_ptr = (wt_dir / ".git").read_text(encoding="utf-8").strip().removeprefix("gitdir:").strip()
    gitdir = Path(gitdir_ptr) if Path(gitdir_ptr).is_absolute() else (wt_dir / gitdir_ptr)
    commondir_file = gitdir / "commondir"
    orig_commondir = commondir_file.read_text(encoding="utf-8")
    assert ".." in orig_commondir
    commondir_file.write_text("sub/../../..\n", encoding="utf-8")
    assert module._check_filesystem_safety(wt_dir).status == "fail"
    commondir_file.write_text(orig_commondir, encoding="utf-8")
    cfg_wt = gitdir / "config.worktree"
    cfg_wt.write_text("[core]\n\tfsmonitor = evil.sh\n", encoding="utf-8")
    bad_wt = module._check_filesystem_safety(wt_dir)
    assert bad_wt.status == "fail"
    cfg_wt.unlink()

    # _safe_git_environment strips inherited GIT_DIR/GIT_INDEX_FILE and sets GIT_NO_LAZY_FETCH=1 + GIT_OPTIONAL_LOCKS=0.
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "wrong_git"))
    monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "wrong_index"))
    with module._safe_git_environment():
        assert "GIT_DIR" not in os.environ
        assert "GIT_INDEX_FILE" not in os.environ
        assert os.environ["GIT_OPTIONAL_LOCKS"] == "0"
        assert os.environ["GIT_NO_LAZY_FETCH"] == "1"
    assert os.environ["GIT_DIR"] == str(tmp_path / "wrong_git")

    # _git_blob_prefix rejects truncated reads and stalled reads on oversized blobs.
    class FakeStdout:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = list(chunks)

        def read(self, _n: int) -> bytes:
            return self._chunks.pop(0) if self._chunks else b""

        def close(self) -> None:
            pass

    class FakeProc:
        def __init__(self, chunks: list[bytes]) -> None:
            self.stdout = FakeStdout(chunks)

        def poll(self) -> int:
            return 0

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            pass

        def wait(self, timeout: int = 5) -> int:
            return 0

    monkeypatch.setattr(module, "_git", lambda *_a, **_kw: b"5000000\n")
    monkeypatch.setattr(module.subprocess, "Popen", lambda *_a, **_kw: FakeProc([b"short"]))
    with pytest.raises(ValueError, match="truncated"):
        module._git_blob_prefix(repo.root, "a" * 40, 256)

    # Full prefix returned alongside an already-observed nonzero Git exit (128) must fail closed.
    class FailingExitProc(FakeProc):
        def poll(self) -> int:
            return 128

    monkeypatch.setattr(module.subprocess, "Popen", lambda *_a, **_kw: FailingExitProc([b"x" * 256]))
    with pytest.raises(ValueError, match="failed"):
        module._git_blob_prefix(repo.root, "a" * 40, 256)

    # Stalled blob prefix read hits timeout deadline cleanly.
    import time

    class StalledProc(FakeProc):
        def __init__(self) -> None:
            super().__init__([])
            self.killed = False

        def kill(self) -> None:
            self.killed = True

    class StalledStdout(FakeStdout):
        def __init__(self, proc: StalledProc) -> None:
            super().__init__([])
            self._proc = proc

        def read(self, _n: int) -> bytes:
            deadline = time.monotonic() + 2.0
            while not self._proc.killed and time.monotonic() < deadline:
                time.sleep(0.01)
            return b""

    stalled = StalledProc()
    stalled.stdout = StalledStdout(stalled)
    monkeypatch.setattr(module, "GIT_TIMEOUT", 0.05)
    monkeypatch.setattr(module.subprocess, "Popen", lambda *_a, **_kw: stalled)
    with pytest.raises(ValueError, match="timed out"):
        module._git_blob_prefix(repo.root, "a" * 40, 256)


def test_rejects_noncanonical_python_extension_standalone_and_protected_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_module()
    _stub_heavy_python_tools(module, monkeypatch)
    repo = make_python_repo(tmp_path)
    base_sha = repo.git("rev-parse", "HEAD")

    repo.write("src/Mixed.PY", "def hidden() -> int:\n    return 1\n")
    repo.commit("add noncanonical uppercase PY file")

    assert module._is_hidden_python(repo.root, "src/Mixed.PY") is True
    assert module._is_hidden_python(repo.root, "src/app.py") is False

    # Standalone preflight must fail closed in python_source_inventory.
    standalone = module.evaluate_readiness(repo.root, profile="python")
    assert standalone["passed"] is False
    inv = _check_map(standalone)["python_source_inventory"]
    assert inv["status"] == "fail"
    assert any("lowercase .py extension" in f and "src/Mixed.PY" in f for f in inv["findings"])

    # Protected-base preflight must also fail closed in protected_base_consistency.
    protected = module.evaluate_readiness(repo.root, profile="python", base_sha=base_sha)
    assert protected["passed"] is False
    base_check = _check_map(protected)["protected_base_consistency"]
    assert base_check["status"] == "fail"
    assert any("lowercase .py extension" in f and "src/Mixed.PY" in f for f in base_check["findings"])


def test_python_subprocesses_disable_bytecode_and_reject_in_target_trusted_site(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_module()
    repo = make_python_repo(tmp_path)
    target_site = tmp_path / "target_site"
    target_site.mkdir()

    # 1. Platform checkout overlapping candidate target in either direction MUST fail before loading any module.
    platform_sentinel = tmp_path / "platform_must_not_run.flag"
    sentinel_code = f"import pathlib; pathlib.Path({str(platform_sentinel)!r}).write_text('RAN', encoding='utf-8')\n"
    (repo.root / "scripts").mkdir(exist_ok=True)
    (repo.root / "scripts" / "test_policy.py").write_text(sentinel_code, encoding="utf-8")
    nested_platform = repo.root / "nested_platform"
    (nested_platform / "scripts").mkdir(parents=True)
    (nested_platform / "scripts" / "test_policy.py").write_text(sentinel_code, encoding="utf-8")
    for bad_platform in (repo.root, nested_platform):
        with pytest.raises(ValueError, match="must not overlap"):
            module.evaluate_readiness(repo.root, profile="python", platform_root=bad_platform)
    # Reverse overlap: candidate rooted at outer_platform/scripts must also fail before loading modules.
    outer_platform = tmp_path / "outer_platform"
    (outer_platform / "scripts").mkdir(parents=True)
    (outer_platform / "scripts" / "test_policy.py").write_text(sentinel_code, encoding="utf-8")
    with pytest.raises(ValueError, match="must not overlap"):
        module.evaluate_readiness(outer_platform / "scripts", profile="python", platform_root=outer_platform)
    assert not platform_sentinel.exists()
    (repo.root / "scripts" / "test_policy.py").unlink()
    (repo.root / "scripts").rmdir()
    (nested_platform / "scripts" / "test_policy.py").unlink()
    (nested_platform / "scripts").rmdir()
    nested_platform.rmdir()

    # 2. Trusted site inside the candidate target MUST be rejected BEFORE launching any interpreter (zero execution).
    in_target_site = repo.root / "overlapping_site"
    sentinel = tmp_path / "must_not_execute.flag"
    (in_target_site / "mypy").mkdir(parents=True)
    (in_target_site / "mypy" / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
    (in_target_site / "mypy" / "__main__.py").write_text(
        f"import pathlib; pathlib.Path({str(sentinel)!r}).write_text('RAN', encoding='utf-8')\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(module, "_trusted_site", lambda: in_target_site)
    with pytest.raises(ValueError, match="outside the target"):
        module._isolated_module_command(repo.root, ROOT, "mypy")
    mypy_no_site = module._check_mypy(repo.root, ROOT, target_site=None, warnings=[])
    assert mypy_no_site.status == "fail" and "outside the target" in mypy_no_site.summary
    mypy_with_site = module._check_mypy(repo.root, ROOT, target_site=target_site, warnings=[])
    assert mypy_with_site.status == "fail" and "outside the target" in mypy_with_site.summary
    bandit_ok, _bandit_f, bandit_err = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), set())
    assert bandit_ok is False and bandit_err is not None and "outside the target" in bandit_err
    ruff_lint, ruff_fmt = module._check_ruff(repo.root, ROOT, "0.14.14")
    assert ruff_lint.status == "fail" and "outside the target" in ruff_lint.summary
    assert ruff_fmt.status == "fail" and "outside the target" in ruff_fmt.summary
    base_sha = repo.git("rev-parse", "HEAD")
    sec_in_target = module._check_security_exceptions(repo.root, ROOT, base_sha=base_sha, warnings=[])
    assert sec_in_target.status == "fail" and "outside the target" in sec_in_target.summary

    # evaluate_readiness(--base-sha) with in-target trusted site must fail all 5 tools with 0 _run_tool calls.
    tool_calls: list[list[str]] = []
    real_run_tool = module._run_tool
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, **kwargs: (tool_calls.append(list(cmd)), real_run_tool(cmd, **kwargs))[1],
    )
    in_target_report = module.evaluate_readiness(repo.root, profile="python", base_sha=base_sha)
    assert in_target_report["passed"] is False
    in_target_checks = _check_map(in_target_report)
    for tool_name in ("ruff_lint", "ruff_format", "security_exceptions", "bandit", "mypy"):
        assert in_target_checks[tool_name]["status"] == "fail"
        assert "outside the target" in in_target_checks[tool_name]["summary"]
    assert tool_calls == []
    assert not sentinel.exists()

    # 2. External trusted site passes -B on both launchers and writes zero .pyc / __pycache__ artifacts.
    external_site = tmp_path / "external_trusted_site"
    (external_site / "mypy").mkdir(parents=True)
    (external_site / "mypy" / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
    (external_site / "mypy" / "__main__.py").write_text("import mypy\nassert mypy.VALUE == 1\n", encoding="utf-8")
    monkeypatch.setattr(module, "_trusted_site", lambda: external_site)

    iso_cmd = module._isolated_module_command(repo.root, ROOT, "mypy")
    assert "-B" in iso_cmd[:4]
    iso_run = subprocess.run(iso_cmd, cwd=repo.root, capture_output=True, text=True, check=False)
    assert iso_run.returncode == 0
    assert list(external_site.rglob("*.pyc")) == []
    assert list(external_site.rglob("__pycache__")) == []

    captured_cmds: list[list[str]] = []

    def record_and_run(command: list[str], **kwargs: Any) -> Any:
        captured_cmds.append(list(command))
        return real_run_tool(command, **kwargs)

    monkeypatch.setattr(module, "_run_tool", record_and_run)
    mypy_res = module._check_mypy(repo.root, ROOT, target_site=target_site, warnings=[])
    assert mypy_res.status == "pass"
    assert captured_cmds and "-B" in captured_cmds[0][:4]
    assert list(external_site.rglob("*.pyc")) == []
    assert list(external_site.rglob("__pycache__")) == []


def test_git_metadata_python_files_and_symlinks_do_not_affect_ruff_readiness(tmp_path: Path) -> None:
    module = load_module()
    repo = make_python_repo(tmp_path)

    # Unformatted, lint-dirty Python files and symlinks inside root .git must be excluded by Ruff and its walker.
    (repo.root / ".git" / "hook_helper.py").write_text("import os\nx=1\n", encoding="utf-8")
    with contextlib.suppress(OSError):
        os.symlink(repo.root / "src" / "app.py", repo.root / ".git" / "link_to_app.py")

    lint_res, fmt_res = module._check_ruff(repo.root, ROOT, "0.14.14")
    assert lint_res.status == "pass"
    assert fmt_res.status == "pass"
    assert fmt_res.details["expected_count"] == 3
    assert fmt_res.details["reported_count"] == 3


def test_bandit_allows_benign_multiline_tester_stderr_and_rejects_unexpected_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_module()
    repo = make_python_repo(tmp_path)

    # Two distinct sibling dicts on the SAME single line (only Dict 2 has a genuine B105 finding):
    # AST identity/ancestry rejects Dict 1 because Dict 2 is neither Dict 1 nor a descendant of Dict 1!
    repo.write(
        "src/app.py",
        (
            'PAIR = ({"alpha": "one"}, {"token": "value"})  # nosec B105 # one genuine one sibling dict\n\n\n'
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n"
        ),
    )
    repo.commit("two same-line sibling dicts one genuine finding")
    same_line_pair_bandit = module._check_bandit(repo.root, base_policy(), ROOT, [])
    assert same_line_pair_bandit.status == "fail" and "enclosing suppressed finding" in same_line_pair_bandit.summary

    # Two multi-line dicts sharing line 3 (Dict 1 genuine [2..3], Dict 2 stale [3..4]):
    # every distinct candidate scope on line 3 with strict markers must be backed, so Dict 2 fails closed!
    repo.write(
        "src/app.py",
        (
            "ITEMS = [\n"
            '    {"token": "value",  # nosec B105 # genuine suppression\n'
            '     "key": "ok"}, {"alpha": "one",\n'
            "                    1: 2},  # nosec B105 # stale marker\n"
            "]\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n"
        ),
    )
    repo.commit("two dicts sharing warning line with stale second dict")
    shared_mid_bandit = module._check_bandit(repo.root, base_policy(), ROOT, [])
    assert shared_mid_bandit.status == "fail" and "enclosing suppressed finding" in shared_mid_bandit.summary

    # Sibling list strings on BOTH lines (stale dict on line 2, genuine dict on line 3):
    # exact AST coordinate binding keeps the line-3 finding bound to Dict #2 (not the outer list),
    # so the stale line-2 marker must fail closed!
    repo.write(
        "src/app.py",
        (
            "ITEMS = [\n"
            '    "tag", {"alpha": "one"},  # nosec B105 # stale marker\n'
            '    "other", {"token": "value"},  # nosec B105 # genuine suppression\n'
            "]\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n"
        ),
    )
    repo.commit("list with tag and other strings alongside stale and genuine dicts")
    both_tags_bandit = module._check_bandit(repo.root, base_policy(), ROOT, [])
    assert both_tags_bandit.status == "fail" and "enclosing suppressed finding" in both_tags_bandit.summary

    # Leading sibling string inside enclosing list on the same line as a stale-marker dict
    # (with a genuine suppression only in the next dict) must NOT widen via the list and must fail closed!
    repo.write(
        "src/app.py",
        (
            "ITEMS = [\n"
            '    "tag", {"alpha": "one"},  # nosec B105 # stale marker\n'
            '    {"token": "value"},  # nosec B105 # genuine suppression\n'
            "]\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n"
        ),
    )
    repo.commit("list with tag string and stale dict before genuine dict")
    tag_list_bandit = module._check_bandit(repo.root, base_policy(), ROOT, [])
    assert tag_list_bandit.status == "fail" and "enclosing suppressed finding" in tag_list_bandit.summary

    # Dict 1 sharing its opening line with the enclosing Assign/List while holding a stale B105 marker
    # (and Dict 2 on line 2 holding the genuine suppression) must NOT widen via Assign/List and must fail closed!
    repo.write(
        "src/app.py",
        (
            'ITEMS = [{"alpha": "one"},  # nosec B105 # stale opening-line marker\n'
            '         {"token": "value"}]  # nosec B105 # genuine suppression\n\n\n'
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n"
        ),
    )
    repo.commit("opening-line shared dict and list with stale nosec")
    shared_line_bandit = module._check_bandit(repo.root, base_policy(), ROOT, [])
    assert shared_line_bandit.status == "fail" and "enclosing suppressed finding" in shared_line_bandit.summary

    # Two independent multi-line dicts nested inside a single list: Dict 1 genuinely suppresses B105,
    # while Dict 2 has a stale strict B105 marker -> must NOT widen to the outer list and must fail closed!
    repo.write(
        "src/app.py",
        (
            "ITEMS = [\n"
            "    {\n"
            '        "alpha_alert": "alpha",\n'
            '        "secret_alert": "secret-route",  # nosec B105 # synthetic API route name\n'
            "    },\n"
            "    {\n"
            '        "gamma_alert": "gamma",\n'
            '        "delta_alert": "delta",  # nosec B105 # stale unused route marker\n'
            "    },\n"
            "]\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n"
        ),
    )
    repo.commit("nested multiline dicts in list one stale nosec")
    nested_stale_bandit = module._check_bandit(repo.root, base_policy(), ROOT, [])
    assert nested_stale_bandit.status == "fail" and "enclosing suppressed finding" in nested_stale_bandit.summary

    # Two independent multi-line dicts in one file: Dict 1 genuinely suppresses B105,
    # while Dict 2 has a stale strict B105 marker suppressing no finding -> must fail closed!
    repo.write(
        "src/app.py",
        (
            "ROUTES = {\n"
            '    "alpha_alert": "alpha",\n'
            '    "beta_alert": "beta",\n'
            '    "secret_alert": "secret-route",  # nosec B105 # synthetic API route name\n'
            "}\n"
            "STALE_ROUTES = {\n"
            '    "gamma_alert": "gamma",\n'
            '    "delta_alert": "delta",  # nosec B105 # stale unused route marker\n'
            "}\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n"
        ),
    )
    repo.commit("two multiline dicts one stale nosec")
    stale_bandit = module._check_bandit(repo.root, base_policy(), ROOT, [])
    assert stale_bandit.status == "fail" and "enclosing suppressed finding" in stale_bandit.summary

    # Multi-line dict literal AND single-line sibling dict with real B105 suppressions trigger
    # Bandit's benign sibling-node [tester] WARNING on stderr while passing cleanly, while
    # an unrelated single-line strict marker without a suppressed finding (line 7) still fails.
    repo.write(
        "src/app.py",
        (
            "ROUTES = {\n"
            '    "alpha_alert": "alpha",\n'
            '    "beta_alert": "beta",\n'
            '    "secret_alert": "secret-route",  # nosec B105 # synthetic API route name\n'
            "}\n"
            'INLINE = {"alpha": "one", "token": "synthetic-val"}  # nosec B105 # synthetic inline fixture\n'
            "STALE = 1  # nosec B105 # single line marker\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n"
        ),
    )
    repo.commit("multiline and inline dict with strict nosec")

    # Confirm real Bandit actually emits the benign [tester] warning on stderr and passes both passes.
    captured_stderrs: list[str] = []
    real_run_tool = module._run_tool

    def record_run(command: list[str], **kwargs: Any) -> Any:
        result = real_run_tool(command, **kwargs)
        captured_stderrs.append(result.stderr)
        return result

    monkeypatch.setattr(module, "_run_tool", record_run)
    bandit_res = module._check_bandit(repo.root, base_policy(), ROOT, [])
    assert bandit_res.status == "pass", bandit_res
    assert any("[tester]\tWARNING\tnosec encountered (B105)" in s for s in captured_stderrs)

    monkeypatch.setattr(module, "_run_tool", real_run_tool)
    full_report = module.evaluate_readiness(repo.root, profile="python")
    assert full_report["passed"] is True, full_report

    def _bm(loc: int = 1, nosec: int = 0, skipped_tests: int = 0) -> dict[str, int]:
        return {
            "loc": loc,
            "nosec": nosec,
            "skipped_tests": skipped_tests,
            "SEVERITY.LOW": 0,
            "SEVERITY.MEDIUM": 0,
            "SEVERITY.HIGH": 0,
            "SEVERITY.UNDEFINED": 0,
            "CONFIDENCE.LOW": 0,
            "CONFIDENCE.MEDIUM": 0,
            "CONFIDENCE.HIGH": 0,
            "CONFIDENCE.UNDEFINED": 0,
        }

    expected_all = {"src/app.py", "tests/conftest.py", "tests/test_app.py"}
    valid_p1 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=3, skipped_tests=1),
                "./src/app.py": _bm(loc=1, skipped_tests=1),
                "./tests/conftest.py": _bm(),
                "./tests/test_app.py": _bm(),
            },
        }
    )
    valid_p2 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=1),
                "./src/app.py": _bm(loc=1),
            },
        }
    )

    # Non-allowlisted stderr forms must fail closed on pass 1 even with exit 0 and valid JSON.
    bad_stderrs_p1 = (
        "[manager]\tWARNING\tTest in comment: extra is not a test name or id, ignoring\n",
        "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:2\nextra noise\n",
        "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:2\n\n",
        "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:2\rnoise\n",
        "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:0\n",
        f"[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:{'9' * 4500}\n",
        "[tester]\tWARNING\tnosec encountered (B101), but no failed test on file ./src/app.py:2\n",
        "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ../outside.py:2\n",
        "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/unscanned.py:2\n",
    )
    for bad_stderr in bad_stderrs_p1:
        monkeypatch.setattr(
            module,
            "_run_tool",
            lambda *_a, out=valid_p1, err=bad_stderr, **_kw: module._ToolRun(0, out, err, None),
        )
        ok_p1, _f_p1, err_p1 = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all)
        assert ok_p1 is False and err_p1 is not None

    # Pass 2 (-t B101) rejects B105 warnings and rejects warnings referencing excluded test files.
    for bad_stderr_p2 in (
        "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:2\n",
        "[tester]\tWARNING\tnosec encountered (B101), but no failed test on file ./tests/test_app.py:2\n",
    ):
        monkeypatch.setattr(
            module,
            "_run_tool",
            lambda *_a, out=valid_p2, err=bad_stderr_p2, **_kw: module._ToolRun(0, out, err, None),
        )
        ok_p2, _f_p2, err_p2 = module._run_bandit_pass(
            repo.root, ROOT, ("-x", "./.git/,./tests/", "-t", "B101"), {"src/app.py"}
        )
        assert ok_p2 is False and err_p2 is not None

    # Benign [tester] stderr must reject unrelated rule IDs, single-line strict markers, or unrelated statements.
    probe_json = json.dumps(
        {
            "results": [
                {
                    "filename": "./src/app.py",
                    "line_number": 4,
                    "col_offset": 20,
                    "end_col_offset": 34,
                    "line_range": [1, 2, 3, 4, 5],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                }
            ],
            "errors": [],
            "metrics": {
                "_totals": {**_bm(loc=1), "SEVERITY.LOW": 1, "CONFIDENCE.MEDIUM": 1},
                "./src/app.py": {**_bm(loc=1), "SEVERITY.LOW": 1, "CONFIDENCE.MEDIUM": 1},
            },
        }
    )
    benign_valid_err = "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:2\n"
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=valid_p1, err=benign_valid_err, pout=probe_json, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_bound, _f_bound, err_bound = module._run_bandit_pass(
        repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all
    )
    assert ok_bound is True and err_bound is None

    # Warning multiplicity: line 2 ("alpha_alert": "alpha") has 2 eligible sibling string nodes.
    # 2 identical warnings pass, while 3 identical warnings exceed distinct eligible nodes and fail closed.
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=valid_p1, err=benign_valid_err * 2, pout=probe_json, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_dup2, _f_dup2, err_dup2 = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all)
    assert ok_dup2 is True and err_dup2 is None

    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=valid_p1, err=benign_valid_err * 3, pout=probe_json, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_dup3, _f_dup3, err_dup3 = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all)
    assert ok_dup3 is False and err_dup3 is not None and "enclosing suppressed finding" in err_dup3

    # Malformed probe line_range with a huge gap must fail closed without OverflowError or memory exhaustion.
    huge_range_probe_json = json.dumps(
        {
            "results": [
                {
                    "filename": "./src/app.py",
                    "line_number": 4,
                    "col_offset": 20,
                    "end_col_offset": 34,
                    "line_range": [1, 10**18],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                }
            ],
            "errors": [],
            "metrics": {
                "_totals": {**_bm(loc=1), "SEVERITY.LOW": 1, "CONFIDENCE.MEDIUM": 1},
                "./src/app.py": {**_bm(loc=1), "SEVERITY.LOW": 1, "CONFIDENCE.MEDIUM": 1},
            },
        }
    )
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=valid_p1, err=benign_valid_err, pout=huge_range_probe_json, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_huge, _f_huge, err_huge = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all)
    assert ok_huge is False and err_huge is not None and "enclosing suppressed finding" in err_huge

    # Probe with one valid suppressed B105 finding plus one correctly positioned B105 finding in an
    # unrelated, unmarked scope (with consistent aggregate metrics) must fail closed.
    unmarked_repo = make_python_repo(tmp_path / "unmarked_probe_finding")
    unmarked_repo.write(
        "src/app.py",
        (
            "ROUTES = {\n"
            '    "alpha_alert": "alpha",\n'
            '    "secret_alert": "secret-route",  # nosec B105 # synthetic API route name\n'
            "}\n"
            'UNMARKED = "plain-value"\n\n\n'
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n"
        ),
    )
    unmarked_repo.commit("one marked and one unmarked string scope")
    unmarked_p1 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=3, skipped_tests=2),
                "./src/app.py": _bm(loc=1, skipped_tests=2),
                "./tests/conftest.py": _bm(),
                "./tests/test_app.py": _bm(),
            },
        }
    )
    unmarked_probe = json.dumps(
        {
            "results": [
                {
                    "filename": "./src/app.py",
                    "line_number": 3,
                    "col_offset": 20,
                    "end_col_offset": 34,
                    "line_range": [1, 2, 3, 4],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
                {
                    "filename": "./src/app.py",
                    "line_number": 5,
                    "col_offset": 11,
                    "end_col_offset": 24,
                    "line_range": [5],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
            ],
            "errors": [],
            "metrics": {
                "_totals": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 2},
                "./src/app.py": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 2},
            },
        }
    )
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=unmarked_p1, err=benign_valid_err, pout=unmarked_probe, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_unmk, _f_unmk, err_unmk = module._run_bandit_pass(
        unmarked_repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all
    )
    assert ok_unmk is False and err_unmk is not None and "enclosing suppressed finding" in err_unmk

    valid_p1_two_skips = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=3, skipped_tests=2),
                "./src/app.py": _bm(loc=1, skipped_tests=2),
                "./tests/conftest.py": _bm(),
                "./tests/test_app.py": _bm(),
            },
        }
    )

    # Cross-rule probe reuse of the exact same AST node (B105 + B104 on same string, with BOTH rules
    # strictly marked) must fail closed via global consumed_nodes uniqueness.
    cross_rule_repo = make_python_repo(tmp_path / "cross_rule_reuse")
    cross_rule_repo.write(
        "src/app.py",
        (
            "ROUTES = {\n"
            '    "alpha_alert": "alpha",\n'
            '    "secret_alert": "secret-route",  # nosec B104, B105 # synthetic dual marker\n'
            "}\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n"
        ),
    )
    cross_rule_repo.commit("dual marked dict for cross-rule reuse test")
    cross_rule_probe_json = json.dumps(
        {
            "results": [
                {
                    "filename": "./src/app.py",
                    "line_number": 3,
                    "col_offset": 20,
                    "end_col_offset": 34,
                    "line_range": [1, 2, 3, 4],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
                {
                    "filename": "./src/app.py",
                    "line_number": 3,
                    "col_offset": 20,
                    "end_col_offset": 34,
                    "line_range": [1, 2, 3, 4],
                    "test_id": "B104",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
            ],
            "errors": [],
            "metrics": {
                "_totals": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 2},
                "./src/app.py": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 2},
            },
        }
    )
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=valid_p1_two_skips, err=benign_valid_err, pout=cross_rule_probe_json, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_xrule, _f_xrule, err_xrule = module._run_bandit_pass(
        cross_rule_repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all
    )
    assert ok_xrule is False and err_xrule is not None and "enclosing suppressed finding" in err_xrule

    # Cross-rule warning candidate exclusion: distinct, correctly marked B104 and B105 findings where
    # the only candidate string node on line 2 is already bound to B104 must NOT satisfy a B105 warning.
    cross_warn_repo = make_python_repo(tmp_path / "cross_rule_warn_exclusion")
    cross_warn_repo.write(
        "src/app.py",
        (
            "ROUTES = {\n"
            '    0: "0.0.0.0",  # nosec B104 # synthetic bind literal\n'
            '    "secret_alert": "secret-route",  # nosec B105 # synthetic API route name\n'
            "}\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n"
        ),
    )
    cross_warn_repo.commit("distinct marked B104 and B105 findings in one dict")
    cross_warn_probe_json = json.dumps(
        {
            "results": [
                {
                    "filename": "./src/app.py",
                    "line_number": 2,
                    "col_offset": 7,
                    "end_col_offset": 16,
                    "line_range": [1, 2, 3, 4],
                    "test_id": "B104",
                    "issue_severity": "MEDIUM",
                    "issue_confidence": "MEDIUM",
                },
                {
                    "filename": "./src/app.py",
                    "line_number": 3,
                    "col_offset": 20,
                    "end_col_offset": 34,
                    "line_range": [1, 2, 3, 4],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
            ],
            "errors": [],
            "metrics": {
                "_totals": {**_bm(loc=1), "SEVERITY.LOW": 1, "SEVERITY.MEDIUM": 1, "CONFIDENCE.MEDIUM": 2},
                "./src/app.py": {**_bm(loc=1), "SEVERITY.LOW": 1, "SEVERITY.MEDIUM": 1, "CONFIDENCE.MEDIUM": 2},
            },
        }
    )
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=valid_p1_two_skips, err=benign_valid_err, pout=cross_warn_probe_json, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_xwarn, _f_xwarn, err_xwarn = module._run_bandit_pass(
        cross_warn_repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all
    )
    assert ok_xwarn is False and err_xwarn is not None and "enclosing suppressed finding" in err_xwarn

    # Single assert with B101 finding and synthetic B101 warning (no distinct non-finding sibling) must fail closed.
    assert_repo = make_python_repo(tmp_path / "single_assert_b101")
    assert_repo.write(
        "src/app.py",
        (
            "def add(left: int, right: int) -> int:\n"
            "    assert left >= 0  # nosec B101 # explicit guard\n"
            "    return left + right\n"
        ),
    )
    assert_repo.commit("single assert with b101")
    single_b101_out = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=3, skipped_tests=1),
                "./src/app.py": _bm(loc=3, skipped_tests=1),
            },
        }
    )
    single_b101_probe = json.dumps(
        {
            "results": [
                {
                    "filename": "./src/app.py",
                    "line_number": 2,
                    "col_offset": 4,
                    "end_col_offset": 20,
                    "line_range": [2],
                    "test_id": "B101",
                    "issue_severity": "LOW",
                    "issue_confidence": "HIGH",
                }
            ],
            "errors": [],
            "metrics": {
                "_totals": {**_bm(loc=3), "SEVERITY.LOW": 1, "CONFIDENCE.HIGH": 1},
                "./src/app.py": {**_bm(loc=3), "SEVERITY.LOW": 1, "CONFIDENCE.HIGH": 1},
            },
        }
    )
    single_b101_err = "[tester]\tWARNING\tnosec encountered (B101), but no failed test on file ./src/app.py:2\n"
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=single_b101_out, err=single_b101_err, pout=single_b101_probe, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_b101_self, _f_b101_self, err_b101_self = module._run_bandit_pass(
        assert_repo.root, ROOT, ("-x", "./.git/,./tests/", "-t", "B101"), {"src/app.py"}
    )
    assert ok_b101_self is False and err_b101_self is not None and "enclosing suppressed finding" in err_b101_self

    # Duplicate probe results reusing the exact same AST node (with consistent metrics) must fail closed.
    duplicate_coord_probe_json = json.dumps(
        {
            "results": [
                {
                    "filename": "./src/app.py",
                    "line_number": 4,
                    "col_offset": 20,
                    "end_col_offset": 34,
                    "line_range": [1, 2, 3, 4, 5],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
                {
                    "filename": "./src/app.py",
                    "line_number": 4,
                    "col_offset": 20,
                    "end_col_offset": 34,
                    "line_range": [1, 2, 3, 4, 5],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
            ],
            "errors": [],
            "metrics": {
                "_totals": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 2},
                "./src/app.py": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 2},
            },
        }
    )
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=valid_p1_two_skips, err=benign_valid_err, pout=duplicate_coord_probe_json, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_dup_coord, _f_dup_coord, err_dup_coord = module._run_bandit_pass(
        repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all
    )
    assert ok_dup_coord is False and err_dup_coord is not None and "enclosing suppressed finding" in err_dup_coord

    # Same-ID probe with one valid B105 finding (line 4) and one unresolved B105 finding (line 11) must fail closed.
    unresolved_same_id_probe_json = json.dumps(
        {
            "results": [
                {
                    "filename": "./src/app.py",
                    "line_number": 4,
                    "col_offset": 20,
                    "end_col_offset": 34,
                    "line_range": [1, 2, 3, 4, 5],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
                {
                    "filename": "./src/app.py",
                    "line_number": 11,
                    "col_offset": 4,
                    "end_col_offset": 23,
                    "line_range": [11],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
            ],
            "errors": [],
            "metrics": {
                "_totals": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 2},
                "./src/app.py": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 2},
            },
        }
    )
    benign_valid_err = "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:2\n"
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=valid_p1_two_skips, err=benign_valid_err, pout=unresolved_same_id_probe_json, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_unres, _f_unres, err_unres = module._run_bandit_pass(
        repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all
    )
    assert ok_unres is False and err_unres is not None and "enclosing suppressed finding" in err_unres

    # Mixed-ID probe containing B101 during -s B101 (even with consistent metrics) must fail closed.
    mixed_probe_json = json.dumps(
        {
            "results": [
                {
                    "filename": "./src/app.py",
                    "line_number": 4,
                    "col_offset": 20,
                    "end_col_offset": 34,
                    "line_range": [1, 2, 3, 4, 5],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
                {
                    "filename": "./src/app.py",
                    "line_number": 11,
                    "col_offset": 4,
                    "end_col_offset": 23,
                    "line_range": [11],
                    "test_id": "B101",
                    "issue_severity": "LOW",
                    "issue_confidence": "HIGH",
                },
            ],
            "errors": [],
            "metrics": {
                "_totals": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 1, "CONFIDENCE.HIGH": 1},
                "./src/app.py": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 1, "CONFIDENCE.HIGH": 1},
            },
        }
    )
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=valid_p1_two_skips, err=benign_valid_err, pout=mixed_probe_json, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_mixed, _f_mixed, err_mixed = module._run_bandit_pass(
        repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all
    )
    assert ok_mixed is False and err_mixed is not None and "enclosing suppressed finding" in err_mixed

    # Unterminated allowlisted warning (no trailing LF/CRLF) must fail closed even with a valid probe response.
    unterminated_err = "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:2"
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=valid_p1, err=unterminated_err, pout=probe_json, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_unterm, _f_unterm, err_unterm = module._run_bandit_pass(
        repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all
    )
    assert ok_unterm is False and err_unterm is not None and "unexpected stderr" in err_unterm

    for unmatched_stderr in (
        (
            "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:2\n"
            "[tester]\tWARNING\tnosec encountered (B106), but no failed test on file ./src/app.py:2\n"
        ),
        "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:7\n",
        "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:11\n",
    ):
        monkeypatch.setattr(
            module,
            "_run_tool",
            lambda cmd, *_a, out=valid_p1, err=unmatched_stderr, pout=probe_json, **_kw: (
                module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
            ),
        )
        ok_unm, _f_unm, err_unm = module._run_bandit_pass(
            repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all
        )
        assert ok_unm is False and err_unm is not None and "enclosing suppressed finding" in err_unm

    # Benign [tester] stderr still fails closed when the referenced file has skipped_tests == 0.
    zero_skipped_p1 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=3, skipped_tests=0),
                "./src/app.py": _bm(loc=1, skipped_tests=0),
                "./tests/conftest.py": _bm(),
                "./tests/test_app.py": _bm(),
            },
        }
    )
    benign_err = "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:2\n"
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda *_a, out=zero_skipped_p1, err=benign_err, **_kw: module._ToolRun(0, out, err, None),
    )
    ok_zero_skip, _f_zs, err_zs = module._run_bandit_pass(
        repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all
    )
    assert ok_zero_skip is False and err_zs is not None and "without suppressed findings" in err_zs

    # Benign [tester] stderr still fails closed on nonzero exit or bare nosec > 0.
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda *_a, out=valid_p1, err=benign_err, **_kw: module._ToolRun(1, out, err, None),
    )
    ok_rc1, _f_rc1, err_rc1 = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all)
    assert ok_rc1 is False and err_rc1 is not None and "nonzero" in err_rc1

    bare_nosec_p1 = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=3, nosec=1),
                "./src/app.py": _bm(loc=1, nosec=1),
                "./tests/conftest.py": _bm(),
                "./tests/test_app.py": _bm(),
            },
        }
    )
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda *_a, out=bare_nosec_p1, err=benign_err, **_kw: module._ToolRun(0, out, err, None),
    )
    ok_bare, _f_bare, err_bare = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all)
    assert ok_bare is False and err_bare is not None and "bare nosec" in err_bare


def test_profile_manifests_and_protected_base_emit_redacted_category_hints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_module()
    _stub_heavy_python_tools(module, monkeypatch)

    # 1. Node unsupported packageManager returns a fixed safe category hint without echoing raw text.
    node_repo = CandidateRepo(tmp_path / "node_hint")
    canary_mgr = "pnpm@99.0.0-secret-canary"
    node_repo.write("package.json", json.dumps({"name": "demo", "packageManager": canary_mgr}) + "\n")
    node_repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
    node_repo.write(".github/ci-platform-test-policy.json", json.dumps(base_policy(test_roots=[], coverage_sources=[])))
    node_repo.commit("node repo")
    node_res = module.evaluate_readiness(node_repo.root, profile="node")
    assert node_res["passed"] is False
    node_pm = _check_map(node_res)["profile_manifests"]
    assert node_pm["status"] == "fail"
    assert node_pm["findings"] == [
        "package.json packageManager does not match a supported exact pinned manager version"
    ]
    assert canary_mgr not in json.dumps(node_res)

    # 2. First-time adoption --base-sha without policy file on base emits a fixed safe category hint.
    adopt_repo = CandidateRepo(tmp_path / "adopt_hint")
    adopt_repo.write("config.json", '{"ok": true}\n')
    adopt_repo.commit("base without policy")
    first_base = adopt_repo.git("rev-parse", "HEAD")
    adopt_repo.write(
        ".github/ci-platform-test-policy.json",
        json.dumps(base_policy(test_roots=[], coverage_sources=[]), indent=2) + "\n",
    )
    adopt_repo.commit("add baseline policy")
    first_res = module.evaluate_readiness(adopt_repo.root, profile="baseline", base_sha=first_base)
    assert first_res["passed"] is False
    pbc_first = _check_map(first_res)["protected_base_consistency"]
    assert pbc_first["status"] == "fail"
    assert pbc_first["findings"] == [
        "protected base commit has no .github/ci-platform-test-policy.json "
        "(expected on first-time adoption before policy lands on main)"
    ]

    # 3. Dirty checkout against steady-state --base-sha emits checkout-mismatch hint.
    steady_base = adopt_repo.git("rev-parse", "HEAD")
    adopt_repo.write("config.json", '{"ok": false}\n')
    dirty_res = module.evaluate_readiness(adopt_repo.root, profile="baseline", base_sha=steady_base)
    pbc_dirty = _check_map(dirty_res)["protected_base_consistency"]
    assert pbc_dirty["status"] == "fail"
    assert pbc_dirty["findings"] == ["working tree checkout differs from committed HEAD"]
    adopt_repo.git("checkout", "--", "config.json")

    # 4. Policy regression with synthetic accepted_limits nonce emits fixed hint without leaking nonce.
    py_repo = make_python_repo(tmp_path / "py_hint")
    synth_nonce = "a1b2c3d4" * 8
    pol_with_nonce = base_policy(
        accepted_limits=[{"id": "in-process-test-completion", "authorization": synth_nonce}],
    )
    py_repo.write(".github/ci-platform-test-policy.json", json.dumps(pol_with_nonce, indent=2) + "\n")
    py_repo.commit("base with accepted_limits")
    py_base = py_repo.git("rev-parse", "HEAD")
    weakened = base_policy(
        marker_exclusions=["slow"],
        registered_markers=["slow"],
        accepted_limits=[{"id": "in-process-test-completion", "authorization": synth_nonce}],
    )
    py_repo.write(".github/ci-platform-test-policy.json", json.dumps(weakened, indent=2) + "\n")
    py_repo.commit("weaken policy with nonce")
    reg_res = module.evaluate_readiness(py_repo.root, profile="python", base_sha=py_base)
    assert reg_res["passed"] is False
    pbc_reg = _check_map(reg_res)["protected_base_consistency"]
    assert pbc_reg["status"] == "fail"
    assert pbc_reg["findings"] == ["test policy regressed against protected base"]
    assert synth_nonce not in json.dumps(reg_res)
    assert synth_nonce[:12] not in json.dumps(reg_res)


def test_bandit_binds_multiline_call_kwarg_probe_coordinates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    repo = make_python_repo(tmp_path / "multiline_b106_kwarg")
    repo.write(
        "src/app.py",
        (
            "ROUTES = {\n"
            '    "alpha_alert": "alpha",\n'
            '    "secret_alert": "secret-route",  # nosec B105 # synthetic API route name\n'
            "}\n\n\n"
            "def add(left: int, right: int) -> int:\n"
            "    return left + right\n\n\n"
            "def build_row() -> dict[str, object]:\n"
            "    return dict(\n"
            '        {"positional": 1},\n'
            '        secret="synthetic-fixture",  # nosec B106 # synthetic fixture argument\n'
            "    )\n"
        ),
    )
    repo.commit("multiline dict B105 warning alongside multiline call B106 kwarg")

    # 1. Real unstubbed Bandit emits B105 sibling-node warnings AND a B106 probe finding whose
    # line_number points to the keyword argument (line 14) while col_offset/line_range come from
    # the enclosing ast.Call starting on line 12 -> must bind cleanly and pass full readiness.
    bandit_res = module._check_bandit(repo.root, base_policy(), ROOT, [])
    assert bandit_res.status == "pass", bandit_res
    full_report = module.evaluate_readiness(repo.root, profile="python")
    assert full_report["passed"] is True, full_report

    # 2. Negative fail-closed regression: a mocked B106 probe pointing line_number to the
    # positional-arg line (line 13, no keyword value on that line) must fail closed.
    def _bm(loc: int = 1, skipped_tests: int = 0) -> dict[str, int]:
        return {
            "loc": loc,
            "nosec": 0,
            "skipped_tests": skipped_tests,
            "SEVERITY.LOW": 0,
            "SEVERITY.MEDIUM": 0,
            "SEVERITY.HIGH": 0,
            "SEVERITY.UNDEFINED": 0,
            "CONFIDENCE.LOW": 0,
            "CONFIDENCE.MEDIUM": 0,
            "CONFIDENCE.HIGH": 0,
            "CONFIDENCE.UNDEFINED": 0,
        }

    expected_all = {"src/app.py", "tests/conftest.py", "tests/test_app.py"}
    main_out = json.dumps(
        {
            "results": [],
            "errors": [],
            "metrics": {
                "_totals": _bm(loc=3, skipped_tests=2),
                "./src/app.py": _bm(loc=1, skipped_tests=2),
                "./tests/conftest.py": _bm(),
                "./tests/test_app.py": _bm(),
            },
        }
    )
    bad_kw_probe = json.dumps(
        {
            "results": [
                {
                    "filename": "./src/app.py",
                    "line_number": 3,
                    "col_offset": 20,
                    "end_col_offset": 34,
                    "line_range": [1, 2, 3, 4],
                    "test_id": "B105",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
                {
                    "filename": "./src/app.py",
                    "line_number": 13,
                    "col_offset": 11,
                    "end_col_offset": 5,
                    "line_range": [12, 13, 14, 15],
                    "test_id": "B106",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                },
            ],
            "errors": [],
            "metrics": {
                "_totals": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 2},
                "./src/app.py": {**_bm(loc=1), "SEVERITY.LOW": 2, "CONFIDENCE.MEDIUM": 2},
            },
        }
    )
    warn_err = "[tester]\tWARNING\tnosec encountered (B105), but no failed test on file ./src/app.py:2\n"
    monkeypatch.setattr(
        module,
        "_run_tool",
        lambda cmd, *_a, out=main_out, err=warn_err, pout=bad_kw_probe, **_kw: (
            module._ToolRun(1, pout, "", None) if "--ignore-nosec" in cmd else module._ToolRun(0, out, err, None)
        ),
    )
    ok_bad, _f_bad, err_bad = module._run_bandit_pass(repo.root, ROOT, ("-x", "./.git/", "-s", "B101"), expected_all)
    assert ok_bad is False and err_bad is not None and "enclosing suppressed finding" in err_bad


def test_test_policy_validates_single_file_coverage_layout_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_module()
    _stub_heavy_python_tools(module, monkeypatch)

    # 1. Valid single-file module fallback layout ("src/app" -> ./src/app.py + ./tests/*).
    repo = make_python_repo(tmp_path / "single_file_layout")
    repo.write(
        ".github/ci-platform-test-policy.json",
        json.dumps(base_policy(coverage_sources=["src/app"]), indent=2) + "\n",
    )
    repo.commit("single-file module fallback coverage source")
    ok_fallback = module.evaluate_readiness(repo.root, profile="python")
    assert ok_fallback["passed"] is True, ok_fallback
    tp_ok = _check_map(ok_fallback)["test_policy"]
    assert tp_ok["details"]["has_single_file_coverage_sources"] is True
    assert tp_ok["details"]["coverage_include_count"] == 2

    # 2. Valid mixed single-file (.py) + package directory layout.
    repo.write("pkg/helper.py", "def one() -> int:\n    return 1\n")
    repo.write(
        ".github/ci-platform-test-policy.json",
        json.dumps(base_policy(coverage_sources=["src/app.py", "pkg"]), indent=2) + "\n",
    )
    repo.commit("mixed single-file and package coverage sources")
    ok_mixed = module.evaluate_readiness(repo.root, profile="python")
    assert ok_mixed["passed"] is True, ok_mixed
    tp_mixed = _check_map(ok_mixed)["test_policy"]
    assert tp_mixed["details"]["has_single_file_coverage_sources"] is True
    assert tp_mixed["details"]["coverage_include_count"] == 3

    # 3. Duplicate resolved paths (["src/app", "src/app.py"]) pass schema but fail layout resolution.
    repo.write(
        ".github/ci-platform-test-policy.json",
        json.dumps(base_policy(coverage_sources=["src/app", "src/app.py"]), indent=2) + "\n",
    )
    repo.commit("duplicate resolved single-file coverage sources")
    dup_res = module.evaluate_readiness(repo.root, profile="python")
    assert dup_res["passed"] is False
    tp_dup = _check_map(dup_res)["test_policy"]
    assert tp_dup["status"] == "fail"
    assert tp_dup["summary"] == "coverage_sources resolves to duplicate path"
    assert "src/app.py" not in tp_dup["summary"]

    # 4. Non-.py regular file in coverage_sources must fail closed with static summary.
    repo.write("README.md", "# demo\n")
    repo.write(
        ".github/ci-platform-test-policy.json",
        json.dumps(base_policy(coverage_sources=["README.md"]), indent=2) + "\n",
    )
    repo.commit("non-python single-file coverage source")
    nonpy_res = module.evaluate_readiness(repo.root, profile="python")
    assert nonpy_res["passed"] is False
    tp_nonpy = _check_map(nonpy_res)["test_policy"]
    assert tp_nonpy["status"] == "fail"
    assert tp_nonpy["summary"] == "coverage_sources single-file entry must be a Python file"
    assert "README.md" not in tp_nonpy["summary"]

    # 5. Ambiguous directory + module file ("src/both" dir and "src/both.py") fails in test_policy.
    repo.write("src/both/mod.py", "X = 1\n")
    repo.write("src/both.py", "Y = 2\n")
    repo.write(
        ".github/ci-platform-test-policy.json",
        json.dumps(base_policy(coverage_sources=["src/both"]), indent=2) + "\n",
    )
    repo.commit("ambiguous directory and module coverage source")
    amb_res = module.evaluate_readiness(repo.root, profile="python")
    assert amb_res["passed"] is False
    tp_amb = _check_map(amb_res)["test_policy"]
    assert tp_amb["status"] == "fail"
    assert tp_amb["summary"] == "coverage_sources names both a path and a module"
    assert "src/both" not in tp_amb["summary"]

    # 6. > MAX_COVERAGE_INCLUDES bound is enforced and redacted cleanly.
    canary_repo = make_python_repo(tmp_path / "layout_bounds")
    canary_repo.write("src/canary_overlap_secret.py", "VALUE = 1\n")
    canary_repo.write(
        ".github/ci-platform-test-policy.json",
        json.dumps(base_policy(coverage_sources=["src/canary_overlap_secret.py"]), indent=2) + "\n",
    )
    canary_repo.commit("single-file canary coverage source")
    tp_mod = module._load_platform_module("test_policy", ROOT)

    with monkeypatch.context() as scoped:
        scoped.setattr(tp_mod, "MAX_COVERAGE_INCLUDES", 1)
        over_res = module.evaluate_readiness(canary_repo.root, profile="python")
        assert over_res["passed"] is False
        tp_over = _check_map(over_res)["test_policy"]
        assert tp_over["status"] == "fail"
        assert tp_over["summary"] == "coverage include pattern list exceeds the bounded limit"

    # 7. Invalid COVERAGE_INCLUDE_PATTERN fails closed without echoing raw path or misclassifying "overlap".
    with monkeypatch.context() as scoped:
        scoped.setattr(tp_mod, "COVERAGE_INCLUDE_PATTERN", re.compile(r"^\./only_allowed$"))
        pat_res = module.evaluate_readiness(canary_repo.root, profile="python")
        assert pat_res["passed"] is False
        tp_pat = _check_map(pat_res)["test_policy"]
        assert tp_pat["status"] == "fail"
        assert tp_pat["summary"] == "coverage_sources or test_roots produced an invalid coverage include pattern"
        assert "canary_overlap_secret" not in json.dumps(pat_res)
