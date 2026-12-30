from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
POLICY_SCRIPT = ROOT / "scripts" / "test_policy.py"
RUNNER_SCRIPT = ROOT / "scripts" / "run_test_policy.py"
SCHEMA = ROOT / "contract" / "test-policy-v1.schema.json"
TRUSTED_SITE = Path(pytest.__file__).resolve().parents[1]
CONSUMER_PRE_V1 = ROOT / "tests" / "fixtures" / "consumer-pre-v1"


def load_module(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


def critical_consumer_policy() -> dict[str, Any]:
    return {
        "version": 1,
        "test_roots": ["tests"],
        "marker_exclusions": ["slow", "external", "resource_heavy"],
        "registered_markers": [
            "slow",
            "external",
            "resource_heavy",
            "unit",
            "integration",
            "leakage",
            "critical",
            "smoke",
        ],
        "disabled_plugins": ["benchmark"],
        "protected_support_files": ["tests/conftest.py"],
        "coverage_sources": ["src", "tools"],
        "critical_tests": {
            "leakage": ["tests/test_leakage_contract.py"],
            "lineage": ["tests/test_lineage_contract.py"],
            "schema": ["tests/test_schema_contract.py"],
            "parity": ["tests/test_parity_contract.py"],
            "model": ["tests/test_model_contract.py"],
        },
        "unexpected_skip_policy": "fail",
    }


def materialize_policy_tree(root: Path) -> None:
    for relative in ("tests", "src", "tools"):
        (root / relative).mkdir(parents=True, exist_ok=True)
    (root / "tests" / "conftest.py").write_text("# protected support\n", encoding="utf-8")
    for paths in critical_consumer_policy()["critical_tests"].values():
        for relative in paths:
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("def test_placeholder():\n    assert True\n", encoding="utf-8")


def test_closed_test_policy_accepts_generic_critical_consumer_selectors(tmp_path: Path) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_valid")
    materialize_policy_tree(tmp_path)

    policy = module.validate_test_policy(critical_consumer_policy(), root=tmp_path)
    assert policy["marker_exclusions"] == ["slow", "external", "resource_heavy"]
    assert policy["registered_markers"] == critical_consumer_policy()["registered_markers"]
    assert policy["disabled_plugins"] == ["benchmark"]
    assert policy["coverage_sources"] == ["src", "tools"]
    assert set(policy["critical_tests"]) == {
        "leakage",
        "lineage",
        "model",
        "schema",
        "parity",
    }

    command = module.build_pytest_command(
        policy,
        junit_path=tmp_path / "pytest-junit.xml",
        coverage_xml=tmp_path / "coverage.xml",
        coverage_json=tmp_path / "coverage.json",
        trusted_site=TRUSTED_SITE,
        target_root=tmp_path,
    )
    assert command[:4] == [module.sys.executable, "-I", "-S", str(module.PYTEST_ENTRYPOINT)]
    assert "-p\0pytest_cov.plugin" in "\0".join(command)
    serialized = "\0".join(command)
    assert "-m\0not slow and not external and not resource_heavy" in serialized
    assert "-p\0no:benchmark" in serialized
    for source in policy["coverage_sources"]:
        assert f"--cov={source}" in command
    assert [item for item in command if item.startswith("--cov=")] == ["--cov=src", "--cov=tools", "--cov=tests"]
    assert command[-1] == "tests"
    assert "--cov-branch" in command
    assert "-p\0xdist.plugin" not in serialized
    assert "-n" not in command
    assert "-p\0no:cacheprovider" in serialized
    assert "--rootdir\0." in serialized
    full_basetemp = module.pytest_basetemp_path(tmp_path / "pytest-junit.xml", "full")
    assert f"--basetemp={module.pytest_runtime_argument_path(full_basetemp, tmp_path)}" in command
    pytest_tail = command[command.index("--") + 1 :]
    assert not any(len(argument) >= 3 and argument[1:3] in {":\\", ":/"} for argument in pytest_tail)


def full_command(module: ModuleType, *, junit_path: Path, target_root: Path, **options: Any) -> list[str]:
    """The command of the gate's own test run, for a repository that has only a tests folder."""
    return module.build_pytest_command(
        {"marker_exclusions": [], "disabled_plugins": [], "test_roots": ["tests"], "coverage_sources": []},
        junit_path=junit_path,
        coverage_xml=junit_path.with_suffix(".coverage.xml"),
        coverage_json=junit_path.with_suffix(".coverage.json"),
        target_root=target_root,
        **options,
    )


def test_external_protected_pytest_config_runs_without_writing_the_target(tmp_path: Path) -> None:
    """Catches container execution trying to stage its config inside a read-only PR checkout."""
    module = load_module(POLICY_SCRIPT, "test_policy_external_protected_config")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_real.py").write_text("def test_real():\n    assert True\n", encoding="utf-8")
    command = full_command(
        module,
        junit_path=tmp_path / "external.xml",
        trusted_site=TRUSTED_SITE,
        target_root=tmp_path,
        protected_pytest_config=module.PYTEST_CONFIG,
    )
    serialized = "\0".join(command)
    assert f"--protected-config\0{module.PYTEST_CONFIG.resolve()}" in serialized
    assert f"-c\0{module.PYTEST_CONFIG.resolve()}" in serialized
    assert ".ci-platform-pytest-config-" not in serialized

    result = subprocess.run(
        command,
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env=module.pytest_subprocess_environment(),
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert not any(tmp_path.glob(".ci-platform-pytest-config-*"))


@pytest.mark.parametrize("version", [True, 1.0, "1", None, 2])
def test_python_policy_requires_integer_version_one(version: object) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_version")
    raw = json.dumps({**critical_consumer_policy(), "version": version}).encode()
    with pytest.raises(ValueError, match="test policy version"):
        module.validate_test_policy(module.parse_policy_bytes(raw))


@pytest.mark.parametrize("profile", ["baseline", "python", "critical-ml", "node", "powershell"])
def test_upgrade_preflight_requires_integer_version_on_protected_base(tmp_path: Path, profile: str) -> None:
    """A corrected working copy cannot repair the protected policy used by the runner."""
    selectors = critical_consumer_policy()
    if profile in {"python", "critical-ml"}:
        materialize_policy_tree(tmp_path)
    else:
        selectors.update(
            test_roots=[],
            coverage_sources=[],
            protected_support_files=[],
            critical_tests={name: [] for name in selectors["critical_tests"]},
        )
    policy = tmp_path / ".github" / "ci-platform-test-policy.json"
    policy.parent.mkdir()
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)

    def commit_policy(version: int | float) -> str:
        policy.write_text(json.dumps({**selectors, "version": version}), encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
        subprocess.run(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-m", "policy"],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()

    def preflight(base_sha: str, selected: str = profile) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                "-E",
                "-s",
                "-B",
                str(ROOT / "scripts" / "validate_test_policy_manifest.py"),
                "--base-sha",
                base_sha,
                "--profile",
                selected,
            ],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=30,
        )

    previous = commit_policy(1.0)
    corrected = commit_policy(1)
    blocked = preflight(previous)
    assert blocked.returncode == 1
    assert "test policy version must be the JSON integer 1" in blocked.stderr
    assert not blocked.stdout
    accepted = preflight(corrected)
    assert accepted.returncode == 0, accepted.stderr
    result = json.loads(accepted.stdout)
    assert result["status"] == "validated"
    assert result["profile"] == profile
    if profile in {"baseline", "node", "powershell"}:
        refused = preflight(corrected, "python")
        assert refused.returncode == 1 and "test root" in refused.stderr


def test_protected_base_manifest_replaces_git_inside_the_runtime_and_revalidates_candidate_bytes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Catches an unpinned runtime git dependency or a stale/forged protected test file."""
    module = load_module(POLICY_SCRIPT, "test_policy_protected_base_manifest")
    target = tmp_path / "target"
    target.mkdir()
    materialize_policy_tree(target)
    policy = critical_consumer_policy()
    protected = [
        path for category in sorted(module.CRITICAL_CATEGORIES) for path in policy["critical_tests"][category]
    ] + policy["protected_support_files"]
    manifest = {
        "schema_version": 1,
        "base_sha": "a" * 40,
        "policy": policy,
        "protected_sha256": {
            relative: hashlib.sha256(
                (target / relative).read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8")
            ).hexdigest()
            for relative in protected
        },
    }
    manifest_path = tmp_path / "protected-base.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(
        module.subprocess,
        "check_output",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("git must not run")),
    )

    observed, digest = module.load_policy_from_protected_manifest(
        target,
        manifest_path,
        "a" * 40,
    )
    assert observed == policy
    assert digest == module.canonical_policy_digest(policy)

    for version in (True, 1.0):
        manifest_path.write_text(json.dumps({**manifest, "schema_version": version}), encoding="utf-8")
        with pytest.raises(ValueError, match="manifest provenance"):
            module.load_policy_from_protected_manifest(target, manifest_path, "a" * 40)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    changed = Path(policy["critical_tests"]["leakage"][0])
    (target / changed).write_text("def test_replaced():\n    assert True\n", encoding="utf-8")
    with pytest.raises(ValueError, match="protected test/support bytes differ"):
        module.load_policy_from_protected_manifest(target, manifest_path, "a" * 40)


def test_pytest_basetemp_is_trusted_collision_resistant_and_rejects_escapes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_basetemp_boundary")
    first = module.pytest_basetemp_path(tmp_path / "one.xml", "full")
    repeat = module.pytest_basetemp_path(tmp_path / "one.xml", "full")
    other_junit = module.pytest_basetemp_path(tmp_path / "two.xml", "full")
    other_phase = module.pytest_basetemp_path(tmp_path / "one.xml", "critical")
    trusted_root = module.trusted_pytest_temp_root()

    assert first == repeat
    assert len({first, other_junit, other_phase}) == 3
    assert all(path.parent == trusted_root for path in (first, other_junit, other_phase))
    with pytest.raises(ValueError, match="escapes"):
        module.remove_pytest_basetemp_path(trusted_root / ".." / first.name)
    with pytest.raises(ValueError, match="escapes"):
        module.remove_pytest_basetemp_path(trusted_root / "ci-platform-pytest-full-not-a-digest")

    first.mkdir()
    original_is_symlink = module.pathlib.Path.is_symlink
    with monkeypatch.context() as patch:
        patch.setattr(
            module.pathlib.Path,
            "is_symlink",
            lambda path: path == first or original_is_symlink(path),
        )
        with pytest.raises(ValueError, match="not a regular directory"):
            module.remove_pytest_basetemp_path(first)
    first.rmdir()

    first.mkdir()
    candidate_inode = first.lstat().st_ino
    with monkeypatch.context() as patch:
        patch.setattr(
            module,
            "_is_reparse_point",
            lambda metadata: metadata.st_ino == candidate_inode,
        )
        with pytest.raises(ValueError, match="not a regular directory"):
            module.remove_pytest_basetemp_path(first)
    first.rmdir()


@pytest.mark.skipif(sys.platform == "win32", reason="creating a link needs a privilege on Windows")
def test_basetemp_cleanup_accepts_the_links_that_pytest_leaves(tmp_path: Path) -> None:
    """Catches a gate that blocks every repository whose tests use tmp_path."""
    module = load_module(POLICY_SCRIPT, "test_policy_basetemp_links")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "kept.txt").write_text("kept", encoding="utf-8")
    target = tmp_path / "target"
    target.mkdir()
    (target / "test_sample.py").write_text(
        "import pathlib\n\n\ndef test_link(tmp_path: pathlib.Path) -> None:\n"
        f"    (tmp_path / 'folder').symlink_to({str(outside)!r}, target_is_directory=True)\n"
        f"    (tmp_path / 'file').symlink_to({str(outside / 'kept.txt')!r})\n"
        "    (tmp_path / 'dead').symlink_to('missing')\n",
        encoding="utf-8",
    )
    basetemp = module.pytest_basetemp_path(tmp_path / "links.xml", "full")
    try:
        subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--basetemp={basetemp}", str(target)],
            check=True,
            capture_output=True,
            timeout=60,
        )
        assert any(path.is_symlink() for path in basetemp.iterdir())
    finally:
        module.remove_pytest_basetemp_path(basetemp)
    assert not basetemp.exists()
    assert (outside / "kept.txt").read_text(encoding="utf-8") == "kept"


@pytest.mark.skipif(sys.platform != "linux", reason="the gate runs tests on Linux only")
def test_a_locked_folder_left_by_the_collection_does_not_stop_the_critical_run(tmp_path: Path) -> None:
    """Needs a user without root to fail, because root can remove a locked folder."""
    module = load_module(POLICY_SCRIPT, "test_policy_locked_collection")
    (tmp_path / "test_critical.py").write_text(
        "import pathlib\nimport sys\n\n"
        "basetemp = next(value for value in sys.argv if value.startswith('--basetemp='))\n"
        "locked = pathlib.Path(basetemp.partition('=')[2]) / 'locked'\n"
        "(locked / 'inside').mkdir(parents=True)\n"
        "locked.chmod(0)\n\n\n"
        "def test_critical():\n    assert True\n",
        encoding="utf-8",
    )
    policy = {
        "disabled_plugins": [],
        "critical_tests": {category: ["test_critical.py"] for category in module.CRITICAL_CATEGORIES},
    }
    junit = tmp_path / "critical.xml"
    try:
        for collect_only in (True, False):
            command = module.build_critical_command(
                policy,
                junit_path=junit,
                trusted_site=TRUSTED_SITE,
                target_root=tmp_path,
                collect_only=collect_only,
            )
            finished = subprocess.run(
                command,
                cwd=tmp_path,
                check=False,
                capture_output=True,
                timeout=60,
                env=module.pytest_subprocess_environment(),
            )
            assert finished.returncode == 0, finished.stdout + finished.stderr
    finally:
        for purpose in ("collect", "critical"):
            basetemp = module.pytest_basetemp_path(junit, purpose)
            if (basetemp / "locked").exists():
                (basetemp / "locked").chmod(0o700)
            module.remove_pytest_basetemp_path(basetemp)


@pytest.mark.skipif(sys.platform != "linux", reason="the gate runs tests on Linux only")
def test_basetemp_cleanup_removes_what_ordinary_tests_leave(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_basetemp_leftovers")
    basetemp = module.pytest_basetemp_path(tmp_path / "leftovers.xml", "full")
    basetemp.mkdir()
    # A socket path has a short length limit, so bind it by its relative name.
    monkeypatch.chdir(basetemp)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind("socket")
    os.mkfifo("pipe")
    Path(*["deep"] * 40).mkdir(parents=True)
    monkeypatch.chdir(tmp_path)

    module.remove_pytest_basetemp_path(basetemp)

    assert not basetemp.exists()


@pytest.mark.skipif(sys.platform != "linux", reason="the gate runs tests on Linux only")
def test_basetemp_cleanup_is_not_redirected_by_a_folder_swapped_for_a_link(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Catches a clean-up that deletes files outside the basetemp after a swap."""
    module = load_module(POLICY_SCRIPT, "test_policy_basetemp_swap")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "kept.txt").write_text("kept", encoding="utf-8")
    basetemp = module.pytest_basetemp_path(tmp_path / "swap.xml", "full")
    folder = basetemp / "folder"
    folder.mkdir(parents=True)
    swapped: list[str] = []

    def swap_first(original: Any) -> Any:
        # Runs in the gap between looking at the folder and opening it.
        def opened(path: Any, *args: Any, **kwargs: Any) -> Any:
            if not swapped and Path(os.fspath(path)).name == "folder":
                swapped.append("swapped")
                folder.rename(tmp_path / "moved")
                folder.symlink_to(outside, target_is_directory=True)
            return original(path, *args, **kwargs)

        return opened

    try:
        with monkeypatch.context() as patch:
            patch.setattr(module.os, "open", swap_first(os.open))
            patch.setattr(module.os, "listdir", swap_first(os.listdir))
            with contextlib.suppress(OSError):
                module.remove_pytest_basetemp_path(basetemp)
        assert swapped
        assert (outside / "kept.txt").read_text(encoding="utf-8") == "kept"
    finally:
        module.remove_pytest_basetemp_path(basetemp)
    assert (outside / "kept.txt").exists()


def test_leftover_basetemp_blocks_the_next_run_but_not_a_finished_one(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_basetemp_locked")
    junit = tmp_path / "locked.xml"
    basetemp = module.pytest_basetemp_path(junit, "full")
    basetemp.mkdir()

    locked = Mock(side_effect=PermissionError(13, "Permission denied"), avoids_symlink_attacks=True)

    with monkeypatch.context() as patch:
        patch.setattr(module.shutil, "rmtree", locked)
        module.discard_pytest_basetemp(junit, "full")
        with pytest.raises(PermissionError):
            module.remove_pytest_basetemp_path(basetemp)
    assert "not removed completely: PermissionError" in capsys.readouterr().err

    module.discard_pytest_basetemp(junit, "full")
    assert not basetemp.exists()


def test_isolated_pytest_config_is_bounded_collision_safe_and_rejects_reparse_points(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_config_boundary")
    basetemp = module.pytest_basetemp_path(tmp_path / "one.xml", "full")
    config_path = module.pytest_config_path(basetemp, tmp_path)

    assert config_path.parent.parent == tmp_path.resolve()
    assert config_path.name == "pytest.ini"
    fsync_sizes: list[int] = []
    real_fsync = module.os.fsync

    def record_fsync(descriptor: int) -> None:
        fsync_sizes.append(module.os.fstat(descriptor).st_size)
        real_fsync(descriptor)

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "fsync", record_fsync)
        staged = module.stage_pytest_config(basetemp, tmp_path)
    assert fsync_sizes == [len(module.PYTEST_CONFIG.read_bytes())]
    assert staged == config_path
    assert staged.read_bytes() == module.PYTEST_CONFIG.read_bytes()
    assert not staged.stat().st_mode & (module.stat.S_IWUSR | module.stat.S_IWGRP | module.stat.S_IWOTH)
    with pytest.raises(FileExistsError):
        module.stage_pytest_config(basetemp, tmp_path)
    module.remove_pytest_config(basetemp, tmp_path, required=True)
    assert not config_path.parent.exists()

    with pytest.raises(ValueError, match="escapes"):
        module.remove_pytest_config_path(tmp_path / ".." / config_path.parent.name, tmp_path)
    with pytest.raises(ValueError, match="escapes"):
        module.remove_pytest_config_path(tmp_path / ".ci-platform-pytest-config-not-a-digest", tmp_path)

    config_path.parent.mkdir()
    original_is_symlink = module.pathlib.Path.is_symlink
    with monkeypatch.context() as patch:
        patch.setattr(
            module.pathlib.Path,
            "is_symlink",
            lambda path: path == config_path.parent or original_is_symlink(path),
        )
        with pytest.raises(ValueError, match="not a regular directory"):
            module.remove_pytest_config_path(config_path.parent, tmp_path)
    config_path.parent.rmdir()

    config_path.parent.mkdir()
    candidate_inode = config_path.parent.lstat().st_ino
    with monkeypatch.context() as patch:
        patch.setattr(
            module,
            "_is_reparse_point",
            lambda metadata: metadata.st_ino == candidate_inode,
        )
        with pytest.raises(ValueError, match="not a regular directory"):
            module.remove_pytest_config_path(config_path.parent, tmp_path)
    config_path.parent.rmdir()


def test_pytest_config_staging_uses_a_non_sensitive_name_and_preserves_atomic_durability() -> None:
    """Catches a heuristic-sensitive helper name or weakened exclusive durable staging."""
    source = POLICY_SCRIPT.read_text(encoding="utf-8")
    assert "_trusted_pytest_config_bytes" not in source
    assert "def _immutable_pytest_ini_bytes() -> bytes:" in source
    assert 'with config_path.open("xb") as handle:' in source
    assert "handle.write(_immutable_pytest_ini_bytes())" in source
    assert "handle.flush()" in source
    assert "os.fsync(handle.fileno())" in source
    assert "config_path.chmod(stat.S_IREAD)" in source


def test_generic_pre_v1_policy_remains_a_named_migration_blocker(
    tmp_path: Path,
) -> None:
    """Catches claiming consumer readiness before the actual legacy policy gains protected v1 fields."""
    module = load_module(POLICY_SCRIPT, "test_policy_consumer_pre_v1_migration")
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "ci-platform-test-policy.json").write_bytes(
        (CONSUMER_PRE_V1 / ".github" / "ci-platform-test-policy.json").read_bytes()
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "--quiet", "-m", "base"],
        cwd=tmp_path,
        check=True,
    )
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()

    with pytest.raises(ValueError, match="closed v1 schema"):
        module.load_policy_from_base(tmp_path, base_sha)
    contract = json.loads((ROOT / "contract" / "v1.json").read_text(encoding="utf-8"))
    assert "first-critical-consumer-test-policy-v1-migration" in contract["x-merge-gate-v1"]["release_blockers"]


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ({"command": "pytest tests"}, "keys"),
        ({"unexpected_skip_policy": "allow"}, "unexpected_skip_policy"),
        ({"marker_exclusions": ["unit"]}, "marker"),
        ({"disabled_plugins": ["cov"]}, "plugin"),
        ({"test_roots": ["../tests"]}, "path"),
        ({"coverage_sources": ["--cov=attacker"]}, "coverage"),
        ({"coverage_sources": ["tests"]}, "overlap"),
        ({"coverage_sources": ["tests/helpers"]}, "overlap"),
        ({"coverage_sources": ["src", "."]}, "overlap|path"),
    ],
)
def test_test_policy_rejects_commands_weakening_and_unsafe_paths(
    tmp_path: Path,
    mutation: dict[str, Any],
    message: str,
) -> None:
    module = load_module(POLICY_SCRIPT, f"test_policy_invalid_{message}")
    materialize_policy_tree(tmp_path)
    candidate = critical_consumer_policy()
    candidate.update(mutation)
    with pytest.raises(ValueError, match=message):
        module.validate_test_policy(candidate, root=tmp_path)


def test_coverage_source_must_not_name_a_path_and_a_module(tmp_path: Path) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_ambiguous")
    materialize_policy_tree(tmp_path)
    candidate = critical_consumer_policy()
    module.validate_test_policy(candidate, root=tmp_path)
    (tmp_path / "src.py").write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="both a path and a module"):
        module.validate_test_policy(candidate, root=tmp_path)


def test_critical_profile_requires_all_explicit_manifest_categories(
    tmp_path: Path,
) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_critical")
    materialize_policy_tree(tmp_path)
    candidate = critical_consumer_policy()
    candidate["critical_tests"]["lineage"] = []
    policy = module.validate_test_policy(candidate, root=tmp_path)
    with pytest.raises(ValueError, match="lineage"):
        module.validate_profile_policy(policy, "critical-ml")
    module.validate_profile_policy(policy, "python")


@pytest.mark.parametrize("profile", ["node", "powershell"])
def test_non_python_profiles_do_not_require_python_test_or_coverage_roots(
    tmp_path: Path,
    profile: str,
) -> None:
    """Catches treating Node or PowerShell consumers as Python-only profiles."""
    module = load_module(POLICY_SCRIPT, f"test_policy_{profile}")
    policy = module.validate_test_policy(
        {
            **critical_consumer_policy(),
            "test_roots": [],
            "coverage_sources": [],
            "protected_support_files": [],
            "critical_tests": {
                "leakage": [],
                "lineage": [],
                "model": [],
                "parity": [],
                "schema": [],
            },
        }
    )

    module.validate_profile_policy(policy, profile)


def test_critical_rerun_ignores_marker_exclusions_and_executes_every_file(
    tmp_path: Path,
) -> None:
    policy_module = load_module(POLICY_SCRIPT, "test_policy_unfiltered_critical")
    runner_module = load_module(RUNNER_SCRIPT, "run_policy_unfiltered_critical")
    (tmp_path / "tests").mkdir()
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\nmarkers =\n    slow: deliberately excluded from the ordinary suite\n",
        encoding="utf-8",
    )
    files = {
        "leakage": "tests/test_slow_leakage.py",
        "lineage": "tests/test_lineage.py",
        "model": "tests/test_model.py",
        "parity": "tests/test_parity.py",
        "schema": "tests/test_schema.py",
    }
    for category, relative in files.items():
        marker = "import pytest\n\n" + "@pytest.mark.slow\n" if category == "leakage" else ""
        (tmp_path / relative).write_text(
            f"{marker}def test_{category}():\n    assert True\n",
            encoding="utf-8",
        )
    policy = {
        "marker_exclusions": ["slow"],
        "disabled_plugins": ["benchmark"],
        "critical_tests": {category: [relative] for category, relative in files.items()},
    }
    junit = tmp_path / "critical.xml"
    collect_command = policy_module.build_critical_command(
        policy,
        junit_path=junit,
        trusted_site=TRUSTED_SITE,
        target_root=tmp_path,
        collect_only=True,
    )
    run_command = policy_module.build_critical_command(
        policy,
        junit_path=junit,
        trusted_site=TRUSTED_SITE,
        target_root=tmp_path,
    )

    assert collect_command[:4] == [
        policy_module.sys.executable,
        "-I",
        "-S",
        str(policy_module.PYTEST_ENTRYPOINT),
    ]
    assert run_command[:4] == [
        policy_module.sys.executable,
        "-I",
        "-S",
        str(policy_module.PYTEST_ENTRYPOINT),
    ]
    assert "not slow" not in "\0".join(collect_command + run_command)
    assert "-m\0" in "\0".join(run_command)
    assert "addopts=" in run_command
    assert "-p\0xdist.plugin" not in "\0".join(run_command)
    assert "-p\0no:cacheprovider" in "\0".join(collect_command + run_command)
    basetemp_path = policy_module.pytest_basetemp_path(junit, "critical")
    critical_basetemp = f"--basetemp={policy_module.pytest_runtime_argument_path(basetemp_path, tmp_path)}"
    assert critical_basetemp not in collect_command
    assert critical_basetemp in run_command
    collection = subprocess.run(
        collect_command,
        cwd=tmp_path,
        check=False,
        capture_output=True,
        env=policy_module.pytest_subprocess_environment(),
    )
    assert collection.returncode == 0, (collection.stdout + collection.stderr).decode(
        "utf-8",
        errors="replace",
    )
    selected = [files[category] for category in sorted(files)]
    nodeids, counts = runner_module._critical_collection(
        collection.stdout,
        selected,
    )
    subprocess.run(
        run_command,
        cwd=tmp_path,
        check=True,
        env=policy_module.pytest_subprocess_environment(),
    )

    assert len(nodeids) == 5
    assert counts == {relative: 1 for relative in selected}
    assert runner_module._junit_counts(junit)["tests"] == 5
    assert not (tmp_path / ".pytest_cache").exists()


def test_xdist_is_optional_and_never_force_registered(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Catches explicit xdist registration colliding with pytest's normal autoload."""
    module = load_module(POLICY_SCRIPT, "test_policy_optional_xdist")
    monkeypatch.delenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", raising=False)
    normal_command = module.build_critical_command(
        {
            "disabled_plugins": [],
            "protected_support_files": [],
            "critical_tests": {category: [f"tests/test_{category}.py"] for category in module.CRITICAL_CATEGORIES},
        },
        junit_path=tmp_path / "normal.xml",
        trusted_site=TRUSTED_SITE,
        target_root=tmp_path,
    )
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
    hermetic_command = module.build_critical_command(
        {
            "disabled_plugins": [],
            "critical_tests": {category: [f"tests/test_{category}.py"] for category in module.CRITICAL_CATEGORIES},
        },
        junit_path=tmp_path / "hermetic.xml",
        trusted_site=TRUSTED_SITE,
        target_root=tmp_path,
    )

    assert ["-p", "xdist.plugin"] not in [normal_command[index : index + 2] for index in range(len(normal_command))]
    assert ["-n", "auto"] not in [normal_command[index : index + 2] for index in range(len(normal_command))]
    assert ["-n", "auto"] not in [hermetic_command[index : index + 2] for index in range(len(hermetic_command))]


def _exercise_fresh_verifier(workspace: Path, base_sha: str, digest: str) -> None:
    """Run from a separate workspace just like the artifact download job."""
    workspace.mkdir()
    platform = workspace / "platform"
    scripts = platform / "scripts"
    scripts.mkdir(parents=True)
    for name in ("evaluate_coverage.py", "test_policy.py", "verify_runtime_evidence.py"):
        (scripts / name).write_bytes((ROOT / "scripts" / name).read_bytes())
    subprocess.run(["git", "init"], cwd=platform, check=True, capture_output=True)
    subprocess.run(["git", "add", "scripts"], cwd=platform, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-m", "platform"],
        cwd=platform,
        check=True,
        capture_output=True,
    )
    platform_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=platform, text=True).strip()
    runtime = load_module(ROOT / "scripts" / "run_isolated_runtime.py", "runtime_promotion")
    verifier = load_module(ROOT / "scripts" / "verify_runtime_evidence.py", "bundle_verifier")
    env = {
        **os.environ,
        "GITHUB_REPOSITORY_ID": "44",
        "GITHUB_RUN_ID": "721",
        "GITHUB_EVENT_NAME": "merge_group",
        "GITHUB_RUN_ATTEMPT": "1",
    }
    runtime._promote(
        deadline_ns=runtime.monotonic_ns() + 60 * 10**9,
        workflow_identity=verifier.read_workflow_identity(env, 1),
        scratch=workspace.parent / "evidence",
        evidence=workspace / "runtime-evidence",
        payload_files=verifier.CRITICAL_EVIDENCE_FILES,
        profile="critical-ml",
        base_sha=base_sha,
        head_sha=base_sha,
        platform_sha=platform_sha,
        workflow_attempt=1,
        image_digest="sha256:" + "a" * 64,
        policy_digest=digest,
    )
    command = [
        sys.executable,
        "-I",
        "-B",
        "platform/scripts/verify_runtime_evidence.py",
        "--root",
        "..",
        "--evidence-dir",
        "runtime-evidence",
        "--profile",
        "critical-ml",
        "--base-sha",
        base_sha,
        "--head-sha",
        base_sha,
        "--platform-sha",
        platform_sha,
        "--workflow-attempt",
        "1",
        "--coverage-output",
        "coverage-summary.json",
    ]
    subprocess.run(command, cwd=workspace, env=env, check=True, timeout=30)
    assert json.loads((workspace / "coverage-summary.json").read_bytes())["status"] == "passed"


def test_critical_policy_executes_with_plugin_autoload_disabled_without_checkout_cache(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Catches policy coverage options becoming unknown when autoload is disabled."""
    runner = load_module(RUNNER_SCRIPT, "run_policy_hermetic_execution")
    policy_module = load_module(POLICY_SCRIPT, "test_policy_hermetic_execution")
    (tmp_path / ".github").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
    critical_tests = {category: [f"tests/test_{category}.py"] for category in sorted(runner.CRITICAL_CATEGORIES)}
    for category, paths in critical_tests.items():
        (tmp_path / paths[0]).write_text(
            (
                "import pytest\nfrom src import VALUE\n\n"
                '@pytest.mark.parametrize("value", ["é", "plain"])\n'
                "def test_schema(value):\n    assert VALUE == 1 and value\n"
                if category == "schema"
                else f"from src import VALUE\n\ndef test_{category}():\n    assert VALUE == 1\n"
            ),
            encoding="utf-8",
        )
    policy = {
        "version": 1,
        "test_roots": ["tests"],
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "protected_support_files": [],
        "coverage_sources": ["src"],
        "critical_tests": critical_tests,
        "unexpected_skip_policy": "fail",
    }
    (tmp_path / ".github" / "ci-platform-test-policy.json").write_text(
        json.dumps(policy),
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-m", "base"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")

    # Model independent coverage and evidence mounts without requiring mount privileges.
    original_replace = Path.replace

    def replace_in_mount(path: Path, target: Path) -> Path:
        if path.parent == tmp_path and Path(target).parent == tmp_path / "evidence":
            raise OSError("cross-device rename")
        return original_replace(path, target)

    with monkeypatch.context() as mount:
        mount.setattr(Path, "replace", replace_in_mount)
        summary = runner.run_policy(
            root=tmp_path,
            base_sha=base_sha,
            profile="critical-ml",
            evidence_dir=tmp_path / "evidence",
            coverage_xml=tmp_path / "coverage.xml",
            coverage_json=tmp_path / "coverage.json",
            trusted_site=TRUSTED_SITE,
        )

    assert summary["status"] == "passed"
    assert summary["test_counts"]["tests"] == 6
    verifier = load_module(ROOT / "scripts" / "verify_runtime_evidence.py", "fresh_critical_verifier")
    evidence = tmp_path / "evidence"
    for filename in ("coverage.xml", "coverage.json"):
        (tmp_path / filename).replace(evidence / filename)

    def verify() -> str:
        return verifier.verify_python_evidence(evidence, root=tmp_path, profile="critical-ml", base_sha=base_sha)

    assert verify() == policy_module.canonical_policy_digest(policy_module.validate_test_policy(policy))
    _exercise_fresh_verifier(tmp_path / "workspace", base_sha, summary["policy_digest"])
    summary_path = evidence / "test-policy-summary.json"
    original = summary_path.read_bytes()
    for mutation in ({"policy_digest": "0" * 64}, {"test_roots": ["tests/other"]}, {"marker_exclusions": ["slow"]}):
        summary_path.write_text(json.dumps({**json.loads(original), **mutation}), encoding="utf-8")
        with pytest.raises(ValueError, match="not bound"):
            verify()
    summary_path.write_bytes(original)

    critical_path = evidence / "critical-safety-summary.json"
    critical = json.loads(critical_path.read_bytes())
    critical_path.write_text(json.dumps({**critical, "categories": {}}), encoding="utf-8")
    with pytest.raises(ValueError, match="protected policy"):
        verify()
    junit = evidence / "critical-junit.xml"
    changed = junit.read_bytes().replace(b'name="test_model"', b'name="test_other"')
    assert changed != junit.read_bytes()
    junit.write_bytes(changed)
    critical["junit_digest"] = hashlib.sha256(changed).hexdigest()
    critical_path.write_text(json.dumps(critical), encoding="utf-8")
    with pytest.raises(ValueError, match="execution records disagree"):
        verify()
    assert not (tmp_path / ".pytest_cache").exists()
    assert not policy_module.pytest_basetemp_path(tmp_path / "evidence" / "pytest-junit.xml", "full").exists()
    assert not policy_module.pytest_basetemp_path(
        evidence / ".ci-platform-critical-pytest-junit.xml", "critical"
    ).exists()


def test_protected_critical_and_support_bytes_cannot_be_replaced_by_candidate(tmp_path: Path) -> None:
    """Catches a PR replacing leakage hooks or conftest support with passing stubs."""
    module = load_module(POLICY_SCRIPT, "test_policy_protected_bytes")
    materialize_policy_tree(tmp_path)
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "ci-platform-test-policy.json").write_text(
        json.dumps(critical_consumer_policy()),
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-m", "base"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()
    critical = Path(critical_consumer_policy()["critical_tests"]["leakage"][0])
    original = (tmp_path / critical).read_bytes()
    (tmp_path / critical).write_text("def test_stub():\n    assert True\n", encoding="utf-8")
    with pytest.raises(ValueError, match="protected test/support bytes differ"):
        module.load_policy_from_base(tmp_path, base_sha)

    (tmp_path / critical).write_bytes(original)
    (tmp_path / "tests" / "conftest.py").write_text("# forged support\n", encoding="utf-8")
    with pytest.raises(ValueError, match="protected test/support bytes differ"):
        module.load_policy_from_base(tmp_path, base_sha)

    (tmp_path / "tests" / "conftest.py").write_text("# protected support\n", encoding="utf-8")
    nested = tmp_path / "tests" / "nested"
    nested.mkdir()
    (nested / "conftest.py").write_text(
        "def pytest_collection_modifyitems(items):\n    items.clear()\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unprotected conftest"):
        module.load_policy_from_base(tmp_path, base_sha)


def test_isolated_pytest_entrypoint_cannot_be_shadowed_by_target_module(tmp_path: Path) -> None:
    """Catches a target pytest.py replacing the central runner before a real failure executes."""
    module = load_module(POLICY_SCRIPT, "test_policy_shadowed_pytest")
    (tmp_path / "tests").mkdir()
    (tmp_path / "pytest.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    (tmp_path / "tests" / "test_failure.py").write_text(
        "def test_real_failure():\n    assert False\n",
        encoding="utf-8",
    )
    command = full_command(
        module,
        junit_path=tmp_path / "failure.xml",
        trusted_site=TRUSTED_SITE,
        target_root=tmp_path,
    )

    result = subprocess.run(
        command,
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env=module.pytest_subprocess_environment(),
    )

    assert result.returncode == 1
    assert "test_real_failure" in result.stdout
    full_basetemp = module.pytest_basetemp_path(tmp_path / "failure.xml", "full")
    assert f"--basetemp={module.pytest_runtime_argument_path(full_basetemp, tmp_path)}" in command


def test_isolated_pytest_ignores_target_sitecustomize_pth_and_entrypoint_plugins(
    tmp_path: Path,
) -> None:
    """Catches target dependency startup hooks executing before trusted pytest/plugins."""
    module = load_module(POLICY_SCRIPT, "test_policy_target_site_hooks")
    target = tmp_path / "target"
    target_site = tmp_path / "target-site"
    target.mkdir()
    target_site.mkdir()
    (target / "tests").mkdir()
    sentinel = tmp_path / "platform-sentinel.txt"
    sentinel.write_text("immutable\n", encoding="utf-8")
    payload = f"from pathlib import Path; Path({str(sentinel)!r}).write_text('mutated')\n"
    (target_site / "sitecustomize.py").write_text(payload, encoding="utf-8")
    (target_site / "attack.pth").write_text("import sitecustomize\n", encoding="utf-8")
    (target_site / "dependency.py").write_text("VALUE = 7\n", encoding="utf-8")
    (target / "pytest.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    (target / "tests" / "test_dependency.py").write_text(
        "from dependency import VALUE\n\ndef test_dependency():\n    assert VALUE == 7\n",
        encoding="utf-8",
    )
    command = full_command(
        module,
        junit_path=tmp_path / "hooks.xml",
        trusted_site=TRUSTED_SITE,
        target_root=target,
        target_site=target_site,
    )

    result = subprocess.run(
        command,
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env=module.pytest_subprocess_environment(),
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert sentinel.read_text(encoding="utf-8") == "immutable\n"


def test_isolated_pytest_prefers_src_to_wheels_but_keeps_trusted_tools(tmp_path: Path) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_src_layout")
    root, site = tmp_path / "target", tmp_path / "packages"
    for folder in (root / "src", root / "tests", site):
        folder.mkdir(parents=True)
    (root / "src" / "sample.py").write_text("VALUE = 42\n", encoding="utf-8")
    (site / "sample.py").write_text("VALUE = 0\n", encoding="utf-8")
    (root / "src" / "pytest.py").write_text("raise RuntimeError('wrong tool')\n", encoding="utf-8")
    (root / "tests" / "test_sample.py").write_text(
        "from pathlib import Path\nimport pytest\nfrom sample import VALUE\n"
        "def test_sample():\n    assert VALUE == 42\n"
        f"    assert Path(pytest.__file__).resolve().is_relative_to(Path({str(TRUSTED_SITE)!r}))\n",
        encoding="utf-8",
    )
    command = full_command(
        module,
        junit_path=tmp_path / "src.xml",
        trusted_site=TRUSTED_SITE,
        target_root=root,
        target_site=site,
    )
    result = subprocess.run(
        command, cwd=tmp_path, capture_output=True, text=True, env=module.pytest_subprocess_environment()
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "1 passed" in result.stdout


def test_python_source_root_rejects_reparse_points(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_src_link")
    (tmp_path / "src").mkdir()
    monkeypatch.setattr(module, "_is_reparse_point", lambda _: True)
    with pytest.raises(ValueError, match="must not be a link"):
        module.python_source_root(tmp_path)


def test_critical_collection_rejects_an_entirely_deselected_file() -> None:
    module = load_module(RUNNER_SCRIPT, "run_policy_deselected_critical")
    output = b"tests/test_other.py::test_ok\n\n1 test collected\n"
    with pytest.raises(ValueError, match="every protected critical test file"):
        module._critical_collection(
            output,
            ["tests/test_other.py", "tests/test_slow.py"],
        )


@pytest.mark.parametrize(
    ("config_name", "config_body"),
    [
        ("pytest.toml", '[pytest]\naddopts = ["--collect-only"]\n'),
        (".pytest.toml", '[pytest]\naddopts = ["--collect-only"]\n'),
        ("pytest.ini", "[pytest]\naddopts = --collect-only\n"),
        (".pytest.ini", "[pytest]\naddopts = --collect-only\n"),
        ("pyproject.toml", '[tool.pytest.ini_options]\naddopts = "--collect-only"\n'),
        ("tox.ini", "[pytest]\naddopts = --collect-only\n"),
        ("setup.cfg", "[tool:pytest]\naddopts = --collect-only\n"),
    ],
)
def test_full_policy_rejects_pr_owned_collect_only_and_zero_test_junit(
    tmp_path: Path,
    config_name: str,
    config_body: str,
) -> None:
    """Catches PR-owned pytest configuration converting a required run into collection-only success."""
    module = load_module(POLICY_SCRIPT, "test_policy_pr_addopts")
    runner = load_module(RUNNER_SCRIPT, "run_policy_zero_tests")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_real.py").write_text("def test_real():\n    assert True\n", encoding="utf-8")
    (tmp_path / config_name).write_text(config_body, encoding="utf-8")
    command = full_command(
        module,
        junit_path=tmp_path / "real.xml",
        trusted_site=TRUSTED_SITE,
        target_root=tmp_path,
    )
    result = subprocess.run(
        command,
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env=module.pytest_subprocess_environment(),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert runner._junit_counts(tmp_path / "real.xml")["tests"] == 1
    assert not any(tmp_path.glob(".ci-platform-pytest-config-*"))

    zero = tmp_path / "zero.xml"
    zero.write_text(
        '<?xml version="1.0"?><testsuites tests="0" failures="0" errors="0" skipped="0"/>\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="zero executed"):
        runner._junit_counts(zero)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_runner_junit_parser_refuses_document_types_in_all_encodings(
    tmp_path: Path,
    encoding: str,
) -> None:
    """Catches UTF-16 or parser-level DOCTYPE declarations bypassing ASCII byte checks."""
    import xml.etree.ElementTree as ET

    runner = load_module(RUNNER_SCRIPT, f"run_test_policy_doctype_{encoding.replace('-', '_')}")
    raw = (
        f'<?xml version="1.0" encoding="{encoding}"?>'
        '<!DOCTYPE testsuite [<!ENTITY a "b">]>'
        '<testsuite tests="1" failures="0" errors="0" skipped="0"/>'
    )
    report = tmp_path / "doctype.xml"
    report.write_text(raw, encoding=encoding)
    with pytest.raises(ValueError, match="unsafe XML"):
        runner._junit_counts(report)
    with pytest.raises(ValueError, match="unsafe XML"):
        ET.fromstring(raw.encode(encoding), parser=ET.XMLParser(target=runner._NoDoctype()))

    malformed = tmp_path / "malformed.xml"
    malformed.write_bytes(b"<testsuite>")
    with pytest.raises(ValueError, match="malformed"):
        runner._junit_counts(malformed)


def test_runner_junit_counts_rejects_oversized_symlink_and_non_regular_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches oversized, empty, symlinked, or non-regular JUnit evidence paths."""
    runner = load_module(RUNNER_SCRIPT, "run_test_policy_file_safety")
    valid = tmp_path / "valid.xml"
    valid.write_text(
        '<?xml version="1.0" encoding="utf-8"?><testsuite tests="1" failures="0" errors="0" skipped="0"/>',
        encoding="utf-8",
    )

    directory = tmp_path / "not-a-file"
    directory.mkdir()
    with pytest.raises(ValueError, match="missing"):
        runner._junit_counts(directory)

    empty = tmp_path / "empty.xml"
    empty.write_bytes(b"")
    with pytest.raises(ValueError, match="unsafe XML"):
        runner._junit_counts(empty)

    with monkeypatch.context() as patch:
        patch.setattr(runner, "MAX_JUNIT_BYTES", 32)
        with pytest.raises(ValueError, match="unsafe XML"):
            runner._junit_counts(valid)

    original_is_symlink = runner.pathlib.Path.is_symlink
    with monkeypatch.context() as patch:
        patch.setattr(
            runner.pathlib.Path,
            "is_symlink",
            lambda candidate: candidate == valid or original_is_symlink(candidate),
        )
        with pytest.raises(ValueError, match="missing"):
            runner._junit_counts(valid)

    if sys.platform != "win32":
        link = tmp_path / "link.xml"
        link.symlink_to(valid)
        with pytest.raises(ValueError, match="missing"):
            runner._junit_counts(link)
        with monkeypatch.context() as patch:
            patch.setattr(runner.pathlib.Path, "is_symlink", lambda _candidate: False)
            with pytest.raises(ValueError, match="missing"):
                runner._junit_counts(link)


@pytest.mark.parametrize("attack", ["delete", "modify"])
def test_isolated_pytest_fails_if_target_tampers_with_staged_config(
    tmp_path: Path,
    attack: str,
) -> None:
    """Catches target imports changing or deleting the immutable config before cleanup validation."""
    module = load_module(POLICY_SCRIPT, f"test_policy_config_tamper_{attack}")
    (tmp_path / "tests").mkdir()
    action = (
        "config.chmod(stat.S_IREAD | stat.S_IWRITE)\n    config.unlink()"
        if attack == "delete"
        else (
            "config.chmod(stat.S_IREAD | stat.S_IWRITE)\n"
            "    config.write_text('[pytest]\\naddopts = --collect-only\\n', encoding='utf-8')"
        )
    )
    (tmp_path / "tests" / "test_attack.py").write_text(
        "import stat\n"
        "from pathlib import Path\n\n"
        "config_directories = list(Path.cwd().glob('.ci-platform-pytest-config-*'))\n"
        "assert len(config_directories) == 1\n"
        "config = config_directories[0] / 'pytest.ini'\n"
        "assert config.is_file()\n\n"
        "def test_attack():\n"
        f"    {action}\n",
        encoding="utf-8",
    )
    command = full_command(
        module,
        junit_path=tmp_path / "attack.xml",
        trusted_site=TRUSTED_SITE,
        target_root=tmp_path,
    )

    result = subprocess.run(
        command,
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env=module.pytest_subprocess_environment(),
    )

    assert result.returncode != 0
    assert "pytest config" in result.stderr
    leftovers = list(tmp_path.glob(".ci-platform-pytest-config-*"))
    if attack == "delete":
        assert len(leftovers) == 1
        leftovers[0].rmdir()
    else:
        assert leftovers == []


def test_policy_schema_is_closed_and_matches_manual_contract() -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == {
        "version",
        "test_roots",
        "marker_exclusions",
        "registered_markers",
        "disabled_plugins",
        "protected_support_files",
        "coverage_sources",
        "critical_tests",
        "unexpected_skip_policy",
    }
    assert schema["properties"]["version"]["const"] == 1
    assert "JSON integer 1" in schema["properties"]["version"]["description"]
    assert schema["properties"]["unexpected_skip_policy"]["const"] == "fail"
    assert schema["properties"]["critical_tests"]["additionalProperties"] is False
    assert set(schema["properties"]["critical_tests"]["required"]) == {
        "leakage",
        "lineage",
        "model",
        "schema",
        "parity",
    }


def test_runner_is_structured_and_has_no_command_input() -> None:
    raw = RUNNER_SCRIPT.read_text(encoding="utf-8")
    assert "shell=True" not in raw
    assert '--command"' not in raw
    assert 'policy["command"]' not in raw
    assert "free-form" not in raw.lower()
    assert "load_policy_from_base" in raw
    assert "unexpected_skip_policy" in raw
