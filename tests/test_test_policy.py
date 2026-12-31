from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import socket
import stat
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


def _git_commit_repo(repo: Path, files: dict[str, str]) -> str:
    for relative, content in files.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "tester@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()


def test_single_file_coverage_sources_support_hyphenated_nested_and_root_modules(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Proves hyphenated, nested, unimported, and root single-file modules pass runtime + evaluate_coverage."""
    policy_mod = load_module(POLICY_SCRIPT, "test_policy_single_file_e2e")
    runner_mod = load_module(RUNNER_SCRIPT, "run_test_policy_single_file_e2e")
    eval_script = ROOT / "scripts" / "evaluate_coverage.py"
    repo = tmp_path / "repo"
    repo.mkdir()
    policy_payload = {
        "version": 1,
        "test_roots": ["02-data-cleanup-expenses/tests", "app/tests"],
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "protected_support_files": [],
        "coverage_sources": [
            "02-data-cleanup-expenses/clean_expenses",
            "02-data-cleanup-expenses/unimported_mod",
            "app/main.py",
            "app/core",
            "root_mod",
            "root_unimported",
        ],
        "critical_tests": {"leakage": [], "lineage": [], "model": [], "schema": [], "parity": []},
        "unexpected_skip_policy": "fail",
    }
    base_sha = _git_commit_repo(
        repo,
        {
            ".github/ci-platform-test-policy.json": json.dumps(policy_payload, indent=2) + "\n",
            "quality_debt.yml": (
                "coverage:\n  global_floor: 50\n  diff_floor: 95\n"
                "  critical_patch:\n    target: 95\n    paths:\n      - app/main.py\n  path_groups: {}\n"
            ),
            "02-data-cleanup-expenses/clean_expenses.py": (
                "def score(flag: bool) -> int:\n"
                "    base = 10\n"
                "    bonus = 5 if flag else 0\n"
                "    total = base + bonus\n"
                "    return 1 if total > 10 else 0\n"
            ),
            "02-data-cleanup-expenses/unimported_mod.py": (
                "def unused(flag: bool) -> int:\n    if flag:\n        return 2\n    return 3\n"
            ),
            "02-data-cleanup-expenses/sibling_excluded.py": "def broken(:\n",
            "02-data-cleanup-expenses/tests/test_clean.py": (
                "import sys\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, str(Path(__file__).resolve().parents[1]))\n"
                "import clean_expenses\n\n"
                "def test_clean() -> None:\n"
                "    assert clean_expenses.score(True) == 1\n"
                "    assert clean_expenses.score(False) == 0\n"
            ),
            "app/__init__.py": "",
            "app/main.py": "def run(flag: bool) -> int:\n    if flag:\n        return 10\n    return 20\n",
            "app/core/__init__.py": "",
            "app/core/nested/__init__.py": "",
            "app/core/nested/deep.py": "def deep(flag: bool) -> int:\n    if flag:\n        return 7\n    return 8\n",
            "app/other_unlisted.py": "def skip_me() -> int:\n    return 99\n",
            "app/tests/test_app.py": (
                "import app.main\n"
                "import app.core.nested.deep\n"
                "import root_mod\n\n"
                "def test_app_and_root() -> None:\n"
                "    assert app.main.run(True) == 10\n"
                "    assert app.main.run(False) == 20\n"
                "    assert app.core.nested.deep.deep(True) == 7\n"
                "    assert app.core.nested.deep.deep(False) == 8\n"
                "    assert root_mod.compute(True) == 42\n"
            ),
            "root_mod.py": "def compute(flag: bool) -> int:\n    if flag:\n        return 42\n    return 0\n",
            "root_unimported.py": "def idle(flag: bool) -> int:\n    if flag:\n        return 9\n    return 10\n",
            "other_root.py": "def not_measured() -> int:\n    return 1\n",
            "sub/root_mod.py": "def shadow_not_measured() -> int:\n    return 2\n",
        },
    )

    layout = policy_mod.resolve_coverage_layout(policy_payload, repo)
    assert layout.has_single_file_sources is True
    assert layout.cov_targets == (
        "02-data-cleanup-expenses",
        "app",
        "app/core",
        ".",
        "02-data-cleanup-expenses/tests",
        "app/tests",
    )
    assert layout.report_includes == (
        "./02-data-cleanup-expenses/clean_expenses.py",
        "./02-data-cleanup-expenses/unimported_mod.py",
        "./app/main.py",
        "./app/core/*",
        "./root_mod.py",
        "./root_unimported.py",
        "./02-data-cleanup-expenses/tests/*",
        "./app/tests/*",
    )

    expected_files = {
        "02-data-cleanup-expenses/clean_expenses.py",
        "02-data-cleanup-expenses/unimported_mod.py",
        "02-data-cleanup-expenses/tests/test_clean.py",
        "app/main.py",
        "app/core/__init__.py",
        "app/core/nested/__init__.py",
        "app/core/nested/deep.py",
        "app/tests/test_app.py",
        "root_mod.py",
        "root_unimported.py",
    }

    # Test both checkout-local atomic staging AND external read-only protected coverage config.
    external_cov = tmp_path / "protected-coverage.ini"
    external_cov.write_bytes(policy_mod.derived_coverage_config_bytes(layout.report_includes))
    external_cov.chmod(0o444)

    for label, protected_cov in (("local", None), ("external", external_cov)):
        evidence = tmp_path / f"evidence_{label}"
        evidence.mkdir()
        cov_xml = evidence / "coverage.xml"
        cov_json = evidence / "coverage.json"
        runner_mod.run_policy(
            root=repo,
            base_sha=base_sha,
            profile="python",
            evidence_dir=evidence,
            coverage_xml=cov_xml,
            coverage_json=cov_json,
            trusted_site=TRUSTED_SITE,
            protected_coverage_config=protected_cov,
        )
        assert list(repo.glob(".ci-platform-coverage-config-*")) == []
        assert list(repo.glob(".ci-platform-pytest-config-*")) == []
        report = json.loads(cov_json.read_text(encoding="utf-8"))
        measured = {name.replace("\\", "/") for name in report["files"]}
        assert measured == expected_files
        assert "other_root.py" not in measured
        assert "sub/root_mod.py" not in measured
        assert "02-data-cleanup-expenses/sibling_excluded.py" not in measured
        assert "app/other_unlisted.py" not in measured
        unimported = report["files"][
            next(
                name
                for name in report["files"]
                if name.replace("\\", "/") == "02-data-cleanup-expenses/unimported_mod.py"
            )
        ]
        assert unimported["executed_lines"] == []
        assert unimported["summary"]["num_branches"] == 2
        root_row = report["files"][next(name for name in report["files"] if name.replace("\\", "/") == "root_mod.py")]
        assert root_row["summary"]["num_branches"] == 2
        assert len(root_row["executed_branches"]) == 1
        assert len(root_row["missing_branches"]) == 1
        root_unimported_row = report["files"][
            next(name for name in report["files"] if name.replace("\\", "/") == "root_unimported.py")
        ]
        assert root_unimported_row["executed_lines"] == []
        assert root_unimported_row["summary"]["num_branches"] == 2

        eval_out = tmp_path / f"eval_{label}.json"
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(eval_script),
                "--coverage-json",
                str(cov_json),
                "--base-sha",
                base_sha,
                "--head-sha",
                base_sha,
                "--profile",
                "python",
                "--output",
                str(eval_out),
            ],
            cwd=repo,
            check=False,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        summary = json.loads(eval_out.read_text(encoding="utf-8"))
        assert summary["status"] == "passed"


def test_single_file_coverage_layout_and_config_fail_closed(tmp_path: Path) -> None:
    """Rejects non-Python files, duplicate resolved targets, bad include patterns, and tampered configs."""
    module = load_module(POLICY_SCRIPT, "test_policy_single_file_fail_closed")
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "pkg" / "mod.py").write_text("X = 1\n", encoding="utf-8")
    (repo / "pkg" / "README.md").write_text("hi\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Python file"):
        module.resolve_coverage_layout({"coverage_sources": ["pkg/README.md"], "test_roots": ["tests"]}, repo)
    with pytest.raises(ValueError, match="duplicate"):
        module.resolve_coverage_layout({"coverage_sources": ["pkg/mod", "pkg/mod.py"], "test_roots": ["tests"]}, repo)

    for bad_pattern in (
        "root_mod.py",
        "./../escape.py",
        "./pkg/./mod.py",
        "./pkg/*.py",
        "./pkg/mod.py\n[run]\nbranch = false",
        "./pkg//mod.py",
    ):
        with pytest.raises(ValueError, match="invalid coverage include pattern"):
            module.validate_coverage_includes([bad_pattern])
    with pytest.raises(ValueError, match="invalid coverage include pattern"):
        module.validate_coverage_includes(["./pkg/mod.py", "./pkg/mod.py"])

    expected_bytes = module.derived_coverage_config_bytes(["./pkg/mod.py", "./tests/*"])
    inside_cov = repo / "inside.ini"
    inside_cov.write_bytes(expected_bytes)
    with pytest.raises(ValueError, match="outside the candidate checkout"):
        module.validate_external_coverage_config(inside_cov, target_root=repo, expected_bytes=expected_bytes)

    outside_cov = tmp_path / "wrong.ini"
    outside_cov.write_text("[run]\nbranch = false\n", encoding="utf-8")
    with pytest.raises(ValueError, match="bytes differ"):
        module.validate_external_coverage_config(outside_cov, target_root=repo, expected_bytes=expected_bytes)

    # Symlink rejection inside resolve_coverage_layout (POSIX / privileged Windows).
    link_mod = repo / "pkg" / "linked.py"
    try:
        link_mod.symlink_to(repo / "pkg" / "mod.py")
    except OSError:
        return
    with pytest.raises(ValueError, match="link or reparse point"):
        module.resolve_coverage_layout({"coverage_sources": ["pkg/linked"], "test_roots": ["tests"]}, repo)


@pytest.mark.parametrize("attack", ["delete", "modify"])
def test_isolated_pytest_fails_if_target_tampers_with_staged_coverage_config(
    tmp_path: Path,
    attack: str,
) -> None:
    """Catches untrusted tests modifying or deleting the staged derived coverage config."""
    module = load_module(POLICY_SCRIPT, f"test_policy_cov_config_tamper_{attack}")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "pkg" / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    action = (
        "config.parent.chmod(stat.S_IRWXU)\n    config.chmod(stat.S_IREAD | stat.S_IWRITE)\n    config.unlink()"
        if attack == "delete"
        else (
            "config.chmod(stat.S_IREAD | stat.S_IWRITE)\n"
            "    config.write_text('[run]\\nbranch = false\\n', encoding='utf-8')"
        )
    )
    (tmp_path / "tests" / "test_attack.py").write_text(
        "import stat\n"
        "from pathlib import Path\n\n"
        "config_directories = list(Path.cwd().glob('.ci-platform-coverage-config-*'))\n"
        "assert len(config_directories) == 1\n"
        "config = config_directories[0] / 'coverage.ini'\n"
        "assert config.is_file()\n\n"
        "def test_attack():\n"
        f"    {action}\n",
        encoding="utf-8",
    )
    policy = {
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "test_roots": ["tests"],
        "coverage_sources": ["pkg/mod"],
    }
    command = module.build_pytest_command(
        policy,
        junit_path=tmp_path / "attack.xml",
        coverage_xml=tmp_path / "attack.coverage.xml",
        coverage_json=tmp_path / "attack.coverage.json",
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
    assert "coverage config" in result.stderr
    assert list(tmp_path.glob(".ci-platform-coverage-config-*")) == []


def test_isolated_pytest_rejects_dangling_or_mismatched_cov_config(tmp_path: Path) -> None:
    """Rejects forged, duplicate, or dangling --cov-config arguments in run_pytest_isolated."""
    module = load_module(POLICY_SCRIPT, "test_policy_bad_cov_config")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "pkg" / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    policy = {
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "test_roots": ["tests"],
        "coverage_sources": ["pkg/mod"],
    }
    base_cmd = module.build_pytest_command(
        policy,
        junit_path=tmp_path / "ok.xml",
        coverage_xml=tmp_path / "ok.coverage.xml",
        coverage_json=tmp_path / "ok.coverage.json",
        trusted_site=TRUSTED_SITE,
        target_root=tmp_path,
    )

    for mutated, expected_error in (
        ([*base_cmd, "--cov-config"], "dangling --cov-config"),
        (
            [arg if not arg.startswith("--cov-config=") else "--cov-config=forged.ini" for arg in base_cmd],
            "derived immutable coverage config",
        ),
        ([*base_cmd, "--cov-config=extra.ini"], "derived immutable coverage config"),
    ):
        result = subprocess.run(
            mutated,
            cwd=tmp_path,
            check=False,
            capture_output=True,
            text=True,
            env=module.pytest_subprocess_environment(),
        )
        assert result.returncode != 0
        assert expected_error in result.stderr


def test_directory_only_policy_stages_coverage_config_when_target_is_platform_checkout(
    tmp_path: Path,
) -> None:
    """When the platform checkout is itself the target, stage built-in coverage config locally."""
    real_module = load_module(POLICY_SCRIPT, "test_policy_self_target_real")
    assert real_module.coverage_config_within_target(ROOT) is True
    assert real_module.coverage_config_within_target(tmp_path) is False

    # Mirror the minimal platform files in tmp_path so parallel xdist workers never mutate ROOT.
    (tmp_path / "scripts").mkdir()
    (tmp_path / "contract").mkdir()
    (tmp_path / "pkg").mkdir()
    (tmp_path / "tests").mkdir()
    for relative in (
        "scripts/test_policy.py",
        "scripts/run_pytest_isolated.py",
        "contract/pytest-v1.ini",
        "contract/coverage-v1.ini",
    ):
        (tmp_path / relative).write_bytes((ROOT / relative).read_bytes())
    (tmp_path / "pkg" / "mod.py").write_text("def value():\n    return 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_ok.py").write_text(
        "from pkg.mod import value\n\ndef test_ok():\n    assert value() == 1\n",
        encoding="utf-8",
    )

    module = load_module(tmp_path / "scripts" / "test_policy.py", "test_policy_self_target_cov")
    assert module.coverage_config_within_target(tmp_path) is True
    policy = {
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "test_roots": ["tests"],
        "coverage_sources": ["pkg"],
    }
    coverage_xml = tmp_path / "self.coverage.xml"
    coverage_json = tmp_path / "self.coverage.json"
    command = module.build_pytest_command(
        policy,
        junit_path=tmp_path / "self.xml",
        coverage_xml=coverage_xml,
        coverage_json=coverage_json,
        trusted_site=TRUSTED_SITE,
        target_root=tmp_path,
    )
    cov_config_args = [arg for arg in command if arg.startswith("--cov-config=")]
    assert len(cov_config_args) == 1
    assert cov_config_args[0].startswith("--cov-config=.ci-platform-coverage-config-")
    assert "--coverage-include" not in command
    result = subprocess.run(
        command,
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env=module.pytest_subprocess_environment(),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert coverage_xml.is_file()
    assert coverage_json.is_file()
    assert list(tmp_path.glob(".ci-platform-coverage-config-*")) == []
    assert list(tmp_path.glob(".ci-platform-pytest-config-*")) == []


def test_stage_coverage_config_preserves_preexisting_file_on_exclusive_create_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Failed exclusive creation must not modify permissions or unlink a pre-existing file."""
    module = load_module(POLICY_SCRIPT, "test_policy_stage_cov_exists")
    expected_bytes = module.derived_coverage_config_bytes(("./pkg/mod.py",))
    basetemp = module.pytest_basetemp_path(tmp_path / "junit.xml", "full")
    config_path = module.coverage_config_path(basetemp, tmp_path, expected_bytes)
    sentinel = b"preexisting-file-do-not-delete\n"
    if module._SUPPORTS_DIR_FD:
        real_os_mkdir = os.mkdir

        def raced_os_mkdir(
            path: str | bytes | os.PathLike[str], mode: int = 0o777, *, dir_fd: int | None = None
        ) -> None:
            real_os_mkdir(path, mode, dir_fd=dir_fd)
            if dir_fd is not None and path == config_path.parent.name:
                config_path.write_bytes(sentinel)
                config_path.chmod(stat.S_IREAD)

        monkeypatch.setattr(os, "mkdir", raced_os_mkdir)
    else:
        real_mkdir = Path.mkdir

        def raced_mkdir(self: Path, mode: int = 0o777, parents: bool = False, exist_ok: bool = False) -> None:
            real_mkdir(self, mode=mode, parents=parents, exist_ok=exist_ok)
            if self == config_path.parent:
                config_path.write_bytes(sentinel)
                config_path.chmod(stat.S_IREAD)

        monkeypatch.setattr(Path, "mkdir", raced_mkdir)
    try:
        with pytest.raises(FileExistsError):
            module.stage_coverage_config(basetemp, tmp_path, expected_bytes)
        assert config_path.is_file()
        assert config_path.read_bytes() == sentinel
        assert (config_path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0
    finally:
        if config_path.parent.exists():
            config_path.parent.chmod(stat.S_IRWXU)
        if config_path.exists():
            config_path.chmod(stat.S_IREAD | stat.S_IWRITE)
            config_path.unlink()
        if config_path.parent.exists():
            config_path.parent.rmdir()


def test_stage_coverage_config_preserves_replaced_file_during_staging_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exception cleanup during staging must not modify or unlink a replaced file or directory."""
    module = load_module(POLICY_SCRIPT, "test_policy_stage_cov_replaced")
    expected_bytes = module.derived_coverage_config_bytes(("./pkg/mod.py",))
    basetemp = module.pytest_basetemp_path(tmp_path / "junit.xml", "full")
    config_path = module.coverage_config_path(basetemp, tmp_path, expected_bytes)
    sentinel = b"replacement-owned-by-someone-else\n"
    real_read = module._read_staged_coverage_bytes

    # Case 1: file unlinked and recreated directly at the same pathname after read descriptor exists.
    def racing_file_replace(
        path: Path,
        *,
        file_identity: tuple[int, int],
        file_fd: int | None,
    ) -> bytes:
        if path == config_path:
            path.parent.chmod(stat.S_IRWXU)
            path.chmod(stat.S_IREAD | stat.S_IWRITE)
            path.unlink()
            path.write_bytes(sentinel)
            path.chmod(stat.S_IREAD)
        return real_read(path, file_identity=file_identity, file_fd=file_fd)

    monkeypatch.setattr(module, "_read_staged_coverage_bytes", racing_file_replace)
    try:
        with pytest.raises(ValueError, match="ownership changed"):
            module.stage_coverage_config(basetemp, tmp_path, expected_bytes)
        assert config_path.is_file()
        assert config_path.read_bytes() == sentinel
        assert (config_path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0
    finally:
        if config_path.parent.exists():
            config_path.parent.chmod(stat.S_IRWXU)
        if config_path.exists():
            config_path.chmod(stat.S_IREAD | stat.S_IWRITE)
            config_path.unlink()
        if config_path.parent.exists():
            config_path.parent.rmdir()

    # Case 2: staging directory replaced before return; cleanup must leave replacement untouched.
    dir_path = config_path.parent
    replacement_dir = tmp_path / "swap_staging_dir"

    def racing_dir_replace(
        path: Path,
        *,
        file_identity: tuple[int, int],
        file_fd: int | None,
    ) -> bytes:
        data = real_read(path, file_identity=file_identity, file_fd=file_fd)
        if path == config_path:
            replacement_dir.mkdir(mode=0o700)
            (replacement_dir / "coverage.ini").write_bytes(sentinel)
            (replacement_dir / "coverage.ini").chmod(stat.S_IREAD)
            path.parent.chmod(stat.S_IRWXU)
            path.chmod(stat.S_IREAD | stat.S_IWRITE)
            path.unlink()
            dir_path.rmdir()
            replacement_dir.rename(dir_path)
        return data

    monkeypatch.setattr(module, "_read_staged_coverage_bytes", racing_dir_replace)
    try:
        with pytest.raises(ValueError, match="directory ownership changed"):
            module.stage_coverage_config(basetemp, tmp_path, expected_bytes)
        assert config_path.is_file()
        assert config_path.read_bytes() == sentinel
        assert (config_path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0
    finally:
        if dir_path.exists():
            dir_path.chmod(stat.S_IRWXU)
        if config_path.exists():
            config_path.chmod(stat.S_IREAD | stat.S_IWRITE)
            config_path.unlink()
        if dir_path.exists():
            dir_path.rmdir()

    # Case 3: failure BEFORE the read descriptor is acquired (os.fsync fails).
    # 3a: clean failure removes our own freshly-created file & dir using pinned write_fd.
    monkeypatch.setattr(module, "_read_staged_coverage_bytes", real_read)
    real_fsync = os.fsync

    def failing_fsync(_fd: int) -> None:
        raise OSError("simulated fsync failure")

    monkeypatch.setattr(os, "fsync", failing_fsync)
    with pytest.raises(OSError, match="simulated fsync failure"):
        module.stage_coverage_config(basetemp, tmp_path, expected_bytes)
    assert not config_path.exists()
    assert not dir_path.exists()

    # 3b: on POSIX, if the file is unlinked and recreated before fsync fails, pinned write_fd
    # detects st_nlink == 0 and preserves the replacement file untouched.
    if module._SUPPORTS_DIR_FD:

        def racing_fsync(_fd: int) -> None:
            config_path.unlink()
            config_path.write_bytes(sentinel)
            config_path.chmod(stat.S_IREAD)
            raise OSError("simulated fsync failure after replace")

        monkeypatch.setattr(os, "fsync", racing_fsync)
        try:
            with pytest.raises(OSError, match="simulated fsync failure after replace"):
                module.stage_coverage_config(basetemp, tmp_path, expected_bytes)
            assert config_path.is_file()
            assert config_path.read_bytes() == sentinel
            assert (config_path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0
        finally:
            monkeypatch.setattr(os, "fsync", real_fsync)
            if dir_path.exists():
                dir_path.chmod(stat.S_IRWXU)
            if config_path.exists():
                config_path.chmod(stat.S_IREAD | stat.S_IWRITE)
                config_path.unlink()
            if dir_path.exists():
                dir_path.rmdir()

    # Case 4: os.close(write_fd) releases the descriptor and then reports an error;
    # exception cleanup must never close that released descriptor number a second time.
    monkeypatch.setattr(os, "fsync", real_fsync)
    real_close = os.close
    closed_fds: list[int] = []
    failed_fd: int | None = None

    def failing_first_close(fd: int) -> None:
        nonlocal failed_fd
        closed_fds.append(fd)
        real_close(fd)
        if failed_fd is None:
            failed_fd = fd
            raise OSError("simulated close error after release")

    monkeypatch.setattr(os, "close", failing_first_close)
    try:
        with pytest.raises(OSError, match="simulated close error after release"):
            module.stage_coverage_config(basetemp, tmp_path, expected_bytes)
        assert failed_fd is not None
        assert closed_fds.count(failed_fd) == 1
        assert not config_path.exists()
        assert not dir_path.exists()
    finally:
        monkeypatch.setattr(os, "close", real_close)


def test_remove_coverage_config_preserves_replaced_file_and_directory_on_ownership_change(
    tmp_path: Path,
) -> None:
    """Normal removal fails closed without modifying or deleting files, directories, or extra hard links."""
    module = load_module(POLICY_SCRIPT, "test_policy_remove_cov_ownership")
    expected_bytes = module.derived_coverage_config_bytes(("./pkg/mod.py",))
    basetemp = module.pytest_basetemp_path(tmp_path / "junit.xml", "full")
    sentinel = b"foreign-file-different-inode\n"

    # Case 1: immediate unlink + recreate at the exact same pathname (tests inode-reuse defense).
    staged = module.stage_coverage_config(basetemp, tmp_path, expected_bytes)
    config_path = staged.path
    try:
        if module._SUPPORTS_DIR_FD:
            assert staged.parent_fd is not None
            assert staged.dir_fd is not None
            assert staged.file_fd is not None
        config_path.parent.chmod(stat.S_IRWXU)
        config_path.chmod(stat.S_IREAD | stat.S_IWRITE)
        config_path.unlink()
        config_path.write_bytes(sentinel)
        config_path.chmod(stat.S_IREAD)
        if module._SUPPORTS_DIR_FD:
            assert staged.file_fd is not None
            assert config_path.lstat().st_ino != staged.file_ino
            assert os.fstat(staged.file_fd).st_nlink == 0
        with pytest.raises(ValueError, match="ownership changed"):
            module.remove_coverage_config(staged, tmp_path, expected_bytes, required=True)
        assert staged.parent_fd is None
        assert staged.dir_fd is None
        assert staged.file_fd is None
        assert config_path.is_file()
        assert config_path.read_bytes() == sentinel
        assert (config_path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0
    finally:
        staged.close()
        if config_path.parent.exists():
            config_path.parent.chmod(stat.S_IRWXU)
        if config_path.exists():
            config_path.chmod(stat.S_IREAD | stat.S_IWRITE)
            config_path.unlink()
        if config_path.parent.exists():
            config_path.parent.rmdir()

    # Case 2: entire staging directory unlinked and recreated directly at the same pathname.
    staged_dir = module.stage_coverage_config(basetemp, tmp_path, expected_bytes)
    dir_path = staged_dir.path.parent
    replacement_file = dir_path / "coverage.ini"
    try:
        dir_path.chmod(stat.S_IRWXU)
        staged_dir.path.chmod(stat.S_IREAD | stat.S_IWRITE)
        staged_dir.path.unlink()
        dir_path.rmdir()
        dir_path.mkdir(mode=0o700)
        replacement_file.write_bytes(sentinel)
        replacement_file.chmod(stat.S_IREAD)
        if module._SUPPORTS_DIR_FD:
            assert dir_path.lstat().st_ino != staged_dir.dir_ino
        with pytest.raises(ValueError, match="directory ownership changed"):
            module.remove_coverage_config(staged_dir, tmp_path, expected_bytes, required=True)
        assert staged_dir.parent_fd is None
        assert staged_dir.dir_fd is None
        assert staged_dir.file_fd is None
        assert replacement_file.is_file()
        assert replacement_file.read_bytes() == sentinel
        assert (replacement_file.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0
    finally:
        staged_dir.close()
        if dir_path.exists():
            dir_path.chmod(stat.S_IRWXU)
        if replacement_file.exists():
            replacement_file.chmod(stat.S_IREAD | stat.S_IWRITE)
            replacement_file.unlink()
        if dir_path.exists():
            dir_path.rmdir()

    # Case 3: extra hard link created during execution must fail closed without mutating permissions.
    staged_link = module.stage_coverage_config(basetemp, tmp_path, expected_bytes)
    link_path = staged_link.path
    extra_hardlink = tmp_path / "extra_hardlink.ini"
    try:
        os.link(link_path, extra_hardlink)
        with pytest.raises(ValueError, match="ownership changed"):
            module.remove_coverage_config(staged_link, tmp_path, expected_bytes, required=True)
        assert link_path.is_file()
        assert extra_hardlink.is_file()
        assert (extra_hardlink.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0
    finally:
        staged_link.close()
        if link_path.parent.exists():
            link_path.parent.chmod(stat.S_IRWXU)
        for target in (extra_hardlink, link_path):
            if target.exists():
                target.chmod(stat.S_IREAD | stat.S_IWRITE)
                target.unlink()
        if link_path.parent.exists():
            link_path.parent.rmdir()


def test_parse_policy_bytes_and_manifest_reject_non_standard_json_constants(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_json_constants")
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        module.parse_policy_bytes(b'{"version": NaN}')
    with pytest.raises(ValueError, match="not valid UTF-8 JSON"):
        module.parse_policy_bytes(b"[" * 10_000 + b"]" * 10_000)

    manifest = tmp_path / "manifest.json"
    manifest.write_text('{"schema_version": NaN}', encoding="utf-8")
    target = tmp_path / "repo"
    target.mkdir()
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        module.load_policy_from_protected_manifest(target, manifest, "a" * 40)

    inside = target / "manifest.json"
    inside.write_text("{}", encoding="utf-8")
    reader_called = False

    def fail_if_read(*_args: object, **_kwargs: object) -> bytes:
        nonlocal reader_called
        reader_called = True
        raise AssertionError("reader must not open rejected manifest locations")

    real_resolve = module.pathlib.Path.resolve
    resolved_inside = inside.resolve()
    with monkeypatch.context() as patch:
        patch.setattr(module, "_read_bounded_regular_file", fail_if_read)
        with pytest.raises(ValueError, match="must be outside the candidate checkout"):
            module.load_policy_from_protected_manifest(target, inside, "a" * 40)
        assert not reader_called

        outside = tmp_path / "redirected.json"
        outside.write_text("{}", encoding="utf-8")
        patch.setattr(
            module.pathlib.Path,
            "resolve",
            lambda self, strict=False: resolved_inside if self == outside else real_resolve(self, strict=strict),
        )
        with pytest.raises(ValueError, match="must be outside the candidate checkout"):
            module.load_policy_from_protected_manifest(target, outside, "a" * 40)
        assert not reader_called

    with monkeypatch.context() as patch:
        patch.setattr(
            module.pathlib.Path,
            "resolve",
            lambda self, strict=False: (
                (_ for _ in ()).throw(PermissionError("denied")) if strict else real_resolve(self, strict=strict)
            ),
        )
        with pytest.raises(ValueError, match="protected-base manifest is unavailable"):
            module.load_policy_from_protected_manifest(target, manifest, "a" * 40)

    with monkeypatch.context() as patch:
        patch.setattr(
            module.pathlib.Path,
            "resolve",
            lambda self, strict=False: (
                (_ for _ in ()).throw(RuntimeError("Symlink loop")) if strict else real_resolve(self, strict=strict)
            ),
        )
        with pytest.raises(ValueError, match="protected-base manifest is unavailable"):
            module.load_policy_from_protected_manifest(target, manifest, "a" * 40)

    if sys.platform != "win32":
        loop_a = tmp_path / "loop_a.json"
        loop_b = tmp_path / "loop_b.json"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)
        with pytest.raises(ValueError, match="not a bounded regular file"):
            module.load_policy_from_protected_manifest(target, loop_a, "a" * 40)

    with monkeypatch.context() as patch:
        patch.setattr(
            module.pathlib.Path,
            "resolve",
            lambda _self, strict=False: (_ for _ in ()).throw(PermissionError("denied")),
        )
        with pytest.raises(ValueError, match="external pytest config resolution failed"):
            module.validate_external_pytest_config(module.PYTEST_CONFIG)

    real_abspath = module.os.path.abspath
    with monkeypatch.context() as patch:
        patch.setattr(
            module.os.path,
            "abspath",
            lambda p: (
                (_ for _ in ()).throw(OSError("cwd unavailable"))
                if Path(os.fsdecode(p)) in {Path("pytest.ini"), Path("manifest.json")}
                else real_abspath(p)
            ),
        )
        with pytest.raises(ValueError, match="external pytest config resolution failed"):
            module.validate_external_pytest_config(Path("pytest.ini"))
        with pytest.raises(ValueError, match="protected-base manifest is unavailable"):
            module.load_policy_from_protected_manifest(target, Path("manifest.json"), "a" * 40)

    for error in (PermissionError("denied"), RuntimeError("Symlink loop")):
        with monkeypatch.context() as patch:
            patch.setattr(
                module.pathlib.Path,
                "resolve",
                lambda _self, strict=False, err=error: (_ for _ in ()).throw(err),
            )
            with pytest.raises(ValueError, match="repository root is unavailable"):
                module.load_policy_from_protected_manifest(target, manifest, "a" * 40)
            with pytest.raises(ValueError, match="repository root is unavailable"):
                module.load_policy_from_base(target, "a" * 40)
            with pytest.raises(ValueError, match="repository root is unavailable"):
                module.validate_test_policy(
                    {
                        "version": 1,
                        "test_roots": ["tests"],
                        "marker_exclusions": [],
                        "registered_markers": [],
                        "disabled_plugins": [],
                        "coverage_sources": ["src"],
                        "protected_support_files": [],
                        "critical_tests": {
                            "leakage": [],
                            "lineage": [],
                            "model": [],
                            "schema": [],
                            "parity": [],
                        },
                        "unexpected_skip_policy": "fail",
                    },
                    root=target,
                )

    with monkeypatch.context() as patch:
        patch.setattr(
            module.pathlib.Path,
            "is_dir",
            lambda _self: (_ for _ in ()).throw(PermissionError("denied")),
        )
        with pytest.raises(ValueError, match="repository root is unavailable"):
            module.validate_test_policy(
                {
                    "version": 1,
                    "test_roots": ["tests"],
                    "marker_exclusions": [],
                    "registered_markers": [],
                    "disabled_plugins": [],
                    "coverage_sources": ["src"],
                    "protected_support_files": [],
                    "critical_tests": {
                        "leakage": [],
                        "lineage": [],
                        "model": [],
                        "schema": [],
                        "parity": [],
                    },
                    "unexpected_skip_policy": "fail",
                },
                root=target,
            )


def test_validate_test_policy_rejects_reparse_and_symlink_entries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_contained_entries")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_leakage.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    policy = {
        "version": 1,
        "test_roots": ["tests"],
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "coverage_sources": ["src"],
        "protected_support_files": [],
        "critical_tests": {
            "leakage": ["tests/test_leakage.py"],
            "lineage": [],
            "model": [],
            "schema": [],
            "parity": [],
        },
        "unexpected_skip_policy": "fail",
    }
    assert module.validate_test_policy(policy, root=tmp_path)["version"] == 1

    # Single-file coverage_sources continue to validate cleanly under _lstat_contained.
    single_file_policy = {**policy, "coverage_sources": ["src/app.py"]}
    assert module.validate_test_policy(single_file_policy, root=tmp_path)["coverage_sources"] == ["src/app.py"]

    # Coverage-source ambiguity uses the validated _lstat_contained results rather than os.path.lexists.
    (tmp_path / "src" / "pkg").mkdir()
    (tmp_path / "src" / "pkg.py").write_text("VALUE = 1\n", encoding="utf-8")
    ambiguous_policy = {**policy, "coverage_sources": ["src/pkg"]}
    with monkeypatch.context() as patch:
        patch.setattr(module.os.path, "lexists", lambda _p: False)
        with pytest.raises(ValueError, match="names both a path and a module"):
            module.validate_test_policy(ambiguous_policy, root=tmp_path)

    with monkeypatch.context() as patch:
        patch.setattr(module, "_is_reparse_point", lambda _meta: True)
        with pytest.raises(ValueError, match="link or reparse point"):
            module.validate_test_policy(policy, root=tmp_path)

    if sys.platform != "win32":
        outside = tmp_path / "outside.py"
        outside.write_text("def test_ok():\n    assert True\n", encoding="utf-8")
        critical = tmp_path / "tests" / "test_leakage.py"
        critical.unlink()
        critical.symlink_to(outside)
        with pytest.raises(ValueError, match="link or reparse point"):
            module.validate_test_policy(policy, root=tmp_path)


def test_remove_pytest_config_path_refuses_chmod_and_unlink_on_identity_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_remove_identity")
    basetemp = module.pytest_basetemp_path(tmp_path / "junit.xml", "full")
    config_path = module.stage_pytest_config(basetemp, tmp_path)
    chmod_calls: list[Path] = []
    unlink_calls: list[Path] = []
    real_chmod = module.pathlib.Path.chmod
    real_unlink = module.pathlib.Path.unlink
    real_samestat = module.os.path.samestat

    def fail_staged_samestat(first: os.stat_result, second: os.stat_result) -> bool:
        if first.st_ino == config_path.lstat().st_ino and first.st_dev == config_path.lstat().st_dev:
            return False
        return real_samestat(first, second)

    def track_chmod(self: Path, mode: int, *args: object, **kwargs: object) -> None:
        chmod_calls.append(self)
        real_chmod(self, mode, *args, **kwargs)  # type: ignore[arg-type]

    def track_unlink(self: Path, *args: object, **kwargs: object) -> None:
        unlink_calls.append(self)
        real_unlink(self, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as patch:
        patch.setattr(module.os.path, "samestat", fail_staged_samestat)
        patch.setattr(module.pathlib.Path, "chmod", track_chmod)
        patch.setattr(module.pathlib.Path, "unlink", track_unlink)
        with pytest.raises(ValueError, match=r"not a (?:bounded )?regular file"):
            module.remove_pytest_config_path(config_path.parent, tmp_path, required=True)
    assert chmod_calls == []
    assert unlink_calls == []
    assert config_path.exists()

    # Clean up the still-intact staged config once identity checks succeed again.
    module.remove_pytest_config_path(config_path.parent, tmp_path, required=True)
    assert not config_path.parent.exists()

    # A verified regular file whose bytes exceed the read limit is still removed and fails closed.
    oversized_config = module.stage_pytest_config(basetemp, tmp_path)
    oversized_config.chmod(module.stat.S_IREAD | module.stat.S_IWRITE)
    oversized_config.write_bytes(b"x" * (module.PYTEST_CONFIG_LIMIT + 1))
    with pytest.raises(ValueError, match="bytes or mode changed"):
        module.remove_pytest_config_path(oversized_config.parent, tmp_path, required=True)
    assert not oversized_config.parent.exists()

    # PermissionError from os.open occurs before descriptor verification, so cleanup must not modify or unlink it.
    unreadable_config = module.stage_pytest_config(basetemp, tmp_path)
    real_open = module.os.open
    denied_open = False
    chmod_calls.clear()
    unlink_calls.clear()

    def deny_staged_open(path: object, flags: int, *args: object, **kwargs: object) -> int:
        nonlocal denied_open
        if Path(str(path)) == unreadable_config or (path == "pytest.ini" and kwargs.get("dir_fd") is not None):
            denied_open = True
            raise PermissionError("denied")
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "open", deny_staged_open)
        patch.setattr(module.pathlib.Path, "chmod", track_chmod)
        patch.setattr(module.pathlib.Path, "unlink", track_unlink)
        with pytest.raises(ValueError, match="is unavailable"):
            module.remove_pytest_config_path(unreadable_config.parent, tmp_path, required=True)
    assert denied_open
    assert chmod_calls == []
    assert unlink_calls == []
    assert unreadable_config.exists()
    module.remove_pytest_config_path(unreadable_config.parent, tmp_path, required=True)
    assert not unreadable_config.parent.exists()

    # PermissionError from initial config_path.is_symlink() normalizes to ValueError without chmod or unlink.
    symlink_err_config = module.stage_pytest_config(basetemp, tmp_path)
    real_is_symlink = module.pathlib.Path.is_symlink
    chmod_calls.clear()
    unlink_calls.clear()

    def deny_config_is_symlink(self: Path) -> bool:
        if self == symlink_err_config:
            raise PermissionError("is_symlink denied")
        return real_is_symlink(self)

    with monkeypatch.context() as patch:
        patch.setattr(module.pathlib.Path, "is_symlink", deny_config_is_symlink)
        patch.setattr(module.pathlib.Path, "chmod", track_chmod)
        patch.setattr(module.pathlib.Path, "unlink", track_unlink)
        with pytest.raises(ValueError, match="staged pytest config is unavailable"):
            module.remove_pytest_config_path(symlink_err_config.parent, tmp_path, required=True)
    assert chmod_calls == []
    assert unlink_calls == []
    assert symlink_err_config.exists()
    module.remove_pytest_config_path(symlink_err_config.parent, tmp_path, required=True)
    assert not symlink_err_config.parent.exists()

    # A hard-linked staged config (st_nlink > 1) must not be chmodded or unlinked.
    hardlinked_config = module.stage_pytest_config(basetemp, tmp_path)
    peer = tmp_path / "hardlink_peer.ini"
    os.link(hardlinked_config, peer)
    peer_mode_before = peer.lstat().st_mode
    chmod_calls.clear()
    unlink_calls.clear()
    try:
        with monkeypatch.context() as patch:
            patch.setattr(module.pathlib.Path, "chmod", track_chmod)
            patch.setattr(module.pathlib.Path, "unlink", track_unlink)
            with pytest.raises(ValueError, match="staged pytest config is not a regular file"):
                module.remove_pytest_config_path(hardlinked_config.parent, tmp_path, required=True)
        assert chmod_calls == []
        assert unlink_calls == []
        assert peer.exists()
        assert peer.lstat().st_mode == peer_mode_before
    finally:
        if peer.exists():
            peer.chmod(module.stat.S_IREAD | module.stat.S_IWRITE)
            peer.unlink()
    hardlinked_config.chmod(module.stat.S_IREAD)
    module.remove_pytest_config_path(hardlinked_config.parent, tmp_path, required=True)
    assert not hardlinked_config.parent.exists()

    # Becoming writable between the initial lstat and final metadata check still triggers mode-change rejection.
    raced_mode_config = module.stage_pytest_config(basetemp, tmp_path)
    real_os_read = module.os.read
    raced_mode_ino = raced_mode_config.lstat().st_ino
    mode_flipped = False

    def flip_mode_during_read(fd: int, n: int) -> bytes:
        nonlocal mode_flipped
        chunk = real_os_read(fd, n)
        if not mode_flipped and os.fstat(fd).st_ino == raced_mode_ino:
            mode_flipped = True
            raced_mode_config.chmod(module.stat.S_IREAD | module.stat.S_IWRITE)
        return chunk

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "read", flip_mode_during_read)
        with pytest.raises(ValueError, match="bytes or mode changed"):
            module.remove_pytest_config_path(raced_mode_config.parent, tmp_path, required=True)
    assert mode_flipped
    assert not raced_mode_config.parent.exists()

    # Replacing the staged file between initial lstat and open fails closed without chmod/fchmod or unlink.
    swapped_config = module.stage_pytest_config(basetemp, tmp_path)
    replacement = tmp_path / "replacement.ini"
    replacement.write_bytes(swapped_config.read_bytes())
    swapped_once = False
    chmod_calls.clear()
    unlink_calls.clear()
    real_os_open = module.os.open
    real_os_fchmod = getattr(module.os, "fchmod", None)
    real_os_unlink = module.os.unlink

    def swap_before_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        nonlocal swapped_once
        is_target = path == swapped_config or (path == "pytest.ini" and kwargs.get("dir_fd") is not None)
        if is_target and not swapped_once:
            swapped_once = True
            real_chmod(swapped_config, module.stat.S_IREAD | module.stat.S_IWRITE)
            os.replace(replacement, swapped_config)
            real_chmod(swapped_config, module.stat.S_IREAD)
        return real_os_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "open", swap_before_open)
        patch.setattr(module.pathlib.Path, "chmod", track_chmod)
        patch.setattr(module.pathlib.Path, "unlink", track_unlink)
        if real_os_fchmod is not None:
            patch.setattr(module.os, "fchmod", lambda fd, mode: chmod_calls.append(Path(f"fd:{fd}")))
        patch.setattr(module.os, "unlink", lambda p, **_kw: unlink_calls.append(Path(str(p))))
        with pytest.raises(ValueError, match=r"staged pytest config is not a (?:bounded )?regular file"):
            module.remove_pytest_config_path(swapped_config.parent, tmp_path, required=True)
    assert swapped_once
    assert chmod_calls == []
    assert unlink_calls == []
    assert swapped_config.exists()
    module.remove_pytest_config_path(swapped_config.parent, tmp_path, required=True)
    assert not swapped_config.parent.exists()

    # Replacing the staged file between chmod/fchmod and unlink fails closed without unlinking the replacement.
    if sys.platform == "linux":
        assert module._supports_posix_dir_cleanup()
    mid_cleanup_config = module.stage_pytest_config(basetemp, tmp_path)
    mid_replacement = tmp_path / "mid_replacement.ini"
    mid_replacement.write_bytes(mid_cleanup_config.read_bytes())
    mid_swapped = False
    unlink_calls.clear()

    def swap_after_fchmod(fd: int, mode: int) -> None:
        nonlocal mid_swapped
        assert real_os_fchmod is not None
        real_os_fchmod(fd, mode)
        if not mid_swapped:
            mid_swapped = True
            os.replace(mid_replacement, mid_cleanup_config)

    def swap_after_path_chmod(self: Path, mode: int) -> None:
        nonlocal mid_swapped
        real_chmod(self, mode)
        if self == mid_cleanup_config and not mid_swapped:
            mid_swapped = True
            os.replace(mid_replacement, mid_cleanup_config)

    with monkeypatch.context() as patch:
        if module._supports_posix_dir_cleanup():
            patch.setattr(module.os, "fchmod", swap_after_fchmod)
            patch.setattr(module.os, "unlink", lambda p, **_kw: unlink_calls.append(Path(str(p))))
        else:
            patch.setattr(module.pathlib.Path, "chmod", swap_after_path_chmod)
            patch.setattr(module.pathlib.Path, "unlink", track_unlink)
        with pytest.raises(ValueError, match="staged pytest config is not a regular file"):
            module.remove_pytest_config_path(mid_cleanup_config.parent, tmp_path, required=True)
    assert mid_swapped
    assert unlink_calls == []
    assert mid_cleanup_config.exists()
    mid_cleanup_config.chmod(module.stat.S_IREAD)
    module.remove_pytest_config_path(mid_cleanup_config.parent, tmp_path, required=True)
    assert not mid_cleanup_config.parent.exists()

    # A mid-read OSError on an identity-verified regular staged config still cleans up and fails closed.
    read_fail_config = module.stage_pytest_config(basetemp, tmp_path)
    read_target_ino = read_fail_config.lstat().st_ino

    def fail_staged_read(fd: int, n: int) -> bytes:
        if os.fstat(fd).st_ino == read_target_ino:
            raise OSError("disk read failed")
        return real_os_read(fd, n)

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "read", fail_staged_read)
        with pytest.raises(ValueError, match="bytes or mode changed"):
            module.remove_pytest_config_path(read_fail_config.parent, tmp_path, required=True)
    assert not read_fail_config.parent.exists()

    # Cleanup OSErrors during chmod/unlink/rmdir normalize to ValueError.
    cleanup_fail_config = module.stage_pytest_config(basetemp, tmp_path)
    with monkeypatch.context() as patch:
        if module._supports_posix_dir_cleanup():
            patch.setattr(
                module.os,
                "unlink",
                lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("unlink blocked")),
            )
        else:
            patch.setattr(
                module.pathlib.Path,
                "unlink",
                lambda _self, *_a, **_kw: (_ for _ in ()).throw(PermissionError("unlink blocked")),
            )
        with pytest.raises(ValueError, match="cleanup failed"):
            module.remove_pytest_config_path(cleanup_fail_config.parent, tmp_path, required=True)
    cleanup_fail_config.chmod(module.stat.S_IREAD | module.stat.S_IWRITE)
    real_os_unlink(cleanup_fail_config)
    cleanup_fail_config.parent.rmdir()
    assert not cleanup_fail_config.parent.exists()

    # In-place post-read size modification on the same inode must still fail closed after cleanup.
    post_read_config = module.stage_pytest_config(basetemp, tmp_path)
    post_read_ino = post_read_config.lstat().st_ino
    appended = False

    def append_at_eof(fd: int, n: int) -> bytes:
        nonlocal appended
        chunk = real_os_read(fd, n)
        if not chunk and not appended and os.fstat(fd).st_ino == post_read_ino:
            appended = True
            post_read_config.chmod(module.stat.S_IREAD | module.stat.S_IWRITE)
            with post_read_config.open("ab") as handle:
                handle.write(b"\n# appended\n")
            post_read_config.chmod(module.stat.S_IREAD)
        return chunk

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "read", append_at_eof)
        with pytest.raises(ValueError, match="bytes or mode changed"):
            module.remove_pytest_config_path(post_read_config.parent, tmp_path, required=True)
    assert appended
    assert not post_read_config.parent.exists()

    # Descriptor-close OSError on the fallback path preserves the close cause without falsely reporting content tamper.
    close_err_config = module.stage_pytest_config(basetemp, tmp_path)
    close_err_ino = close_err_config.lstat().st_ino
    real_os_close = module.os.close

    def fail_staged_close(fd: int) -> None:
        try:
            is_target = os.fstat(fd).st_ino == close_err_ino
        except OSError:
            is_target = False
        real_os_close(fd)
        if is_target:
            raise OSError("close boom")

    with monkeypatch.context() as patch:
        patch.setattr(module, "_supports_posix_dir_cleanup", lambda: False)
        patch.setattr(module.os, "close", fail_staged_close)
        with pytest.raises(ValueError, match=r"^staged pytest config cleanup failed$") as exc_info:
            module.remove_pytest_config_path(close_err_config.parent, tmp_path, required=True)
    assert isinstance(exc_info.value.__cause__, OSError)
    assert "close boom" in str(exc_info.value.__cause__)
    assert not close_err_config.parent.exists()

    # When both content and descriptor close fail on the fallback path, report both and preserve the close cause.
    mod_close_config = module.stage_pytest_config(basetemp, tmp_path)
    mod_close_config.chmod(module.stat.S_IREAD | module.stat.S_IWRITE)
    mod_close_config.write_bytes(b"[pytest]\ntampered = true\n")
    mod_close_config.chmod(module.stat.S_IREAD)
    mod_close_ino = mod_close_config.lstat().st_ino

    def fail_mod_close(fd: int) -> None:
        try:
            is_target = os.fstat(fd).st_ino == mod_close_ino
        except OSError:
            is_target = False
        real_os_close(fd)
        if is_target:
            raise OSError("modified close boom")

    with monkeypatch.context() as patch:
        patch.setattr(module, "_supports_posix_dir_cleanup", lambda: False)
        patch.setattr(module.os, "close", fail_mod_close)
        with pytest.raises(
            ValueError,
            match="bytes or mode changed during execution and cleanup failed",
        ) as exc_info:
            module.remove_pytest_config_path(mod_close_config.parent, tmp_path, required=True)
    assert isinstance(exc_info.value.__cause__, OSError)
    assert "modified close boom" in str(exc_info.value.__cause__)
    assert not mod_close_config.parent.exists()


def test_protected_manifest_and_candidate_files_reject_identity_swaps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_identity_swaps")
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "tests").mkdir()
    test_file = repo / "tests" / "test_leakage.py"
    test_bytes = b"def test_ok():\n    assert True\n"
    test_file.write_bytes(test_bytes)
    policy_payload = {
        "version": 1,
        "test_roots": ["tests"],
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "coverage_sources": ["src"],
        "protected_support_files": [],
        "critical_tests": {
            "leakage": ["tests/test_leakage.py"],
            "lineage": [],
            "model": [],
            "schema": [],
            "parity": [],
        },
        "unexpected_skip_policy": "fail",
    }
    base_sha = "a" * 40
    manifest_payload = {
        "schema_version": 1,
        "base_sha": base_sha,
        "policy": policy_payload,
        "protected_sha256": {
            "tests/test_leakage.py": hashlib.sha256(test_bytes).hexdigest(),
        },
    }
    manifest_bytes = json.dumps(manifest_payload).encode("utf-8")
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(manifest_bytes)

    # Replacing the manifest inode between initial lstat/resolve and descriptor read fails closed.
    real_resolve = module.pathlib.Path.resolve

    def swap_manifest_on_resolve(self: Path, strict: bool = False) -> Path:
        resolved = real_resolve(self, strict=strict)
        if strict and self.name == "manifest.json":
            replacement = tmp_path / "manifest_replacement.json"
            replacement.write_bytes(manifest_bytes)
            replacement.replace(manifest_path)
        return resolved

    with monkeypatch.context() as patch:
        patch.setattr(module.pathlib.Path, "resolve", swap_manifest_on_resolve)
        with pytest.raises(ValueError, match="protected-base manifest ownership changed"):
            module.load_policy_from_protected_manifest(repo, manifest_path, base_sha)

    # Replacing a protected candidate file inode between _lstat_contained and descriptor read fails closed.
    real_lstat_contained = module._lstat_contained

    def swap_candidate_after_lstat(root: Path, relative: str) -> tuple[Path, os.stat_result] | None:
        result = real_lstat_contained(root, relative)
        if result is not None and relative == "tests/test_leakage.py":
            replacement = repo / "tests" / "test_leakage_replacement.py"
            replacement.write_bytes(test_bytes)
            replacement.replace(test_file)
        return result

    with monkeypatch.context() as patch:
        patch.setattr(module, "_lstat_contained", swap_candidate_after_lstat)
        with pytest.raises(
            ValueError,
            match=r"protected candidate test/support file \(tests/test_leakage\.py\) ownership changed",
        ):
            module.load_policy_from_protected_manifest(repo, manifest_path, base_sha)


def test_load_policy_from_base_hardens_git_lookup_and_rejects_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module(POLICY_SCRIPT, "test_policy_git_hardening")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "-c", "core.autocrlf=false", *args],
            cwd=tmp_path,
            env=env,
            text=True,
        ).strip()

    git("init", "-q")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_leakage.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    policy_path = tmp_path / ".github" / "ci-platform-test-policy.json"
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    policy_payload = {
        "version": 1,
        "test_roots": ["tests"],
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "coverage_sources": ["src"],
        "protected_support_files": [],
        "critical_tests": {
            "leakage": ["tests/test_leakage.py"],
            "lineage": [],
            "model": [],
            "schema": [],
            "parity": [],
        },
        "unexpected_skip_policy": "fail",
    }
    policy_path.write_text(json.dumps(policy_payload), encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "base")
    base_sha = git("rev-parse", "HEAD")
    tree_sha = git("rev-parse", "HEAD^{tree}")

    monkeypatch.setenv("GIT_DIR", str(ROOT / ".git"))
    loaded, _ = module.load_policy_from_base(tmp_path, base_sha)
    assert loaded == policy_payload

    with pytest.raises(ValueError, match="no readable CI test policy"):
        module.load_policy_from_base(tmp_path, tree_sha)

    blob_oid = git("rev-parse", f"{base_sha}:.github/ci-platform-test-policy.json")
    git("update-index", "--cacheinfo", f"120000,{blob_oid},.github/ci-platform-test-policy.json")
    git("commit", "-qm", "symlink policy")
    symlink_sha = git("rev-parse", "HEAD")
    with pytest.raises(ValueError, match="no readable CI test policy"):
        module.load_policy_from_base(tmp_path, symlink_sha)

    with monkeypatch.context() as patch:
        patch.setattr(
            module.pathlib.Path,
            "is_symlink",
            lambda _self: (_ for _ in ()).throw(PermissionError("denied")),
        )
        with pytest.raises(ValueError, match="unavailable"):
            module._read_bounded_regular_file(policy_path, 1024, label="test policy")

    with monkeypatch.context() as patch:
        patch.setattr(module.os.path, "samestat", lambda _a, _b: False)
        with pytest.raises(ValueError, match="not a bounded regular file"):
            module.load_policy_from_base(tmp_path, base_sha)

    with monkeypatch.context() as patch:
        patch.setattr(
            module.subprocess,
            "check_output",
            lambda *_a, **_kw: (_ for _ in ()).throw(FileNotFoundError("git missing")),
        )
        with pytest.raises(ValueError, match="no readable CI test policy"):
            module.load_policy_from_base(tmp_path, base_sha)
