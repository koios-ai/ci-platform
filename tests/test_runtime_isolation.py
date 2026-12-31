from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "scripts" / "run_isolated_runtime.py"
VERIFY = ROOT / "scripts" / "verify_runtime_evidence.py"
PROFILE_RUNNER = ROOT / "scripts" / "profile_runner.py"
CONSUMER_PRE_V1 = ROOT / "tests" / "fixtures" / "consumer-pre-v1"


def load_module(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.skipif(sys.platform != "linux", reason="Linux setgid bind-mount semantics")
def test_node_output_inherits_the_supervisor_group(tmp_path: Path) -> None:
    module = load_module(RUNTIME, "node_output_permissions")
    output = module._node_output(tmp_path)
    assert output.stat().st_mode & stat.S_ISGID
    assert output.stat().st_gid == os.getegid()
    if not shutil.which("node"):
        pytest.skip("local Node executable required for the adapter check")
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps({"version": 1, "adapter": "node-test", "test_files": ["one.cjs"], "unexpected_skip_policy": "fail"}),
        encoding="utf-8",
    )
    fixture = tmp_path / "target"
    fixture.mkdir()
    (fixture / "one.cjs").write_text("require('node:test')('one', () => {});", encoding="utf-8")
    runner = tmp_path / "runner.mjs"
    source = (ROOT / "scripts" / "run_node_test_policy.mjs").read_text(encoding="utf-8")
    runner.write_text(source.replace("/workspace/target", json.dumps(str(fixture))[1:-1]), encoding="utf-8")
    command = ["node", str(runner), "--policy", str(policy), "--output", str(output)]
    subprocess.run(command, check=True, timeout=30, umask=0o077)
    for name in ("node-test.tap", "node-test-summary.json"):
        report = (output / name).stat()
        assert report.st_gid == os.getegid()
        assert stat.S_IMODE(report.st_mode) == 0o640
    duplicate = subprocess.run(command, capture_output=True, timeout=30)
    assert duplicate.returncode != 0 and b"EEXIST" in duplicate.stderr
    with pytest.raises(ValueError, match="start empty"):
        module._node_output(tmp_path)


def test_node_reports_use_exclusive_group_readable_writes() -> None:
    source = (ROOT / "scripts" / "run_node_test_policy.mjs").read_text(encoding="utf-8")
    assert 'fs.openSync(path.join(output, name), "wx", 0o600)' in source
    assert "fs.fchmodSync(fd, 0o640)" in source
    assert source.count("fs.writeFileSync(") == 1
    for name in ("vitest-report.json", "node-test.tap", "node-test-summary.json"):
        assert f'writeEvidence("{name}",' in source


def test_runtime_container_plan_has_closed_security_boundary(tmp_path: Path) -> None:
    """Catches target code escaping onto the runner or receiving host control channels."""
    module = load_module(RUNTIME, "runtime_isolation_plan")
    target = tmp_path / "target"
    evidence = tmp_path / "evidence"
    dependencies = tmp_path / "deps"
    for path in (target, evidence, dependencies):
        path.mkdir()

    command = module.container_command(
        image=module.PYTHON_RUNTIME_IMAGE,
        target=target,
        evidence=evidence,
        dependencies=dependencies,
        network="none",
        arguments=["python", "tests"],
    )
    joined = "\0".join(command)
    nul = "\0"
    assert command[:3] == ["docker", "run", "--rm"]
    for required in (
        "--log-driver\0none",
        "--read-only",
        f"--user{nul}65532:65532",
        "--cap-drop\0ALL",
        "--security-opt\0no-new-privileges:true",
        f"--pids-limit{nul}256",
        f"--memory{nul}4g",
        f"--cpus{nul}2",
        "--network\0none",
        "--tmpfs\0/tmp:rw,noexec,nosuid,size=536870912",
    ):
        assert required in joined
    assert f"src={target.resolve()},dst=/workspace/target,readonly" in joined
    assert f"src={dependencies.resolve()},dst=/workspace/dependencies,readonly" in joined
    assert f"src={evidence.resolve()},dst=/workspace/runtime-output" in joined
    assert "/workspace/evidence" not in joined
    assert "/var/run/docker.sock" not in joined
    assert not any(
        name in joined
        for name in (
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "ACTIONS_RUNTIME_TOKEN",
            "GITHUB_ENV",
            "GITHUB_OUTPUT",
            "GITHUB_PATH",
            "GITHUB_STEP_SUMMARY",
            "GITHUB_TOKEN",
        )
    )


@pytest.mark.parametrize("link_value", ["../../runner-secret.txt", "C:/runner-secret.txt"])
def test_host_target_readers_reject_relative_and_absolute_tracked_symlinks(
    tmp_path: Path,
    link_value: str,
) -> None:
    """Catches a Git symlink copying runner files into a networked container or host parser."""
    runtime = load_module(RUNTIME, f"runtime_gitlink_{hashlib.sha256(link_value.encode()).hexdigest()[:8]}")
    profile = load_module(PROFILE_RUNNER, f"profile_gitlink_{hashlib.sha256(link_value.encode()).hexdigest()[:8]}")
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    object_id = subprocess.check_output(
        ["git", "hash-object", "-w", "--stdin"],
        cwd=tmp_path,
        input=link_value,
        text=True,
    ).strip()
    subprocess.run(
        ["git", "update-index", "--add", "--cacheinfo", "120000", object_id, "requirements.txt"],
        cwd=tmp_path,
        check=True,
    )

    with pytest.raises(ValueError, match="non-regular"):
        runtime._reject_nonregular_tracked_entries(tmp_path)
    with pytest.raises(ValueError, match="non-regular"):
        profile._reject_nonregular_tracked_entries(tmp_path)


@pytest.mark.parametrize("layout", ["flat", "src", "package"])
def test_python_runtime_plan_separates_networked_build_from_networkless_tests(tmp_path: Path, layout: str) -> None:
    """Catches target dependency hooks sharing the evidence or trusted test container."""
    module = load_module(RUNTIME, "runtime_python_plan")
    target = tmp_path / "target"
    platform = tmp_path / "platform"
    evidence = tmp_path / "evidence"
    for path in (target, platform, evidence):
        path.mkdir()
    (target / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    protected_manifest = tmp_path / "protected-python-base.json"
    protected_manifest.write_text("{}\n", encoding="utf-8")

    if layout != "flat":
        (target / "src").mkdir()
        if layout == "package":
            (target / "src" / "__init__.py").touch()
    plan = module.python_runtime_plan(
        storage=tmp_path,
        target=target,
        platform=platform,
        evidence=evidence,
        protected_base_manifest=protected_manifest,
        profile="python",
        base_sha="a" * 40,
        head_sha="b" * 40,
    )
    networked = [command for command in plan if "--network\0bridge" in "\0".join(command)]
    assert len(networked) == 2
    for command in networked:
        raw = "\0".join(command)
        assert "/workspace/runtime-output" not in raw
        assert f"src={target.resolve()},dst=/workspace/target" not in raw
    dependency = next(command for command in networked if "\0pip\0install\0" in "\0".join(command))
    audit = next(command for command in networked if "\0pip_audit\0" in "\0".join(command))
    assert "/workspace/target/requirements.txt" in dependency
    assert "/workspace/target/requirements.txt" in audit
    assert "--require-hashes" not in dependency
    assert "--disable-pip" not in audit

    typing = next(command for command in plan if "\0mypy\0" in "\0".join(command))
    test = plan[-1]
    assert "--network\0none" in "\0".join(typing)
    assert "--network\0none" in "\0".join(test)
    assert [a for a in typing if a.startswith("MYPYPATH=")] == (
        ["MYPYPATH=/workspace/target/src"] if layout == "src" else []
    )
    assert typing[typing.index("--python-executable") + 1] == "/opt/ci-platform/scripts/mypy_target_site.py"
    assert "/opt/ci-platform/contract/mypy-v1.ini" in typing
    assert "--cache-dir\0/tmp/mypy-cache" in "\0".join(typing)
    # The type check writes its own result, which the test container cannot reach.
    types = f"src={tmp_path / 'runtime-output' / 'types'},dst=/workspace/runtime-output"
    assert types in "\0".join(typing) and str(tmp_path / "runtime-output" / "types") not in "\0".join(test)
    assert "--junit-xml\0/workspace/runtime-output/mypy.xml\0--junit-format\0per_file" in "\0".join(typing)
    assert len(plan) == len(module.PYTHON_STEPS)
    assert f"src={target.resolve()},dst=/workspace/target,readonly" in "\0".join(typing)
    assert str(tmp_path / "target-site" / "data") in "\0".join(dependency)
    assert str(tmp_path / "runtime-output" / "data") in "\0".join(test)
    assert "target-site" in "\0".join(typing)
    assert "target-site" in "\0".join(test)
    assert "--trusted-site\0/opt/ci-platform-venv/lib/python3.12/site-packages" in "\0".join(test)
    assert "--protected-pytest-config\0/opt/ci-platform/contract/pytest-v1.ini" in "\0".join(test)
    assert "--protected-base-manifest\0/workspace/protected-python-base.json" in "\0".join(test)
    assert f"src={protected_manifest.resolve()},dst=/workspace/protected-python-base.json,readonly" in "\0".join(test)
    assert "\0git\0" not in "\0".join(test)
    image_index = test.index(module.PYTHON_RUNTIME_IMAGE)
    assert test[image_index + 1 : image_index + 3] == ["-I", "-S"]


@pytest.mark.parametrize(
    "requirement",
    [
        "project @ https://example.invalid/project.whl\n",
        "git+https://example.invalid/repo.git\n",
        "-e ../local\n",
        "./local-package\n",
        "unbounded>=1\n",
    ],
)
def test_python_networked_fetch_rejects_url_vcs_local_and_unpinned_dependencies(
    tmp_path: Path, requirement: str
) -> None:
    module = load_module(RUNTIME, f"runtime_manifest_{hashlib.sha256(requirement.encode()).hexdigest()[:8]}")
    target = tmp_path / "target"
    target.mkdir()
    (target / "requirements.txt").write_text(requirement, encoding="utf-8")
    with pytest.raises(ValueError, match="closed exact registry pin"):
        module.python_runtime_plan(
            storage=tmp_path,
            target=target,
            platform=tmp_path,
            evidence=tmp_path / "evidence",
            protected_base_manifest=tmp_path / "unused-protected-base.json",
            profile="python",
            base_sha="a" * 40,
            head_sha="b" * 40,
        )


@pytest.mark.parametrize(
    ("root_manifest", "child", "error"),
    [
        (None, None, "pinned requirements.txt"),
        (b"-r pins.txt\n", None, "unavailable"),
        (b"-c pins.txt\n", b"sample>=1\n", "closed exact registry pin"),
        (b"-r pins.txt\n", b"-r requirements.txt\n", "cycle"),
        (b"--constraint pins.txt\n", b"#" * 256_001, "oversized"),
        (b"-r pins.txt\n", b"\xff", "unavailable"),
        (b"".join(f"-r pin{i}.txt\n".encode() for i in range(8)), None, "oversized"),
    ],
    ids=["pyproject-only", "missing", "unpinned", "cycle", "bytes", "encoding", "count"],
)
def test_python_manifest_preflight_matches_runtime(
    tmp_path: Path, root_manifest: bytes | None, child: bytes | None, error: str
) -> None:
    runner = load_module(PROFILE_RUNNER, "manifest_preflight")
    runtime = load_module(RUNTIME, "manifest_runtime")
    target = tmp_path / "target"
    target.mkdir()
    (target / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    if root_manifest is not None:
        (target / "requirements.txt").write_bytes(root_manifest)
    if child is not None:
        (target / "pins.txt").write_bytes(child)
    for i in range(8):
        (target / f"pin{i}.txt").write_bytes(b"sample==1\n")
    for profile in ("python", "critical-ml"):
        with pytest.raises(ValueError, match=error):
            runner.plan(profile, target, lane="deterministic", platform_root=ROOT)
    with pytest.raises(ValueError, match=error):
        runtime._stage_python_manifests(target, tmp_path / "stage")
    assert not (tmp_path / "stage").exists()


_DIGEST = "--hash=sha256:" + "a" * 64
_WHEEL = f"example==1.0 {_DIGEST}\n"


@pytest.mark.parametrize("line_break", ["\n", "\r\n"])
def test_wheel_lock_is_preserved_in_both_networked_steps(tmp_path: Path, line_break: str) -> None:
    runner = load_module(PROFILE_RUNNER, "wheel_lock_preflight")
    runtime = load_module(RUNTIME, "wheel_lock_runtime")
    target = tmp_path / "target"
    target.mkdir()
    text = _WHEEL + f"other-package==1.2.0.post1 \\\n    {_DIGEST} \\\n    --hash=sha256:{'b' * 64}\n"
    raw = text.replace("\n", line_break).encode("ascii")
    (target / "requirements.txt").write_bytes(raw)
    protected = tmp_path / "base.json"
    protected.write_text("{}\n", encoding="utf-8")
    (target / ".github").mkdir()
    hooks = {key: ["tests/test_hook.py"] for key in ("leakage", "lineage", "model", "parity", "schema")}
    (target / ".github" / "ci-platform-test-policy.json").write_text(
        json.dumps({"critical_tests": hooks}), encoding="utf-8"
    )
    for profile in ("python", "critical-ml"):
        assert runner.plan(profile, target, platform_root=ROOT, base_sha="a" * 40)
    plan = runtime.python_runtime_plan(
        storage=tmp_path,
        target=target,
        platform=ROOT,
        evidence=tmp_path / "evidence",
        protected_base_manifest=protected,
        profile="python",
        base_sha="a" * 40,
        head_sha="b" * 40,
    )
    assert (tmp_path / "python-manifests" / "requirements.txt").read_bytes() == raw
    install = next(cmd for cmd in plan if "install" in cmd)
    audit = next(cmd for cmd in plan if "pip_audit" in cmd)
    for command in (install, audit):
        assert "--require-hashes" in command
        assert command[command.index("--requirement") + 1] == "/workspace/target/requirements.txt"
    assert "--only-binary=:all:" in install
    assert "--ignore-installed" in install
    assert "--no-deps" not in install
    assert "--strict" in audit
    assert "--disable-pip" in audit

    # Read the staged input with the pinned auditor, without a network request.
    from pip_audit._dependency_source.requirement import RequirementSource

    packages = RequirementSource(
        [tmp_path / "python-manifests" / "requirements.txt"], require_hashes=True, disable_pip=True
    ).collect()
    assert {(item.name, str(item.version)) for item in packages} == {
        ("example", "1.0"),
        ("other-package", "1.2.0.post1"),
    }


@pytest.mark.parametrize(
    "extra",
    [
        "other==1\n",
        f"other>=1 {_DIGEST}\n",
        f"other==1..2 {_DIGEST}\n",
        f"other==1 {_DIGEST[:-1]}\n",
        f"example==2 {_DIGEST}\n",
        f"other==1 {_DIGEST} {_DIGEST}\n",
        f"other==1 {_DIGEST} --no-deps\n",
        f"other==1; python_version < '3.12' {_DIGEST}\n",
        f"other==1 \\\n    {_DIGEST} \\\n",
        f"other==1 \\\n    {_DIGEST} \\\n    --find-links=local\n",
        f"other==1 \\\n\n    {_DIGEST}\n",
        f"other==1 \\\n    # {_DIGEST}\n",
        f"other==1 \\\n    {_DIGEST}\v\n",
        "-r pins.txt\n",
    ],
)
def test_wheel_lock_rejects_mixed_or_ambiguous_input(tmp_path: Path, extra: str) -> None:
    runner = load_module(PROFILE_RUNNER, "invalid_wheel_preflight")
    runtime = load_module(RUNTIME, "invalid_wheel_runtime")
    target = tmp_path / "target"
    target.mkdir()
    (target / "requirements.txt").write_bytes((_WHEEL + extra).encode("ascii"))
    (target / "pins.txt").write_bytes(_WHEEL.encode("ascii"))
    with pytest.raises(ValueError):
        runner.plan("python", target, platform_root=ROOT)
    with pytest.raises(ValueError):
        runtime._stage_python_manifests(target, tmp_path / "stage")
    assert not (tmp_path / "stage").exists()


def test_wheel_lock_cannot_be_hidden_in_a_plain_include(tmp_path: Path) -> None:
    runtime = load_module(RUNTIME, "nested_wheel_runtime")
    (tmp_path / "requirements.txt").write_bytes(b"-r pins.txt\n")
    (tmp_path / "pins.txt").write_bytes(_WHEEL.encode("ascii"))
    with pytest.raises(ValueError):
        runtime.read_python_manifests(tmp_path)


def test_python_manifest_preflight_accepts_exact_limits_and_preserves_bytes(tmp_path: Path) -> None:
    runner = load_module(PROFILE_RUNNER, "manifest_boundary_preflight")
    runtime = load_module(RUNTIME, "manifest_boundary_runtime")
    target = tmp_path / "target"
    target.mkdir()
    raw = b"sample==1\r\n#".ljust(256_000, b"x")
    (target / "requirements.txt").write_bytes(b"".join(f"-r pin{i}.txt\n".encode() for i in range(7)))
    for i in range(7):
        (target / f"pin{i}.txt").write_bytes(raw if i == 6 else b"# pinned by another include\n")
    assert runner.plan("python", target, platform_root=ROOT)
    stage = runtime._stage_python_manifests(target, tmp_path / "stage")
    assert len(list(stage.iterdir())) == 8
    assert (stage / "pin6.txt").read_bytes() == raw


def test_python_manifest_preflight_accepts_shared_includes_and_rechecks_at_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = load_module(PROFILE_RUNNER, "manifest_shared_preflight")
    runtime = load_module(RUNTIME, "manifest_shared_runtime")
    target = tmp_path / "target"
    target.mkdir()
    (target / "requirements.txt").write_bytes(b"-r a.txt\n-r b.txt\n")
    for name in ("a.txt", "b.txt"):
        (target / name).write_bytes(b"--constraint shared.txt\nsample==1\n")
    shared = target / "shared.txt"
    shared.write_bytes(b"sample==1\n")
    (target / "run_isolated_runtime.py").write_text("raise RuntimeError('wrong reader')\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(target))
    assert runner.plan("python", target, platform_root=ROOT)
    stage = runtime._stage_python_manifests(target, tmp_path / "stage")
    assert {p.name for p in stage.iterdir()} == {"requirements.txt", "a.txt", "b.txt", "shared.txt"}
    shared.write_bytes(b"sample>=1\n")
    with pytest.raises(ValueError, match="closed exact registry pin"):
        runtime._stage_python_manifests(target, tmp_path / "second")
    assert not (tmp_path / "second").exists()


def test_generic_pre_v1_dependency_graph_remains_a_named_migration_blocker(
    tmp_path: Path,
) -> None:
    """Catches silently relaxing the closed network manifest boundary for a legacy consumer graph."""
    module = load_module(RUNTIME, "runtime_consumer_manifest_migration")
    with pytest.raises(ValueError, match="closed exact registry pin"):
        module._stage_python_manifests(CONSUMER_PRE_V1, tmp_path / "staged")
    contract = json.loads((ROOT / "contract" / "v1.json").read_text(encoding="utf-8"))
    assert "first-critical-consumer-python-manifest-v1-migration" in contract["x-merge-gate-v1"]["release_blockers"]


def test_pester_profile_is_blocked_without_the_digest_bound_package(tmp_path: Path) -> None:
    """Catches a mutable PSGallery download entering an otherwise pinned runtime."""
    module = load_module(RUNTIME, "runtime_pester_network_boundary")
    target = tmp_path / "target"
    platform = tmp_path / "platform"
    target.mkdir()
    platform.mkdir()
    (target / "tests").mkdir()
    (target / "tests" / "Example.Tests.ps1").write_text("Describe 'x' {}", encoding="utf-8")
    with pytest.raises(ValueError, match="digest-bound Pester"):
        module.powershell_runtime_plan(
            target=target,
            platform=platform,
            storage=tmp_path / "storage",
            package=None,
        )


def test_networked_yarn_build_rejects_candidate_registry_or_plugin_configuration(
    tmp_path: Path,
) -> None:
    """Catches target-controlled Yarn configuration entering the networked dependency container."""
    module = load_module(RUNTIME, "runtime_yarn_network_boundary")
    target = tmp_path / "target"
    target.mkdir()
    (target / "package.json").write_text(
        json.dumps({"packageManager": "yarn@4.7.0"}),
        encoding="utf-8",
    )
    (target / "yarn.lock").write_text(
        "__metadata:\n  version: 8\n",
        encoding="utf-8",
    )
    (target / ".yarnrc.yml").write_text(
        'npmRegistryServer: "https://attacker.invalid"\nplugins:\n  - path: ./attacker.cjs\n',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="candidate Yarn configuration"):
        module._materialize_node_build(target, tmp_path / "rejected-build", "yarn.lock")

    (target / ".yarnrc.yml").unlink()
    build = tmp_path / "node-build"
    module._materialize_node_build(target, build, "yarn.lock")
    synthesized = (build / ".yarnrc.yml").read_text(encoding="utf-8")
    assert synthesized == (
        'nodeLinker: node-modules\nnpmRegistryServer: "https://registry.npmjs.org"\nenableScripts: false\n'
    )


@pytest.mark.parametrize(
    "declaration",
    [
        {"dependencies": {"left-pad": "owner/repository"}},
        {"dependencies": {"left-pad": "github:owner/repository"}},
        {"dependencies": {"left-pad": "npm:@scope/pkg@github:owner/repository"}},
        {"overrides": {"left-pad": "owner/repository"}},
        {"resolutions": {"left-pad": "https://attacker.invalid/archive.tgz"}},
        {"pnpm": {"overrides": {"left-pad": "git+ssh://git@github.com/owner/repository"}}},
    ],
)
def test_node_manifest_rejects_github_shorthand_and_non_registry_override_specs(
    tmp_path: Path,
    declaration: dict[str, Any],
) -> None:
    """Catches dependency and override sources that bypass the npm registry boundary."""
    module = load_module(RUNTIME, f"runtime_node_manifest_{hashlib.sha256(repr(declaration).encode()).hexdigest()[:8]}")
    target = tmp_path / "target"
    target.mkdir()
    package = {"packageManager": "npm@10.9.2", **declaration}
    (target / "package.json").write_text(json.dumps(package), encoding="utf-8")
    (target / "package-lock.json").write_text(
        json.dumps({"name": "fixture", "lockfileVersion": 3, "packages": {"": {}}}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="registry"):
        module._node_configuration(target)


@pytest.mark.parametrize(
    ("lock_name", "lock_value"),
    [
        (
            "package-lock.json",
            json.dumps(
                {
                    "name": "fixture",
                    "lockfileVersion": 3,
                    "packages": {"": {}, "node_modules/pkg": {"version": "owner/repository"}},
                }
            ),
        ),
        (
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\noverrides:\n  pkg: owner/repository\n",
        ),
        (
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\noverrides: {pkg: owner/repository}\n",
        ),
        (
            "yarn.lock",
            '__metadata:\n  version: 8\n"pkg@npm:^1.0.0":\n  resolution: "pkg@github:owner/repository"\n',
        ),
        (
            "yarn.lock",
            '__metadata:\n  version: 8\n"pkg@npm:^1.0.0":\n  resolution: "pkg@owner/repository"\n',
        ),
    ],
)
def test_node_lock_rejects_non_registry_versions_and_overrides(
    tmp_path: Path,
    lock_name: str,
    lock_value: str,
) -> None:
    """Catches lockfile entries that resolve outside the npm registry despite a safe manifest."""
    module = load_module(RUNTIME, f"runtime_node_lock_{lock_name.replace('.', '_')}")
    target = tmp_path / "target"
    target.mkdir()
    (target / lock_name).write_text(lock_value, encoding="utf-8")

    with pytest.raises(ValueError, match="non-registry"):
        module._validate_node_lock(target, lock_name)


def test_yarn_lock_allows_single_root_workspace_and_rejects_other_workspace_references(tmp_path: Path) -> None:
    """Allows Yarn 4's single-package @workspace:. root entry while rejecting any external workspace refs."""
    module = load_module(RUNTIME, "runtime_yarn_root_workspace")
    target = tmp_path / "yarn_ok"
    target.mkdir()
    (target / "package.json").write_text(
        json.dumps({"name": "@demo/example", "packageManager": "yarn@4.7.0", "dependencies": {"is-number": "7.0.0"}}),
        encoding="utf-8",
    )
    valid_yarn = (
        "__metadata:\n"
        "  version: 8\n"
        "  cacheKey: 10c0\n\n"
        '"@demo/example@workspace:.":\n'
        "  version: 0.0.0-use.local\n"
        '  resolution: "@demo/example@workspace:."\n'
        "  dependencies:\n"
        '    is-number: "npm:7.0.0"\n'
        "  languageName: unknown\n"
        "  linkType: soft\n\n"
        '"is-number@npm:7.0.0":\n'
        "  version: 7.0.0\n"
        '  resolution: "is-number@npm:7.0.0"\n'
        "  languageName: node\n"
        "  linkType: hard\n"
    )
    (target / "yarn.lock").write_text(valid_yarn, encoding="utf-8")
    module._validate_node_lock(target, "yarn.lock")

    # Mismatched, empty, null, or non-string root package name must fail closed; absent name stays allowed.
    for bad_name in ("other-pkg", "", None, 42):
        (target / "package.json").write_text(
            json.dumps({"name": bad_name, "packageManager": "yarn@4.7.0"}),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="root workspace identity"):
            module._validate_node_lock(target, "yarn.lock")
    (target / "package.json").write_text(
        json.dumps({"packageManager": "yarn@4.7.0"}),
        encoding="utf-8",
    )
    module._validate_node_lock(target, "yarn.lock")
    (target / "package.json").write_text(
        json.dumps({"name": "@demo/example", "packageManager": "yarn@4.7.0"}),
        encoding="utf-8",
    )

    # Multi-workspace packages or workspace:* dependencies must remain rejected.
    for bad_yarn in (
        valid_yarn.replace('is-number: "npm:7.0.0"', 'local-dep: "workspace:*"'),
        valid_yarn
        + '\n"sub@workspace:packages/sub":\n'
        + "  version: 0.0.0-use.local\n"
        + '  resolution: "sub@workspace:packages/sub"\n'
        + "  linkType: soft\n",
        valid_yarn + "\n# sneaky workspace: comment\n",
    ):
        (target / "yarn.lock").write_text(bad_yarn, encoding="utf-8")
        with pytest.raises(ValueError, match="non-registry"):
            module._validate_node_lock(target, "yarn.lock")


@pytest.mark.parametrize(
    "mutation",
    [
        {"lockfileVersion": 2, "packages": {"": {}}},
        {"lockfileVersion": 3},
        {"lockfileVersion": 3, "packages": {"": {}}, "unknown": "accepted-by-npm"},
        {
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/pkg": {
                    "version": "1.0.0",
                    "from": "github:owner/repository",
                    "resolved": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
                    "integrity": "sha512-" + "A" * 86 + "==",
                },
            },
        },
        {
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/pkg": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
                    "integrity": "sha512-" + "A" * 85 + "B" + "==",
                },
            },
        },
        {
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/pkg": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
                },
            },
        },
    ],
)
def test_active_npm_lock_requires_closed_v3_registry_artifacts(
    tmp_path: Path,
    mutation: dict[str, Any],
) -> None:
    """Catches npm-ci inputs whose source or bytes are not registry and SRI bound."""
    module = load_module(RUNTIME, f"runtime_npm_lock_closed_{hashlib.sha256(repr(mutation).encode()).hexdigest()[:8]}")
    target = tmp_path / "target"
    target.mkdir()
    (target / "package-lock.json").write_text(json.dumps(mutation), encoding="utf-8")

    with pytest.raises(ValueError, match=r"lockfile|schema|integrity|non-registry"):
        module._validate_node_lock(target, "package-lock.json")


def test_active_npm_lock_accepts_registry_resolution_with_sha512_integrity(tmp_path: Path) -> None:
    """Pins the supported npm lock subset used before the networked npm-ci step."""
    module = load_module(RUNTIME, "runtime_npm_lock_valid_registry")
    target = tmp_path / "target"
    target.mkdir()
    (target / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "fixture",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "fixture"},
                    "node_modules/pkg": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
                        "integrity": "sha512-" + "A" * 86 + "==",
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    module._validate_node_lock(target, "package-lock.json")


def _npm_artifact(name: str, **extra: Any) -> dict[str, Any]:
    return {
        "version": "1.0.0",
        "resolved": f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-1.0.0.tgz",
        "integrity": "sha512-" + "A" * 86 + "==",
        **extra,
    }


def _write_direct_override(
    target: Path,
    *,
    spec: str = "^0.25.0",
    version: str = "0.25.12",
    group: str = "devDependencies",
    change: str = "",
) -> None:
    name = "fixture"
    package: dict[str, Any] = {
        "packageManager": "npm@10.9.2",
        group: {name: spec},
        "overrides": {name: "$fixture", "other": {"helper": "1.2.3"}},
    }
    installed = _npm_artifact(
        name, version=version, resolved=f"https://registry.npmjs.org/fixture/-/fixture-{version}.tgz"
    )
    packages: dict[str, Any] = {"": {group: {name: spec}}, "node_modules/fixture": installed}
    if change == "different-package":
        package["overrides"] = {"other": "$fixture"}
    elif change == "versioned-key":
        package["overrides"] = {"fixture@1": "$fixture"}
    elif change == "nested":
        package["overrides"] = {"parent": {"fixture": "$fixture"}}
    elif change == "resolution":
        package["resolutions"] = package.pop("overrides")
    elif change == "pnpm":
        package["pnpm"] = {"overrides": package.pop("overrides")}
    elif change == "wrong-manager":
        package["packageManager"] = "pnpm@10.4.1"
    elif change == "ambiguous":
        package["dependencies"] = {name: spec}
    elif change == "mixed-case":
        package[group]["Fixture"] = spec
    elif change == "lock-group":
        packages[""] = {"dependencies": {name: spec}}
    elif change == "lock-ambiguous":
        packages[""]["optionalDependencies"] = {name: spec}
    elif change == "lock-spec":
        packages[""][group][name] = "^0.25.1"
    elif change == "no-direct":
        package.pop(group)
    elif change == "missing":
        del packages["node_modules/fixture"]
    elif change == "extra-copy":
        packages["node_modules/other/node_modules/fixture"] = installed
    elif change == "url":
        installed["resolved"] = "https://example.invalid/fixture/-/fixture-0.25.12.tgz"
    elif change == "integrity":
        del installed["integrity"]
    elif change:
        raise AssertionError(change)
    (target / "package.json").write_text(json.dumps(package), encoding="utf-8")
    if change == "wrong-manager":
        (target / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'", encoding="utf-8")
    else:
        (target / "package-lock.json").write_text(
            json.dumps({"lockfileVersion": 3, "packages": packages}), encoding="utf-8"
        )


@pytest.mark.parametrize(
    ("spec", "version"), [("^0.25.0", "0.25.12"), ("^1.0.0", "1.7.2"), ("^0.0.3", "0.0.3"), ("2.0.0", "2.0.0")]
)
@pytest.mark.parametrize("group", ["dependencies", "devDependencies"])
def test_direct_override_preserves_registry_inputs(tmp_path: Path, spec: str, version: str, group: str) -> None:
    module = load_module(RUNTIME, "direct_override")
    target = tmp_path / "target"
    target.mkdir()
    _write_direct_override(target, spec=spec, version=version, group=group)
    assert module._node_configuration(target) == ("npm", "package-lock.json")
    staged = tmp_path / "staged"
    module._materialize_node_build(target, staged, "package-lock.json")
    assert module._node_configuration(staged) == ("npm", "package-lock.json")
    for filename in ("package.json", "package-lock.json"):
        assert (staged / filename).read_bytes() == (target / filename).read_bytes()
    _write_direct_override(staged, spec=spec, version=version, group=group, change="lock-spec")
    with pytest.raises(ValueError):
        module._node_configuration(staged)


@pytest.mark.parametrize(
    "change",
    [
        "different-package",
        "versioned-key",
        "nested",
        "resolution",
        "pnpm",
        "wrong-manager",
        "ambiguous",
        "mixed-case",
        "lock-group",
        "lock-ambiguous",
        "lock-spec",
        "no-direct",
        "missing",
        "extra-copy",
        "url",
        "integrity",
    ],
)
def test_direct_override_rejects_unbound_references(tmp_path: Path, change: str) -> None:
    module = load_module(RUNTIME, "bad_direct_override")
    _write_direct_override(tmp_path, change=change)
    with pytest.raises(ValueError):
        module._node_configuration(tmp_path)


@pytest.mark.parametrize(
    ("spec", "version"),
    [
        ("^0.25.0", "0.26.0"),
        ("^1.2.3", "2.0.0"),
        ("^1.2.3", "1.2.2"),
        ("^0.0.3", "0.0.4"),
        ("2.0.0", "2.0.1"),
        ("^1.0.0", "1.0.1-rc.2"),
        ("^1.0.0", "1.0.1+build"),
        ("^01.0.0", "1.2.3"),
        ("latest", "1.2.3"),
        ("file:../other", "1.0.0"),
        ("$other", "1.0.0"),
        ("npm:other@1.2.3", "1.2.3"),
    ],
)
def test_direct_override_rejects_unsupported_or_mismatched_versions(tmp_path: Path, spec: str, version: str) -> None:
    module = load_module(RUNTIME, "bad_override_range")
    _write_direct_override(tmp_path, spec=spec, version=version)
    with pytest.raises(ValueError):
        module._node_configuration(tmp_path)


def test_override_rechecked_before_command_construction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module(RUNTIME, "runtime_override_staged")
    target = tmp_path / "target"
    target.mkdir()
    _write_direct_override(target)
    verifier = type("Verifier", (), {"load_node_policy_from_base": staticmethod(lambda _target, _base: {})})
    monkeypatch.setattr(module, "_verifier_module", lambda: verifier)
    monkeypatch.setattr(module, "_has_committed_entry", lambda *_args: False)
    original = module._materialize_node_build

    def stage(source: Path, destination: Path, lock: str) -> None:
        original(source, destination, lock)
        _write_direct_override(destination, change="lock-spec")

    monkeypatch.setattr(module, "_materialize_node_build", stage)
    monkeypatch.setattr(module, "container_command", lambda **kw: pytest.fail("unexpected container command"))
    with pytest.raises(ValueError, match="differs from the lockfile root"):
        module.node_runtime_plan(
            storage=tmp_path,
            target=target,
            platform=tmp_path / "platform",
            evidence=tmp_path / "evidence",
            base_sha="a" * 40,
        )


def test_multiple_override_references_must_all_match(tmp_path: Path) -> None:
    module = load_module(RUNTIME, "runtime_multi_override")
    _write_direct_override(tmp_path)
    manifest = tmp_path / "package.json"
    lock = tmp_path / "package-lock.json"
    pkg = json.loads(manifest.read_bytes())
    data = json.loads(lock.read_bytes())
    pkg["overrides"]["other"] = "$other"
    pkg["dependencies"] = {"other": "1.0.0"}
    data["packages"][""]["dependencies"] = pkg["dependencies"]
    data["packages"]["node_modules/other"] = _npm_artifact("other")
    manifest.write_text(json.dumps(pkg), encoding="utf-8")
    lock.write_text(json.dumps(data), encoding="utf-8")
    assert module._node_configuration(tmp_path) == ("npm", "package-lock.json")
    data["packages"][""]["dependencies"]["other"] = "1.0.1"
    lock.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="differs from the lockfile root"):
        module._node_configuration(tmp_path)


def test_direct_override_requires_integer_lock_format(tmp_path: Path) -> None:
    module = load_module(RUNTIME, "runtime_override_lock_type")
    _write_direct_override(tmp_path)
    path = tmp_path / "package-lock.json"
    data = json.loads(path.read_bytes())
    data["lockfileVersion"] = 3.0
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="format v3"):
        module._node_configuration(tmp_path)


def _npm_legacy_inventory() -> dict[str, Any]:
    return {
        "": {"dependencies": {"parent": "^1.0.0"}},
        "node_modules/parent": _npm_artifact(
            "parent",
            dependencies={"OldLib": "^1.0.0", "helper": "^1.0.0 "},
            peerDependencies={"@scope/peer": "npm:helper@>=1.0.0-dev.1 || >=1.0.0-beta <1.0.0-dev"},
            peerDependenciesMeta={"@scope/peer": {"optional": True}},
        ),
        "node_modules/OldLib": _npm_artifact("OldLib", engines=["node >= 0.2.0"]),
        "node_modules/helper": _npm_artifact("helper", workspaces=["docs"]),
    }


def test_npm_registry_metadata_preserves_exact_inputs(tmp_path: Path) -> None:
    module = load_module(RUNTIME, "runtime_npm_legacy_ok")
    target = tmp_path / "target"
    target.mkdir()
    packages = _npm_legacy_inventory()
    packages["node_modules/parent/node_modules/@scope/pkg"] = _npm_artifact("@scope/pkg")
    (target / "package.json").write_text(json.dumps({"packageManager": "npm@10.9.2", **packages[""]}), encoding="utf-8")
    raw = json.dumps({"lockfileVersion": 3, "packages": packages}).encode()
    (target / "package-lock.json").write_bytes(raw)
    assert module._node_configuration(target) == ("npm", "package-lock.json")
    module._materialize_node_build(target, tmp_path / "inputs", "package-lock.json")
    assert (tmp_path / "inputs" / "package-lock.json").read_bytes() == raw


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("resolved", "https://registry.npmjs.org/other/-/other-1.0.0.tgz"),
        ("resolved", "https://registry.npmjs.org/pkg/-/pkg-2.0.0.tgz"),
        ("resolved", "https://registry.npmjs.org/Pkg/-/Pkg-1.0.0.tgz"),
        ("resolved", "https://registry.npmjs.org/pkg/-/other-1.0.0.tgz"),
        ("name", "other"),
        ("engines", ["node >= 1.0.0", "node >= 1.0.0"]),
        ("engines", ["npm >= 1.0.0"]),
        ("engines", ["node >= 1.0.0\n"]),
        ("workspaces", [".."]),
        ("workspaces", ["a/b"]),
        ("workspaces", ["*"]),
        ("workspaces", ["node_modules"]),
        ("workspaces", {"packages": ["docs"]}),
        ("dependencies", {"pkg": "^1.0.0  "}),
        ("dependencies", {"pkg": "^1.0.0\t"}),
        ("dependencies", {"pkg": "npm:other@1.2.3"}),
    ],
)
def test_npm_legacy_rules_reject_unbound_metadata(field: str, value: Any) -> None:
    module = load_module(RUNTIME, "runtime_npm_bad_descriptor")
    with pytest.raises(ValueError):
        module._validate_package_lock_entry("node_modules/pkg", {**_npm_artifact("pkg"), field: value})


@pytest.mark.parametrize(
    "spec",
    [
        "npm:helper@latest",
        "npm:helper@npm:other@1.0.0",
        "npm:helper@file:other",
        "npm:other/repo@1.0.0",
        "npm:helper@1.0.0 ",
        "npm:helper@^1.2.3 || *",
        "npm:@scope/peer@1.0.0",
    ],
)
def test_npm_optional_peer_is_a_bounded_registry_range(spec: str) -> None:
    module = load_module(RUNTIME, "runtime_npm_peer_range")
    package = _npm_legacy_inventory()["node_modules/parent"]
    package["peerDependencies"]["@scope/peer"] = spec
    with pytest.raises(ValueError):
        module._validate_package_lock_entry("node_modules/parent", package)


@pytest.mark.parametrize(
    "case",
    [
        "case",
        "nested-case",
        "edge-case",
        "installed-peer",
        "missing-target",
        "missing-mixed",
        "conflicting-target",
        "required-peer",
        "root-workspace",
        "link",
        "missing-sri",
        "source",
    ],
)
def test_npm_conflicts_block_materialization(tmp_path: Path, case: str) -> None:
    module = load_module(RUNTIME, "runtime_npm_cross_entry")
    packages = _npm_legacy_inventory()
    if case == "case":
        packages["node_modules/oldlib"] = _npm_artifact("oldlib")
    elif case == "nested-case":
        packages["node_modules/oldlib/node_modules/helper"] = _npm_artifact("helper")
    elif case == "edge-case":
        packages["node_modules/parent"]["dependencies"]["oldlib"] = "^1.0.0"
    elif case == "installed-peer":
        packages["node_modules/parent/node_modules/@scope/peer"] = _npm_artifact("@scope/peer")
    elif case == "missing-target":
        del packages["node_modules/helper"]
    elif case == "missing-mixed":
        del packages["node_modules/OldLib"]
    elif case == "conflicting-target":
        packages["node_modules/other"] = _npm_artifact(
            "other",
            peerDependencies={"@scope/peer": "npm:parent@1.0.0"},
            peerDependenciesMeta={"@scope/peer": {"optional": True}},
        )
    elif case == "required-peer":
        del packages["node_modules/parent"]["peerDependenciesMeta"]
    elif case == "root-workspace":
        packages[""]["workspaces"] = ["docs"]
    elif case == "link":
        packages["node_modules/helper"]["link"] = True
    elif case == "missing-sri":
        del packages["node_modules/helper"]["integrity"]
    else:
        packages["node_modules/helper"]["resolved"] = _npm_artifact("other")["resolved"]
    (tmp_path / "package.json").write_text('{"packageManager":"npm@10.9.2"}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": packages}), encoding="utf-8"
    )
    with pytest.raises(ValueError):
        module._materialize_node_build(tmp_path, tmp_path / "inputs", "package-lock.json")
    assert not (tmp_path / "inputs" / "package-lock.json").exists()


@pytest.mark.parametrize("changed", ["package.json", "package-lock.json", None])
def test_npm_plan_validates_staged_pair_before_both_commands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    changed: str | None,
) -> None:
    module = load_module(RUNTIME, "runtime_npm_staged")
    target = tmp_path / "candidate"
    target.mkdir()
    packages = _npm_legacy_inventory()
    (target / "package.json").write_text(json.dumps({"packageManager": "npm@10.9.2", **packages[""]}), encoding="utf-8")
    (target / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": packages}), encoding="utf-8"
    )
    verifier = type("Verifier", (), {"load_node_policy_from_base": staticmethod(lambda _target, _base: {})})
    monkeypatch.setattr(module, "_verifier_module", lambda: verifier)
    monkeypatch.setattr(module, "_has_committed_entry", lambda *_args: False)
    original = module._materialize_node_build

    def stage(source: Path, destination: Path, lock: str) -> None:
        original(source, destination, lock)
        if changed:
            (destination / changed).write_bytes(b"{}")

    monkeypatch.setattr(module, "_materialize_node_build", stage)

    def plan() -> list[list[str]]:
        return module.node_runtime_plan(
            storage=tmp_path,
            target=target,
            platform=tmp_path / "platform",
            evidence=tmp_path / "evidence",
            base_sha="a" * 40,
        )[0]

    if changed:
        with pytest.raises(ValueError, match=r"packageManager|package-lock|lockfile"):
            plan()
    else:
        commands = plan()
        for index, action in [(1, "ci"), (2, "audit")]:
            assert action in commands[index]
            assert str(tmp_path / "node-build" / "data") in "\0".join(commands[index])
        assert "--ignore-scripts" in commands[1]


def test_npm_root_workspace_rejected_before_planning(tmp_path: Path) -> None:
    module = load_module(RUNTIME, "runtime_npm_root")
    (tmp_path / "package.json").write_text('{"packageManager":"npm@10.9.2","workspaces":["docs"]}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="workspace"):
        module._node_configuration(tmp_path)


def test_npm_metadata_keeps_registry_and_integrity_checks(tmp_path: Path) -> None:
    """Accept bounded descriptors without treating any metadata as a package source."""
    module = load_module(RUNTIME, "runtime_npm_metadata")
    url = "https://example.invalid/sponsor?a=1&b=2"
    package = {
        "version": "1.0.0",
        "resolved": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
        "integrity": "sha512-" + "A" * 86 + "==",
        "funding": [url, {"type": "individual", "url": url}, {"url": url}],
        "libc": ["glibc"],
    }
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/pkg": package}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    module._validate_node_lock(tmp_path, "package-lock.json")
    for funding in (url, {"url": url}, [url] * 8):
        module._validate_package_lock_entry("node_modules/pkg", {**package, "funding": funding, "libc": ["musl"]})
    for mutation in ({"resolved": url}, {"integrity": "invalid"}, {"dependencies": {"other": url}}, {"link": True}):
        with pytest.raises(ValueError, match=r"source|integrity|non-registry|open schema"):
            module._validate_package_lock_entry("node_modules/pkg", {**package, **mutation})


@pytest.mark.parametrize(
    "funding",
    [
        [],
        ["https://example.invalid"] * 9,
        [[]],
        [False],
        None,
        {},
        {"type": "github"},
        {"url": "https://example.invalid", "other": True},
        [{"type": 42, "url": "https://example.invalid"}],
        {"type": "a" * 65, "url": "https://example.invalid"},
        {"url": ["https://example.invalid"]},
        "http://example.invalid",
        "file:///local",
        "https://name@example.invalid",
        "https://example.invalid/\n",
        "https://example.invalid/" + "a" * 2048,
    ],
)
def test_npm_funding_metadata_is_bounded_and_closed(funding: Any) -> None:
    """Reject malformed descriptors in both single and list forms."""
    module = load_module(RUNTIME, "runtime_npm_funding")
    with pytest.raises(ValueError, match="funding"):
        module._validate_package_lock_entry("", {"funding": funding})


@pytest.mark.parametrize("libc", [[], "glibc", [True], ["unknown"], ["musl", "musl"], ["musl", "glibc"], {}])
def test_npm_libc_metadata_requires_one_supported_target(libc: Any) -> None:
    """Keep ambiguous and unsupported platform selectors outside the npm subset."""
    module = load_module(RUNTIME, "runtime_npm_libc")
    with pytest.raises(ValueError, match="libc"):
        module._validate_package_lock_entry("", {"libc": libc})


def test_sha512_sri_requires_canonical_base64_padding_bits() -> None:
    """Catches syntactically valid Base64 whose discarded padding bits are nonzero."""
    module = load_module(RUNTIME, "runtime_sha512_sri_canonical")

    assert module._is_canonical_sha512_sri("sha512-" + "A" * 86 + "==")
    assert not module._is_canonical_sha512_sri("sha512-" + "A" * 85 + "B" + "==")


def test_node_audit_covers_production_and_development_dependencies_at_lowest_severity() -> None:
    """Catches omitted dev dependencies or severity thresholds that tolerate known vulnerabilities."""
    module = load_module(RUNTIME, "runtime_node_audit_commands")
    commands = {manager: module._node_audit_command(manager) for manager in module.NODE_MANAGERS}

    npm = "\0".join(commands["npm"])
    assert "--omit=dev" not in npm
    assert "--include=prod" in npm
    assert "--include=dev" in npm
    assert "--audit-level=low" in npm

    pnpm = "\0".join(commands["pnpm"])
    assert "--prod" not in pnpm
    assert "--audit-level=low" in pnpm

    yarn = "\0".join(commands["yarn"])
    assert "--all" in yarn
    assert "--recursive" in yarn
    assert "--severity=low" in yarn


@pytest.mark.parametrize(("manager", "version"), [("pnpm", "10.4.1"), ("pnpm", "11.25.0"), ("yarn", "4.7.0")])
def test_corepack_managers_are_blocked_until_their_artifacts_are_digest_bound(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    manager: str,
    version: str,
) -> None:
    """Catches runtime Corepack downloads selected by version without immutable package integrity."""
    module = load_module(RUNTIME, f"runtime_corepack_block_{manager}_{version.replace('.', '_')}")
    target = tmp_path / "target"
    platform = tmp_path / "platform"
    target.mkdir()
    platform.mkdir()
    lock = {"pnpm": "pnpm-lock.yaml", "yarn": "yarn.lock"}[manager]
    (target / "package.json").write_text(
        json.dumps({"packageManager": f"{manager}@{version}"}),
        encoding="utf-8",
    )
    (target / lock).write_text("lockfileVersion: '9.0'\n" if manager == "pnpm" else "__metadata:\n  version: 8\n")
    fake_verifier = type(
        "Verifier",
        (),
        {"load_node_policy_from_base": staticmethod(lambda _target, _base: {"version": 1})},
    )
    monkeypatch.setattr(module, "_verifier_module", lambda: fake_verifier)

    with pytest.raises(ValueError, match="digest-bound"):
        module.node_runtime_plan(
            storage=tmp_path,
            target=target,
            platform=platform,
            evidence=tmp_path / "evidence",
            base_sha="a" * 40,
        )


def test_npm_runtime_plan_verifies_the_image_bound_manager_before_network_access(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Catches a pinned Node image silently exposing a different npm toolchain."""
    module = load_module(RUNTIME, "runtime_npm_manager_attestation")
    target = tmp_path / "target"
    platform = tmp_path / "platform"
    target.mkdir()
    platform.mkdir()
    (target / "package.json").write_text(json.dumps({"packageManager": "npm@10.9.2"}), encoding="utf-8")
    (target / "package-lock.json").write_text(
        json.dumps({"name": "fixture", "lockfileVersion": 3, "packages": {"": {}}}),
        encoding="utf-8",
    )
    policy = {
        "version": 1,
        "adapter": "node-test",
        "test_files": ["tests/example.test.mjs"],
        "unexpected_skip_policy": "fail",
    }
    fake_verifier = type("Verifier", (), {"load_node_policy_from_base": staticmethod(lambda _target, _base: policy)})
    monkeypatch.setattr(module, "_verifier_module", lambda: fake_verifier)
    monkeypatch.setattr(module, "_has_committed_entry", lambda *_args: False)

    plan, _ = module.node_runtime_plan(
        storage=tmp_path,
        target=target,
        platform=platform,
        evidence=tmp_path / "evidence",
        base_sha="a" * 40,
    )
    verification = plan[0]
    assert "--network\0none" in "\0".join(verification)
    assert str(tmp_path / "node-build" / "data") in "\0".join(plan[1])
    assert str(tmp_path / "runtime-output" / "data") in "\0".join(plan[-1])
    assert module.NODE_RUNTIME_IMAGE in verification
    assert module.NODE_MANAGERS["npm"] == ("10.9.2",)
    assert module.NODE_MANAGERS["npm"][0] in "\0".join(verification)
    assert "npm/package.json" in "\0".join(verification)
    assert "--network\0bridge" in "\0".join(plan[1])


def test_docker_context_is_an_exact_runtime_input_allowlist() -> None:
    """Catches an unexpected credential, fixture, or checkout file entering the build context."""
    ignore = ROOT / ".dockerignore"
    assert ignore.is_file()
    patterns = {
        line.strip()
        for line in ignore.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    assert "**" in patterns
    allowed = {
        "!docker/",
        "!docker/ci-python-runtime.Dockerfile",
        "!requirements-dev-linux.lock",
        "!contract/",
        "!contract/coverage-v1.ini",
        "!contract/mypy-v1.ini",
        "!contract/pytest-v1.ini",
        "!scripts/",
        "!scripts/mypy_target_site.py",
        "!scripts/run_module_isolated.py",
        "!scripts/run_platform_script.py",
        "!scripts/run_pytest_isolated.py",
        "!scripts/run_test_policy.py",
        "!scripts/test_policy.py",
    }
    assert {item for item in patterns if item.startswith("!")} == allowed
    assert all(not item.startswith("!.") for item in allowed)

    dockerfile = (ROOT / "docker" / "ci-python-runtime.Dockerfile").read_text(encoding="utf-8")
    assert "COPY requirements-dev-linux.lock /tmp/ci-platform-requirements.lock" in dockerfile
    assert (
        "--only-binary=:all: --require-hashes --force-reinstall --requirement /tmp/ci-platform-requirements.lock"
        in dockerfile
    )
    assert "COPY --chmod=0555 scripts/mypy_target_site.py /opt/ci-platform/scripts/" in dockerfile
    assert "COPY contract /" not in dockerfile
    assert "COPY scripts /" not in dockerfile
    for relative in ("coverage-v1.ini", "mypy-v1.ini", "pytest-v1.ini"):
        assert f"contract/{relative}" in dockerfile
    for relative in (
        "mypy_target_site.py",
        "run_module_isolated.py",
        "run_platform_script.py",
        "run_pytest_isolated.py",
        "run_test_policy.py",
        "test_policy.py",
    ):
        assert f"scripts/{relative}" in dockerfile


def test_mypy_search_probe_isolated_protocol(tmp_path: Path) -> None:
    """The executable is a path probe, never a general purpose interpreter."""
    probe = tmp_path / "probe.py"
    source = (ROOT / "scripts" / "mypy_target_site.py").read_text(encoding="utf-8")
    assert source.startswith("#!/usr/local/bin/python3 -IS\n")
    site = tmp_path / "site"
    site.mkdir()
    probe.write_text(source.replace('"/workspace/target-site"', repr(str(site))), encoding="utf-8")
    sentinel = tmp_path / "ran"
    supplied = tmp_path / "pyinfo.py"
    supplied.write_text(f"from pathlib import Path\nPath({str(sentinel)!r}).touch()\n", encoding="utf-8")
    command = [sys.executable, "-IS", str(probe), str(supplied), "getsearchdirs"]
    valid = subprocess.run(command, capture_output=True, text=True)
    assert valid.returncode == 0, valid.stderr
    assert valid.stdout.strip() == repr(([], [str(site)]))
    assert not sentinel.exists()
    for rejected in [
        command[:-1],
        [*command[:-1], "unknown"],
        [*command, "extra"],
        [sys.executable, "-I", *command[2:]],
    ]:
        assert subprocess.run(rejected, capture_output=True).returncode != 0
    site.rmdir()
    assert subprocess.run(command, capture_output=True).returncode != 0


def test_mypy_preserves_pep561_and_src_priority(tmp_path: Path) -> None:
    import os

    target = tmp_path / "project"
    src = target / "src"
    src.mkdir(parents=True)
    site = tmp_path / "target-site"
    dep = site / "dep"
    dep.mkdir(parents=True)
    (site / "mypy_extensions.py").write_text("raise RuntimeError('wrong tool')\n", encoding="utf-8")
    (site / "sample.py").write_text("value: str = 'wrong'\n", encoding="utf-8")
    (src / "sample.py").write_text("value: int = 1\n", encoding="utf-8")
    (target / "consumer.py").write_text(
        "from sample import value\nfrom dep import field\nresult: int = value + field\n", encoding="utf-8"
    )
    (dep / "__init__.py").write_text("field: int = 2\n", encoding="utf-8")
    marker = dep / "py.typed"
    marker.touch()
    probe = tmp_path / "probe"
    source = (ROOT / "scripts" / "mypy_target_site.py").read_text(encoding="utf-8")
    probe.write_text(
        source.replace('"/workspace/target-site"', repr(str(site))),
        encoding="utf-8",
    )
    # Temporary directories can be noexec. Dispatch just the probe through
    # isolated Python while leaving mypy's query and response parsing intact.
    driver = """
import runpy, subprocess, sys
probe = sys.argv.pop(1)
real = subprocess.check_output
def dispatch(cmd, *args, **kwargs):
    if cmd[0] == probe:
        cmd = [sys.executable, "-IS", *cmd]
    return real(cmd, *args, **kwargs)
subprocess.check_output = dispatch
runpy.run_module("mypy", run_name="__main__")
"""
    command = [
        sys.executable,
        "-I",
        "-c",
        driver,
        str(probe),
        "--config-file",
        str(ROOT / "contract" / "mypy-v1.ini"),
        "--python-executable",
        str(probe),
        "--cache-dir",
        str(tmp_path / "cache"),
        ".",
    ]
    env = {**os.environ, "MYPYPATH": str(src)}
    ok = subprocess.run(command, cwd=target, env=env, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    marker.unlink()
    command[-2] = str(tmp_path / "fresh-cache")
    rejected = subprocess.run(command, cwd=target, env=env, capture_output=True, text=True)
    assert rejected.returncode == 1 and "[import-untyped]" in rejected.stdout, rejected.stdout + rejected.stderr


def test_fresh_verifier_rejects_zero_skipped_or_unallowlisted_python_evidence(tmp_path: Path) -> None:
    """Catches a runtime job uploading a synthetic or surplus evidence bundle."""
    module = load_module(VERIFY, "runtime_evidence_verifier")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    for name in module.PYTHON_EVIDENCE_FILES:
        (evidence / name).write_text("{}\n", encoding="utf-8")
    (evidence / "pytest-junit.xml").write_text(
        '<testsuites tests="0" failures="0" errors="0" skipped="0"/>\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="zero"):
        module.verify_python_evidence(evidence, root=tmp_path, profile="python", base_sha="a" * 40)

    (evidence / "unexpected.txt").write_text("surplus\n", encoding="utf-8")
    with pytest.raises(ValueError, match="allowlist"):
        module.validate_bundle(evidence, module.PYTHON_EVIDENCE_FILES)


@pytest.mark.parametrize(
    ("allowlist_name", "relative"),
    [
        ("python", "pytest-junit.xml"),
        ("node", "node-test.tap"),
        ("powershell", "pester-results.xml"),
    ],
)
def test_runtime_evidence_rejects_profile_payload_symlinks(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    allowlist_name: str,
    relative: str,
) -> None:
    """Catches target-owned evidence links disclosing runner files during verification or promotion."""
    module = load_module(VERIFY, f"runtime_evidence_link_{allowlist_name}")
    outside = tmp_path / "runner-secret.txt"
    outside.write_text("host-only\n", encoding="utf-8")
    evidence = tmp_path / allowlist_name
    evidence.mkdir()
    linked = evidence / relative
    linked.write_text("simulated-link-payload\n", encoding="utf-8")
    original_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: self == linked or original_is_symlink(self),
    )
    allowlist = {
        "python": module.PYTHON_EVIDENCE_FILES,
        "node": module.NODE_EVIDENCE_FILES,
        "powershell": module.POWERSHELL_EVIDENCE_FILES,
    }[allowlist_name]

    with pytest.raises(ValueError, match="non-regular"):
        module.validate_bundle(evidence, allowlist)


def test_node_policy_is_protected_base_declarative_and_every_file_must_pass(tmp_path: Path) -> None:
    """Catches package scripts, selectors, zero tests, skips, or partial file execution."""
    module = load_module(VERIFY, "node_evidence_verifier")
    policy = {
        "version": 1,
        "adapter": "node-test",
        "test_files": ["tests/a.test.mjs", "tests/b.test.js"],
        "unexpected_skip_policy": "fail",
    }
    validated = module.validate_node_policy(policy)
    assert validated["test_files"] == policy["test_files"]
    for invalid in (
        {**policy, "command": "node --test --test-only"},
        {**policy, "test_files": []},
        {**policy, "test_files": ["--test-name-pattern=x"]},
        {**policy, "test_files": ["tests/*.js"]},
    ):
        with pytest.raises(ValueError):
            module.validate_node_policy(invalid)

    evidence = tmp_path / "node"
    evidence.mkdir()
    summary: dict[str, Any] = {
        "schema_version": 1,
        "adapter": "node-test",
        "test_files": policy["test_files"],
        "totals": {"tests": 2, "passed": 2, "failed": 0, "skipped": 0, "todo": 0},
        "per_file": {
            "tests/a.test.mjs": {"tests": 1, "passed": 1, "failed": 0, "skipped": 0, "todo": 0},
            "tests/b.test.js": {"tests": 1, "passed": 1, "failed": 0, "skipped": 0, "todo": 0},
        },
        "status": "passed",
    }
    (evidence / "node-test-summary.json").write_text(json.dumps(summary), encoding="utf-8")
    (evidence / "node-test.tap").write_text(
        "### tests/a.test.mjs\nTAP version 13\n# tests 1\n# pass 1\n# fail 0\n# skipped 0\n# todo 0\n"
        "### tests/b.test.js\nTAP version 13\n# tests 1\n# pass 1\n# fail 0\n# skipped 0\n# todo 0\n",
        encoding="utf-8",
    )
    module.verify_node_evidence(evidence, policy)
    for version in (True, 1.0):
        (evidence / "node-test-summary.json").write_text(
            json.dumps({**summary, "schema_version": version}), encoding="utf-8"
        )
        with pytest.raises(ValueError, match="Node test summary"):
            module.verify_node_evidence(evidence, policy)
    summary["per_file"].pop("tests/b.test.js")
    (evidence / "node-test-summary.json").write_text(json.dumps(summary), encoding="utf-8")
    with pytest.raises(ValueError, match="every declared"):
        module.verify_node_evidence(evidence, policy)


def test_runtime_attestation_binds_payload_and_all_execution_provenance(tmp_path: Path) -> None:
    """Catches replay across head/platform/attempt or post-capture evidence mutation."""
    module = load_module(VERIFY, "runtime_attestation_verifier")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    payload = b"proof\n"
    (evidence / "proof.txt").write_bytes(payload)
    context = {
        "profile": "python",
        "base_sha": "a" * 40,
        "head_sha": "b" * 40,
        "platform_sha": "c" * 40,
        "workflow_attempt": 3,
        "workflow_identity": {"repository_id": "44", "run_id": "741", "event_name": "pull_request"},
        "policy_digest": "d" * 64,
    }
    attestation = {
        "schema_version": 2,
        "status": "captured-after-target-exit",
        **context,
        "image_digest": "sha256:" + "e" * 64,
        "evidence_sha256": {"proof.txt": hashlib.sha256(payload).hexdigest()},
    }
    (evidence / "runtime-attestation.json").write_text(json.dumps(attestation), encoding="utf-8")
    module.verify_attestation(evidence, {"proof.txt"}, **context)

    for change in (
        {"head_sha": "f" * 40},
        {"workflow_attempt": 3.0},
        {"workflow_identity": {}},
        {"workflow_identity": {**context["workflow_identity"], "run_id": 741}},
        {"workflow_identity": {**context["workflow_identity"], "other": "1"}},
        {"schema_version": 1},
    ):
        candidate = {**attestation, **change}
        (evidence / "runtime-attestation.json").write_text(json.dumps(candidate), encoding="utf-8")
        with pytest.raises(ValueError, match=r"provenance|capture status"):
            module.verify_attestation(evidence, {"proof.txt"}, **context)

    legacy = {**attestation, "schema_version": 1}
    del legacy["workflow_identity"]
    (evidence / "runtime-attestation.json").write_text(json.dumps(legacy), encoding="utf-8")
    with pytest.raises(ValueError, match="schema"):
        module.verify_attestation(evidence, {"proof.txt"}, **context)

    (evidence / "runtime-attestation.json").write_text(json.dumps(attestation), encoding="utf-8")
    (evidence / "proof.txt").write_text("mutated\n", encoding="utf-8")
    with pytest.raises(ValueError, match="digest"):
        module.verify_attestation(evidence, {"proof.txt"}, **context)


@pytest.mark.parametrize(
    "record",
    [
        "",
        '<testcase classname="a" name="test_one"><failure/></testcase>',
        '<testcase classname="a" name="test_one"><skipped/></testcase>',
        '<testcase classname="a" name="test_one"/><testcase classname="a" name="test_two"/>',
    ],
)
def test_verifier_recounts_junit_outcomes(tmp_path: Path, record: str) -> None:
    verifier = load_module(VERIFY, "case_checks")
    report = tmp_path / "junit.xml"
    report.write_text(
        f'<testsuite tests="1" failures="0" errors="0" skipped="0">{record}</testsuite>', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="JUnit"):
        verifier._junit_results(report)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_verifier_junit_parser_refuses_document_types_in_all_encodings(
    tmp_path: Path,
    encoding: str,
) -> None:
    """Catches UTF-16 or parser-level DOCTYPE declarations in runtime JUnit evidence."""
    import xml.etree.ElementTree as ET

    verifier = load_module(VERIFY, f"junit_doctype_{encoding.replace('-', '_')}")
    raw = (
        f'<?xml version="1.0" encoding="{encoding}"?>'
        '<!DOCTYPE testsuite [<!ENTITY a "b">]>'
        '<testsuite tests="1" failures="0" errors="0" skipped="0">'
        '<testcase classname="a" name="test_one"/>'
        "</testsuite>"
    )
    report = tmp_path / "doctype.xml"
    report.write_text(raw, encoding=encoding)
    with pytest.raises(ValueError, match="JUnit"):
        verifier._junit_results(report)
    with pytest.raises(ValueError, match="document type"):
        ET.fromstring(raw.encode(encoding), parser=ET.XMLParser(target=verifier._NoDoctype()))


def test_verifier_checks_checkout_revision_and_clean_tree(tmp_path: Path) -> None:
    verifier = load_module(VERIFY, "platform_checkout")
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "script.py").write_text("pass", encoding="utf-8")
    subprocess.run(["git", "add", "script.py"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-m", "base"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()
    verifier.verify_platform_checkout(tmp_path, sha)
    with pytest.raises(ValueError, match="platform checkout"):
        verifier.verify_platform_checkout(tmp_path, "1" * 40)
    (tmp_path / "script.py").write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError, match="platform checkout"):
        verifier.verify_platform_checkout(tmp_path, sha)


def test_runtime_logs_are_not_forwarded(monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = load_module(RUNTIME, "runtime_streams")

    def record(command: list[str], **kwargs: Any) -> None:
        assert command == ["docker", "run"]
        assert kwargs["stdout"] == kwargs["stderr"] == kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["check"] is True

    monkeypatch.setattr(subprocess, "run", record)
    runtime._run(["docker", "run"])
    with pytest.raises(ValueError, match="image inspection"):
        runtime._run(["docker", "run"], capture_output=True)


@pytest.mark.parametrize(
    ("report", "blocks", "inodes", "valid"),
    [
        ("tmpfs rw,nosuid,nodev,noexec", 32768, 4096, True),
        ("tmpfs rw,nodev,nosuid", 32768, 4096, False),
        ("tmpfs rw,nosuid,nodev,noexec", 32769, 4096, False),
        ("tmpfs rw,nosuid,nodev,noexec", 32768, 4097, False),
        ("tmpfs rw,nosuid,nodev,noexec", 32768, 0, False),
        ("ext4 rw,nosuid,nodev,noexec", 32768, 4096, False),
    ],
)
def test_scratch_quota_checked_before_use(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, report: str, blocks: int, inodes: int, valid: bool
) -> None:
    runtime = load_module(RUNTIME, "scratch_quota")
    calls = []

    def record(command: list[str], **kwargs: Any) -> Any:
        calls.append(command)
        assert kwargs["check"] is True
        return subprocess.CompletedProcess(command, 0, stdout=report)

    fs = type("Volume", (), {"f_blocks": blocks, "f_frsize": 4096, "f_files": inodes})
    monkeypatch.setattr(runtime.os, "statvfs", lambda _path: fs, raising=False)
    monkeypatch.setattr(runtime.os, "getuid", lambda: 1001, raising=False)
    monkeypatch.setattr(subprocess, "run", record)
    path = tmp_path / "output"
    error = (
        pytest.raises(ValueError, match="runtime scratch")
        if not valid
        else pytest.raises(RuntimeError, match="test failure")
    )
    with error, runtime._scratch_mount(path, limit=runtime.OUTPUT_LIMIT, noexec=True):
        assert valid
        raise RuntimeError("test failure")
    assert len(calls) == 3
    assert calls[0][:4] == ["/usr/bin/sudo", "-n", "--", "/usr/bin/mount"]
    assert "size=134217728,nr_inodes=4096,uid=1001,mode=700,nodev,nosuid,noexec" in calls[0]
    assert calls[1][-2:] == ["--mountpoint", str(path)]
    assert calls[-1] == ["/usr/bin/sudo", "-n", "--", "/usr/bin/umount", "--", str(path)]


def test_runtime_extracts_only_bounded_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = load_module(RUNTIME, "extract")
    verifier = runtime._verifier_module()
    source = tmp_path / "source"
    source.mkdir()
    for name in verifier.NODE_EVIDENCE_FILES:
        (source / name).write_bytes(b"case")
    target = tmp_path / "extracted"
    runtime._extract_payload(source, target, verifier.NODE_EVIDENCE_FILES, verifier)
    (source / "node-test.tap").write_bytes(b"changed")
    assert (target / "node-test.tap").read_bytes() == b"case"
    monkeypatch.setattr(verifier, "MAX_BUNDLE_BYTES", 10)
    with pytest.raises(ValueError, match="oversized"):
        runtime._extract_payload(source, tmp_path / "bad", verifier.NODE_EVIDENCE_FILES, verifier)
    assert not (tmp_path / "bad").exists()
    (source / "node-test.tap").write_bytes(b"case")
    (source / "runtime-attestation.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="attestation"):
        runtime._extract_payload(source, tmp_path / "bad", verifier.NODE_EVIDENCE_FILES, verifier)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux mount lifecycle")
@pytest.mark.parametrize("fail_second", [False, True])
@pytest.mark.parametrize("profile", ["python", "powershell"])
def test_bounded_workspace_unwinds_mounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_second: bool, profile: str
) -> None:
    runtime = load_module(RUNTIME, "workspace_mounts")
    parent = tmp_path / "private"
    parent.mkdir()
    monkeypatch.setattr(runtime.tempfile, "mkdtemp", lambda **kw: str(parent))
    order = []

    def invoke(command: list[str], **kwargs: Any) -> None:
        action = Path(command[3]).name
        name = Path(command[-1]).name
        order.append((action, name))
        if fail_second and action == "mount" and name == "runtime-output":
            raise subprocess.CalledProcessError(1, command)

    def check(path: Path, *, limit: tuple[int, int], noexec: bool) -> None:
        assert limit == (runtime.OUTPUT_LIMIT if path.name == "runtime-output" else runtime.DEPENDENCY_LIMIT)
        assert noexec == (path.name == "runtime-output")

    monkeypatch.setattr(runtime, "_check_quota", check)
    monkeypatch.setattr(subprocess, "run", invoke)
    expected = subprocess.CalledProcessError if fail_second else RuntimeError
    with pytest.raises(expected), runtime._bounded_workspace(profile) as storage:
        assert not fail_second and storage == parent
        raise RuntimeError("interrupted")
    assert order == [("mount", "target-site"), ("mount", "runtime-output")] + (
        [] if fail_second else [("umount", "runtime-output")]
    ) + [("umount", "target-site")]
    assert not parent.exists()


@pytest.mark.parametrize("identifier", ["a" * 64, "unconfirmed", None])
def test_timeout_cleanup_targets_only_confirmed_container(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, identifier: str | None
) -> None:
    runtime = load_module(RUNTIME, "container_timeout")
    calls = []

    def invoke(command: list[str], *, timeout: int = 3600) -> None:
        calls.append(command)
        if command[1] == "run":
            path = Path(command[command.index("--cidfile") + 1])
            assert path.parent == tmp_path
            if identifier is not None:
                path.write_text(identifier, encoding="ascii")
            raise subprocess.TimeoutExpired(command, timeout)

    monkeypatch.setattr(runtime, "_run", invoke)
    valid = identifier == "a" * 64
    with pytest.raises(subprocess.TimeoutExpired if valid else ValueError):
        runtime._run_plan(
            [["docker", "run", "--rm", "image"]], tmp_path, deadline_ns=runtime.monotonic_ns() + 60 * 10**9
        )
    assert calls[1:] == ([["docker", "container", "rm", "--force", identifier]] if valid else [])
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("GITHUB_RUN_ID", "0"),
        ("GITHUB_RUN_ID", "+7"),
        ("GITHUB_RUN_ID", "7\n"),
        ("GITHUB_REPOSITORY_ID", "044"),
        ("GITHUB_REPOSITORY_ID", "1" * 21),
        ("GITHUB_RUN_ATTEMPT", "01"),
        ("GITHUB_RUN_ATTEMPT", "2"),
        ("GITHUB_EVENT_NAME", "pull_request_target"),
        ("GITHUB_EVENT_NAME", "workflow_dispatch"),
    ],
)
def test_runtime_identity_requires_complete_runner_fields(field: str, invalid: str) -> None:
    module = load_module(VERIFY, "runtime_identity_verifier")
    env = {
        "GITHUB_RUN_ID": "7",
        "GITHUB_REPOSITORY_ID": "44",
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_RUN_ATTEMPT": "1",
    }
    assert module.read_workflow_identity(env, 1) == {"repository_id": "44", "run_id": "7", "event_name": "pull_request"}
    with pytest.raises(ValueError):
        module.read_workflow_identity({**env, field: invalid}, 1)
    del env[field]
    with pytest.raises(ValueError):
        module.read_workflow_identity(env, 1)


@pytest.mark.parametrize("profile", ["baseline", "node", "powershell", "python", "critical-ml"])
def test_profile_attestation_separates_runs_and_checks_fixed_images(tmp_path: Path, profile: str) -> None:
    runner = load_module(RUNTIME, "attestation_runner")
    verifier = load_module(VERIFY, "attestation_verifier")
    identity = {"repository_id": "44", "run_id": "741", "event_name": "push"}
    context = {
        "profile": profile,
        "base_sha": "a" * 40,
        "head_sha": "b" * 40,
        "platform_sha": "c" * 40,
        "workflow_attempt": 1,
        "workflow_identity": identity,
        "policy_digest": "d" * 64,
    }
    fixed = {
        "node": runner._image_digest(runner.NODE_RUNTIME_IMAGE, deadline_ns=runner.monotonic_ns() + 60 * 10**9),
        "powershell": runner._image_digest(
            runner.POWERSHELL_RUNTIME_IMAGE, deadline_ns=runner.monotonic_ns() + 60 * 10**9
        ),
        "baseline": "sha256:" + hashlib.sha256(b"no-runtime-image\n").hexdigest(),
    }
    evidence = tmp_path / "output"
    (tmp_path / "proof.txt").write_bytes(b"proof")
    payload = {"proof.txt"}
    image = fixed.get(profile, "sha256:" + "e" * 64)
    runner._promote(
        deadline_ns=runner.monotonic_ns() + 60 * 10**9,
        scratch=tmp_path,
        evidence=evidence,
        payload_files=payload,
        image_digest=image,
        **context,
    )
    verifier.verify_attestation(evidence, payload, **context)
    for field, value in (("run_id", "742"), ("repository_id", "45"), ("event_name", "schedule")):
        changed = {**context, "workflow_identity": {**identity, field: value}}
        with pytest.raises(ValueError, match="provenance"):
            verifier.verify_attestation(evidence, payload, **changed)
    path = evidence / "runtime-attestation.json"
    changed_image = "sha256:" + "0" * 64 if profile in fixed else "unresolved"
    path.write_text(json.dumps({**json.loads(path.read_bytes()), "image_digest": changed_image}), encoding="utf-8")
    with pytest.raises(ValueError, match="image"):
        verifier.verify_attestation(evidence, payload, **context)


@pytest.mark.parametrize("profile", ["critical-ml", "python", "node", "powershell", "baseline"])
def test_promotion_budgets_the_complete_attested_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str
) -> None:
    runner = load_module(RUNTIME, "promotion_boundary")
    verifier = runner._verifier_module()
    monkeypatch.setattr(runner, "_verifier_module", lambda: verifier)
    payload = {
        "critical-ml": verifier.CRITICAL_EVIDENCE_FILES,
        "python": verifier.PYTHON_EVIDENCE_FILES,
        "node": verifier.NODE_EVIDENCE_FILES,
        "powershell": verifier.POWERSHELL_EVIDENCE_FILES,
        "baseline": verifier.BASELINE_EVIDENCE_FILES,
    }[profile]
    context = {
        "profile": profile,
        "base_sha": "a" * 40,
        "head_sha": "b" * 40,
        "platform_sha": "c" * 40,
        "workflow_attempt": 1,
        "workflow_identity": {"repository_id": "44", "run_id": "741", "event_name": "push"},
        "policy_digest": "d" * 64,
    }
    image = {
        "node": runner._image_digest(runner.NODE_RUNTIME_IMAGE, deadline_ns=runner.monotonic_ns() + 60 * 10**9),
        "powershell": runner._image_digest(
            runner.POWERSHELL_RUNTIME_IMAGE, deadline_ns=runner.monotonic_ns() + 60 * 10**9
        ),
        "baseline": "sha256:" + hashlib.sha256(b"no-runtime-image\n").hexdigest(),
    }.get(profile, "sha256:" + "e" * 64)
    source = tmp_path / "source"
    source.mkdir()
    for name in payload:
        (source / name).write_bytes(b"fixture")

    def promote(target: Path, seconds: int = 60) -> None:
        runner._promote(
            deadline_ns=runner.monotonic_ns() + seconds * 10**9,
            scratch=source,
            evidence=target,
            payload_files=payload,
            image_digest=image,
            **context,
        )

    expired = tmp_path / "expired"
    with pytest.raises(TimeoutError, match="deadline"):
        promote(expired, seconds=0)
    assert not list(expired.iterdir())

    sample = tmp_path / "sample"
    promote(sample)
    total = sum(path.stat().st_size for path in sample.iterdir())
    monkeypatch.setattr(verifier, "MAX_BUNDLE_BYTES", total)
    exact = tmp_path / "exact"
    exact.mkdir()
    promote(exact)
    assert verifier.verify_attestation(exact, payload, **context) == image
    with pytest.raises(ValueError, match="start empty"):
        promote(exact)
    assert verifier.verify_attestation(exact, payload, **context) == image

    (source / sorted(payload)[0]).write_bytes(b"fixture!")
    verifier.validate_bundle(source, payload)
    overflow = tmp_path / "overflow"
    with pytest.raises(ValueError, match="oversized"):
        promote(overflow)
    assert not overflow.exists() or not list(overflow.iterdir())

    monkeypatch.setattr(verifier, "MAX_BUNDLE_BYTES", total + 100)
    monkeypatch.setattr(verifier, "MAX_FILE_BYTES", (exact / "runtime-attestation.json").stat().st_size - 1)
    with pytest.raises(ValueError, match="oversized"):
        promote(overflow)
    assert not overflow.exists() or not list(overflow.iterdir())


@pytest.mark.parametrize("stamp", ["", "0", "-1", "01", "5.0", "1_000", " 15", "15\n", "2000000001", "9" * 100])
def test_runtime_clock_rejects_bad_start(stamp: str, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = load_module(RUNTIME, "runtime_bad_clock")
    monkeypatch.setattr(runner, "monotonic_ns", lambda: 2_000_000_000)
    with pytest.raises(ValueError, match="start"):
        runner._runtime_deadline(stamp)


def test_runtime_plan_charges_setup_and_build_before_container_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = load_module(RUNTIME, "runtime_budget")
    start = 100
    elapsed = 4 * 60
    monkeypatch.setattr(runner, "monotonic_ns", lambda: (start + elapsed) * 10**9)
    deadline = runner._runtime_deadline(str(start * 10**9))
    calls = []
    cid = "b" * 64

    def invoke(command: list[str], *, timeout: int = 3600) -> None:
        nonlocal elapsed
        calls.append((command[1], timeout))
        if command[1] == "build":
            elapsed += 59 * 60
        elif command[1] == "run":
            (tmp_path / "step-1.cid").write_text(cid, encoding="ascii")
            elapsed += timeout
            raise subprocess.TimeoutExpired(command, timeout)
        else:
            assert command == ["docker", "container", "rm", "--force", cid]

    monkeypatch.setattr(runner, "_run", invoke)
    plan = [["docker", "build"], *[["docker", "run", "--rm", "image"]] * 4]
    with pytest.raises(subprocess.TimeoutExpired):
        runner._run_plan(plan, tmp_path, deadline_ns=deadline)
    assert calls == [("build", 3600), ("run", 17 * 60), ("container", 30)]
    assert elapsed == 80 * 60
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("left", [0, -1, 999_999_999, 1_000_000_000])
def test_runtime_deadline_rejects_expired_or_late_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, left: int
) -> None:
    runner = load_module(RUNTIME, "runtime_expiry")
    now = 5_000_000_000
    monkeypatch.setattr(runner, "monotonic_ns", lambda: now)
    calls = []

    def invoke(command: list[str], *, timeout: int = 3600) -> None:
        nonlocal now
        calls.append(timeout)
        now += 1_000_000_000

    monkeypatch.setattr(runner, "_run", invoke)
    with pytest.raises(TimeoutError, match="deadline"):
        runner._run_plan([["docker", "run", "--rm", "image"]], tmp_path, deadline_ns=now + left)
    assert calls == ([1] if left == 1_000_000_000 else [])


def test_runtime_clock_precedes_setup_and_upload_requires_success() -> None:
    workflows = sorted((ROOT / ".github/workflows").glob("merge-gate-*.yml"))
    assert len(workflows) == 5
    for path in [*workflows, ROOT / "templates/pre-release/protected-validation-v1.yml"]:
        jobs = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]
        job = jobs["runtime-evidence" if path in workflows else "runtime"]
        assert job["timeout-minutes"] == 90
        clock, *_, run, upload = job["steps"]
        assert clock["id"] == "runtime_clock"
        assert "time.monotonic_ns()" in clock["run"] and '"$GITHUB_OUTPUT"' in clock["run"]
        assert run["env"]["RUNTIME_STARTED_NS"] == "${{ steps.runtime_clock.outputs.started_ns }}"
        assert '--started-ns "$RUNTIME_STARTED_NS"' in run["run"]
        assert upload["uses"].startswith("actions/upload-artifact@")
        assert "if" not in upload and "continue-on-error" not in run


@pytest.mark.parametrize(("seconds", "expected"), [(1, 1), (60, 60), (300, 60), (0, None)])
def test_image_inspection_respects_remaining_runtime(
    seconds: int, expected: int | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = load_module(RUNTIME, "inspection_budget")
    monkeypatch.setattr(runner, "monotonic_ns", lambda: 10**9)
    deadline = (1 + seconds) * 10**9
    calls = []
    digest = "sha256:" + "c" * 64

    def inspect(command: list[str], *, timeout: int, capture_output: bool) -> subprocess.CompletedProcess[str]:
        assert capture_output and command[:3] == ["docker", "image", "inspect"]
        calls.append(timeout)
        return subprocess.CompletedProcess(command, 0, stdout=digest)

    monkeypatch.setattr(runner, "_run", inspect)
    if expected is None:
        with pytest.raises(TimeoutError, match="deadline"):
            runner._image_digest(runner.PYTHON_RUNTIME_IMAGE, deadline_ns=deadline)
        assert not calls
    else:
        assert runner._image_digest(runner.PYTHON_RUNTIME_IMAGE, deadline_ns=deadline) == digest
        assert calls == [expected]


def test_extract_payload_enforces_descriptor_bounds_against_toctou_swaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Catches directory, hardlink, symlink, or size swaps between validate_bundle and read."""
    runtime = load_module(RUNTIME, "extract_toctou")
    verifier = runtime._verifier_module()
    source = tmp_path / "source"
    source.mkdir()
    for name in verifier.NODE_EVIDENCE_FILES:
        (source / name).write_bytes(b"case")

    # Simulate validate_bundle passing before a TOCTOU swap replaces one file.
    real_validate = verifier.validate_bundle

    def swap_with_dir(root: Path, files: set[str]) -> None:
        if root == source:
            (source / "node-test.tap").unlink()
            (source / "node-test.tap").mkdir()
            return
        real_validate(root, files)

    monkeypatch.setattr(verifier, "validate_bundle", swap_with_dir)
    dest = tmp_path / "dest-dir"
    with pytest.raises(ValueError, match="non-regular"):
        runtime._extract_payload(source, dest, verifier.NODE_EVIDENCE_FILES, verifier)
    assert not dest.exists()

    # Restore regular file, then test hardlink swap after validate_bundle.
    (source / "node-test.tap").rmdir()
    (source / "node-test.tap").write_bytes(b"case")
    hardlink = tmp_path / "extra-link"

    def swap_with_hardlink(root: Path, files: set[str]) -> None:
        if root == source:
            os.link(source / "node-test.tap", hardlink)
            return
        real_validate(root, files)

    monkeypatch.setattr(verifier, "validate_bundle", swap_with_hardlink)
    dest_hl = tmp_path / "dest-hl"
    try:
        with pytest.raises(ValueError, match="non-regular"):
            runtime._extract_payload(source, dest_hl, verifier.NODE_EVIDENCE_FILES, verifier)
        assert not dest_hl.exists()
    finally:
        hardlink.unlink(missing_ok=True)

    # Test file growth beyond MAX_FILE_BYTES after validate_bundle.
    monkeypatch.setattr(verifier, "MAX_FILE_BYTES", 6)

    def grow_file(root: Path, files: set[str]) -> None:
        if root == source:
            (source / "node-test.tap").write_bytes(b"0123456789")
            return
        real_validate(root, files)

    monkeypatch.setattr(verifier, "validate_bundle", grow_file)
    dest_grow = tmp_path / "dest-grow"
    with pytest.raises(ValueError, match="exceeded"):
        runtime._extract_payload(source, dest_grow, verifier.NODE_EVIDENCE_FILES, verifier)
    assert not dest_grow.exists()

    # Test symlink swap after validate_bundle on POSIX (O_NOFOLLOW).
    if hasattr(os, "O_NOFOLLOW"):
        secret = tmp_path / "host-secret.txt"
        secret.write_bytes(b"top")
        (source / "node-test.tap").write_bytes(b"case")

        def swap_with_symlink(root: Path, files: set[str]) -> None:
            if root == source:
                (source / "node-test.tap").unlink()
                (source / "node-test.tap").symlink_to(secret)
                return
            real_validate(root, files)

        monkeypatch.setattr(verifier, "validate_bundle", swap_with_symlink)
        dest_sym = tmp_path / "dest-sym"
        with pytest.raises(ValueError, match="non-regular"):
            runtime._extract_payload(source, dest_sym, verifier.NODE_EVIDENCE_FILES, verifier)
        assert not dest_sym.exists()
        assert secret.read_bytes() == b"top"
        (source / "node-test.tap").unlink()

    # Interruption during atomic sibling staging cleans up temporary directory without exposing dest.
    (source / "node-test.tap").write_bytes(b"case")
    assert not (source / "node-test.tap").is_symlink()
    monkeypatch.setattr(verifier, "validate_bundle", real_validate)
    dest_int = tmp_path / "dest-int"

    def interrupt_publish(_staged: Path, _destination: Path, *, error_message: str) -> None:
        assert error_message
        raise KeyboardInterrupt("simulated interrupt")

    monkeypatch.setattr(runtime, "_publish_directory_exclusive", interrupt_publish)
    with pytest.raises(KeyboardInterrupt):
        runtime._extract_payload(source, dest_int, verifier.NODE_EVIDENCE_FILES, verifier)
    assert not dest_int.exists()
    assert not list(tmp_path.glob(".dest-int-*"))


def _build_node_manager_fixture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    runtime: ModuleType,
    selector: str,
    *,
    extra_entries: dict[str, bytes] | None = None,
    symlink_member: str | None = None,
) -> tuple[Path, Path | None, ModuleType]:
    """Build a synthetic verified manager archive matching verify_node_manager.PINS."""
    import base64
    import io
    import tarfile

    nm = runtime._node_manager_module()
    pin = nm.PINS[selector]
    manifest = {"name": pin.package, "version": pin.version, "bin": {pin.manager: pin.entry}}
    entry_bytes = b"console.log('fixture manager');\n"
    members: dict[str, bytes] = {
        "package/package.json": json.dumps(manifest).encode("utf-8"),
        f"package/{pin.entry}": entry_bytes,
    }
    if pin.manager == "pnpm":
        members["package/dist/pnpm.cjs"] = b"// pnpm bundle fixture\n"
    if extra_entries:
        members.update(extra_entries)

    archive = tmp_path / f"{pin.manager}-{pin.version}.tgz"
    with tarfile.open(archive, "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        if symlink_member is not None:
            link_info = tarfile.TarInfo(symlink_member)
            link_info.type = tarfile.SYMTYPE
            link_info.linkname = "/etc/passwd"
            tar.addfile(link_info)

    raw = archive.read_bytes()
    digest = hashlib.sha512(raw).digest()
    patched_pin = pin._replace(integrity="sha512-" + base64.b64encode(digest).decode("ascii"))
    monkeypatch.setitem(nm.PINS, selector, patched_pin)
    monkeypatch.setattr(nm, "verify_signature", lambda _pin: None)
    monkeypatch.setattr(runtime, "_node_manager_module", lambda: nm)

    script: Path | None = None
    if pin.manager == "yarn":
        script = tmp_path / "yarn.js"
        script.write_bytes(entry_bytes)
    return archive, script, nm


@pytest.mark.parametrize(
    ("manager", "version", "entry"),
    [("pnpm", "10.4.1", "bin/pnpm.cjs"), ("pnpm", "11.25.0", "bin/pnpm.mjs"), ("yarn", "4.7.0", "bin/yarn.js")],
)
def test_node_runtime_plan_stages_verified_offline_manager_without_corepack(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    manager: str,
    version: str,
    entry: str,
) -> None:
    """Proves verified pnpm/yarn archives mount read-only and never invoke Corepack."""
    runtime = load_module(RUNTIME, f"offline_mgr_{manager}_{version.replace('.', '_')}")
    selector = f"{manager}@{version}"
    archive, script, _nm = _build_node_manager_fixture(tmp_path, monkeypatch, runtime, selector)

    target = tmp_path / "target"
    platform = tmp_path / "platform"
    target.mkdir()
    platform.mkdir()
    lock = {"pnpm": "pnpm-lock.yaml", "yarn": "yarn.lock"}[manager]
    (target / "package.json").write_text(
        json.dumps({"name": "@demo/example", "packageManager": selector}),
        encoding="utf-8",
    )
    (target / lock).write_text(
        (
            "lockfileVersion: '9.0'\n"
            if manager == "pnpm"
            else (
                "__metadata:\n"
                "  version: 8\n"
                "  cacheKey: 10c0\n\n"
                '"@demo/example@workspace:.":\n'
                "  version: 0.0.0-use.local\n"
                '  resolution: "@demo/example@workspace:."\n'
                "  dependencies:\n"
                '    is-number: "npm:7.0.0"\n'
                "  languageName: unknown\n"
                "  linkType: soft\n\n"
                '"is-number@npm:7.0.0":\n'
                "  version: 7.0.0\n"
                '  resolution: "is-number@npm:7.0.0"\n'
                "  languageName: node\n"
                "  linkType: hard\n"
            )
        ),
        encoding="utf-8",
    )
    helper_script = target / "scripts" / "helper.sh"
    helper_script.parent.mkdir(parents=True)
    helper_script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    plain_data = target / "scripts" / "data.txt"
    plain_data.write_text("plain\n", encoding="utf-8")
    if sys.platform == "linux":
        helper_script.chmod(0o700)
        plain_data.chmod(0o600)
    policy = {
        "version": 1,
        "adapter": "node-test",
        "test_files": ["tests/example.test.mjs"],
        "unexpected_skip_policy": "fail",
    }
    fake_verifier = type("Verifier", (), {"load_node_policy_from_base": staticmethod(lambda _t, _b: policy)})
    monkeypatch.setattr(runtime, "_verifier_module", lambda: fake_verifier)
    monkeypatch.setattr(runtime, "_has_committed_entry", lambda *_args: False)

    plan, selected = runtime.node_runtime_plan(
        storage=tmp_path / "storage",
        target=target,
        platform=platform,
        evidence=tmp_path / "work" / "evidence",
        base_sha="a" * 40,
        node_manager_archive=archive,
        node_manager_script=script,
    )
    assert selected == policy
    assert len(plan) == 4
    expected_entry = f"/opt/ci-node-manager/{entry}"
    # Step 0: networkless verification of staged manager.
    assert "--network\0none" in "\0".join(plan[0])
    assert "dst=/opt/ci-node-manager,readonly" in "\0".join(plan[0])
    assert expected_entry in "\0".join(plan[0])
    # Steps 1 & 2: networked install & audit invoke staged manager directly, never Corepack.
    for step in (plan[1], plan[2]):
        joined = "\0".join(step)
        assert "--network\0bridge" in joined
        assert "dst=/opt/ci-node-manager,readonly" in joined
        assert f"node\0{expected_entry}" in joined
        assert "corepack" not in joined.lower()
        assert str(archive) not in joined
    if manager == "pnpm":
        assert "--frozen-lockfile" in plan[1] and "--ignore-scripts" in plan[1]
        assert "audit" in plan[2] and "--audit-level=low" in plan[2]
    else:
        assert "--immutable" in plan[1]
        assert "--all" in plan[2] and "--recursive" in plan[2] and "--severity=low" in plan[2]
        assert (tmp_path / "storage" / "node-build" / "data" / ".yarnrc.yml").is_file()
    # Step 3: test container runs offline without manager mount, using disposable target view.
    assert "--network\0none" in "\0".join(plan[3])
    assert "/opt/ci-node-manager" not in "\0".join(plan[3])
    target_view = tmp_path / "storage" / "node-build" / "target-view"
    assert any(f"src={target_view.resolve()},dst=/workspace/target,readonly" in arg for arg in plan[3])
    assert (target_view / "node_modules").is_dir() and list((target_view / "node_modules").iterdir()) == []
    assert not (target / "node_modules").exists()
    if sys.platform == "linux":
        staged_mgr = tmp_path / "work" / "verified-node-manager"
        assert stat.S_IMODE(staged_mgr.stat().st_mode) == 0o755
        assert stat.S_IMODE((staged_mgr / "package.json").stat().st_mode) == 0o644
        assert stat.S_IMODE((target_view / "node_modules").stat().st_mode) == 0o755
        assert stat.S_IMODE((target_view / "scripts" / "helper.sh").stat().st_mode) == 0o755
        assert stat.S_IMODE((target_view / "scripts" / "data.txt").stat().st_mode) == 0o644

    # Nested node_modules in standalone target must fail closed and clean up staging temp dirs.
    nested_nm = target / "tests" / "node_modules"
    nested_nm.mkdir(parents=True)
    nested_storage = tmp_path / "storage_nested_nm"
    with pytest.raises(ValueError, match="pre-existing node_modules"):
        runtime.node_runtime_plan(
            storage=nested_storage,
            target=target,
            platform=platform,
            evidence=tmp_path / "work_nested_nm" / "evidence",
            base_sha="a" * 40,
            node_manager_archive=archive,
            node_manager_script=script,
        )
    assert not (nested_storage / "node-build" / "target-view").exists()
    assert not list((nested_storage / "node-build").glob(".target-view-*"))
    nested_nm.rmdir()
    (target / "tests").rmdir()


def test_stage_node_manager_rejects_tampered_traversal_symlink_and_wrong_profile_args(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches tar traversal, tar symlinks, digest mismatch, and mismatched CLI options."""
    runtime = load_module(RUNTIME, "stage_mgr_rejects")

    # Symlink member inside pnpm tarball must fail and clean up destination.
    (tmp_path / "sym").mkdir()
    sym_archive, _, _ = _build_node_manager_fixture(
        tmp_path / "sym",
        monkeypatch,
        runtime,
        "pnpm@10.4.1",
        symlink_member="package/bin/evil",
    )
    dest_sym = tmp_path / "staged-sym"
    with pytest.raises(ValueError, match="non-regular"):
        runtime._stage_node_manager("pnpm@10.4.1", sym_archive, dest_sym)
    assert not dest_sym.exists()

    # Path traversal member inside pnpm tarball must fail and clean up destination.
    (tmp_path / "trav").mkdir()
    trav_archive, _, _ = _build_node_manager_fixture(
        tmp_path / "trav",
        monkeypatch,
        runtime,
        "pnpm@10.4.1",
        extra_entries={"package/../escape.js": b"bad"},
    )
    dest_trav = tmp_path / "staged-trav"
    with pytest.raises(ValueError, match="unsafe member path"):
        runtime._stage_node_manager("pnpm@10.4.1", trav_archive, dest_trav)
    assert not dest_trav.exists()

    # Tampered archive digest must fail.
    (tmp_path / "bad").mkdir()
    bad_archive, _, _ = _build_node_manager_fixture(tmp_path / "bad", monkeypatch, runtime, "pnpm@10.4.1")
    raw = bad_archive.read_bytes()
    bad_archive.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    with pytest.raises(ValueError, match="digest"):
        runtime._stage_node_manager("pnpm@10.4.1", bad_archive, tmp_path / "staged-bad")

    # Extra script rejected for pnpm; missing script rejected for yarn.
    extra_script = tmp_path / "extra.js"
    extra_script.write_bytes(b"x")
    with pytest.raises(ValueError, match="unexpected separate executable"):
        runtime._stage_node_manager("pnpm@10.4.1", bad_archive, tmp_path / "s1", script=extra_script)
    with pytest.raises(ValueError, match="Yarn script"):
        runtime._stage_node_manager("yarn@4.7.0", bad_archive, tmp_path / "s2", script=None)

    # Member count bound must accommodate real pnpm@10.4.1 (1,214 files) and fail closed above limit.
    # (_build_node_manager_fixture populates 3 default files for pnpm: package.json, bin/pnpm.cjs, dist/pnpm.cjs.)
    (tmp_path / "sized").mkdir()
    sized_extras = {f"package/dist/f{idx:04d}.js": b"0" for idx in range(1_211)}
    sized_archive, _, _ = _build_node_manager_fixture(
        tmp_path / "sized",
        monkeypatch,
        runtime,
        "pnpm@10.4.1",
        extra_entries=sized_extras,
    )
    dest_sized = tmp_path / "staged-sized"
    staged_sized, _, _, _ = runtime._stage_node_manager("pnpm@10.4.1", sized_archive, dest_sized)
    assert (staged_sized / "dist" / "f1210.js").is_file()

    (tmp_path / "over_limit").mkdir()
    over_extras = {f"package/dist/f{idx:04d}.js": b"0" for idx in range(runtime.NODE_MANAGER_MAX_FILES - 2)}
    over_archive, _, _ = _build_node_manager_fixture(
        tmp_path / "over_limit",
        monkeypatch,
        runtime,
        "pnpm@10.4.1",
        extra_entries=over_extras,
    )
    dest_over = tmp_path / "staged-over"
    with pytest.raises(ValueError, match="member count limit"):
        runtime._stage_node_manager("pnpm@10.4.1", over_archive, dest_over)
    assert not dest_over.exists()
    assert not list(tmp_path.glob(".staged-over-*"))

    # Archive rejected for npm and for non-node profiles in execute().
    with pytest.raises(ValueError, match="only valid for Node"):
        runtime.execute(
            started_ns=str(runtime.monotonic_ns()),
            target=tmp_path,
            platform=ROOT,
            evidence=tmp_path / "ev",
            profile="python",
            base_sha="a" * 40,
            head_sha="b" * 40,
            platform_sha="c" * 40,
            workflow_attempt=1,
            node_manager_archive=bad_archive,
        )
    with pytest.raises(ValueError, match="requires a verified manager archive"):
        runtime.execute(
            started_ns=str(runtime.monotonic_ns()),
            target=tmp_path,
            platform=ROOT,
            evidence=tmp_path / "ev2",
            profile="node",
            base_sha="a" * 40,
            head_sha="b" * 40,
            platform_sha="c" * 40,
            workflow_attempt=1,
            node_manager_script=extra_script,
        )


@pytest.mark.parametrize(
    ("selector", "entry"),
    [("pnpm@10.4.1", "bin/pnpm.cjs"), ("pnpm@11.25.0", "bin/pnpm.mjs")],
)
def test_node_runtime_plan_validates_and_stages_pnpm_workspace_with_verified_archive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    selector: str,
    entry: str,
) -> None:
    """Proves pnpm workspace uses verify_pnpm_workspace when a verified archive is supplied."""
    runtime = load_module(RUNTIME, f"pnpm_ws_runtime_{selector.replace('@', '_').replace('.', '_')}")
    archive_dir = tmp_path / "mgr"
    archive_dir.mkdir()
    archive, _, _ = _build_node_manager_fixture(archive_dir, monkeypatch, runtime, selector)

    repo = tmp_path / "workspace"
    repo.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "-c", "commit.gpgsign=false", *args],
            cwd=repo,
            env=env,
            text=True,
            timeout=30,
        ).strip()

    git("init", "-q")
    git("config", "core.autocrlf", "false")
    sri = "sha512-" + "A" * 86 + "=="
    files = {
        "pnpm-workspace.yaml": "packages:\n  - apps/*\n  - packages/*\n",
        "package.json": json.dumps(
            {
                "name": "root",
                "packageManager": selector,
                "devDependencies": {"vitest": "4.1.12"},
            }
        )
        + "\n",
        "packages/lib/package.json": json.dumps({"name": "@sample/lib"}) + "\n",
        "apps/app/package.json": json.dumps(
            {"name": "app", "dependencies": {"@sample/lib": "workspace:*", "external": "1.2.3"}}
        )
        + "\n",
        "pnpm-lock.yaml": (
            "lockfileVersion: '9.0'\n"
            "settings:\n"
            "  excludeLinksFromLockfile: false\n"
            "importers:\n"
            "  .:\n"
            "    devDependencies:\n"
            "      vitest:\n"
            "        specifier: 4.1.12\n"
            "        version: 4.1.12\n"
            "  packages/lib: {}\n"
            "  apps/app:\n"
            "    dependencies:\n"
            "      '@sample/lib':\n"
            "        specifier: 'workspace:*'\n"
            "        version: 'link:../../packages/lib'\n"
            "      external:\n"
            "        specifier: 1.2.3\n"
            "        version: 1.2.3\n"
            "packages:\n"
            "  external@1.2.3:\n"
            f"    resolution: {{integrity: {sri}}}\n"
            "  vitest@4.1.12:\n"
            f"    resolution: {{integrity: {runtime.VITEST_INTEGRITY}}}\n"
            "snapshots:\n"
            "  external@1.2.3: {}\n"
            "  vitest@4.1.12: {}\n"
        ),
    }
    for rel, text in files.items():
        dest = repo / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "valid pnpm workspace")
    sha = git("rev-parse", "HEAD")

    vitest_policy = {
        "version": 2,
        "adapter": "vitest",
        "test_files": [],
        "vitest_files": {"apps/app/sample.test.ts": 1},
        "unexpected_skip_policy": "fail",
    }
    fake_verifier = type("Verifier", (), {"load_node_policy_from_base": staticmethod(lambda _t, _b: vitest_policy)})
    monkeypatch.setattr(runtime, "_verifier_module", lambda: fake_verifier)

    # Without verified archive, pnpm workspace stays blocked.
    with pytest.raises(ValueError, match="digest-bound"):
        runtime.node_runtime_plan(
            storage=tmp_path / "st0",
            target=repo,
            platform=ROOT,
            evidence=tmp_path / "w0" / "evidence",
            base_sha=sha,
            head_sha=sha,
        )

    # Without head_sha, pnpm workspace fails closed.
    with pytest.raises(ValueError, match="head_sha"):
        runtime.node_runtime_plan(
            storage=tmp_path / "st1",
            target=repo,
            platform=ROOT,
            evidence=tmp_path / "w1" / "evidence",
            base_sha=sha,
            node_manager_archive=archive,
        )

    # With verified archive + exact SHAs, workspace validates, checks Vitest pin, and stages all member manifests.
    plan, selected = runtime.node_runtime_plan(
        storage=tmp_path / "st2",
        target=repo,
        platform=ROOT,
        evidence=tmp_path / "w2" / "evidence",
        base_sha=sha,
        head_sha=sha,
        node_manager_archive=archive,
    )
    assert selected == vitest_policy
    assert len(plan) == 5
    expected_entry = f"/opt/ci-node-manager/{entry}"
    assert expected_entry in "\0".join(plan[0])
    assert f"node\0{expected_entry}" in "\0".join(plan[1])
    assert f"node\0{expected_entry}" in "\0".join(plan[2])
    staged_root = tmp_path / "st2" / "node-build" / "data"
    for rel in files:
        assert (staged_root / rel).is_file()
    assert (staged_root / "node_modules").is_dir()
    assert (staged_root / "apps" / "app" / "node_modules").is_dir()
    assert (staged_root / "packages" / "lib" / "node_modules").is_dir()
    assert any(arg.endswith("dst=/workspace/target/apps/app/node_modules,readonly") for arg in plan[-1])
    assert any(arg.endswith("dst=/workspace/target/packages/lib/node_modules,readonly") for arg in plan[-1])
    # Disposable read-only target view pre-creates empty mount destinations without mutating repo.
    target_view = tmp_path / "st2" / "node-build" / "target-view"
    assert any(f"src={target_view.resolve()},dst=/workspace/target,readonly" in arg for arg in plan[-1])
    assert not (target_view / ".git").exists()
    for mount_point in (
        target_view / "node_modules",
        target_view / "apps" / "app" / "node_modules",
        target_view / "packages" / "lib" / "node_modules",
    ):
        assert mount_point.is_dir() and list(mount_point.iterdir()) == []
        if sys.platform == "linux":
            assert stat.S_IMODE(mount_point.stat().st_mode) == 0o755
    assert not (repo / "node_modules").exists()
    assert not (repo / "apps" / "app" / "node_modules").exists()
    assert not (repo / "packages" / "lib" / "node_modules").exists()
    if sys.platform == "linux":
        assert stat.S_IMODE(staged_root.stat().st_mode) == 0o777
        assert stat.S_IMODE((staged_root / "node_modules").stat().st_mode) == 0o777
        assert stat.S_IMODE((staged_root / "apps").stat().st_mode) == 0o777
        assert stat.S_IMODE((staged_root / "apps" / "app").stat().st_mode) == 0o777
        assert stat.S_IMODE((staged_root / "apps" / "app" / "node_modules").stat().st_mode) == 0o777
        assert stat.S_IMODE((staged_root / "packages" / "lib").stat().st_mode) == 0o777
        assert stat.S_IMODE((staged_root / "packages" / "lib" / "node_modules").stat().st_mode) == 0o777
        assert stat.S_IMODE((staged_root / "apps" / "app" / "package.json").stat().st_mode) == 0o644
    assert all("corepack" not in "\0".join(step).lower() for step in plan)
    assert "--frozen-lockfile" in plan[1] and "--ignore-scripts" in plan[1]

    # Working-tree drift vs committed head_sha must fail closed.
    (repo / "apps/app/package.json").write_text('{"name":"drifted"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="differs from committed head"):
        runtime.node_runtime_plan(
            storage=tmp_path / "st3",
            target=repo,
            platform=ROOT,
            evidence=tmp_path / "w3" / "evidence",
            base_sha=sha,
            head_sha=sha,
            node_manager_archive=archive,
        )
    (repo / "apps/app/package.json").write_text(files["apps/app/package.json"], encoding="utf-8")

    # Mismatched Vitest integrity in pnpm-lock.yaml must fail closed.
    bad_lock = files["pnpm-lock.yaml"].replace(runtime.VITEST_INTEGRITY, sri)
    (repo / "pnpm-lock.yaml").write_text(bad_lock, encoding="utf-8")
    git("add", "pnpm-lock.yaml")
    git("commit", "-qm", "bad vitest integrity")
    bad_sha = git("rev-parse", "HEAD")
    with pytest.raises(ValueError, match="integrity pin"):
        runtime.node_runtime_plan(
            storage=tmp_path / "st4",
            target=repo,
            platform=ROOT,
            evidence=tmp_path / "w4" / "evidence",
            base_sha=sha,
            head_sha=bad_sha,
            node_manager_archive=archive,
        )

    # Valid packages record without root importer reference, or with peer-suffixed valid version.
    peer_suffixed_lock = files["pnpm-lock.yaml"].replace(
        "        version: 4.1.12\n",
        "        version: '4.1.12(external@1.2.3)'\n",
    )
    runtime._check_pnpm_vitest_pin(runtime._pnpm_workspace_module()._yaml(peer_suffixed_lock.encode("utf-8")))
    unreferenced_lock = {
        "importers": {".": {}, "apps/app": {"devDependencies": {"vitest": {"version": "4.1.12"}}}},
        "packages": {f"vitest@{runtime.VITEST_VERSION}": {"resolution": {"integrity": runtime.VITEST_INTEGRITY}}},
    }
    with pytest.raises(ValueError, match="integrity pin"):
        runtime._check_pnpm_vitest_pin(unreferenced_lock)
    for bad_vitest_ver in ("4.1.11", "4.1.12(", "4.1.12(bad)", "4.1.12(external@1.2.3"):
        bad_importer_lock = {
            "importers": {
                ".": {"devDependencies": {"vitest": {"version": bad_vitest_ver}}},
            },
            "packages": {f"vitest@{runtime.VITEST_VERSION}": {"resolution": {"integrity": runtime.VITEST_INTEGRITY}}},
        }
        with pytest.raises(ValueError, match="integrity pin"):
            runtime._check_pnpm_vitest_pin(bad_importer_lock)

    mismatched_importer_lock = {
        "importers": {
            ".": {"devDependencies": {"vitest": {"version": "4.1.12"}}},
            "apps/app": {"devDependencies": {"vitest": {"version": "4.1.11"}}},
        },
        "packages": {f"vitest@{runtime.VITEST_VERSION}": {"resolution": {"integrity": runtime.VITEST_INTEGRITY}}},
    }
    with pytest.raises(ValueError, match="integrity pin"):
        runtime._check_pnpm_vitest_pin(mismatched_importer_lock)

    # Git tree lookup failure (e.g. missing base revision) must fail closed, never treat as absent.
    with pytest.raises(ValueError, match="protected Git tree check failed"):
        runtime._has_committed_entry(repo, "f" * 40, "pnpm-workspace.yaml")

    # Removing a protected base patch must still trigger compare_patches even when candidate has zero patches.
    git("reset", "--hard", sha)
    ws_mod = runtime._pnpm_workspace_module()
    patch_calls: list[tuple[str, str]] = []
    real_compare_patches = ws_mod.compare_patches

    def fake_compare_patches(base_files: dict[str, bytes], cand_files: dict[str, bytes]) -> int:
        patch_calls.append(("called", "drift"))
        raise ValueError("active patch drift")

    monkeypatch.setattr(ws_mod, "compare_patches", fake_compare_patches)
    monkeypatch.setattr(runtime, "_pnpm_workspace_module", lambda: ws_mod)
    (repo / "README.md").write_text("distinct head commit\n", encoding="utf-8")
    git("add", "README.md")
    git("commit", "-qm", "distinct head without patches")
    distinct_head = git("rev-parse", "HEAD")
    with pytest.raises(ValueError, match="active patch drift"):
        runtime.node_runtime_plan(
            storage=tmp_path / "st_patch",
            target=repo,
            platform=ROOT,
            evidence=tmp_path / "w_patch" / "evidence",
            base_sha=sha,
            head_sha=distinct_head,
            node_manager_archive=archive,
        )
    assert patch_calls == [("called", "drift")]
    monkeypatch.setattr(ws_mod, "compare_patches", real_compare_patches)

    # Removing pnpm-workspace.yaml to downgrade a protected base workspace to standalone must fail closed.
    git("reset", "--hard", sha)
    (repo / "pnpm-workspace.yaml").unlink()
    (repo / "package.json").write_text(
        json.dumps({"name": "root", "packageManager": selector}) + "\n",
        encoding="utf-8",
    )
    (repo / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "remove protected pnpm workspace")
    removed_ws_head = git("rev-parse", "HEAD")
    with pytest.raises(ValueError, match="protected pnpm workspace cannot be removed"):
        runtime.node_runtime_plan(
            storage=tmp_path / "st_rmws",
            target=repo,
            platform=ROOT,
            evidence=tmp_path / "w_rmws" / "evidence",
            base_sha=sha,
            head_sha=removed_ws_head,
            node_manager_archive=archive,
        )

    # Pre-existing root or member node_modules in candidate target must fail closed.
    git("reset", "--hard", sha)
    (repo / "node_modules").mkdir()
    with pytest.raises(ValueError, match="pre-existing root node_modules"):
        runtime.node_runtime_plan(
            storage=tmp_path / "st_root_nm",
            target=repo,
            platform=ROOT,
            evidence=tmp_path / "w_root_nm" / "evidence",
            base_sha=sha,
            head_sha=sha,
            node_manager_archive=archive,
        )
    assert not (tmp_path / "st_root_nm" / "node-build" / "target-view").exists()
    (repo / "node_modules").rmdir()

    (repo / "apps" / "app" / "node_modules").mkdir()
    with pytest.raises(ValueError, match="pre-existing node_modules"):
        runtime.node_runtime_plan(
            storage=tmp_path / "st_mem_nm",
            target=repo,
            platform=ROOT,
            evidence=tmp_path / "w_mem_nm" / "evidence",
            base_sha=sha,
            head_sha=sha,
            node_manager_archive=archive,
        )
    (repo / "apps" / "app" / "node_modules").rmdir()

    nested_ws_nm = repo / "tests" / "node_modules"
    nested_ws_nm.mkdir(parents=True)
    with pytest.raises(ValueError, match="pre-existing node_modules"):
        runtime.node_runtime_plan(
            storage=tmp_path / "st_nested_ws_nm",
            target=repo,
            platform=ROOT,
            evidence=tmp_path / "w_nested_ws_nm" / "evidence",
            base_sha=sha,
            head_sha=sha,
            node_manager_archive=archive,
        )
    assert not (tmp_path / "st_nested_ws_nm" / "node-build" / "target-view").exists()
    assert not list((tmp_path / "st_nested_ws_nm" / "node-build").glob(".target-view-*"))
    nested_ws_nm.rmdir()
    (repo / "tests").rmdir()

    # Unsupported .pnpmfile.cjs hook must fail closed.
    git("reset", "--hard", sha)
    (repo / ".pnpmfile.cjs").write_text("module.exports = {};\n", encoding="utf-8")
    with pytest.raises(ValueError, match="package hook"):
        runtime.node_runtime_plan(
            storage=tmp_path / "st5",
            target=repo,
            platform=ROOT,
            evidence=tmp_path / "w5" / "evidence",
            base_sha=sha,
            head_sha=sha,
            node_manager_archive=archive,
        )


def test_has_committed_entry_fails_closed_without_git_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing .git metadata with a supplied revision must fail closed, never report absence."""
    runtime = load_module(RUNTIME, "runtime_missing_git_metadata")
    non_git = tmp_path / "non_git"
    non_git.mkdir()
    assert runtime._has_committed_entry(non_git, None, "pnpm-workspace.yaml") is False
    with pytest.raises(ValueError, match="requires repository metadata"):
        runtime._has_committed_entry(non_git, "a" * 40, "pnpm-workspace.yaml")

    (non_git / "package.json").write_text(json.dumps({"packageManager": "npm@10.9.2"}), encoding="utf-8")
    (non_git / "package-lock.json").write_text(
        json.dumps({"name": "fixture", "lockfileVersion": 3, "packages": {"": {}}}),
        encoding="utf-8",
    )
    fake_verifier = type("Verifier", (), {"load_node_policy_from_base": staticmethod(lambda _t, _b: {"version": 1})})
    monkeypatch.setattr(runtime, "_verifier_module", lambda: fake_verifier)
    with pytest.raises(ValueError, match="requires repository metadata"):
        runtime.node_runtime_plan(
            storage=tmp_path / "storage",
            target=non_git,
            platform=ROOT,
            evidence=tmp_path / "work" / "evidence",
            base_sha="a" * 40,
        )


def test_atomic_staging_publication_preserves_concurrently_created_empty_destination(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty destination created right before publication must never be replaced on Linux or Windows."""
    runtime = load_module(RUNTIME, "runtime_exclusive_publish")
    verifier = load_module(ROOT / "scripts" / "verify_runtime_evidence.py", "verifier_exclusive_publish")

    # 1. _extract_payload: create empty destination inside validate_bundle right before publication.
    extract_src = tmp_path / "extract_src"
    extract_src.mkdir()
    (extract_src / "node-test.tap").write_text("TAP version 13\n1..1\nok 1 - pass\n", encoding="utf-8")
    extract_dst = tmp_path / "extract_out" / "evidence"
    created_inodes: dict[str, int] = {}
    real_validate = verifier.validate_bundle
    validate_calls = 0

    def race_validate(root: Path, allowlist: set[str]) -> object:
        nonlocal validate_calls
        validate_calls += 1
        result = real_validate(root, allowlist)
        if validate_calls == 2:
            extract_dst.mkdir()
            created_inodes["extract"] = extract_dst.stat().st_ino
        return result

    monkeypatch.setattr(verifier, "validate_bundle", race_validate)
    with pytest.raises(ValueError, match="already exists"):
        runtime._extract_payload(extract_src, extract_dst, {"node-test.tap"}, verifier)
    assert extract_dst.is_dir() and list(extract_dst.iterdir()) == []
    if sys.platform == "linux":
        assert extract_dst.stat().st_ino == created_inodes["extract"]
    assert list(extract_dst.parent.glob(".evidence-*")) == []

    # 2. _stage_pester: create empty destination right before publication.
    package = tmp_path / "pester.nupkg"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for rel in runtime.PESTER_FILES:
            zf.writestr(rel, f"# {rel}\n")
    raw_pkg = buf.getvalue()
    package.write_bytes(raw_pkg)
    monkeypatch.setattr(runtime, "PESTER_PACKAGE_BYTES", len(raw_pkg))
    monkeypatch.setattr(
        runtime,
        "_verifier_module",
        lambda: type("V", (), {"PESTER_SHA256": hashlib.sha256(raw_pkg).hexdigest()}),
    )
    pester_dst = tmp_path / "pester_out" / "modules"
    real_readable = runtime._make_world_readable_tree

    def race_pester_readable(root: Path) -> None:
        real_readable(root)
        pester_dst.mkdir()
        created_inodes["pester"] = pester_dst.stat().st_ino

    monkeypatch.setattr(runtime, "_make_world_readable_tree", race_pester_readable)
    with pytest.raises(ValueError, match="already exists"):
        runtime._stage_pester(package, pester_dst)
    assert pester_dst.is_dir() and list(pester_dst.iterdir()) == []
    if sys.platform == "linux":
        assert pester_dst.stat().st_ino == created_inodes["pester"]
    assert list(pester_dst.parent.glob(".modules-*")) == []

    # 3. _stage_node_manager: create empty destination right before publication.
    nm_fx = tmp_path / "nm_fx"
    nm_fx.mkdir()
    archive, script, _nm = _build_node_manager_fixture(nm_fx, monkeypatch, runtime, "pnpm@10.4.1")
    nm_dst = tmp_path / "nm_out" / "verified-node-manager"

    def race_nm_readable(root: Path) -> None:
        real_readable(root)
        nm_dst.mkdir()
        created_inodes["nm"] = nm_dst.stat().st_ino

    monkeypatch.setattr(runtime, "_make_world_readable_tree", race_nm_readable)
    with pytest.raises(ValueError, match="already exists"):
        runtime._stage_node_manager("pnpm@10.4.1", archive, nm_dst, script=script)
    assert nm_dst.is_dir() and list(nm_dst.iterdir()) == []
    if sys.platform == "linux":
        assert nm_dst.stat().st_ino == created_inodes["nm"]
    assert list(nm_dst.parent.glob(".verified-node-manager-*")) == []


def test_node_runtime_rejects_unpinned_pnpm_selectors_and_cross_version_archive_swap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches unpinned pnpm versions, cross-version archive mismatches, and staged selector drift."""
    runtime = load_module(RUNTIME, "pnpm_unpinned_and_cross_swap")
    target = tmp_path / "target"
    platform = tmp_path / "platform"
    target.mkdir()
    platform.mkdir()
    (target / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")

    for bad_selector in (
        "pnpm@9.12.0",
        "pnpm@10.4.0",
        "pnpm@11.24.0",
        "pnpm@11.25.0+sha256.deadbeef",
        "pnpm@latest",
        "npm@10.9.2",
        None,
    ):
        payload = {"name": "demo"} if bad_selector is None else {"name": "demo", "packageManager": bad_selector}
        (target / "package.json").write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError, match=r"exact packageManager pnpm@10\.4\.1 or pnpm@11\.25\.0"):
            runtime._node_manager_selection(target)
        with pytest.raises(ValueError, match=r"exact packageManager pnpm@10\.4\.1 or pnpm@11\.25\.0"):
            runtime._node_configuration(target)

    # _node_audit_command accepts pinned versions and rejects unpinned ones.
    assert runtime._node_audit_command("pnpm", "11.25.0") == ["corepack", "pnpm@11.25.0", "audit", "--audit-level=low"]
    with pytest.raises(ValueError, match="unsupported Node package manager version"):
        runtime._node_audit_command("pnpm", "11.24.0")

    # _node_configuration(expected_selector=...) fails closed on cross-version drift between selection and staging.
    (target / "package.json").write_text(
        json.dumps({"name": "demo", "packageManager": "pnpm@11.25.0"}),
        encoding="utf-8",
    )
    assert runtime._node_configuration(target, expected_selector="pnpm@11.25.0") == ("pnpm", "pnpm-lock.yaml")
    with pytest.raises(ValueError, match=r"exact packageManager pnpm@10\.4\.1"):
        runtime._node_configuration(target, expected_selector="pnpm@10.4.1")

    # Cross-version archive swap: verified pnpm@10.4.1 archive must fail closed for pnpm@11.25.0 (and vice versa).
    fx_10 = tmp_path / "fx_10"
    fx_11 = tmp_path / "fx_11"
    fx_10.mkdir()
    fx_11.mkdir()
    archive_10, _, _ = _build_node_manager_fixture(fx_10, monkeypatch, runtime, "pnpm@10.4.1")
    archive_11, _, _ = _build_node_manager_fixture(fx_11, monkeypatch, runtime, "pnpm@11.25.0")
    policy = {
        "version": 1,
        "adapter": "node-test",
        "test_files": ["tests/example.test.mjs"],
        "unexpected_skip_policy": "fail",
    }
    fake_verifier = type("Verifier", (), {"load_node_policy_from_base": staticmethod(lambda _t, _b: policy)})
    monkeypatch.setattr(runtime, "_verifier_module", lambda: fake_verifier)
    monkeypatch.setattr(runtime, "_has_committed_entry", lambda *_args: False)

    for declared_selector, wrong_archive, label in (
        ("pnpm@11.25.0", archive_10, "swap_11_with_10"),
        ("pnpm@10.4.1", archive_11, "swap_10_with_11"),
    ):
        (target / "package.json").write_text(
            json.dumps({"name": "demo", "packageManager": declared_selector}),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="digest"):
            runtime.node_runtime_plan(
                storage=tmp_path / f"st_{label}",
                target=target,
                platform=platform,
                evidence=tmp_path / f"ev_{label}" / "evidence",
                base_sha="a" * 40,
                node_manager_archive=wrong_archive,
            )


def test_python_runtime_plan_mounts_derived_coverage_config_readonly_for_single_file_sources(
    tmp_path: Path,
) -> None:
    """Stages and read-only mounts derived coverage.ini when protected sources include single files."""
    runtime = load_module(RUNTIME, "runtime_single_file_cov_mount")
    target = tmp_path / "target"
    target.mkdir()
    (target / "requirements.txt").write_text("pytest==9.1.1\n", encoding="utf-8")
    (target / "02-sample" / "tests").mkdir(parents=True)
    (target / "02-sample" / "clean_expenses.py").write_text("VALUE = 1\n", encoding="utf-8")
    (target / "02-sample" / "tests" / "test_clean.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (target / "src").mkdir()
    (target / "src" / "pkg.py").write_text("VALUE = 2\n", encoding="utf-8")
    (target / ".github").mkdir()
    policy = {
        "version": 1,
        "test_roots": ["02-sample/tests"],
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "protected_support_files": [],
        "coverage_sources": ["02-sample/clean_expenses"],
        "critical_tests": {"leakage": [], "lineage": [], "model": [], "schema": [], "parity": []},
        "unexpected_skip_policy": "fail",
    }
    (target / ".github" / "ci-platform-test-policy.json").write_text(json.dumps(policy) + "\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=target, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=target, check=True)
    subprocess.run(["git", "config", "user.email", "tester@example.invalid"], cwd=target, check=True)
    subprocess.run(["git", "add", "."], cwd=target, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "single-file"], cwd=target, check=True)
    single_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip()

    manifest = runtime._stage_python_protected_base_manifest(target, tmp_path / "base_single", single_sha)
    cov_cfg = runtime._stage_python_protected_coverage_config(target, tmp_path / "cov_single", single_sha)
    assert cov_cfg is not None
    cov_text = cov_cfg.read_text(encoding="utf-8")
    assert "include =\n    ./02-sample/clean_expenses.py\n    ./02-sample/tests/*\n" in cov_text

    plan = runtime.python_runtime_plan(
        storage=tmp_path / "storage",
        target=target,
        platform=ROOT,
        evidence=tmp_path / "ev" / "evidence",
        protected_base_manifest=manifest,
        protected_coverage_config=cov_cfg,
        profile="python",
        base_sha=single_sha,
        head_sha=single_sha,
    )
    test_cmd = "\0".join(plan[-1])
    assert f"src={cov_cfg.resolve()},dst=/workspace/protected-coverage.ini,readonly" in test_cmd
    assert "--protected-coverage-config\0/workspace/protected-coverage.ini" in test_cmd

    # Reject a coverage config inside the target checkout.
    inside_cov = target / "forged.ini"
    inside_cov.write_text(cov_text, encoding="utf-8")
    with pytest.raises(ValueError, match="outside the candidate checkout"):
        runtime.python_runtime_plan(
            storage=tmp_path / "storage_bad",
            target=target,
            platform=ROOT,
            evidence=tmp_path / "ev_bad" / "evidence",
            protected_base_manifest=manifest,
            protected_coverage_config=inside_cov,
            profile="python",
            base_sha=single_sha,
            head_sha=single_sha,
        )

    # Directory-only policy stages no derived coverage config.
    dir_policy = {**policy, "coverage_sources": ["src"]}
    (target / ".github" / "ci-platform-test-policy.json").write_text(json.dumps(dir_policy) + "\n", encoding="utf-8")
    inside_cov.unlink()
    subprocess.run(["git", "add", "."], cwd=target, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "dir-only"], cwd=target, check=True)
    dir_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip()
    assert runtime._stage_python_protected_coverage_config(target, tmp_path / "cov_dir", dir_sha) is None
