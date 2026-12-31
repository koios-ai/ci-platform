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

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts" / "run_quality_canaries.py"
QUALITY_MAP = ROOT / "contract" / "deterministic-quality-v1.json"


def load_runner() -> ModuleType:
    spec = importlib.util.spec_from_file_location("run_quality_canaries", RUNNER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_runner(map_path: Path = QUALITY_MAP, *, root: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(RUNNER), "--root", str(root), "--map", str(map_path)],
        text=True,
        capture_output=True,
        check=False,
    )


def copy_quality_fixture(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "platform"
    map_path = root / "contract" / "deterministic-quality-v1.json"
    map_path.parent.mkdir(parents=True)
    shutil.copy2(QUALITY_MAP, map_path)
    shutil.copytree(ROOT / "tests" / "canaries" / "quality", root / "tests" / "canaries" / "quality")
    return root, map_path


def test_quality_canary_runner_executes_all_declared_owner_rules() -> None:
    """Catches a map whose negative fixtures exist but are never exercised by their owner."""
    result = run_runner()

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert set(report["executed"]) == {
        "wrong-arguments",
        "multiple-definition",
        "identical-expression-comparison",
        "undefined-export",
        "unreachable-statements",
        "calls-to-non-callables",
        "exit-quit",
        "conflicting-attributes",
        "implicit-list-string-concatenation",
    }


def test_quality_canary_runner_rejects_a_missing_negative_fixture(tmp_path: Path) -> None:
    """Catches an owner map silently retaining a non-existent negative canary path."""
    candidate = json.loads(QUALITY_MAP.read_text(encoding="utf-8"))
    candidate["classes"]["wrong-arguments"]["negative_canary"] = "tests/canaries/quality/missing.py"
    path = tmp_path / "quality.json"
    path.write_text(json.dumps(candidate), encoding="utf-8")

    result = run_runner(path)

    assert result.returncode != 0
    assert "missing.py" in result.stderr


def test_quality_canary_runner_queries_installed_versions_and_rejects_mismatch() -> None:
    """Catches treating a version string in the owner map as proof of the executable actually used."""
    module = load_runner()

    with pytest.raises(ValueError, match="installed"):
        module.run(
            ROOT,
            QUALITY_MAP,
            version_resolver=lambda package: "0.0.0" if package == "ruff" else "1.19.1",
        )


def test_quality_canary_runner_requires_the_production_static_configs(tmp_path: Path) -> None:
    """Catches canaries silently running with tool defaults instead of production policy."""
    root, map_path = copy_quality_fixture(tmp_path)

    result = run_runner(map_path, root=root)

    assert result.returncode != 0
    assert "production config" in result.stderr


def test_quality_canary_runner_rejects_the_wrong_nonzero_diagnostic(tmp_path: Path) -> None:
    """Catches any unrelated mypy failure being accepted as the declared call-arg proof."""
    root, map_path = copy_quality_fixture(tmp_path)
    shutil.copy2(ROOT / "contract" / "ruff-v1.toml", root / "contract" / "ruff-v1.toml")
    shutil.copy2(ROOT / "contract" / "mypy-v1.ini", root / "contract" / "mypy-v1.ini")
    (root / "tests" / "canaries" / "quality" / "wrong_arguments.py").write_text(
        "missing_name\n",
        encoding="utf-8",
    )

    result = run_runner(map_path, root=root)

    assert result.returncode != 0
    assert "call-arg" in result.stderr


def test_batched_negative_diagnostics_must_bind_to_their_exact_fixture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches accepting a diagnostic emitted for a different canary in the same tool batch."""
    module = load_runner()
    misplaced = "\n\n".join(
        (
            "tests/canaries/quality/wrong_arguments.py:1: error [assignment]",
            "tests/canaries/quality/conflicting_attributes.py:1: error [call-arg]",
            "tests/canaries/quality/unreachable_statements.py:1: error [operator]",
            "tests/canaries/quality/calls_to_non_callables.py:1: error [unreachable]",
            "tests/canaries/quality/multiple_definition.py:1: F822",
            "tests/canaries/quality/undefined_export.py:1: F811",
            "tests/canaries/quality/identical_expression_comparison.py:1: ISC004",
            "tests/canaries/quality/implicit_list_string_concatenation.py:1: PLR1722",
            "tests/canaries/quality/exit_quit.py:1: PLR0124",
        )
    )

    def fake_run(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        positive = all("_positive.py" in argument for argument in command if argument.endswith(".py"))
        return subprocess.CompletedProcess(
            command,
            returncode=0 if positive else 1,
            stdout="" if positive else misplaced,
            stderr="",
        )

    monkeypatch.setattr(module.subprocess, "run", fake_run)

    with pytest.raises(ValueError, match="fixture-specific"):
        module.run(
            ROOT,
            QUALITY_MAP,
            version_resolver=lambda package: {"ruff": "0.14.14", "mypy": "1.19.1"}[package],
        )


def test_quality_canary_runner_rejects_float_version_duplicate_keys_constants_reparse_and_exec_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_runner()

    float_version = json.loads(QUALITY_MAP.read_text(encoding="utf-8"))
    float_version["schema_version"] = 2.0
    float_path = tmp_path / "float.json"
    float_path.write_text(json.dumps(float_version), encoding="utf-8")
    with pytest.raises(ValueError, match="schema version must be 2"):
        module.run(ROOT, float_path)

    dup_path = tmp_path / "dup.json"
    dup_path.write_text('{"schema_version": 2, "schema_version": 2, "classes": {}}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        module.run(ROOT, dup_path)

    nan_path = tmp_path / "nan.json"
    nan_path.write_text('{"schema_version": NaN, "classes": {}}', encoding="utf-8")
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        module.run(ROOT, nan_path)

    deep_path = tmp_path / "deep.json"
    deep_path.write_text("[" * 10_000 + "]" * 10_000, encoding="utf-8")
    with pytest.raises(ValueError, match="not valid UTF-8 JSON"):
        module.run(ROOT, deep_path)

    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_MAP_BYTES", 16)
        with pytest.raises(ValueError, match="oversized"):
            module.run(ROOT, QUALITY_MAP)

    with monkeypatch.context() as patch:
        patch.setattr(
            module.Path,
            "is_symlink",
            lambda _self: (_ for _ in ()).throw(PermissionError("denied")),
        )
        with pytest.raises(ValueError, match="unavailable"):
            module.run(ROOT, QUALITY_MAP)

    with monkeypatch.context() as patch:
        patch.setattr(module, "_is_reparse_point", lambda _meta: True)
        with pytest.raises(ValueError, match="not a regular file"):
            module.run(ROOT, QUALITY_MAP)

    with monkeypatch.context() as patch:
        patch.setattr(module.os.path, "samestat", lambda _a, _b: False)
        with pytest.raises(ValueError, match="not a regular file"):
            module.run(ROOT, QUALITY_MAP)

    # Simultaneous read and descriptor close failure preserves both diagnostics.
    real_close = module.os.close

    def fail_close_after_real(fd: int) -> None:
        real_close(fd)
        raise OSError("close failed")

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "read", lambda _fd, _n: (_ for _ in ()).throw(OSError("read failed")))
        patch.setattr(module.os, "close", fail_close_after_real)
        with pytest.raises(ValueError, match="unavailable") as read_close_exc:
            module._read_regular_file(QUALITY_MAP, max_bytes=module.MAX_MAP_BYTES, label="quality map")
    assert any(
        "descriptor close failed: close failed" in note for note in getattr(read_close_exc.value, "__notes__", ())
    )

    with monkeypatch.context() as patch:
        patch.setattr(
            module.subprocess,
            "run",
            lambda *_a, **_kw: (_ for _ in ()).throw(FileNotFoundError("missing tool")),
        )
        with pytest.raises(ValueError, match="failed to execute"):
            module.run(
                ROOT,
                QUALITY_MAP,
                version_resolver=lambda package: {"ruff": "0.14.14", "mypy": "1.19.1"}[package],
            )


def test_quality_canary_runner_rejects_intermediate_links_on_configs_and_fixtures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_runner()
    root, map_path = copy_quality_fixture(tmp_path)
    shutil.copy2(ROOT / "contract" / "ruff-v1.toml", root / "contract" / "ruff-v1.toml")
    shutil.copy2(ROOT / "contract" / "mypy-v1.ini", root / "contract" / "mypy-v1.ini")

    real_is_symlink = module.Path.is_symlink
    with monkeypatch.context() as patch:
        patch.setattr(
            module.Path,
            "is_symlink",
            lambda self: self.name == "canaries" or real_is_symlink(self),
        )
        with pytest.raises(ValueError, match="fixture is unavailable"):
            module.run(
                root,
                map_path,
                version_resolver=lambda package: {"ruff": "0.14.14", "mypy": "1.19.1"}[package],
            )

    owner = {
        "tool": "ruff",
        "command": "python -m ruff check --config contract/ruff-v1.toml",
        "config": "contract/ruff-v1.toml",
        "rule": "F811",
    }
    with monkeypatch.context() as patch:
        patch.setattr(
            module.Path,
            "is_symlink",
            lambda self: self.name == "contract" or real_is_symlink(self),
        )
        with pytest.raises(ValueError, match="production config is unavailable"):
            module.command_for_batch(
                [("case", owner, root / "tests" / "canaries" / "quality" / "exit_quit.py")],
                tmp_path,
                root,
            )

    if sys.platform != "win32":
        outside_cfg = tmp_path / "outside.toml"
        outside_cfg.write_text("", encoding="utf-8")
        cfg_link = root / "contract" / "ruff-v1.toml"
        cfg_link.unlink()
        cfg_link.symlink_to(outside_cfg)
        with pytest.raises(ValueError, match="production config is unavailable"):
            module.command_for_batch(
                [("case", owner, root / "tests" / "canaries" / "quality" / "exit_quit.py")],
                tmp_path,
                root,
            )


def test_command_for_batch_raises_value_error_for_unhandled_tool(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_runner()
    extended = {
        **module.PRODUCTION_STATIC_POLICY,
        "other": {"command": "python -m other", "config": "contract/ruff-v1.toml"},
    }
    monkeypatch.setattr(module, "PRODUCTION_STATIC_POLICY", extended)
    owner = {"tool": "other", "command": "python -m other", "config": "contract/ruff-v1.toml", "rule": "X"}
    with pytest.raises(ValueError, match="incomplete for tool"):
        module.command_for_batch(
            [("case", owner, ROOT / "tests" / "canaries" / "quality" / "exit_quit.py")],
            tmp_path,
            ROOT,
        )


@pytest.mark.parametrize("bad_exit_code", [2, -11])
@pytest.mark.parametrize("target_tool", ["ruff", "strict-mypy"])
def test_negative_canaries_require_exact_diagnostic_exit_code(
    monkeypatch: pytest.MonkeyPatch,
    bad_exit_code: int,
    target_tool: str,
) -> None:
    module = load_runner()
    matching_diagnostics = "\n\n".join(
        (
            "tests/canaries/quality/wrong_arguments.py:1: error [call-arg]",
            "tests/canaries/quality/conflicting_attributes.py:1: error [assignment]",
            "tests/canaries/quality/unreachable_statements.py:1: error [unreachable]",
            "tests/canaries/quality/calls_to_non_callables.py:1: error [operator]",
            "tests/canaries/quality/multiple_definition.py:1: F811",
            "tests/canaries/quality/undefined_export.py:1: F822",
            "tests/canaries/quality/identical_expression_comparison.py:1: PLR0124",
            "tests/canaries/quality/implicit_list_string_concatenation.py:1: ISC004",
            "tests/canaries/quality/exit_quit.py:1: PLR1722",
        )
    )

    def fake_run(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        positive = all("_positive.py" in argument for argument in command if argument.endswith(".py"))
        if positive:
            return subprocess.CompletedProcess(command, returncode=0, stdout="", stderr="")
        tool = "ruff" if "ruff" in command else "strict-mypy"
        code = bad_exit_code if tool == target_tool else 1
        return subprocess.CompletedProcess(command, returncode=code, stdout=matching_diagnostics, stderr="")

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    with pytest.raises(ValueError, match=f"exit code {bad_exit_code}, expected 1"):
        module.run(
            ROOT,
            QUALITY_MAP,
            version_resolver=lambda package: {"ruff": "0.14.14", "mypy": "1.19.1"}[package],
        )


def test_quality_canary_runner_normalizes_tempdir_creation_and_cleanup_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_runner()
    matching_diagnostics = "\n\n".join(
        (
            "tests/canaries/quality/wrong_arguments.py:1: error [call-arg]",
            "tests/canaries/quality/conflicting_attributes.py:1: error [assignment]",
            "tests/canaries/quality/unreachable_statements.py:1: error [unreachable]",
            "tests/canaries/quality/calls_to_non_callables.py:1: error [operator]",
            "tests/canaries/quality/multiple_definition.py:1: F811",
            "tests/canaries/quality/undefined_export.py:1: F822",
            "tests/canaries/quality/identical_expression_comparison.py:1: PLR0124",
            "tests/canaries/quality/implicit_list_string_concatenation.py:1: ISC004",
            "tests/canaries/quality/exit_quit.py:1: PLR1722",
        )
    )

    def fake_ok_run(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        positive = all("_positive.py" in argument for argument in command if argument.endswith(".py"))
        return subprocess.CompletedProcess(
            command,
            returncode=0 if positive else 1,
            stdout="" if positive else matching_diagnostics,
            stderr="",
        )

    with monkeypatch.context() as patch:
        patch.setattr(
            module.tempfile,
            "TemporaryDirectory",
            lambda **_kw: (_ for _ in ()).throw(OSError("temp unavailable")),
        )
        with pytest.raises(ValueError, match="temporary directory is unavailable"):
            module.run(
                ROOT,
                QUALITY_MAP,
                version_resolver=lambda package: {"ruff": "0.14.14", "mypy": "1.19.1"}[package],
            )

    real_tempdir = module.tempfile.TemporaryDirectory

    class _CleanupFailTempDir:
        def __init__(self, **kwargs: Any) -> None:
            self._inner = real_tempdir(**kwargs)
            self.name = self._inner.name

        def cleanup(self) -> None:
            self._inner.cleanup()
            raise OSError("cleanup denied")

    with monkeypatch.context() as patch:
        patch.setattr(module.subprocess, "run", fake_ok_run)
        patch.setattr(module.tempfile, "TemporaryDirectory", _CleanupFailTempDir)
        with pytest.raises(ValueError, match="temporary directory cleanup failed"):
            module.run(
                ROOT,
                QUALITY_MAP,
                version_resolver=lambda package: {"ruff": "0.14.14", "mypy": "1.19.1"}[package],
            )

    # Simultaneous canary failure and temp-directory cleanup failure preserve both diagnostics.
    with monkeypatch.context() as patch:
        patch.setattr(
            module.subprocess,
            "run",
            lambda *_a, **_kw: (_ for _ in ()).throw(FileNotFoundError("missing tool")),
        )
        patch.setattr(module.tempfile, "TemporaryDirectory", _CleanupFailTempDir)
        with pytest.raises(ValueError, match="failed to execute") as combo_exc:
            module.run(
                ROOT,
                QUALITY_MAP,
                version_resolver=lambda package: {"ruff": "0.14.14", "mypy": "1.19.1"}[package],
            )
    assert any(
        "quality canary temporary directory cleanup failed: cleanup denied" in note
        for note in getattr(combo_exc.value, "__notes__", ())
    )
