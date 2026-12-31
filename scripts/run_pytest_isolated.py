"""Run pinned pytest without site startup, plugin autoload, or target startup hooks."""

from __future__ import annotations

import argparse
import importlib.util
import os
import pathlib
import sys
from typing import Protocol

REGISTERED_MARKERS = {
    "cli",
    "cli_quick",
    "cli_subprocess",
    "critical",
    "external",
    "gpu",
    "integration",
    "leakage",
    "requires_credentials",
    "requires_network",
    "resource_heavy",
    "slow",
    "smoke",
    "unit",
}

_POLICY_PATH = pathlib.Path(__file__).with_name("test_policy.py").resolve()
_POLICY_SPEC = importlib.util.spec_from_file_location("_ci_platform_test_policy", _POLICY_PATH)
if _POLICY_SPEC is None or _POLICY_SPEC.loader is None:
    raise RuntimeError("isolated pytest could not load the central test policy")
_POLICY_MODULE = importlib.util.module_from_spec(_POLICY_SPEC)
_POLICY_SPEC.loader.exec_module(_POLICY_MODULE)
COVERAGE_CONFIG = _POLICY_MODULE.COVERAGE_CONFIG
coverage_config_path = _POLICY_MODULE.coverage_config_path
coverage_config_within_target = _POLICY_MODULE.coverage_config_within_target
derived_coverage_config_bytes = _POLICY_MODULE.derived_coverage_config_bytes
discard_pytest_basetemp_path = _POLICY_MODULE.discard_pytest_basetemp_path
remove_coverage_config = _POLICY_MODULE.remove_coverage_config
remove_pytest_basetemp_path = _POLICY_MODULE.remove_pytest_basetemp_path
pytest_config_path = _POLICY_MODULE.pytest_config_path
pytest_runtime_argument_path = _POLICY_MODULE.pytest_runtime_argument_path
remove_pytest_config = _POLICY_MODULE.remove_pytest_config
stage_coverage_config = _POLICY_MODULE.stage_coverage_config
stage_pytest_config = _POLICY_MODULE.stage_pytest_config
validate_coverage_includes = _POLICY_MODULE.validate_coverage_includes
validate_external_coverage_config = _POLICY_MODULE.validate_external_coverage_config
validate_external_pytest_config = _POLICY_MODULE.validate_external_pytest_config


class _PytestConfig(Protocol):
    def addinivalue_line(self, name: str, line: str) -> None: ...


class _ProtectedMarkerRegistry:
    def __init__(self, markers: list[str]) -> None:
        self._markers = markers

    def pytest_configure(self, config: _PytestConfig) -> None:
        for marker in self._markers:
            config.addinivalue_line("markers", f"{marker}: protected-base declared marker")


def _within(path: pathlib.Path, root: pathlib.Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def main() -> int:
    """Import trusted pytest/plugins first, then append target paths without site processing."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--trusted-site", type=pathlib.Path, required=True)
    parser.add_argument("--target-root", type=pathlib.Path, required=True)
    parser.add_argument("--target-site", type=pathlib.Path)
    parser.add_argument("--protected-config", type=pathlib.Path)
    parser.add_argument("--protected-coverage-config", type=pathlib.Path)
    parser.add_argument("--coverage-include", action="append", default=[])
    parser.add_argument("--registered-marker", action="append", default=[])
    parser.add_argument("pytest_arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    trusted_site = args.trusted_site.resolve()
    target_root = args.target_root.resolve()
    if not trusted_site.is_dir() or not target_root.is_dir():
        raise ValueError("isolated pytest runtime paths are unavailable")
    if len(set(args.registered_marker)) != len(args.registered_marker) or any(
        marker not in REGISTERED_MARKERS for marker in args.registered_marker
    ):
        raise ValueError("isolated pytest received an invalid protected marker registry")
    sys.path.insert(0, str(trusted_site))
    os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    os.environ.pop("PYTEST_ADDOPTS", None)
    os.environ.pop("PYTEST_PLUGINS", None)
    import pytest

    pytest_path = pathlib.Path(pytest.__file__).resolve()
    if not _within(pytest_path, trusted_site):
        raise ValueError("pytest did not load from the trusted platform site")
    coverage_spec = importlib.util.find_spec("pytest_cov.plugin")
    if coverage_spec is None or coverage_spec.origin is None:
        raise ValueError("trusted pytest-cov plugin is unavailable")
    if not _within(pathlib.Path(coverage_spec.origin), trusted_site):
        raise ValueError("pytest-cov did not resolve from the trusted platform site")

    sys.path.append(str(target_root))
    source = _POLICY_MODULE.python_source_root(target_root)
    if source is not None:
        sys.path.append(str(source))
    if args.target_site is not None:
        target_site = args.target_site.resolve()
        if not target_site.is_dir():
            raise ValueError("isolated target site-packages path is unavailable")
        sys.path.append(str(target_site))
    os.chdir(target_root)
    arguments = list(args.pytest_arguments)
    if arguments[:1] == ["--"]:
        arguments.pop(0)
    basetemp_values = [
        pathlib.Path(argument.partition("=")[2]) for argument in arguments if argument.startswith("--basetemp=")
    ]
    if len(basetemp_values) != 1:
        raise ValueError("isolated pytest requires exactly one trusted basetemp")
    basetemp = basetemp_values[0]
    if args.protected_config is None:
        expected_config = pytest_config_path(basetemp, target_root)
        expected_config_argument = os.path.relpath(expected_config, target_root)
    else:
        expected_config = validate_external_pytest_config(args.protected_config)
        expected_config_argument = str(expected_config)
    config_values = [
        arguments[index + 1] for index, argument in enumerate(arguments[:-1]) if argument in {"-c", "--inifile"}
    ]
    config_values.extend(argument.partition("=")[2] for argument in arguments if argument.startswith("--inifile="))
    if config_values != [expected_config_argument]:
        raise ValueError("isolated pytest requires exactly one derived immutable config")
    coverage_includes = validate_coverage_includes(args.coverage_include)
    if arguments and arguments[-1] == "--cov-config":
        raise ValueError("isolated pytest received a dangling --cov-config flag")
    cov_config_values = [
        arguments[index + 1] for index, argument in enumerate(arguments[:-1]) if argument == "--cov-config"
    ]
    cov_config_values.extend(
        argument.partition("=")[2] for argument in arguments if argument.startswith("--cov-config=")
    )
    has_cov_flag = any(argument == "--cov" or argument.startswith("--cov=") for argument in arguments)
    has_cov_plugin = any(
        arguments[index] == "-p" and arguments[index + 1] in {"pytest_cov", "pytest_cov.plugin"}
        for index in range(len(arguments) - 1)
    ) or any(argument in {"-ppytest_cov", "-ppytest_cov.plugin"} for argument in arguments)
    coverage_active = bool(
        coverage_includes
        or args.protected_coverage_config is not None
        or cov_config_values
        or has_cov_flag
        or has_cov_plugin
    )
    expected_cov_bytes: bytes | None = None
    expected_cov_path: pathlib.Path | None = None
    stage_local_cov = False
    if coverage_active:
        expected_cov_bytes = derived_coverage_config_bytes(coverage_includes)
        if args.protected_coverage_config is not None:
            expected_cov_path = validate_external_coverage_config(
                args.protected_coverage_config,
                target_root=target_root,
                expected_bytes=expected_cov_bytes,
            )
            expected_cov_argument = str(expected_cov_path)
        elif coverage_includes or coverage_config_within_target(target_root):
            expected_cov_path = coverage_config_path(basetemp, target_root, expected_cov_bytes)
            expected_cov_argument = pytest_runtime_argument_path(expected_cov_path, target_root)
            stage_local_cov = True
        else:
            expected_cov_path = validate_external_coverage_config(
                COVERAGE_CONFIG,
                target_root=target_root,
                expected_bytes=expected_cov_bytes,
            )
            expected_cov_argument = pytest_runtime_argument_path(COVERAGE_CONFIG, target_root)
        if cov_config_values != [expected_cov_argument]:
            raise ValueError("isolated pytest requires exactly one derived immutable coverage config")

    if args.protected_config is None:
        stage_pytest_config(basetemp, target_root)
    try:
        staged_cov = None
        if stage_local_cov:
            if expected_cov_bytes is None:
                raise ValueError("derived coverage config bytes are unavailable")
            staged_cov = stage_coverage_config(basetemp, target_root, expected_cov_bytes)
        try:
            remove_pytest_basetemp_path(basetemp)
            try:
                return pytest.main(arguments, plugins=[_ProtectedMarkerRegistry(args.registered_marker)])
            finally:
                discard_pytest_basetemp_path(basetemp)
        finally:
            if stage_local_cov:
                if staged_cov is None or expected_cov_bytes is None:
                    raise ValueError("staged coverage config ownership is unavailable")
                remove_coverage_config(staged_cov, target_root, expected_cov_bytes, required=True)
            elif coverage_active:
                if expected_cov_path is None or expected_cov_bytes is None:
                    raise ValueError("external coverage config provenance is unavailable")
                validate_external_coverage_config(
                    expected_cov_path,
                    target_root=target_root,
                    expected_bytes=expected_cov_bytes,
                )
    finally:
        if args.protected_config is None:
            remove_pytest_config(basetemp, target_root, required=True)
        else:
            validate_external_pytest_config(expected_config)


if __name__ == "__main__":
    raise SystemExit(main())
