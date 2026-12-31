"""Closed parser and command builder for consumer pytest/coverage policy."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from typing import Any, NamedTuple

POLICY_PATH = ".github/ci-platform-test-policy.json"
POLICY_LIMIT = 64 * 1024
PROTECTED_BASE_MANIFEST_LIMIT = 256 * 1024
PROTECTED_FILE_LIMIT = 10_000_000
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
SAFE_PATH = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
POLICY_KEYS = {
    "coverage_sources",
    "critical_tests",
    "disabled_plugins",
    "marker_exclusions",
    "protected_support_files",
    "registered_markers",
    "test_roots",
    "unexpected_skip_policy",
    "version",
}
# Optional on purpose: an absent field keeps the completion stop closed.
OPTIONAL_POLICY_KEYS = {"accepted_limits"}
IN_PROCESS_COMPLETION_LIMIT = "in-process-test-completion"
ACCEPTED_LIMIT_NONCE = re.compile(r"[0-9a-f]{64}")
CRITICAL_CATEGORIES = {"leakage", "lineage", "model", "parity", "schema"}
MARKER_EXCLUSION_ALLOWLIST = {
    "external",
    "gpu",
    "requires_credentials",
    "requires_network",
    "resource_heavy",
    "slow",
}
REGISTERED_MARKER_ALLOWLIST = MARKER_EXCLUSION_ALLOWLIST | {
    "cli",
    "cli_quick",
    "cli_subprocess",
    "critical",
    "integration",
    "leakage",
    "smoke",
    "unit",
}
DISABLED_PLUGIN_ALLOWLIST = {"benchmark"}
PYTEST_BASETEMP_NAME = re.compile(r"^ci-platform-pytest-(?:collect|critical|fast|full)-[0-9a-f]{24}$")
PYTEST_CONFIG_DIRECTORY_NAME = re.compile(r"^\.ci-platform-pytest-config-[0-9a-f]{24}$")
COVERAGE_CONFIG_DIRECTORY_NAME = re.compile(r"^\.ci-platform-coverage-config-[0-9a-f]{24}$")
COVERAGE_INCLUDE_PATTERN = re.compile(r"^\./[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*(?:/\*)?$")
MAX_COVERAGE_INCLUDES = 40
PYTEST_CONFIG_LIMIT = 64 * 1024
CONFTEST_SCAN_MAX_ENTRIES = 100_000
CONFTEST_SCAN_MAX_DEPTH = 32
PYTEST_ENTRYPOINT = pathlib.Path(__file__).with_name("run_pytest_isolated.py").resolve()
PYTEST_CONFIG = pathlib.Path(__file__).resolve().parents[1] / "contract" / "pytest-v1.ini"
COVERAGE_CONFIG = pathlib.Path(__file__).resolve().parents[1] / "contract" / "coverage-v1.ini"


class CoverageLayout(NamedTuple):
    """Resolved runtime coverage directories and report-level include patterns."""

    cov_targets: tuple[str, ...]
    report_includes: tuple[str, ...]
    has_single_file_sources: bool


_SUPPORTS_DIR_FD = bool(
    getattr(os, "O_DIRECTORY", 0)
    and getattr(os, "O_NOFOLLOW", 0)
    and os.mkdir in os.supports_dir_fd
    and os.open in os.supports_dir_fd
    and os.rmdir in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
    and os.unlink in os.supports_dir_fd
)


class StagedCoverageConfig:
    """Pinned filesystem identity of one host-local coverage config created by this process."""

    __slots__ = (
        "dir_dev",
        "dir_fd",
        "dir_ino",
        "file_dev",
        "file_fd",
        "file_ino",
        "parent_dev",
        "parent_fd",
        "parent_ino",
        "path",
    )

    def __init__(
        self,
        *,
        path: pathlib.Path,
        dir_dev: int,
        dir_ino: int,
        file_dev: int,
        file_ino: int,
        parent_dev: int = 0,
        parent_ino: int = 0,
        parent_fd: int | None = None,
        dir_fd: int | None = None,
        file_fd: int | None = None,
    ) -> None:
        self.path = path
        self.dir_dev = dir_dev
        self.dir_ino = dir_ino
        self.file_dev = file_dev
        self.file_ino = file_ino
        self.parent_dev = parent_dev
        self.parent_ino = parent_ino
        self.parent_fd = parent_fd
        self.dir_fd = dir_fd
        self.file_fd = file_fd

    def close(self) -> None:
        """Close any pinned descriptors once."""
        if self.file_fd is not None:
            fd = self.file_fd
            self.file_fd = None
            with contextlib.suppress(OSError):
                os.close(fd)
        if self.dir_fd is not None:
            fd = self.dir_fd
            self.dir_fd = None
            with contextlib.suppress(OSError):
                os.close(fd)
        if self.parent_fd is not None:
            fd = self.parent_fd
            self.parent_fd = None
            with contextlib.suppress(OSError):
                os.close(fd)


def _file_identity(metadata: os.stat_result, *, label: str) -> tuple[int, int]:
    if metadata.st_dev == 0 or metadata.st_ino == 0:
        raise ValueError(f"{label} identity is unavailable")
    return (metadata.st_dev, metadata.st_ino)


def _same_inode(metadata: os.stat_result, expected_dev: int, expected_ino: int) -> bool:
    return (
        expected_dev != 0 and expected_ino != 0 and metadata.st_dev == expected_dev and metadata.st_ino == expected_ino
    )


def _pytest_prefix(
    *,
    basetemp: pathlib.Path,
    trusted_site: pathlib.Path,
    target_root: pathlib.Path,
    target_site: pathlib.Path | None,
    registered_markers: Sequence[str],
    protected_pytest_config: pathlib.Path | None = None,
    protected_coverage_config: pathlib.Path | None = None,
    coverage_includes: Sequence[str] = (),
) -> list[str]:
    trusted_site = trusted_site.resolve()
    if not trusted_site.is_dir():
        raise ValueError("trusted pytest site-packages path is unavailable")
    target_root = target_root.resolve()
    if not target_root.is_dir():
        raise ValueError("target pytest root is unavailable")
    prefix = [
        sys.executable,
        "-I",
        "-S",
        str(PYTEST_ENTRYPOINT),
        "--trusted-site",
        str(trusted_site),
        "--target-root",
        str(target_root),
    ]
    if target_site is not None:
        prefix.extend(("--target-site", str(target_site.resolve())))
    for marker in registered_markers:
        if marker not in REGISTERED_MARKER_ALLOWLIST:
            raise ValueError(f"unapproved registered marker: {marker}")
        prefix.extend(("--registered-marker", marker))
    if not PYTEST_CONFIG.is_file() or not COVERAGE_CONFIG.is_file():
        raise ValueError("immutable pytest or coverage config is unavailable")
    if protected_pytest_config is None:
        config_path = pytest_config_path(basetemp, target_root)
        config_argument = pytest_runtime_argument_path(config_path, target_root)
    else:
        config_path = validate_external_pytest_config(protected_pytest_config)
        config_argument = str(config_path)
        prefix.extend(("--protected-config", config_argument))
    for pattern in validate_coverage_includes(coverage_includes):
        prefix.extend(("--coverage-include", pattern))
    if protected_coverage_config is not None:
        prefix.extend(("--protected-coverage-config", str(protected_coverage_config)))
    prefix.append("--")
    prefix.extend(
        (
            "--rootdir",
            ".",
            "--confcutdir",
            ".",
            "-c",
            config_argument,
            f"--basetemp={pytest_runtime_argument_path(basetemp, target_root)}",
        )
    )
    return prefix


def pytest_runtime_argument_path(path: pathlib.Path, target_root: pathlib.Path) -> str:
    """Express a trusted runtime path without a Windows drive-colon pytest can parse as a node ID."""
    try:
        relative = pathlib.Path(os.path.relpath(path.resolve(), target_root.resolve()))
    except ValueError as error:
        raise ValueError("pytest runtime path is on a different filesystem root") from error
    if relative.is_absolute() or str(relative) in {"", "."}:
        raise ValueError("pytest runtime path did not become a bounded relative argument")
    return str(relative)


def pytest_basetemp_path(junit_path: pathlib.Path, purpose: str) -> pathlib.Path:
    """Return a per-target temporary root so nested pytest runs never share global state."""
    if purpose not in {"collect", "critical", "full"}:
        raise ValueError(f"unsupported pytest basetemp purpose: {purpose}")
    identity = f"{junit_path.resolve()}\0{purpose}".encode()
    digest = hashlib.sha256(identity).hexdigest()[:24]
    return trusted_pytest_temp_root() / f"ci-platform-pytest-{purpose}-{digest}"


def _is_reparse_point(metadata: object) -> bool:
    attributes = int(getattr(metadata, "st_file_attributes", 0))
    reparse_flag = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    return bool(attributes & reparse_flag)


def python_source_root(root: pathlib.Path) -> pathlib.Path | None:
    """Recognize an ordinary src layout without flattening a package named src."""
    source = root / "src"
    try:
        metadata = source.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(metadata.st_mode) or _is_reparse_point(metadata):
        raise ValueError("Python source directory must not be a link")
    if not stat.S_ISDIR(metadata.st_mode) or (source / "__init__.py").exists():
        return None
    return source


def trusted_pytest_temp_root() -> pathlib.Path:
    """Resolve the exact OS temporary root only when it is a real directory."""
    candidate = pathlib.Path(tempfile.gettempdir())
    metadata = candidate.lstat()
    if candidate.is_symlink() or _is_reparse_point(metadata) or not stat.S_ISDIR(metadata.st_mode):
        raise ValueError("OS temporary root is not a trusted regular directory")
    return candidate.resolve(strict=True)


def _validated_pytest_basetemp(path: pathlib.Path) -> pathlib.Path:
    trusted_root = trusted_pytest_temp_root()
    candidate = pathlib.Path(os.path.abspath(path))
    if candidate.parent != trusted_root or not PYTEST_BASETEMP_NAME.fullmatch(candidate.name):
        raise ValueError("pytest basetemp escapes the exact trusted OS temporary root")
    return candidate


def remove_pytest_basetemp_path(path: pathlib.Path) -> None:
    """Delete one exact platform basetemp. A link in it is removed, never followed."""
    basetemp = _validated_pytest_basetemp(path)
    try:
        metadata = basetemp.lstat()
    except FileNotFoundError:
        return
    if basetemp.is_symlink() or _is_reparse_point(metadata) or not stat.S_ISDIR(metadata.st_mode):
        raise ValueError(f"pytest basetemp is not a regular directory: {basetemp}")
    if basetemp.resolve(strict=True) != basetemp:
        raise ValueError("pytest basetemp resolution changed")
    # Works on open folders, so a process left by a test cannot redirect it with a link.
    if sys.platform == "linux" and not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError("pytest basetemp cannot be removed safely on this system")
    shutil.rmtree(basetemp)


def discard_pytest_basetemp_path(path: pathlib.Path) -> None:
    """Clean up after a run without changing its result.

    Tests may leave folders that cannot be removed, such as locked ones. That
    says nothing about the tests, and the container is discarded anyway. The
    next run still refuses to start in a folder that it cannot empty.
    """
    try:
        remove_pytest_basetemp_path(path)
    except (OSError, RecursionError, ValueError) as error:
        print(f"pytest basetemp was not removed completely: {type(error).__name__}", file=sys.stderr)


def discard_pytest_basetemp(junit_path: pathlib.Path, purpose: str) -> None:
    """Clean up the fixed temporary root created for one isolated pytest phase."""
    discard_pytest_basetemp_path(pytest_basetemp_path(junit_path, purpose))


def _immutable_pytest_ini_bytes() -> bytes:
    return _read_bounded_regular_file(PYTEST_CONFIG, PYTEST_CONFIG_LIMIT, label="immutable pytest config")


def validate_external_pytest_config(path: pathlib.Path) -> pathlib.Path:
    """Accept only the platform-owned immutable pytest config outside the target checkout."""
    try:
        candidate = pathlib.Path(os.path.abspath(path))
        expected = pathlib.Path(os.path.abspath(PYTEST_CONFIG))
    except OSError as error:
        raise ValueError("external pytest config resolution failed") from error
    if candidate != expected:
        raise ValueError("external pytest config is not the exact platform-owned config")
    raw = _read_bounded_regular_file(candidate, PYTEST_CONFIG_LIMIT, label="external pytest config")
    try:
        resolved_candidate = candidate.resolve(strict=True)
        resolved_expected = expected.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError("external pytest config resolution failed") from error
    if resolved_candidate != resolved_expected:
        raise ValueError("external pytest config resolution changed")
    if raw != _immutable_pytest_ini_bytes():
        raise ValueError("external pytest config bytes differ from the platform config")
    return candidate


def _trusted_target_root(target_root: pathlib.Path) -> pathlib.Path:
    candidate = pathlib.Path(os.path.abspath(target_root))
    try:
        metadata = candidate.lstat()
    except OSError as error:
        raise ValueError("target pytest root is unavailable") from error
    if candidate.is_symlink() or _is_reparse_point(metadata) or not stat.S_ISDIR(metadata.st_mode):
        raise ValueError("target pytest root is not a regular directory")
    resolved = candidate.resolve(strict=True)
    if resolved != candidate:
        raise ValueError("target pytest root resolution changed")
    return candidate


def pytest_config_path(basetemp: pathlib.Path, target_root: pathlib.Path) -> pathlib.Path:
    """Return the exact checkout-local path used for one immutable pytest config."""
    root = _trusted_target_root(target_root)
    validated_basetemp = _validated_pytest_basetemp(basetemp)
    config_digest = hashlib.sha256(_immutable_pytest_ini_bytes()).hexdigest()
    identity = f"{validated_basetemp}\0{config_digest}".encode()
    digest = hashlib.sha256(identity).hexdigest()[:24]
    return root / f".ci-platform-pytest-config-{digest}" / "pytest.ini"


def _validated_pytest_config_directory(
    directory: pathlib.Path,
    target_root: pathlib.Path,
) -> pathlib.Path:
    root = _trusted_target_root(target_root)
    candidate = pathlib.Path(os.path.abspath(directory))
    if candidate.parent != root or not PYTEST_CONFIG_DIRECTORY_NAME.fullmatch(candidate.name):
        raise ValueError("pytest config directory escapes the exact target root")
    return candidate


def stage_pytest_config(basetemp: pathlib.Path, target_root: pathlib.Path) -> pathlib.Path:
    """Atomically stage one trusted config below the target so Windows pytest keeps the right root."""
    config_path = pytest_config_path(basetemp, target_root)
    directory = _validated_pytest_config_directory(config_path.parent, target_root)
    directory.mkdir(mode=0o700)
    metadata = directory.lstat()
    if directory.is_symlink() or _is_reparse_point(metadata) or not stat.S_ISDIR(metadata.st_mode):
        raise ValueError("pytest config directory is not a regular directory")
    if directory.resolve(strict=True) != directory:
        raise ValueError("pytest config directory resolution changed")
    try:
        with config_path.open("xb") as handle:
            handle.write(_immutable_pytest_ini_bytes())
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        directory.rmdir()
        raise
    config_path.chmod(stat.S_IREAD)
    config_metadata = config_path.lstat()
    if (
        config_path.is_symlink()
        or _is_reparse_point(config_metadata)
        or not stat.S_ISREG(config_metadata.st_mode)
        or config_metadata.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
    ):
        raise ValueError("staged pytest config is not a regular file")
    return config_path


class _VerifiedRegularFileReadError(ValueError):
    """Regular non-symlink file whose identity passed, but content read failed or exceeded bounds."""


class _VerifiedRegularFileCloseError(ValueError):
    """Regular non-symlink file whose identity and read succeeded, but descriptor close failed."""

    def __init__(self, message: str, *, raw: bytes, stat_size: int) -> None:
        super().__init__(message)
        self.raw = raw
        self.stat_size = stat_size


_POSIX_DIR_CLEANUP_SUPPORTED = (
    os.name == "posix"
    and hasattr(os, "O_DIRECTORY")
    and os.open in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
    and os.stat in os.supports_follow_symlinks
    and os.unlink in os.supports_dir_fd
    and os.rmdir in os.supports_dir_fd
    and os.scandir in os.supports_fd
)


def _supports_posix_dir_cleanup() -> bool:
    return _POSIX_DIR_CLEANUP_SUPPORTED


def remove_pytest_config_path(
    directory: pathlib.Path,
    target_root: pathlib.Path,
    *,
    required: bool = False,
) -> None:
    """Remove only one exact platform-owned config file and its direct parent."""
    validated = _validated_pytest_config_directory(directory, target_root)
    try:
        validated_is_link = validated.is_symlink()
        metadata = validated.lstat()
    except FileNotFoundError:
        if required:
            raise ValueError("staged pytest config directory disappeared during execution") from None
        return
    except OSError as error:
        raise ValueError("pytest config directory is unavailable") from error
    if validated_is_link or _is_reparse_point(metadata) or not stat.S_ISDIR(metadata.st_mode):
        raise ValueError("pytest config directory is not a regular directory")
    try:
        resolved_validated = validated.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError("pytest config directory is unavailable") from error
    if resolved_validated != validated:
        raise ValueError("pytest config directory resolution changed")
    dir_identity = _file_identity(metadata, label="pytest config directory")
    expected_bytes = _immutable_pytest_ini_bytes()
    changed_bytes = False
    changed_mode = False

    if _supports_posix_dir_cleanup():
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        parent_fd: int | None = None
        dir_fd: int | None = None
        file_fd: int | None = None
        active_error: BaseException | None = None
        close_error: OSError | None = None
        try:
            try:
                parent_fd = os.open(validated.parent, dir_flags)
                parent_identity = _file_identity(os.fstat(parent_fd), label="target pytest root")
                dir_fd = os.open(validated.name, dir_flags, dir_fd=parent_fd)
            except OSError as error:
                raise ValueError("pytest config directory is unavailable") from error
            if not _directory_matches_identity(
                validated,
                dir_identity,
                dir_fd=dir_fd,
                parent_fd=parent_fd,
                parent_identity=parent_identity,
            ):
                raise ValueError("pytest config directory identity changed during cleanup")
            entry_names: list[str] = []
            try:
                with os.scandir(dir_fd) as scan:
                    for entry in scan:
                        entry_names.append(entry.name)
                        if len(entry_names) > 1 or entry.name != "pytest.ini":
                            raise ValueError("pytest config directory contains unexpected entries")
            except OSError as error:
                raise ValueError("pytest config directory is unavailable") from error
            if entry_names != ["pytest.ini"]:
                raise ValueError("pytest config directory contains unexpected entries")
            try:
                config_is_link = (validated / "pytest.ini").is_symlink()
                config_metadata = os.stat("pytest.ini", dir_fd=dir_fd, follow_symlinks=False)
            except OSError as error:
                raise ValueError("staged pytest config is unavailable") from error
            if (
                config_is_link
                or stat.S_ISLNK(config_metadata.st_mode)
                or _is_reparse_point(config_metadata)
                or not stat.S_ISREG(config_metadata.st_mode)
                or config_metadata.st_nlink != 1
            ):
                raise ValueError("staged pytest config is not a regular file")
            config_identity = _file_identity(config_metadata, label="staged pytest config")
            changed_mode = bool(config_metadata.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
            file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            try:
                file_fd = os.open("pytest.ini", file_flags, dir_fd=dir_fd)
                opened_stat = os.fstat(file_fd)
            except OSError as error:
                raise ValueError("staged pytest config is unavailable") from error
            if (
                not stat.S_ISREG(opened_stat.st_mode)
                or opened_stat.st_nlink != 1
                or not _same_inode(opened_stat, *config_identity)
                or not os.path.samestat(config_metadata, opened_stat)
            ):
                raise ValueError("staged pytest config is not a regular file")
            staged_raw: bytes | None = None
            read_error: ValueError | None = None
            if opened_stat.st_size > PYTEST_CONFIG_LIMIT:
                changed_bytes = True
            else:
                try:
                    _, raw = _read_bounded_fd(file_fd, PYTEST_CONFIG_LIMIT, label="staged pytest config")
                except ValueError as error:
                    read_error = error
                    changed_bytes = True
                else:
                    if len(raw) > PYTEST_CONFIG_LIMIT or len(raw) != opened_stat.st_size:
                        changed_bytes = True
                    else:
                        staged_raw = raw
                        changed_bytes = staged_raw != expected_bytes
            try:
                after_fd_stat = os.fstat(file_fd)
            except OSError as error:
                raise ValueError("staged pytest config is unavailable") from error
            if (
                not stat.S_ISREG(after_fd_stat.st_mode)
                or after_fd_stat.st_nlink != 1
                or not _same_inode(after_fd_stat, *config_identity)
                or not os.path.samestat(config_metadata, after_fd_stat)
            ):
                raise ValueError("staged pytest config is not a regular file")
            changed_mode = changed_mode or bool(after_fd_stat.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
            if staged_raw is not None and (
                after_fd_stat.st_size != len(staged_raw) or after_fd_stat.st_mtime_ns != config_metadata.st_mtime_ns
            ):
                changed_bytes = True
            try:
                removed_file = _remove_owned_regular_file(
                    validated / "pytest.ini",
                    config_identity,
                    directory=validated,
                    dir_identity=dir_identity,
                    dir_fd=dir_fd,
                    file_fd=file_fd,
                    parent_fd=parent_fd,
                    parent_identity=parent_identity,
                )
            except OSError as error:
                if changed_bytes or changed_mode:
                    raise ValueError(
                        "staged pytest config bytes or mode changed during execution and cleanup failed"
                    ) from error
                raise ValueError("staged pytest config cleanup failed") from error
            if not removed_file:
                raise ValueError("staged pytest config is not a regular file")
            try:
                removed_dir = _remove_owned_empty_directory(
                    validated,
                    dir_identity,
                    dir_fd=dir_fd,
                    parent_fd=parent_fd,
                    parent_identity=parent_identity,
                )
            except OSError as error:
                if changed_bytes or changed_mode:
                    raise ValueError(
                        "staged pytest config bytes or mode changed during execution and cleanup failed"
                    ) from error
                raise ValueError("staged pytest config cleanup failed") from error
            if not removed_dir:
                raise ValueError("pytest config directory identity changed during cleanup")
        except BaseException as error:
            active_error = error
            raise
        finally:
            for fd in (file_fd, dir_fd, parent_fd):
                if fd is None:
                    continue
                try:
                    os.close(fd)
                except OSError as error:
                    if close_error is None:
                        close_error = error
                    if active_error is not None:
                        active_error.add_note(f"pytest config cleanup close failed: {error}")
        if close_error is not None:
            if changed_bytes or changed_mode:
                raise ValueError(
                    "staged pytest config bytes or mode changed during execution and cleanup failed"
                ) from close_error
            raise ValueError("staged pytest config cleanup failed") from close_error
        if changed_bytes or changed_mode:
            if read_error is not None:
                raise ValueError("staged pytest config bytes or mode changed during execution") from read_error
            raise ValueError("staged pytest config bytes or mode changed during execution")
        return

    entry_names = []
    try:
        with os.scandir(validated) as scan:
            for entry in scan:
                entry_names.append(entry.name)
                if len(entry_names) > 1 or entry.name != "pytest.ini":
                    raise ValueError("pytest config directory contains unexpected entries")
    except OSError as error:
        raise ValueError("pytest config directory is unavailable") from error
    if entry_names != ["pytest.ini"]:
        raise ValueError("pytest config directory contains unexpected entries")
    config_path = validated / "pytest.ini"
    try:
        config_is_link = config_path.is_symlink()
        config_metadata = config_path.lstat()
    except OSError as error:
        raise ValueError("staged pytest config is unavailable") from error
    if (
        config_is_link
        or _is_reparse_point(config_metadata)
        or not stat.S_ISREG(config_metadata.st_mode)
        or config_metadata.st_nlink != 1
    ):
        raise ValueError("staged pytest config is not a regular file")
    config_identity = _file_identity(config_metadata, label="staged pytest config")
    changed_mode = bool(config_metadata.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
    staged_raw = None
    read_error = None
    read_close_error: _VerifiedRegularFileCloseError | None = None
    try:
        staged_raw = _read_bounded_regular_file(
            config_path,
            PYTEST_CONFIG_LIMIT,
            label="staged pytest config",
            expected_identity=config_identity,
            allow_empty=True,
            require_single_link=True,
        )
        changed_bytes = staged_raw != expected_bytes
    except _VerifiedRegularFileCloseError as error:
        read_close_error = error
        if len(error.raw) > PYTEST_CONFIG_LIMIT or len(error.raw) != error.stat_size:
            changed_bytes = True
        else:
            staged_raw = error.raw
            changed_bytes = staged_raw != expected_bytes
    except _VerifiedRegularFileReadError as error:
        read_error = error
        changed_bytes = True
    try:
        after_is_link = config_path.is_symlink()
        after_metadata = config_path.lstat()
    except OSError as error:
        raise ValueError("staged pytest config is unavailable") from error
    if (
        after_is_link
        or _is_reparse_point(after_metadata)
        or not stat.S_ISREG(after_metadata.st_mode)
        or after_metadata.st_nlink != 1
        or not _same_inode(after_metadata, *config_identity)
    ):
        raise ValueError("staged pytest config is not a regular file")
    changed_mode = changed_mode or bool(after_metadata.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
    if staged_raw is not None and (
        after_metadata.st_size != len(staged_raw) or after_metadata.st_mtime_ns != config_metadata.st_mtime_ns
    ):
        changed_bytes = True
    try:
        removed_file = _remove_owned_regular_file(
            config_path,
            config_identity,
            directory=validated,
            dir_identity=dir_identity,
        )
        if not removed_file:
            raise ValueError("staged pytest config is not a regular file")
        removed_dir = _remove_owned_empty_directory(validated, dir_identity)
        if not removed_dir:
            raise ValueError("pytest config directory identity changed during cleanup")
    except OSError as error:
        cleanup_exc = (
            ValueError("staged pytest config bytes or mode changed during execution and cleanup failed")
            if (changed_bytes or changed_mode)
            else ValueError("staged pytest config cleanup failed")
        )
        if read_close_error is not None and read_close_error.__cause__ is not None:
            cleanup_exc.add_note(f"descriptor close failed: {read_close_error.__cause__}")
        if read_error is not None:
            cleanup_exc.add_note(f"staged pytest config read failed: {read_error}")
        raise cleanup_exc from error
    if read_close_error is not None:
        close_cause = read_close_error.__cause__ or read_close_error
        if changed_bytes or changed_mode:
            raise ValueError(
                "staged pytest config bytes or mode changed during execution and cleanup failed"
            ) from close_cause
        raise ValueError("staged pytest config cleanup failed") from close_cause
    if changed_bytes or changed_mode:
        if read_error is not None:
            raise ValueError("staged pytest config bytes or mode changed during execution") from read_error
        raise ValueError("staged pytest config bytes or mode changed during execution")


def _read_bounded_regular_file(
    path: pathlib.Path,
    limit: int,
    *,
    label: str,
    expected_identity: tuple[int, int] | None = None,
    allow_empty: bool = False,
    require_single_link: bool = False,
) -> bytes:
    """Read one bounded regular file without following symlinks or crossing an inode swap."""
    try:
        is_link = path.is_symlink()
        lstat_metadata = path.lstat()
    except OSError as error:
        raise ValueError(f"{label} is unavailable") from error
    if (
        is_link
        or stat.S_ISLNK(lstat_metadata.st_mode)
        or _is_reparse_point(lstat_metadata)
        or not stat.S_ISREG(lstat_metadata.st_mode)
        or (require_single_link and lstat_metadata.st_nlink != 1)
    ):
        raise ValueError(f"{label} is not a bounded regular file")
    if expected_identity is not None and not _same_inode(lstat_metadata, *expected_identity):
        raise ValueError(f"{label} ownership changed")
    if not hasattr(os, "O_NOFOLLOW") and lstat_metadata.st_ino == 0:
        raise ValueError(f"{label} cannot be verified as a non-symlink regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"{label} is unavailable") from error
    close_error: OSError | None = None
    active_error: BaseException | None = None
    identity_verified = False
    fstat_metadata: os.stat_result | None = None
    raw = b""
    try:
        fstat_metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(fstat_metadata.st_mode)
            or not os.path.samestat(lstat_metadata, fstat_metadata)
            or (require_single_link and fstat_metadata.st_nlink != 1)
        ):
            raise ValueError(f"{label} is not a bounded regular file")
        if expected_identity is not None and not _same_inode(fstat_metadata, *expected_identity):
            raise ValueError(f"{label} ownership changed")
        identity_verified = True
        if fstat_metadata.st_size > limit:
            raise _VerifiedRegularFileReadError(f"{label} is empty, truncated, or oversized")
        if not allow_empty and fstat_metadata.st_size <= 0:
            raise ValueError(f"{label} is not a bounded regular file")
        chunks: list[bytes] = []
        remaining = limit + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 65_536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError as error:
        active_error = (
            _VerifiedRegularFileReadError(f"{label} is unavailable")
            if identity_verified
            else ValueError(f"{label} is unavailable")
        )
        raise active_error from error
    except BaseException as error:
        active_error = error
        raise
    finally:
        try:
            os.close(descriptor)
        except OSError as error:
            close_error = error
            if active_error is not None:
                active_error.add_note(f"descriptor close failed: {error}")
    if close_error is not None:
        if identity_verified and fstat_metadata is not None:
            raise _VerifiedRegularFileCloseError(
                f"{label} is unavailable",
                raw=raw,
                stat_size=fstat_metadata.st_size,
            ) from close_error
        raise ValueError(f"{label} is unavailable") from close_error
    if fstat_metadata is None or len(raw) > limit or len(raw) != fstat_metadata.st_size:
        raise _VerifiedRegularFileReadError(f"{label} is empty, truncated, or oversized")
    if not allow_empty and not raw:
        raise ValueError(f"{label} is empty, truncated, or oversized")
    return raw


def _immutable_coverage_ini_bytes() -> bytes:
    return _read_bounded_regular_file(COVERAGE_CONFIG, PYTEST_CONFIG_LIMIT, label="immutable coverage config")


def validate_coverage_includes(patterns: Sequence[str]) -> tuple[str, ...]:
    """Validate bounded ./relative report.include patterns derived from protected policy paths."""
    if len(patterns) > MAX_COVERAGE_INCLUDES:
        raise ValueError("coverage include pattern list exceeds the bounded limit")
    validated: list[str] = []
    seen: set[str] = set()
    for item in patterns:
        if not isinstance(item, str) or len(item) > 256 or not COVERAGE_INCLUDE_PATTERN.fullmatch(item) or item in seen:
            raise ValueError(f"invalid coverage include pattern: {item!r}")
        relative = item[2:].removesuffix("/*")
        raw_parts = relative.split("/")
        if not raw_parts or any(part in {"", ".", ".."} for part in raw_parts):
            raise ValueError(f"invalid coverage include pattern: {item!r}")
        seen.add(item)
        validated.append(item)
    return tuple(validated)


def coverage_config_within_target(target_root: pathlib.Path) -> bool:
    """Return True when the platform's own coverage config resides inside target_root."""
    root = _trusted_target_root(target_root)
    resolved = COVERAGE_CONFIG.resolve(strict=True)
    return resolved == root or root in resolved.parents


def derived_coverage_config_bytes(report_includes: Sequence[str]) -> bytes:
    """Derive immutable coverage config bytes from contract/coverage-v1.ini and protected includes."""
    base = _immutable_coverage_ini_bytes()
    validated = validate_coverage_includes(report_includes)
    if not validated:
        return base
    try:
        text = base.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError as error:
        raise ValueError("immutable coverage config is not valid UTF-8") from error
    lines = text.splitlines()
    sections = [line.strip() for line in lines if line.strip().startswith("[") and line.strip().endswith("]")]
    if not sections or sections[-1] != "[report]":
        raise ValueError("immutable coverage config must end with the [report] section")
    if any(re.match(r"^\s*include\s*[=:]", line) for line in lines):
        raise ValueError("immutable coverage config already defines an include rule")
    rendered = text.rstrip("\n") + "\ninclude =\n" + "".join(f"    {pattern}\n" for pattern in validated)
    encoded = rendered.encode("utf-8")
    if len(encoded) > PYTEST_CONFIG_LIMIT:
        raise ValueError("derived coverage config exceeds the size limit")
    return encoded


def _lstat_regular_relative(root: pathlib.Path, relative: str, *, label: str) -> os.stat_result:
    """Walk every segment of a repository-relative path without following links or reparse points."""
    parts = pathlib.PurePosixPath(relative).parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"{label} contains an unsafe repository path: {relative!r}")
    current = root
    metadata: os.stat_result | None = None
    for index, part in enumerate(parts):
        current = current / part
        try:
            metadata = current.lstat()
        except OSError as error:
            raise ValueError(f"{label} path is missing: {relative!r}") from error
        if current.is_symlink() or _is_reparse_point(metadata):
            raise ValueError(f"{label} path must not be a link or reparse point: {relative!r}")
        if index < len(parts) - 1 and not stat.S_ISDIR(metadata.st_mode):
            raise ValueError(f"{label} parent path is not a regular directory: {relative!r}")
    if metadata is None:
        raise ValueError(f"{label} path is missing: {relative!r}")
    resolved = current.resolve(strict=True)
    if root not in resolved.parents:
        raise ValueError(f"{label} path escapes the checkout: {relative!r}")
    return metadata


def resolve_coverage_layout(policy: Mapping[str, Any], target_root: pathlib.Path) -> CoverageLayout:
    """Classify protected coverage_sources into runtime --cov directories and report includes."""
    root = _trusted_target_root(target_root)
    raw_sources = policy.get("coverage_sources", [])
    raw_test_roots = policy.get("test_roots", [])
    source_cov_dirs: list[str] = []
    source_includes: list[str] = []
    seen_resolved: set[str] = set()
    has_single_file_sources = False

    for source in raw_sources:
        safe = _safe_repository_path(source, "coverage_sources")
        candidate = root / pathlib.PurePosixPath(safe)
        module = root / pathlib.PurePosixPath(f"{safe}.py")
        candidate_exists = os.path.lexists(candidate)
        module_exists = os.path.lexists(module)
        if candidate_exists and module_exists:
            raise ValueError(f"coverage_sources names both a path and a module: {safe!r}")
        if candidate_exists:
            metadata = _lstat_regular_relative(root, safe, label="coverage_sources")
            if stat.S_ISDIR(metadata.st_mode):
                resolved_key = f"dir:{safe}"
                cov_dir = safe
                include_pattern = f"./{safe}/*"
            elif stat.S_ISREG(metadata.st_mode):
                if not safe.endswith(".py"):
                    raise ValueError(f"coverage_sources single-file entry must be a Python file: {safe!r}")
                resolved_key = f"file:{safe}"
                cov_dir = pathlib.PurePosixPath(safe).parent.as_posix()
                include_pattern = f"./{safe}"
                has_single_file_sources = True
            else:
                raise ValueError(f"coverage_sources path is not a regular file or directory: {safe!r}")
        elif module_exists:
            file_relative = f"{safe}.py"
            metadata = _lstat_regular_relative(root, file_relative, label="coverage_sources")
            if not stat.S_ISREG(metadata.st_mode):
                raise ValueError(f"coverage_sources module path is not a regular file: {safe!r}")
            resolved_key = f"file:{file_relative}"
            cov_dir = pathlib.PurePosixPath(file_relative).parent.as_posix()
            include_pattern = f"./{file_relative}"
            has_single_file_sources = True
        else:
            raise ValueError(f"coverage_sources path is missing: {safe!r}")

        if resolved_key in seen_resolved:
            raise ValueError(f"coverage_sources resolves to duplicate path: {safe!r}")
        seen_resolved.add(resolved_key)
        source_cov_dirs.append(cov_dir)
        source_includes.append(include_pattern)

    test_roots: list[str] = []
    for test_root in raw_test_roots:
        safe_root = _safe_repository_path(test_root, "test_roots")
        metadata = _lstat_regular_relative(root, safe_root, label="test_roots")
        if not stat.S_ISDIR(metadata.st_mode):
            raise ValueError(f"test_roots path is not a regular directory: {safe_root!r}")
        test_roots.append(safe_root)

    if not has_single_file_sources:
        return CoverageLayout(
            cov_targets=tuple((*source_cov_dirs, *test_roots)),
            report_includes=(),
            has_single_file_sources=False,
        )

    cov_targets = tuple(dict.fromkeys((*source_cov_dirs, *test_roots)))
    report_includes = validate_coverage_includes((*source_includes, *(f"./{item}/*" for item in test_roots)))
    return CoverageLayout(
        cov_targets=cov_targets,
        report_includes=report_includes,
        has_single_file_sources=True,
    )


def validate_external_coverage_config(
    path: pathlib.Path,
    *,
    target_root: pathlib.Path,
    expected_bytes: bytes,
) -> pathlib.Path:
    """Accept only an external platform-owned coverage config with exact expected bytes."""
    root = _trusted_target_root(target_root)
    candidate = pathlib.Path(os.path.abspath(path))
    raw = _read_bounded_regular_file(candidate, PYTEST_CONFIG_LIMIT, label="external coverage config")
    resolved = candidate.resolve(strict=True)
    if resolved == root or root in resolved.parents:
        raise ValueError("external coverage config must be outside the candidate checkout")
    if raw != expected_bytes:
        raise ValueError("external coverage config bytes differ from the derived platform config")
    return candidate


def coverage_config_path(
    basetemp: pathlib.Path,
    target_root: pathlib.Path,
    config_bytes: bytes,
) -> pathlib.Path:
    """Return the exact checkout-local path used for one derived immutable coverage config."""
    root = _trusted_target_root(target_root)
    validated_basetemp = _validated_pytest_basetemp(basetemp)
    config_digest = hashlib.sha256(config_bytes).hexdigest()
    identity = f"{validated_basetemp}\0{config_digest}".encode()
    digest = hashlib.sha256(identity).hexdigest()[:24]
    return root / f".ci-platform-coverage-config-{digest}" / "coverage.ini"


def _validated_coverage_config_directory(
    directory: pathlib.Path,
    target_root: pathlib.Path,
) -> pathlib.Path:
    root = _trusted_target_root(target_root)
    candidate = pathlib.Path(os.path.abspath(directory))
    if candidate.parent != root or not COVERAGE_CONFIG_DIRECTORY_NAME.fullmatch(candidate.name):
        raise ValueError("coverage config directory escapes the exact target root")
    return candidate


def _read_bounded_fd(descriptor: int, limit: int, *, label: str) -> tuple[os.stat_result, bytes]:
    """Read a bounded regular file from an already-open descriptor."""
    try:
        fstat_metadata = os.fstat(descriptor)
        if not stat.S_ISREG(fstat_metadata.st_mode):
            raise ValueError(f"{label} is not a regular file")
        os.lseek(descriptor, 0, os.SEEK_SET)
        chunks: list[bytes] = []
        remaining = limit + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 65_536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError as error:
        raise ValueError(f"{label} is unavailable") from error
    return fstat_metadata, raw


def _directory_matches_identity(
    directory: pathlib.Path,
    identity: tuple[int, int],
    *,
    dir_fd: int | None = None,
    parent_fd: int | None = None,
    parent_identity: tuple[int, int] | None = None,
) -> bool:
    """Return True only when directory still resolves to the exact owned directory inode."""
    try:
        lstat_meta = directory.lstat()
    except OSError:
        return False
    if (
        directory.is_symlink()
        or _is_reparse_point(lstat_meta)
        or not stat.S_ISDIR(lstat_meta.st_mode)
        or not _same_inode(lstat_meta, *identity)
    ):
        return False
    try:
        if directory.resolve(strict=True) != directory:
            return False
    except OSError:
        return False
    if dir_fd is not None:
        try:
            fstat_meta = os.fstat(dir_fd)
        except OSError:
            return False
        if not stat.S_ISDIR(fstat_meta.st_mode) or fstat_meta.st_nlink == 0 or not _same_inode(fstat_meta, *identity):
            return False
    if parent_fd is not None and parent_identity is not None:
        try:
            parent_meta = os.fstat(parent_fd)
            entry_meta = os.stat(directory.name, dir_fd=parent_fd, follow_symlinks=False)
        except OSError:
            return False
        if (
            not stat.S_ISDIR(parent_meta.st_mode)
            or parent_meta.st_nlink == 0
            or not _same_inode(parent_meta, *parent_identity)
            or not stat.S_ISDIR(entry_meta.st_mode)
            or not _same_inode(entry_meta, *identity)
        ):
            return False
    return True


def _write_all_fd(descriptor: int, data: bytes) -> None:
    """Write all bytes directly to an open descriptor without closing it on failure."""
    view = memoryview(data)
    written = 0
    while written < len(view):
        count = os.write(descriptor, view[written:])
        if count <= 0:
            raise OSError("short write to staged coverage config")
        written += count


def _remove_owned_regular_file(
    path: pathlib.Path,
    identity: tuple[int, int],
    *,
    directory: pathlib.Path,
    dir_identity: tuple[int, int],
    dir_fd: int | None = None,
    file_fd: int | None = None,
    parent_fd: int | None = None,
    parent_identity: tuple[int, int] | None = None,
) -> bool:
    """Unlink path only while directory and single-link file both match owned inodes."""
    if not _directory_matches_identity(
        directory,
        dir_identity,
        dir_fd=dir_fd,
        parent_fd=parent_fd,
        parent_identity=parent_identity,
    ):
        return False
    if dir_fd is not None:
        # Never reopen by pathname on POSIX: require an already-pinned descriptor.
        if file_fd is None:
            return False
        try:
            entry_meta = os.stat(path.name, dir_fd=dir_fd, follow_symlinks=False)
            pinned_meta = os.fstat(file_fd)
        except OSError:
            return False
        if (
            not stat.S_ISREG(entry_meta.st_mode)
            or not stat.S_ISREG(pinned_meta.st_mode)
            or pinned_meta.st_nlink != 1
            or not _same_inode(entry_meta, *identity)
            or not _same_inode(pinned_meta, *identity)
        ):
            return False
        fchmod = getattr(os, "fchmod", None)
        if fchmod is not None:
            fchmod(dir_fd, stat.S_IRWXU)
        if not _directory_matches_identity(
            directory,
            dir_identity,
            dir_fd=dir_fd,
            parent_fd=parent_fd,
            parent_identity=parent_identity,
        ):
            return False
        final_meta = os.stat(path.name, dir_fd=dir_fd, follow_symlinks=False)
        final_pinned = os.fstat(file_fd)
        if (
            not stat.S_ISREG(final_meta.st_mode)
            or final_pinned.st_nlink != 1
            or not _same_inode(final_meta, *identity)
            or not _same_inode(final_pinned, *identity)
        ):
            return False
        # POSIX unlink depends on directory permissions, never file permissions.
        os.unlink(path.name, dir_fd=dir_fd)
        return True
    try:
        lstat_meta = path.lstat()
    except FileNotFoundError:
        return False
    if (
        path.is_symlink()
        or _is_reparse_point(lstat_meta)
        or not stat.S_ISREG(lstat_meta.st_mode)
        or lstat_meta.st_nlink != 1
        or not _same_inode(lstat_meta, *identity)
    ):
        return False
    path.chmod(stat.S_IREAD | stat.S_IWRITE)
    if not _directory_matches_identity(directory, dir_identity):
        return False
    final_meta = path.lstat()
    if (
        path.is_symlink()
        or _is_reparse_point(final_meta)
        or not stat.S_ISREG(final_meta.st_mode)
        or final_meta.st_nlink != 1
        or not _same_inode(final_meta, *identity)
    ):
        return False
    path.unlink()
    return True


def _remove_owned_empty_directory(
    directory: pathlib.Path,
    identity: tuple[int, int],
    *,
    dir_fd: int | None = None,
    parent_fd: int | None = None,
    parent_identity: tuple[int, int] | None = None,
) -> bool:
    """Remove an empty directory only while it still identifies the owned directory inode."""
    if not _directory_matches_identity(
        directory,
        identity,
        dir_fd=dir_fd,
        parent_fd=parent_fd,
        parent_identity=parent_identity,
    ):
        return False
    if parent_fd is not None:
        os.rmdir(directory.name, dir_fd=parent_fd)
        return True
    directory.rmdir()
    return True


def _read_staged_coverage_bytes(
    config_path: pathlib.Path,
    *,
    file_identity: tuple[int, int],
    file_fd: int | None,
) -> bytes:
    """Read back staged coverage config bytes from the pinned descriptor or verified path."""
    if file_fd is not None:
        fstat_meta, raw = _read_bounded_fd(file_fd, PYTEST_CONFIG_LIMIT, label="staged coverage config")
        if (
            not _same_inode(fstat_meta, *file_identity)
            or fstat_meta.st_nlink != 1
            or not raw
            or len(raw) != fstat_meta.st_size
            or len(raw) > PYTEST_CONFIG_LIMIT
        ):
            raise ValueError("staged coverage config ownership changed")
        return raw
    return _read_bounded_regular_file(
        config_path,
        PYTEST_CONFIG_LIMIT,
        label="staged coverage config",
        expected_identity=file_identity,
    )


def stage_coverage_config(
    basetemp: pathlib.Path,
    target_root: pathlib.Path,
    config_bytes: bytes,
) -> StagedCoverageConfig:
    """Stage one host-local derived coverage config with pinned ownership checks.

    Isolated container runs mount --protected-coverage-config read-only outside
    the checkout and never call this function. For host-local runs, POSIX pins
    parent_fd, dir_fd, and file_fd (O_NOFOLLOW|O_CLOEXEC), locks the directory
    to 0o500, enforces single-link ownership, and binds mkdir/open/stat/unlink/
    rmdir to dir_fd; note that POSIX unlinkat/rmdir remain name-resolved against
    concurrent same-UID processes (container :ro mounting is the isolation boundary).
    """
    if not config_bytes or len(config_bytes) > PYTEST_CONFIG_LIMIT:
        raise ValueError("derived coverage config is empty or oversized")
    root = _trusted_target_root(target_root)
    config_path = coverage_config_path(basetemp, root, config_bytes)
    directory = _validated_coverage_config_directory(config_path.parent, root)
    parent_fd: int | None = None
    dir_fd: int | None = None
    write_fd: int | None = None
    file_fd: int | None = None
    parent_identity: tuple[int, int] | None = None
    dir_identity: tuple[int, int] | None = None
    file_identity: tuple[int, int] | None = None
    try:
        if _SUPPORTS_DIR_FD:
            dir_flags = (
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            )
            parent_fd = os.open(root, dir_flags)
            parent_fstat = os.fstat(parent_fd)
            parent_lstat = root.lstat()
            parent_identity = _file_identity(parent_fstat, label="target root")
            if (
                root.is_symlink()
                or _is_reparse_point(parent_lstat)
                or not stat.S_ISDIR(parent_fstat.st_mode)
                or not _same_inode(parent_lstat, *parent_identity)
            ):
                raise ValueError("target pytest root ownership changed during staging")
            os.mkdir(directory.name, 0o700, dir_fd=parent_fd)
            dir_fd = os.open(directory.name, dir_flags, dir_fd=parent_fd)
            dir_fstat = os.fstat(dir_fd)
            dir_lstat = directory.lstat()
            if (
                directory.is_symlink()
                or _is_reparse_point(dir_lstat)
                or not stat.S_ISDIR(dir_fstat.st_mode)
                or not stat.S_ISDIR(dir_lstat.st_mode)
            ):
                raise ValueError("coverage config directory is not a regular directory")
            if directory.resolve(strict=True) != directory:
                raise ValueError("coverage config directory resolution changed")
            dir_identity = _file_identity(dir_fstat, label="coverage config directory")
            if not _same_inode(dir_lstat, *dir_identity):
                raise ValueError("coverage config directory ownership changed during staging")
            write_flags = (
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            )
            write_fd = os.open(config_path.name, write_flags, 0o600, dir_fd=dir_fd)
            file_identity = _file_identity(os.fstat(write_fd), label="staged coverage config")
            _write_all_fd(write_fd, config_bytes)
            os.fsync(write_fd)
            fchmod = getattr(os, "fchmod", None)
            if fchmod is not None:
                fchmod(write_fd, stat.S_IREAD)
            read_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            file_fd = os.open(config_path.name, read_flags, dir_fd=dir_fd)
            pinned_meta = os.fstat(file_fd)
            if (
                not stat.S_ISREG(pinned_meta.st_mode)
                or pinned_meta.st_nlink != 1
                or not _same_inode(pinned_meta, *file_identity)
            ):
                raise ValueError("staged coverage config ownership changed during staging")
            fd, write_fd = write_fd, None
            os.close(fd)
            if fchmod is not None:
                fchmod(dir_fd, stat.S_IRUSR | stat.S_IXUSR)
            if _read_staged_coverage_bytes(config_path, file_identity=file_identity, file_fd=file_fd) != config_bytes:
                raise ValueError("staged coverage config bytes differ from derived platform config")
            if not _directory_matches_identity(
                directory,
                dir_identity,
                dir_fd=dir_fd,
                parent_fd=parent_fd,
                parent_identity=parent_identity,
            ):
                raise ValueError("staged coverage config directory ownership changed during staging")
            dir_final = os.fstat(dir_fd)
            if dir_final.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
                raise ValueError("staged coverage config directory permissions changed during staging")
            entry_meta = os.stat(config_path.name, dir_fd=dir_fd, follow_symlinks=False)
            pinned_meta = os.fstat(file_fd)
            path_meta = config_path.lstat()
            if (
                config_path.is_symlink()
                or _is_reparse_point(path_meta)
                or not stat.S_ISREG(entry_meta.st_mode)
                or not stat.S_ISREG(pinned_meta.st_mode)
                or not stat.S_ISREG(path_meta.st_mode)
                or pinned_meta.st_nlink != 1
                or not _same_inode(entry_meta, *file_identity)
                or not _same_inode(pinned_meta, *file_identity)
                or not _same_inode(path_meta, *file_identity)
                or pinned_meta.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
            ):
                raise ValueError("staged coverage config ownership changed during staging")
        else:
            directory.mkdir(mode=0o700)
            metadata = directory.lstat()
            if directory.is_symlink() or _is_reparse_point(metadata) or not stat.S_ISDIR(metadata.st_mode):
                raise ValueError("coverage config directory is not a regular directory")
            if directory.resolve(strict=True) != directory:
                raise ValueError("coverage config directory resolution changed")
            dir_identity = _file_identity(metadata, label="coverage config directory")
            write_fd = os.open(
                config_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0),
                0o600,
            )
            file_identity = _file_identity(os.fstat(write_fd), label="staged coverage config")
            _write_all_fd(write_fd, config_bytes)
            os.fsync(write_fd)
            fd, write_fd = write_fd, None
            os.close(fd)
            if not _directory_matches_identity(directory, dir_identity):
                raise ValueError("staged coverage config directory ownership changed during staging")
            current_meta = config_path.lstat()
            if (
                config_path.is_symlink()
                or _is_reparse_point(current_meta)
                or not stat.S_ISREG(current_meta.st_mode)
                or current_meta.st_nlink != 1
                or not _same_inode(current_meta, *file_identity)
            ):
                raise ValueError("staged coverage config ownership changed during staging")
            config_path.chmod(stat.S_IREAD)
            if _read_staged_coverage_bytes(config_path, file_identity=file_identity, file_fd=None) != config_bytes:
                raise ValueError("staged coverage config bytes differ from derived platform config")
            if not _directory_matches_identity(directory, dir_identity):
                raise ValueError("staged coverage config directory ownership changed during staging")
            config_metadata = config_path.lstat()
            if (
                config_path.is_symlink()
                or _is_reparse_point(config_metadata)
                or not stat.S_ISREG(config_metadata.st_mode)
                or config_metadata.st_nlink != 1
                or not _same_inode(config_metadata, *file_identity)
                or config_metadata.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
            ):
                raise ValueError("staged coverage config ownership changed during staging")
    except BaseException:
        pinned_fd = file_fd if file_fd is not None else write_fd
        if not _SUPPORTS_DIR_FD and write_fd is not None:
            # Windows cannot unlink a file while an open handle remains.
            fd, write_fd = write_fd, None
            pinned_fd = None
            with contextlib.suppress(OSError):
                os.close(fd)
        if dir_identity is not None and _directory_matches_identity(
            directory,
            dir_identity,
            dir_fd=dir_fd,
            parent_fd=parent_fd,
            parent_identity=parent_identity,
        ):
            if file_identity is not None and (not _SUPPORTS_DIR_FD or pinned_fd is not None):
                with contextlib.suppress(OSError):
                    _remove_owned_regular_file(
                        config_path,
                        file_identity,
                        directory=directory,
                        dir_identity=dir_identity,
                        dir_fd=dir_fd,
                        file_fd=pinned_fd,
                        parent_fd=parent_fd,
                        parent_identity=parent_identity,
                    )
            with contextlib.suppress(OSError):
                _remove_owned_empty_directory(
                    directory,
                    dir_identity,
                    dir_fd=dir_fd,
                    parent_fd=parent_fd,
                    parent_identity=parent_identity,
                )
        for open_fd in (write_fd, file_fd, dir_fd, parent_fd):
            if open_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(open_fd)
        raise
    return StagedCoverageConfig(
        path=config_path,
        dir_dev=dir_identity[0],
        dir_ino=dir_identity[1],
        file_dev=file_identity[0],
        file_ino=file_identity[1],
        parent_dev=parent_identity[0] if parent_identity is not None else 0,
        parent_ino=parent_identity[1] if parent_identity is not None else 0,
        parent_fd=parent_fd,
        dir_fd=dir_fd,
        file_fd=file_fd,
    )


def remove_coverage_config(
    staged: StagedCoverageConfig,
    target_root: pathlib.Path,
    expected_bytes: bytes,
    *,
    required: bool = False,
) -> None:
    """Verify and remove a host-local staged coverage config while ownership holds."""
    try:
        validated = _validated_coverage_config_directory(staged.path.parent, target_root)
        if staged.path != validated / "coverage.ini":
            raise ValueError("staged coverage config path escapes the exact config directory")
        dir_identity = (staged.dir_dev, staged.dir_ino)
        file_identity = (staged.file_dev, staged.file_ino)
        parent_identity = (staged.parent_dev, staged.parent_ino) if staged.parent_fd is not None else None
        if _SUPPORTS_DIR_FD and (staged.parent_fd is None or staged.dir_fd is None or staged.file_fd is None):
            raise ValueError("staged coverage config descriptors are unavailable")
        try:
            metadata = validated.lstat()
        except FileNotFoundError:
            if required:
                raise ValueError("staged coverage config directory disappeared during execution") from None
            return
        if validated.is_symlink() or _is_reparse_point(metadata) or not stat.S_ISDIR(metadata.st_mode):
            raise ValueError("coverage config directory is not a regular directory")
        if not _directory_matches_identity(
            validated,
            dir_identity,
            dir_fd=staged.dir_fd,
            parent_fd=staged.parent_fd,
            parent_identity=parent_identity,
        ):
            raise ValueError("staged coverage config directory ownership changed during execution")
        if staged.dir_fd is not None and staged.file_fd is not None and staged.parent_fd is not None:
            entries = os.listdir(staged.dir_fd)
            if not entries:
                if not _remove_owned_empty_directory(
                    validated,
                    dir_identity,
                    dir_fd=staged.dir_fd,
                    parent_fd=staged.parent_fd,
                    parent_identity=parent_identity,
                ):
                    raise ValueError("staged coverage config directory ownership changed during execution")
                raise ValueError("staged coverage config disappeared during execution")
            if entries != ["coverage.ini"]:
                raise ValueError("coverage config directory contains unexpected entries")
            try:
                entry_meta = os.stat("coverage.ini", dir_fd=staged.dir_fd, follow_symlinks=False)
                pinned_meta = os.fstat(staged.file_fd)
            except OSError as error:
                raise ValueError("staged coverage config is unavailable") from error
            if not stat.S_ISREG(entry_meta.st_mode) or not stat.S_ISREG(pinned_meta.st_mode):
                raise ValueError("staged coverage config is not a regular file")
            if (
                pinned_meta.st_nlink != 1
                or not _same_inode(entry_meta, *file_identity)
                or not _same_inode(pinned_meta, *file_identity)
            ):
                raise ValueError("staged coverage config ownership changed during execution")
            fstat_metadata, raw = _read_bounded_fd(
                staged.file_fd,
                PYTEST_CONFIG_LIMIT,
                label="staged coverage config",
            )
            if fstat_metadata.st_nlink != 1 or not _same_inode(fstat_metadata, *file_identity):
                raise ValueError("staged coverage config ownership changed during execution")
            changed_mode = bool(fstat_metadata.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
            changed_bytes = fstat_metadata.st_size != len(expected_bytes) or raw != expected_bytes
            if not _remove_owned_regular_file(
                staged.path,
                file_identity,
                directory=validated,
                dir_identity=dir_identity,
                dir_fd=staged.dir_fd,
                file_fd=staged.file_fd,
                parent_fd=staged.parent_fd,
                parent_identity=parent_identity,
            ):
                raise ValueError("staged coverage config ownership changed during execution")
            if not _remove_owned_empty_directory(
                validated,
                dir_identity,
                dir_fd=staged.dir_fd,
                parent_fd=staged.parent_fd,
                parent_identity=parent_identity,
            ):
                raise ValueError("staged coverage config directory ownership changed during execution")
            if changed_bytes or changed_mode:
                raise ValueError("staged coverage config bytes or mode changed during execution")
            return

        path_entries = list(validated.iterdir())
        if not path_entries:
            if not _remove_owned_empty_directory(validated, dir_identity):
                raise ValueError("staged coverage config directory ownership changed during execution")
            raise ValueError("staged coverage config disappeared during execution")
        if len(path_entries) != 1 or path_entries[0].name != "coverage.ini":
            raise ValueError("coverage config directory contains unexpected entries")
        config_path = path_entries[0]
        config_metadata = config_path.lstat()
        if config_path.is_symlink() or _is_reparse_point(config_metadata) or not stat.S_ISREG(config_metadata.st_mode):
            raise ValueError("staged coverage config is not a regular file")
        if config_metadata.st_nlink != 1 or not _same_inode(config_metadata, *file_identity):
            raise ValueError("staged coverage config ownership changed during execution")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(config_path, flags)
        except OSError as error:
            raise ValueError("staged coverage config is unavailable") from error
        try:
            fstat_metadata, raw = _read_bounded_fd(descriptor, PYTEST_CONFIG_LIMIT, label="staged coverage config")
            if fstat_metadata.st_nlink != 1 or not _same_inode(fstat_metadata, *file_identity):
                raise ValueError("staged coverage config ownership changed during execution")
            changed_mode = bool(fstat_metadata.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
            changed_bytes = fstat_metadata.st_size != len(expected_bytes) or raw != expected_bytes
        finally:
            os.close(descriptor)
        if not _remove_owned_regular_file(
            config_path,
            file_identity,
            directory=validated,
            dir_identity=dir_identity,
        ):
            raise ValueError("staged coverage config ownership changed during execution")
        if not _remove_owned_empty_directory(validated, dir_identity):
            raise ValueError("staged coverage config directory ownership changed during execution")
        if changed_bytes or changed_mode:
            raise ValueError("staged coverage config bytes or mode changed during execution")
    finally:
        staged.close()


def remove_pytest_config(
    basetemp: pathlib.Path,
    target_root: pathlib.Path,
    *,
    required: bool = False,
) -> None:
    """Remove the exact immutable config directory derived for one isolated run."""
    remove_pytest_config_path(
        pytest_config_path(basetemp, target_root).parent,
        target_root,
        required=required,
    )


def _cache_provider_arguments() -> list[str]:
    """Keep generated policy runs from writing a checkout-local pytest cache."""
    return ["-p", "no:cacheprovider"]


def pytest_subprocess_environment() -> dict[str, str]:
    """Strip caller pytest controls; the isolated entrypoint sets its own closed state."""
    environment = os.environ.copy()
    for name in ("PYTEST_ADDOPTS", "PYTEST_DISABLE_PLUGIN_AUTOLOAD", "PYTEST_PLUGINS"):
        environment.pop(name, None)
    return environment


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _git_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    return env


def _git_blob_from_base(
    root: pathlib.Path,
    base_sha: str,
    relative: str,
    *,
    max_bytes: int,
    missing_message: str,
    allow_empty: bool = False,
) -> bytes:
    env = _git_env()
    try:
        listing = subprocess.check_output(
            [
                "git",
                "--no-replace-objects",
                "--literal-pathspecs",
                "ls-tree",
                "-z",
                "--full-tree",
                "-l",
                base_sha,
                "--",
                relative,
            ],
            cwd=root,
            env=env,
            stderr=subprocess.PIPE,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as error:
        raise ValueError(missing_message) from error
    if not listing or not listing.endswith(b"\0"):
        raise ValueError(missing_message)
    records = listing[:-1].split(b"\0")
    if len(records) != 1 or b"\t" not in records[0]:
        raise ValueError(missing_message)
    header, name = records[0].split(b"\t", 1)
    parts = header.decode("ascii").split()
    if (
        name != relative.encode("utf-8")
        or len(parts) != 4
        or parts[0] not in {"100644", "100755"}
        or parts[1] != "blob"
        or not parts[3].isdigit()
    ):
        raise ValueError(missing_message)
    size = int(parts[3])
    if (not allow_empty and size <= 0) or size > max_bytes:
        raise ValueError(missing_message)
    try:
        raw = subprocess.check_output(
            ["git", "--no-replace-objects", "cat-file", "blob", parts[2]],
            cwd=root,
            env=env,
            stderr=subprocess.PIPE,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as error:
        raise ValueError(missing_message) from error
    if len(raw) != size:
        raise ValueError(missing_message)
    return raw


def _lstat_contained(root: pathlib.Path, relative: str) -> tuple[pathlib.Path, os.stat_result] | None:
    """Walk every path segment under root, rejecting symlinks, reparse points, and escapes."""
    parts = pathlib.PurePosixPath(relative).parts
    if not parts or pathlib.PurePosixPath(relative).is_absolute() or any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"repository path is invalid: {relative}")
    current = root
    metadata: os.stat_result | None = None
    for part in parts:
        current = current / part
        try:
            is_link = current.is_symlink()
            metadata = current.lstat()
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as error:
            raise ValueError(f"repository path is unreadable: {relative}") from error
        if is_link or stat.S_ISLNK(metadata.st_mode) or _is_reparse_point(metadata):
            raise ValueError(f"repository path must not traverse a link or reparse point: {relative}")
    if metadata is None:
        return None
    try:
        resolved = current.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError(f"repository path is unreadable: {relative}") from error
    if resolved != current or root not in resolved.parents:
        raise ValueError(f"repository path escapes the checkout root: {relative}")
    return current, metadata


def parse_policy_bytes(raw: bytes) -> Mapping[str, Any]:
    if not raw or len(raw) > POLICY_LIMIT:
        raise ValueError("test policy is empty or exceeds the size limit")
    try:
        decoded = raw.decode("utf-8")
        value = json.loads(
            decoded,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("test policy is not valid UTF-8 JSON") from error
    if not isinstance(value, Mapping):
        raise ValueError("test policy root must be an object")
    return value


def _closed_string_list(
    value: Any,
    *,
    field: str,
    maximum: int,
    allowlist: set[str] | None = None,
) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{field} must be a bounded list")
    if any(not isinstance(item, str) or not item for item in value):
        raise ValueError(f"{field} entries must be non-empty strings")
    parsed = list(value)
    if len(set(parsed)) != len(parsed):
        raise ValueError(f"{field} contains duplicate entries")
    if allowlist is not None:
        unexpected = sorted(set(parsed) - allowlist)
        if unexpected:
            label = "marker" if field == "marker_exclusions" else "plugin"
            raise ValueError(f"unapproved {label} selector: {unexpected}")
    return parsed


def _accepted_limits(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) > 1:
        raise ValueError("accepted_limits must be a list with at most one entry")
    for item in value:
        if (
            not isinstance(item, Mapping)
            or set(item) != {"id", "authorization"}
            or item["id"] != IN_PROCESS_COMPLETION_LIMIT
            or not isinstance(item["authorization"], str)
            or not ACCEPTED_LIMIT_NONCE.fullmatch(item["authorization"])
        ):
            raise ValueError("accepted_limits contains an unapproved or malformed entry")
    return [dict(item) for item in value]


def _safe_repository_path(value: str, field: str) -> str:
    if len(value) > 240 or not SAFE_PATH.fullmatch(value) or value.startswith("-") or "\\" in value:
        raise ValueError(f"{field} contains an unsafe repository path: {value!r}")
    path = pathlib.PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ValueError(f"{field} contains an unsafe repository path: {value!r}")
    return path.as_posix()


def _repository_path_list(
    value: Any,
    *,
    field: str,
    maximum: int,
    suffix: str | None = None,
) -> list[str]:
    parsed = _closed_string_list(value, field=field, maximum=maximum)
    paths = [_safe_repository_path(item, field) for item in parsed]
    if suffix is not None and any(not path.endswith(suffix) for path in paths):
        raise ValueError(f"{field} entries must end with {suffix}")
    return paths


def _path_under_roots(path: str, roots: Sequence[str]) -> bool:
    candidate = pathlib.PurePosixPath(path)
    return any(
        candidate == pathlib.PurePosixPath(root) or pathlib.PurePosixPath(root) in candidate.parents for root in roots
    )


def validate_test_policy(
    value: Mapping[str, Any],
    *,
    root: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Validate the exact v1 schema and optionally bind paths to a checkout."""
    keys = set(value) - OPTIONAL_POLICY_KEYS
    if keys != POLICY_KEYS:
        raise ValueError(f"test policy keys differ from the closed v1 schema: {sorted(keys ^ POLICY_KEYS)}")
    version = value["version"]
    if type(version) is not int or version != 1:
        raise ValueError("test policy version must be the JSON integer 1 (write 1 without a decimal point or exponent)")
    if value.get("unexpected_skip_policy") != "fail":
        raise ValueError("unexpected_skip_policy must be fail")

    test_roots = _repository_path_list(
        value.get("test_roots"),
        field="test_roots path",
        maximum=8,
    )
    markers = _closed_string_list(
        value.get("marker_exclusions"),
        field="marker_exclusions",
        maximum=8,
        allowlist=MARKER_EXCLUSION_ALLOWLIST,
    )
    registered_markers = _closed_string_list(
        value.get("registered_markers"),
        field="registered_markers",
        maximum=16,
        allowlist=REGISTERED_MARKER_ALLOWLIST,
    )
    missing_marker_registrations = sorted(set(markers) - set(registered_markers))
    if missing_marker_registrations:
        raise ValueError(
            "marker_exclusions must be present in registered_markers: " + ", ".join(missing_marker_registrations)
        )
    plugins = _closed_string_list(
        value.get("disabled_plugins"),
        field="disabled_plugins",
        maximum=1,
        allowlist=DISABLED_PLUGIN_ALLOWLIST,
    )
    accepted_limits = _accepted_limits(value.get("accepted_limits", []))
    coverage_sources = _repository_path_list(
        value.get("coverage_sources"),
        field="coverage_sources",
        maximum=32,
    )
    # Tests are measured apart from the product, so no path may be both.
    if any(
        "." in {source, test_root} or _path_under_roots(source, [test_root]) or _path_under_roots(test_root, [source])
        for source in coverage_sources
        for test_root in test_roots
    ):
        raise ValueError("coverage_sources and test_roots overlap")
    protected_support_files = _repository_path_list(
        value.get("protected_support_files"),
        field="protected_support_files",
        maximum=64,
        suffix=".py",
    )
    support_outside_roots = [path for path in protected_support_files if not _path_under_roots(path, test_roots)]
    if support_outside_roots:
        raise ValueError(f"protected_support_files paths are outside test_roots: {support_outside_roots}")

    critical_value = value.get("critical_tests")
    if not isinstance(critical_value, Mapping) or set(critical_value) != CRITICAL_CATEGORIES:
        raise ValueError("critical_tests must contain only leakage, lineage, model, schema, and parity")
    critical_tests = {
        category: _repository_path_list(
            critical_value.get(category),
            field=f"critical_tests.{category}",
            maximum=64,
            suffix=".py",
        )
        for category in sorted(CRITICAL_CATEGORIES)
    }
    all_critical = [path for category in sorted(critical_tests) for path in critical_tests[category]]
    if len(set(all_critical)) != len(all_critical):
        raise ValueError("critical_tests contains a path in multiple categories")
    outside_roots = [path for path in all_critical if not _path_under_roots(path, test_roots)]
    if outside_roots:
        raise ValueError(f"critical_tests paths are outside test_roots: {outside_roots}")

    if root is not None:
        try:
            root = root.resolve()
            root_is_dir = root.is_dir()
        except (OSError, RuntimeError) as error:
            raise ValueError("test policy repository root is unavailable") from error
        if not root_is_dir:
            raise ValueError("test policy repository root is unavailable")
        missing_roots = [
            path
            for path in test_roots
            if (entry := _lstat_contained(root, path)) is None or not stat.S_ISDIR(entry[1].st_mode)
        ]
        if missing_roots:
            raise ValueError(f"test_roots path is missing: {missing_roots}")
        missing_sources = []
        for source in coverage_sources:
            candidate_entry = _lstat_contained(root, source)
            module_entry = _lstat_contained(root, f"{source}.py")
            if candidate_entry is not None and module_entry is not None:
                raise ValueError(f"coverage_sources names both a path and a module: {source!r}")
            candidate_ok = candidate_entry is not None and (
                stat.S_ISDIR(candidate_entry[1].st_mode) or stat.S_ISREG(candidate_entry[1].st_mode)
            )
            module_ok = module_entry is not None and stat.S_ISREG(module_entry[1].st_mode)
            if not candidate_ok and not module_ok:
                missing_sources.append(source)
        if missing_sources:
            raise ValueError(f"coverage_sources path is missing: {missing_sources}")
        missing_critical = [
            path
            for path in all_critical
            if (entry := _lstat_contained(root, path)) is None or not stat.S_ISREG(entry[1].st_mode)
        ]
        if missing_critical:
            raise ValueError(f"critical_tests path is missing: {missing_critical}")
        missing_support = [
            path
            for path in protected_support_files
            if (entry := _lstat_contained(root, path)) is None or not stat.S_ISREG(entry[1].st_mode)
        ]
        if missing_support:
            raise ValueError(f"protected_support_files path is missing: {missing_support}")

    policy = {
        "version": 1,
        "test_roots": test_roots,
        "marker_exclusions": markers,
        "registered_markers": registered_markers,
        "disabled_plugins": plugins,
        "coverage_sources": coverage_sources,
        "protected_support_files": protected_support_files,
        "critical_tests": critical_tests,
        "unexpected_skip_policy": "fail",
    }
    # Leave the field out when empty, so existing policies keep their digest.
    return {**policy, "accepted_limits": accepted_limits} if accepted_limits else policy


def validate_profile_policy(policy: Mapping[str, Any], profile: str) -> None:
    if profile not in {"baseline", "python", "node", "powershell", "critical-ml"}:
        raise ValueError("test policy profile is invalid")
    if policy.get("accepted_limits") and profile != "python":
        raise ValueError("only the python profile may accept a known limit")
    if profile in {"baseline", "node", "powershell"}:
        return
    if not policy.get("test_roots"):
        raise ValueError("Python profile requires at least one test root")
    if not policy.get("coverage_sources"):
        raise ValueError("Python profile requires at least one coverage source")
    if profile == "critical-ml":
        critical = policy.get("critical_tests")
        if not isinstance(critical, Mapping):
            raise ValueError("critical-ml profile has no critical_tests manifest")
        missing = [category for category in sorted(CRITICAL_CATEGORIES) if not critical.get(category)]
        if missing:
            raise ValueError("critical-ml profile requires explicit manifest categories: " + ", ".join(missing))


def _marker_expression(markers: Sequence[str]) -> str:
    return " and ".join(f"not {marker}" for marker in markers)


def build_pytest_command(
    policy: Mapping[str, Any],
    *,
    junit_path: pathlib.Path,
    coverage_xml: pathlib.Path,
    coverage_json: pathlib.Path,
    trusted_site: pathlib.Path,
    target_root: pathlib.Path,
    target_site: pathlib.Path | None = None,
    protected_pytest_config: pathlib.Path | None = None,
    protected_coverage_config: pathlib.Path | None = None,
) -> list[str]:
    basetemp = pytest_basetemp_path(junit_path, "full")
    layout = resolve_coverage_layout(policy, target_root)
    expected_coverage_bytes = derived_coverage_config_bytes(layout.report_includes)
    validated_external_coverage: pathlib.Path | None = None
    if protected_coverage_config is not None:
        validated_external_coverage = validate_external_coverage_config(
            protected_coverage_config,
            target_root=target_root,
            expected_bytes=expected_coverage_bytes,
        )
        coverage_config_argument = str(validated_external_coverage)
    elif layout.has_single_file_sources or coverage_config_within_target(target_root):
        coverage_config_argument = pytest_runtime_argument_path(
            coverage_config_path(basetemp, target_root, expected_coverage_bytes),
            target_root,
        )
    else:
        coverage_config_argument = pytest_runtime_argument_path(COVERAGE_CONFIG, target_root)

    command = [
        *_pytest_prefix(
            basetemp=basetemp,
            trusted_site=trusted_site,
            target_root=target_root,
            target_site=target_site,
            registered_markers=policy.get("registered_markers", []),
            protected_pytest_config=protected_pytest_config,
            protected_coverage_config=validated_external_coverage,
            coverage_includes=layout.report_includes,
        ),
        "-q",
        "-x",
        "--tb=short",
        "-W",
        "error",
        "-o",
        "addopts=",
        "-o",
        "console_output_style=classic",
    ]
    command.extend(("-p", "pytest_cov.plugin"))
    command.extend(_cache_provider_arguments())
    for plugin in policy["disabled_plugins"]:
        command.extend(("-p", f"no:{plugin}"))
    markers = _marker_expression(policy["marker_exclusions"])
    if markers:
        command.extend(("-m", markers))
    command.append(f"--junitxml={pytest_runtime_argument_path(junit_path, target_root)}")
    # The evaluator also needs changed tests, but counts them separately.
    for source in layout.cov_targets:
        command.append(f"--cov={source}")
    command.extend(
        (
            "--cov-branch",
            f"--cov-config={coverage_config_argument}",
            "--cov-report=term-missing",
            f"--cov-report=xml:{pytest_runtime_argument_path(coverage_xml, target_root)}",
            f"--cov-report=json:{pytest_runtime_argument_path(coverage_json, target_root)}",
        )
    )
    command.extend(policy["test_roots"])
    return command


def build_critical_command(
    policy: Mapping[str, Any],
    *,
    junit_path: pathlib.Path,
    trusted_site: pathlib.Path,
    collect_only: bool = False,
    target_root: pathlib.Path,
    target_site: pathlib.Path | None = None,
    protected_pytest_config: pathlib.Path | None = None,
) -> list[str]:
    """Build an unfiltered command for the protected critical-test manifest."""
    command = [
        *_pytest_prefix(
            # Its own folder, so what the collection leaves cannot stop the critical run.
            basetemp=pytest_basetemp_path(junit_path, "collect" if collect_only else "critical"),
            trusted_site=trusted_site,
            target_root=target_root,
            target_site=target_site,
            registered_markers=policy.get("registered_markers", []),
            protected_pytest_config=protected_pytest_config,
        ),
        "-q",
        "--tb=short",
        "-W",
        "error",
        "-o",
        "addopts=",
        "-o",
        "console_output_style=classic",
        "-m",
        "",
    ]
    command.extend(_cache_provider_arguments())
    if collect_only:
        command.append("--collect-only")
    else:
        command.append("-x")
    for plugin in policy["disabled_plugins"]:
        command.extend(("-p", f"no:{plugin}"))
    if not collect_only:
        command.append(f"--junitxml={pytest_runtime_argument_path(junit_path, target_root)}")
    command.extend(path for category in sorted(CRITICAL_CATEGORIES) for path in policy["critical_tests"][category])
    return command


def canonical_policy_digest(policy: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        (
            json.dumps(
                policy,
                ensure_ascii=True,
                separators=(",", ":"),
                sort_keys=True,
            )
            + "\n"
        ).encode("utf-8")
    ).hexdigest()


def _discover_candidate_conftests(
    root: pathlib.Path,
    test_roots: Sequence[str],
) -> set[str]:
    """Enumerate conftest hooks without following candidate-controlled filesystem links."""
    discovered: set[str] = set()
    scanned_ancestors: set[pathlib.Path] = set()
    entries_seen = 0
    for relative_root in test_roots:
        parts = pathlib.PurePosixPath(relative_root).parts
        ancestor = root
        for part in ("", *parts[:-1]):
            if part:
                ancestor /= part
            if ancestor in scanned_ancestors:
                continue
            scanned_ancestors.add(ancestor)
            candidate = ancestor / "conftest.py"
            try:
                metadata = candidate.lstat()
            except FileNotFoundError:
                continue
            if candidate.is_symlink() or _is_reparse_point(metadata) or not stat.S_ISREG(metadata.st_mode):
                raise ValueError(f"candidate conftest is not a regular file: {candidate.relative_to(root)}")
            discovered.add(candidate.relative_to(root).as_posix())

        start = root / pathlib.PurePosixPath(relative_root)
        pending: list[tuple[pathlib.Path, int]] = [(start, 0)]
        while pending:
            current, depth = pending.pop()
            if depth > CONFTEST_SCAN_MAX_DEPTH:
                raise ValueError("candidate test tree exceeds the conftest scan depth limit")
            current_metadata = current.lstat()
            if current.is_symlink() or _is_reparse_point(current_metadata):
                raise ValueError(f"candidate test tree contains a link or reparse point: {current.relative_to(root)}")
            if not stat.S_ISDIR(current_metadata.st_mode):
                raise ValueError(f"candidate test root is not a regular directory: {current.relative_to(root)}")
            children = list(current.iterdir())
            entries_seen += len(children)
            if entries_seen > CONFTEST_SCAN_MAX_ENTRIES:
                raise ValueError("candidate test tree exceeds the conftest scan entry limit")
            for child in children:
                metadata = child.lstat()
                relative = child.relative_to(root).as_posix()
                if child.is_symlink() or _is_reparse_point(metadata):
                    raise ValueError(f"candidate test tree contains a link or reparse point: {relative}")
                if stat.S_ISDIR(metadata.st_mode):
                    pending.append((child, depth + 1))
                elif child.name == "conftest.py":
                    if not stat.S_ISREG(metadata.st_mode):
                        raise ValueError(f"candidate conftest is not a regular file: {relative}")
                    discovered.add(relative)
    return discovered


def _protected_policy_paths(policy: Mapping[str, Any]) -> list[str]:
    return [path for category in sorted(CRITICAL_CATEGORIES) for path in policy["critical_tests"][category]] + list(
        policy["protected_support_files"]
    )


def _canonical_protected_bytes(raw: bytes, relative: str) -> bytes:
    try:
        return raw.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"protected test/support file is not UTF-8: {relative}") from error


def _validate_candidate_protected_policy(
    root: pathlib.Path,
    policy: Mapping[str, Any],
    expected_sha256: Mapping[str, str],
) -> None:
    candidate_conftests = _discover_candidate_conftests(root, policy["test_roots"])
    protected_conftests = {
        path for path in policy["protected_support_files"] if pathlib.PurePosixPath(path).name == "conftest.py"
    }
    unprotected_conftests = sorted(candidate_conftests - protected_conftests)
    if unprotected_conftests:
        raise ValueError("candidate checkout contains unprotected conftest hooks: " + ", ".join(unprotected_conftests))
    protected_paths = _protected_policy_paths(policy)
    if set(expected_sha256) != set(protected_paths) or any(
        not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value) for value in expected_sha256.values()
    ):
        raise ValueError("protected-base manifest has an incomplete digest inventory")
    for relative in protected_paths:
        entry = _lstat_contained(root, relative)
        if entry is None:
            raise ValueError(f"protected candidate test/support file is unavailable: {relative}")
        head_path, metadata = entry
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"protected candidate test/support file is not regular: {relative}")
        raw_protected = _read_bounded_regular_file(
            head_path,
            PROTECTED_FILE_LIMIT,
            label=f"protected candidate test/support file ({relative})",
            expected_identity=_file_identity(metadata, label=f"protected candidate test/support file ({relative})"),
            allow_empty=True,
        )
        actual = hashlib.sha256(_canonical_protected_bytes(raw_protected, relative)).hexdigest()
        if actual != expected_sha256[relative]:
            raise ValueError(f"protected test/support bytes differ from the exact base: {relative}")


def load_policy_from_protected_manifest(
    root: pathlib.Path,
    manifest_path: pathlib.Path,
    base_sha: str,
) -> tuple[dict[str, Any], str]:
    """Load a supervisor-created base manifest without invoking git inside the runtime."""
    if not FULL_SHA.fullmatch(base_sha):
        raise ValueError("test policy base SHA is malformed")
    try:
        root = root.resolve()
    except (OSError, RuntimeError) as error:
        raise ValueError("test policy repository root is unavailable") from error
    try:
        manifest_path = pathlib.Path(os.path.abspath(manifest_path))
    except OSError as error:
        raise ValueError("protected-base manifest is unavailable") from error
    if manifest_path == root or root in manifest_path.parents:
        raise ValueError("protected-base manifest must be outside the candidate checkout")
    try:
        is_link = manifest_path.is_symlink()
        manifest_meta = os.lstat(manifest_path)
    except OSError as error:
        raise ValueError("protected-base manifest is unavailable") from error
    if (
        is_link
        or stat.S_ISLNK(manifest_meta.st_mode)
        or _is_reparse_point(manifest_meta)
        or not stat.S_ISREG(manifest_meta.st_mode)
    ):
        raise ValueError("protected-base manifest is not a bounded regular file")
    try:
        resolved_manifest = manifest_path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError("protected-base manifest is unavailable") from error
    if resolved_manifest == root or root in resolved_manifest.parents:
        raise ValueError("protected-base manifest must be outside the candidate checkout")
    raw_manifest = _read_bounded_regular_file(
        manifest_path,
        PROTECTED_BASE_MANIFEST_LIMIT,
        label="protected-base manifest",
        expected_identity=_file_identity(manifest_meta, label="protected-base manifest"),
    )
    try:
        value = json.loads(
            raw_manifest.decode("utf-8"),
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("protected-base manifest is not valid UTF-8 JSON") from error
    if not isinstance(value, Mapping) or set(value) != {
        "base_sha",
        "policy",
        "protected_sha256",
        "schema_version",
    }:
        raise ValueError("protected-base manifest has an open schema")
    version = value["schema_version"]
    if type(version) is not int or version != 1 or value["base_sha"] != base_sha:
        raise ValueError("protected-base manifest provenance differs from the requested base")
    policy_value = value.get("policy")
    protected_sha256 = value.get("protected_sha256")
    if not isinstance(policy_value, Mapping) or not isinstance(protected_sha256, Mapping):
        raise ValueError("protected-base manifest payload is malformed")
    policy = validate_test_policy(policy_value, root=root)
    _validate_candidate_protected_policy(root, policy, protected_sha256)
    return policy, canonical_policy_digest(policy)


def load_policy_from_base(
    root: pathlib.Path,
    base_sha: str,
) -> tuple[dict[str, Any], str]:
    """Load the exact protected-base policy; PR code cannot weaken selectors."""
    if not FULL_SHA.fullmatch(base_sha):
        raise ValueError("test policy base SHA is malformed")
    try:
        root = root.resolve()
    except (OSError, RuntimeError) as error:
        raise ValueError("test policy repository root is unavailable") from error
    try:
        object_type = subprocess.check_output(
            ["git", "--no-replace-objects", "cat-file", "-t", base_sha],
            cwd=root,
            env=_git_env(),
            stderr=subprocess.PIPE,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as error:
        raise ValueError("protected base has no readable CI test policy") from error
    if object_type != b"commit\n":
        raise ValueError("protected base has no readable CI test policy")
    raw = _git_blob_from_base(
        root,
        base_sha,
        POLICY_PATH,
        max_bytes=POLICY_LIMIT,
        missing_message="protected base has no readable CI test policy",
    )
    policy = validate_test_policy(parse_policy_bytes(raw), root=root)
    expected_sha256: dict[str, str] = {}
    for relative in _protected_policy_paths(policy):
        base_bytes = _git_blob_from_base(
            root,
            base_sha,
            relative,
            max_bytes=PROTECTED_FILE_LIMIT,
            missing_message=f"protected-base test/support file is unavailable: {relative}",
            allow_empty=True,
        )
        expected_sha256[relative] = hashlib.sha256(_canonical_protected_bytes(base_bytes, relative)).hexdigest()
    _validate_candidate_protected_policy(root, policy, expected_sha256)
    return policy, canonical_policy_digest(policy)
