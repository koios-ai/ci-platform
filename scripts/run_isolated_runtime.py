"""Run untrusted consumer dependencies/tests in constrained OCI containers."""

from __future__ import annotations

import argparse
import base64
import binascii
import ctypes
import errno
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import zipfile
import zlib
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from time import monotonic_ns
from types import ModuleType
from typing import Any

import yaml

PYTHON_RUNTIME_IMAGE = "koios-ci-platform-python-runtime:v1"
PYTHON_BASE_IMAGE = (
    "python:3.12.13-slim-bookworm@sha256:d50fb7611f86d04a3b0471b46d7557818d88983fc3136726336b2a4c657aa30b"
)
NODE_RUNTIME_IMAGE = (
    "node:22.14.0-bookworm-slim@sha256:1c18d9ab3af4585870b92e4dbc5cac5a0dc77dd13df1a5905cea89fc720eb05b"
)
POWERSHELL_RUNTIME_IMAGE = (
    "mcr.microsoft.com/powershell:7.5-ubuntu-24.04@"
    "sha256:042240d57ec9e47e511033b92625a8d95875ee5860af3015992c248b58a8be81"
)
PYTHON_STEPS = ("image build", "dependency audit", "dependency install", "types", "tests")
NODE_MANAGERS: dict[str, tuple[str, ...]] = {
    "npm": ("10.9.2",),
    "pnpm": ("10.4.1", "11.25.0"),
    "yarn": ("4.7.0",),
}
NODE_LOCKS = {"package-lock.json": "npm", "pnpm-lock.yaml": "pnpm", "yarn.lock": "yarn"}
NODE_REGISTRY_TAG = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")
NODE_REGISTRY_RANGE = re.compile(r"^[0-9A-Za-z*+_.<>=~^| -]{1,200}$")
NODE_LOCKED_VERSION = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
FORBIDDEN_HOST_ENV = {
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_RUNTIME_TOKEN",
    "GITHUB_ENV",
    "GITHUB_OUTPUT",
    "GITHUB_PATH",
    "GITHUB_STEP_SUMMARY",
    "GITHUB_TOKEN",
}


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def _reject_nonregular_tracked_entries(root: pathlib.Path) -> None:
    """Reject symlinks, gitlinks, and unmerged entries before host target reads."""
    try:
        raw = subprocess.check_output(
            ["git", "ls-files", "--stage", "-z"],
            cwd=root,
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as error:
        raise ValueError("tracked-file inventory is unavailable") from error
    for record in raw.split(b"\0"):
        if not record:
            continue
        try:
            metadata, _path = record.split(b"\t", 1)
            mode, _object_id, stage = metadata.split()
        except ValueError as error:
            raise ValueError("tracked-file inventory is malformed") from error
        if mode not in {b"100644", b"100755"} or stage != b"0":
            raise ValueError("target contains a non-regular or unmerged tracked entry")


def _regular_target_file(root: pathlib.Path, relative: pathlib.PurePath | str) -> pathlib.Path:
    """Resolve one bounded regular candidate file without following a link."""
    root = root.resolve()
    candidate = root / relative
    try:
        candidate.relative_to(root)
        metadata = candidate.lstat()
    except (OSError, ValueError) as error:
        raise ValueError(f"candidate file is unavailable: {relative}") from error
    if not stat.S_ISREG(metadata.st_mode) or candidate.is_symlink():
        raise ValueError(f"candidate file is not a regular non-symlink file: {relative}")
    resolved = candidate.resolve(strict=True)
    if resolved != root and root not in resolved.parents:
        raise ValueError(f"candidate file escapes the target root: {relative}")
    return candidate


def _mount(source: pathlib.Path, destination: str, *, readonly: bool) -> str:
    value = f"type=bind,src={source.resolve()},dst={destination}"
    return f"{value},readonly" if readonly else value


def container_command(
    *,
    image: str,
    target: pathlib.Path | None,
    evidence: pathlib.Path | None,
    dependencies: pathlib.Path | None,
    network: str,
    arguments: Sequence[str],
    dependencies_read_only: bool = True,
    dependencies_destination: str = "/workspace/dependencies",
    platform: pathlib.Path | None = None,
    extra_mounts: Sequence[tuple[pathlib.Path, str, bool]] = (),
    workdir: str = "/workspace/target",
    entrypoint: str | None = None,
    environment: Mapping[str, str] | None = None,
    vitest_scratch: bool = False,
) -> list[str]:
    """Build one shell-free Docker command with the fixed runtime boundary."""
    if network not in {"bridge", "none"}:
        raise ValueError("runtime container network must be bridge or none")
    command = [
        "docker",
        "run",
        "--rm",
        "--log-driver",
        "none",
        "--read-only",
        "--user",
        "65532:65532",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        "256",
        "--memory",
        "4g",
        "--cpus",
        "2",
        "--network",
        network,
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=536870912",
        "--workdir",
        workdir,
        "--env",
        "CI=true",
        "--env",
        "HOME=/tmp",
    ]
    if vitest_scratch:
        if (
            network != "none"
            or not dependencies_read_only
            or dependencies_destination != "/workspace/target/node_modules"
        ):
            raise ValueError("Vitest scratch requires an offline test with read-only dependencies")
        command.extend(
            (
                "--tmpfs",
                "/workspace/target/node_modules/.vite-temp:"
                "rw,noexec,nosuid,nodev,size=16777216,mode=0700,uid=65532,gid=65532",
            )
        )
    if target is not None:
        command.extend(("--mount", _mount(target, "/workspace/target", readonly=True)))
    if dependencies is not None:
        command.extend(
            (
                "--mount",
                _mount(dependencies, dependencies_destination, readonly=dependencies_read_only),
            )
        )
    if evidence is not None:
        command.extend(("--mount", _mount(evidence, "/workspace/runtime-output", readonly=False)))
    if platform is not None:
        command.extend(("--mount", _mount(platform, "/opt/ci-platform", readonly=True)))
    for source, destination, readonly in extra_mounts:
        command.extend(("--mount", _mount(source, destination, readonly=readonly)))
    for name, value in sorted((environment or {}).items()):
        if name in FORBIDDEN_HOST_ENV or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", name):
            raise ValueError(f"runtime container environment key is forbidden: {name}")
        command.extend(("--env", f"{name}={value}"))
    if entrypoint is not None:
        command.extend(("--entrypoint", entrypoint))
    command.append(image)
    command.extend(arguments)
    return command


# Only bind child directories from verified, job-local filesystems into
# writable container paths. The artifact budget is smaller than the scratch
# budget because pytest and coverage also create temporary files.
OUTPUT_LIMIT = (128 * 1024**2, 4096)
DEPENDENCY_LIMIT = (2 * 1024**3, 131072)


def _check_quota(path: pathlib.Path, *, limit: tuple[int, int], noexec: bool) -> None:
    result = subprocess.run(
        ["/usr/bin/findmnt", "--noheadings", "--raw", "--output", "FSTYPE,VFS-OPTIONS", "--mountpoint", str(path)],
        check=True,
        capture_output=True,
        timeout=15,
        text=True,
    )
    fields = result.stdout.split()
    required = {"rw", "nodev", "nosuid"}
    if noexec:
        required.add("noexec")
    if len(fields) != 2 or fields[0] != "tmpfs" or not required.issubset(fields[1].split(",")):
        raise ValueError("runtime scratch mount is not a restricted tmpfs")
    if not hasattr(os, "statvfs"):
        raise ValueError("runtime scratch volume metadata unavailable")
    fs = os.statvfs(path)
    if not (0 < fs.f_blocks * fs.f_frsize <= limit[0] and 0 < fs.f_files <= limit[1]):
        raise ValueError("runtime scratch quotas are outside the allowed range")


@contextmanager
def _scratch_mount(path: pathlib.Path, *, limit: tuple[int, int], noexec: bool) -> Iterator[None]:
    if not hasattr(os, "getuid"):
        raise ValueError("runtime mounts require a Linux runner")
    path.mkdir(mode=0o700)
    options = f"size={limit[0]},nr_inodes={limit[1]},uid={os.getuid()},mode=700,nodev,nosuid"
    if noexec:
        options += ",noexec"
    subprocess.run(
        ["/usr/bin/sudo", "-n", "--", "/usr/bin/mount", "-t", "tmpfs", "-o", options, "tmpfs", str(path)],
        check=True,
        timeout=20,
    )
    try:
        _check_quota(path, limit=limit, noexec=noexec)
        yield
    finally:
        subprocess.run(["/usr/bin/sudo", "-n", "--", "/usr/bin/umount", "--", str(path)], check=True, timeout=20)


@contextmanager
def _bounded_workspace(profile: str) -> Iterator[pathlib.Path]:
    if sys.platform != "linux" or profile not in {"node", "python", "critical-ml", "powershell"}:
        raise ValueError("bounded runtime storage requires a Linux runner and a supported profile")
    # Use a private, host-generated path. Never interpolate a checkout or
    # caller-provided artifact path into a privileged mount command.
    workspace = pathlib.Path(tempfile.mkdtemp(prefix="platform-runtime-", dir="/tmp"))
    dependency = workspace / ("node-build" if profile == "node" else "target-site")
    output = workspace / "runtime-output"
    try:
        with (
            _scratch_mount(dependency, limit=DEPENDENCY_LIMIT, noexec=False),
            _scratch_mount(output, limit=OUTPUT_LIMIT, noexec=True),
        ):
            yield workspace
    finally:
        # Never traverse or recursively delete an unconfirmed mount.
        for path in (output, dependency, workspace):
            if path.exists() and not path.is_mount():
                path.rmdir()


def _read_regular_file_bounded(
    path: pathlib.Path,
    *,
    max_bytes: int,
    exact_bytes: int | None = None,
    require_single_link: bool = False,
    error_message: str,
) -> bytes:
    """Read a bounded regular non-symlink file from one opened descriptor.

    Uses kernel-enforced O_NOFOLLOW on POSIX (where execute() runs); on platforms
    without O_NOFOLLOW (e.g. Windows unit tests), verifies pre-open lstat()
    non-symlink regular status and post-open (st_dev, st_ino) identity match.
    """
    if max_bytes < 0 or (exact_bytes is not None and (exact_bytes < 0 or exact_bytes > max_bytes)):
        raise ValueError(error_message)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    lstat_before: os.stat_result | None = None
    try:
        if not hasattr(os, "O_NOFOLLOW"):
            if path.is_symlink():
                raise ValueError(error_message)
            lstat_before = path.lstat()
            if not stat.S_ISREG(lstat_before.st_mode):
                raise ValueError(error_message)
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(error_message) from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(error_message)
        if lstat_before is not None and (
            info.st_ino == 0 or (info.st_dev, info.st_ino) != (lstat_before.st_dev, lstat_before.st_ino)
        ):
            raise ValueError(error_message)
        if require_single_link and info.st_nlink != 1:
            raise ValueError(error_message)
        if exact_bytes is not None and info.st_size != exact_bytes:
            raise ValueError(error_message)
        if info.st_size > max_bytes:
            raise ValueError(error_message)
        limit = exact_bytes if exact_bytes is not None else max_bytes
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(65_536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise ValueError(error_message)
        data = b"".join(chunks)
        if exact_bytes is not None and len(data) != exact_bytes:
            raise ValueError(error_message)
        return data
    except OSError as error:
        raise ValueError(error_message) from error
    finally:
        os.close(descriptor)


_AT_FDCWD = -100
_RENAME_NOREPLACE = 1


def _publish_directory_exclusive(staged: pathlib.Path, destination: pathlib.Path, *, error_message: str) -> None:
    """Atomically publish staged into destination without replacing any existing entry."""
    if sys.platform == "linux":
        libc = ctypes.CDLL(None, use_errno=True)
        renameat2 = libc.renameat2
        renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        renameat2.restype = ctypes.c_int
        if renameat2(_AT_FDCWD, os.fsencode(staged), _AT_FDCWD, os.fsencode(destination), _RENAME_NOREPLACE) != 0:
            err = ctypes.get_errno()
            if err in {errno.EEXIST, errno.ENOTEMPTY}:
                raise ValueError(error_message)
            raise OSError(err, os.strerror(err), str(staged), None, str(destination))
        return
    if sys.platform == "win32":
        try:
            os.rename(staged, destination)
        except FileExistsError as error:
            raise ValueError(error_message) from error
        return
    raise ValueError("exclusive atomic directory publication requires Linux renameat2 or Windows MoveFileEx")


def _extract_payload(source: pathlib.Path, destination: pathlib.Path, files: set[str], verifier: ModuleType) -> None:
    """Copy only bounded data into an unmounted directory after the last container exits."""
    verifier.validate_bundle(source, files)
    attestation = source / "runtime-attestation.json"
    if attestation.exists() or attestation.is_symlink():
        raise ValueError("runtime scratch cannot supply an attestation")
    extracted: dict[str, bytes] = {}
    total = 0
    for name in sorted(files):
        remaining = verifier.MAX_BUNDLE_BYTES - total
        if remaining < 0:
            raise ValueError("runtime extraction exceeded the evidence limit")
        data = _read_regular_file_bounded(
            source / name,
            max_bytes=min(verifier.MAX_FILE_BYTES, remaining),
            require_single_link=True,
            error_message="runtime extraction exceeded the evidence limit or found a non-regular file",
        )
        total += len(data)
        extracted[name] = data
    if destination.exists() or destination.is_symlink():
        raise ValueError("runtime extraction destination already exists")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staged = pathlib.Path(tempfile.mkdtemp(prefix=f".{destination.name}-", dir=destination.parent))
    try:
        staged.chmod(0o700)
        for name, data in extracted.items():
            with (staged / name).open("xb") as output:
                output.write(data)
        verifier.validate_bundle(staged, files)
        _publish_directory_exclusive(
            staged,
            destination,
            error_message="runtime extraction destination already exists",
        )
    except BaseException:
        shutil.rmtree(staged, ignore_errors=True)
        raise


def _prepare_writable(path: pathlib.Path) -> pathlib.Path:
    path.mkdir(parents=True, exist_ok=True)
    if any(path.iterdir()):
        raise ValueError(f"isolated runtime directory must start empty: {path}")
    path.chmod(0o777)
    return path


def _safe_manifest_path(value: str) -> pathlib.PurePosixPath:
    candidate = pathlib.PurePosixPath(value)
    if (
        candidate.is_absolute()
        or len(candidate.parts) != 1
        or any(part in {"", ".", ".."} for part in candidate.parts)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", value)
    ):
        raise ValueError(f"Python requirement include path is unsafe: {value!r}")
    return candidate


def _has_wheel_hashes(text: str) -> bool:
    return any("--hash=" in line and not line.lstrip().startswith("#") for line in text.split("\n"))


def _validate_wheel_lock(text: str) -> None:
    """Accept only a flat, fully hashed set of normalized, exact registry pins."""
    error = "expected a closed exact registry pin with SHA-256 wheel hashes"
    names: set[str] = set()
    hashes: set[str] = set()
    continued = False
    for line in text.replace("\r\n", "\n").removesuffix("\n").split("\n"):
        if continued:
            if not line.startswith("    --hash="):
                raise ValueError(error)
            line = line[4:]
        else:
            pin, separator, line = line.partition(" ")
            match = re.fullmatch(
                r"([a-z0-9]+(?:-[a-z0-9]+)*)==[0-9]+(?:\.[0-9]+)*"
                r"(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?",
                pin,
            )
            if not separator or not match or match[1] in names:
                raise ValueError(error)
            names.add(match[1])
            hashes.clear()
        continued = line == "\\" or line.endswith(" \\")
        if line == "\\":
            continue
        for field in line.removesuffix(" \\").split(" "):
            if not re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", field) or field in hashes:
                raise ValueError(error)
            hashes.add(field)
    if continued:
        raise ValueError(error)


def read_python_manifests(target: pathlib.Path) -> dict[pathlib.PurePosixPath, str]:
    """Read the bounded input graph without writing files or resolving packages."""
    if not (target / "requirements.txt").is_file():
        raise ValueError("isolated Python dependency fetch requires a pinned requirements.txt")
    files: dict[pathlib.PurePosixPath, str] = {}
    visiting: set[pathlib.PurePosixPath] = set()
    package = re.compile(
        r"^[A-Za-z0-9][A-Za-z0-9_.-]*(?:\[[A-Za-z0-9_,.-]+\])?"
        r"==[A-Za-z0-9][A-Za-z0-9_.+!-]*"
        r"(?:\s*;\s*[A-Za-z0-9_ .<>=!'\"()-]+)?$"
    )

    def visit(relative: pathlib.PurePosixPath) -> None:
        if relative in visiting:
            raise ValueError("Python requirement include cycle")
        if relative in files:
            return
        if len(files) + len(visiting) >= 8:
            raise ValueError("Python requirement include graph is oversized")
        visiting.add(relative)
        try:
            with _regular_target_file(target, relative).open("rb") as stream:
                data = stream.read(256_001)
            if len(data) > 256_000:
                raise ValueError("Python requirement manifest is oversized")
            text = data.decode("utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise ValueError(f"Python requirement manifest is unavailable: {relative}") from error
        if _has_wheel_hashes(text):
            if relative != pathlib.PurePosixPath("requirements.txt"):
                raise ValueError("Python wheel locks must be the complete root manifest")
            _validate_wheel_lock(text)
            visiting.remove(relative)
            files[relative] = text
            return
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            include = re.fullmatch(r"(?:-r|--requirement|-c|--constraint)\s+([A-Za-z0-9_.-]+)", line)
            if include:
                visit(_safe_manifest_path(include.group(1)))
                continue
            if (
                "://" in line
                or "@" in line
                or "$" in line
                or line.startswith(("-", ".", "/"))
                or not package.fullmatch(line)
            ):
                raise ValueError(f"Python dependency is not a closed exact registry pin in {relative}")
        visiting.remove(relative)
        files[relative] = text

    visit(pathlib.PurePosixPath("requirements.txt"))
    return files


def _stage_python_manifests(target: pathlib.Path, destination: pathlib.Path) -> pathlib.Path:
    """Revalidate all inputs before creating a network-visible staging directory."""
    files = read_python_manifests(target)
    _prepare_writable(destination)
    for relative, text in files.items():
        path = destination / relative
        path.write_text(text, encoding="utf-8", newline="")
        path.chmod(0o444)
    destination.chmod(0o555)
    return destination


def python_runtime_plan(
    *,
    storage: pathlib.Path,
    target: pathlib.Path,
    platform: pathlib.Path,
    evidence: pathlib.Path,
    protected_base_manifest: pathlib.Path,
    protected_coverage_config: pathlib.Path | None = None,
    profile: str,
    base_sha: str,
    head_sha: str,
) -> list[list[str]]:
    if profile not in {"python", "critical-ml"} or not FULL_SHA.fullmatch(base_sha) or not FULL_SHA.fullmatch(head_sha):
        raise ValueError("Python runtime plan inputs are invalid")
    target_site = _prepare_writable(storage / "target-site" / "data")
    runtime_output = _prepare_writable(storage / "runtime-output" / "data")
    # Only the type check writes here, and only a failed run is read. It is no evidence.
    type_output = _prepare_writable(storage / "runtime-output" / "types")
    manifests = _stage_python_manifests(target, evidence.parent / "python-manifests")
    hashed = _has_wheel_hashes((manifests / "requirements.txt").read_text(encoding="utf-8"))
    try:
        protected_metadata = protected_base_manifest.lstat()
    except OSError as error:
        raise ValueError("protected Python base manifest is unavailable") from error
    if protected_base_manifest.is_symlink() or not stat.S_ISREG(protected_metadata.st_mode):
        raise ValueError("protected Python base manifest is not a regular file")
    if protected_coverage_config is not None:
        try:
            cov_metadata = protected_coverage_config.lstat()
        except OSError as error:
            raise ValueError("protected Python coverage config is unavailable") from error
        if (
            protected_coverage_config.is_symlink()
            or _test_policy_module()._is_reparse_point(cov_metadata)
            or not stat.S_ISREG(cov_metadata.st_mode)
            or cov_metadata.st_size <= 0
            or cov_metadata.st_size > 64 * 1024
        ):
            raise ValueError("protected Python coverage config is not a bounded regular file")
        resolved_target = target.resolve()
        resolved_cov = protected_coverage_config.resolve(strict=True)
        if resolved_cov == resolved_target or resolved_target in resolved_cov.parents:
            raise ValueError("protected Python coverage config must be outside the candidate checkout")
    build = [
        "docker",
        "build",
        "--pull",
        "--file",
        str((platform / "docker" / "ci-python-runtime.Dockerfile").resolve()),
        "--tag",
        PYTHON_RUNTIME_IMAGE,
        str(platform.resolve()),
    ]
    dependency = container_command(
        image=PYTHON_RUNTIME_IMAGE,
        target=manifests,
        evidence=None,
        dependencies=target_site,
        dependencies_read_only=False,
        network="bridge",
        arguments=[
            "-I",
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-cache-dir",
            "--no-compile",
            *(["--only-binary=:all:", "--require-hashes", "--ignore-installed"] if hashed else []),
            "--target",
            "/workspace/target-site",
            "--requirement",
            "/workspace/target/requirements.txt",
        ],
        dependencies_destination="/workspace/target-site",
        environment={
            "PIP_CONFIG_FILE": "/dev/null",
            "PIP_INDEX_URL": "https://pypi.org/simple",
            "PIP_NO_INPUT": "1",
        },
    )
    audit = container_command(
        image=PYTHON_RUNTIME_IMAGE,
        target=manifests,
        evidence=None,
        dependencies=None,
        network="bridge",
        arguments=[
            "-I",
            "-S",
            "/opt/ci-platform/scripts/run_module_isolated.py",
            "--trusted-site",
            "/opt/ci-platform-venv/lib/python3.12/site-packages",
            "--module",
            "pip_audit",
            "--",
            "--strict",
            *(["--require-hashes", "--disable-pip"] if hashed else []),
            "--requirement",
            "/workspace/target/requirements.txt",
        ],
        environment={
            "PIP_CONFIG_FILE": "/dev/null",
            "PIP_INDEX_URL": "https://pypi.org/simple",
            "PIP_NO_INPUT": "1",
        },
    )
    source = _test_policy_module().python_source_root(target)
    typing = container_command(
        image=PYTHON_RUNTIME_IMAGE,
        target=target,
        evidence=type_output,
        dependencies=target_site,
        network="none",
        arguments=[
            "-I",
            "-S",
            "/opt/ci-platform/scripts/run_module_isolated.py",
            "--trusted-site",
            "/opt/ci-platform-venv/lib/python3.12/site-packages",
            "--module",
            "mypy",
            "--",
            "--config-file",
            "/opt/ci-platform/contract/mypy-v1.ini",
            "--python-executable",
            "/opt/ci-platform/scripts/mypy_target_site.py",
            "--cache-dir",
            "/tmp/mypy-cache",
            "--output",
            "json",
            "--junit-xml",
            "/workspace/runtime-output/mypy.xml",
            "--junit-format",
            "per_file",
            ".",
        ],
        dependencies_destination="/workspace/target-site",
        environment={"MYPYPATH": "/workspace/target/src"} if source is not None else {},
    )
    test = container_command(
        image=PYTHON_RUNTIME_IMAGE,
        target=target,
        evidence=runtime_output,
        dependencies=target_site,
        network="none",
        arguments=[
            "-I",
            "-S",
            "/opt/ci-platform/scripts/run_platform_script.py",
            "--platform-root",
            "/opt/ci-platform",
            "--trusted-site",
            "/opt/ci-platform-venv/lib/python3.12/site-packages",
            "--script",
            "run_test_policy",
            "--",
            "--base-sha",
            base_sha,
            "--profile",
            profile,
            "--evidence-dir",
            "/workspace/runtime-output",
            "--coverage-xml",
            "/workspace/runtime-output/coverage.xml",
            "--coverage-json",
            "/workspace/runtime-output/coverage.json",
            "--trusted-site",
            "/opt/ci-platform-venv/lib/python3.12/site-packages",
            "--target-site",
            "/workspace/target-site",
            "--protected-base-manifest",
            "/workspace/protected-python-base.json",
            "--protected-pytest-config",
            "/opt/ci-platform/contract/pytest-v1.ini",
            *(
                ["--protected-coverage-config", "/workspace/protected-coverage.ini"]
                if protected_coverage_config is not None
                else []
            ),
        ],
        dependencies_destination="/workspace/target-site",
        extra_mounts=(
            (protected_base_manifest, "/workspace/protected-python-base.json", True),
            *(
                ((protected_coverage_config, "/workspace/protected-coverage.ini", True),)
                if protected_coverage_config is not None
                else ()
            ),
        ),
        environment={},
    )
    return [build, audit, dependency, typing, test]


def _verifier_module() -> ModuleType:
    path = pathlib.Path(__file__).with_name("verify_runtime_evidence.py")
    spec = importlib.util.spec_from_file_location("_ci_runtime_verifier", path)
    if spec is None or spec.loader is None:
        raise ValueError("runtime verifier is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _failure_details_module() -> ModuleType:
    path = pathlib.Path(__file__).with_name("failure_details.py")
    spec = importlib.util.spec_from_file_location("_ci_failure_details", path)
    if spec is None or spec.loader is None:
        raise ValueError("failure details are unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _test_policy_module() -> ModuleType:
    path = pathlib.Path(__file__).with_name("test_policy.py")
    spec = importlib.util.spec_from_file_location("_ci_runtime_test_policy", path)
    if spec is None or spec.loader is None:
        raise ValueError("test policy module is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _node_manager_module() -> ModuleType:
    path = pathlib.Path(__file__).with_name("verify_node_manager.py")
    spec = importlib.util.spec_from_file_location("_ci_node_manager", path)
    if spec is None or spec.loader is None:
        raise ValueError("Node manager verifier is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _pnpm_workspace_module() -> ModuleType:
    path = pathlib.Path(__file__).with_name("verify_pnpm_workspace.py")
    spec = importlib.util.spec_from_file_location("_ci_pnpm_workspace", path)
    if spec is None or spec.loader is None:
        raise ValueError("pnpm workspace verifier is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _stage_python_protected_base_manifest(
    target: pathlib.Path,
    destination: pathlib.Path,
    base_sha: str,
) -> pathlib.Path:
    """Materialize hashes from the trusted base so the runtime never needs git."""
    if not FULL_SHA.fullmatch(base_sha):
        raise ValueError("protected-base SHA is malformed")
    policy_module = _test_policy_module()
    policy, _policy_digest = policy_module.load_policy_from_base(target, base_sha)
    protected_sha256: dict[str, str] = {}
    for relative in policy_module._protected_policy_paths(policy):
        try:
            raw = subprocess.check_output(
                ["git", "show", f"{base_sha}:{relative}"],
                cwd=target,
                stderr=subprocess.PIPE,
            )
        except subprocess.CalledProcessError as error:
            raise ValueError(f"protected-base test/support file is unavailable: {relative}") from error
        protected_sha256[relative] = hashlib.sha256(policy_module._canonical_protected_bytes(raw, relative)).hexdigest()
    root = _prepare_writable(destination)
    manifest = root / "protected-python-base.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "base_sha": base_sha,
                "policy": policy,
                "protected_sha256": protected_sha256,
            },
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    root.chmod(0o555)
    manifest.chmod(0o444)
    return manifest


def _stage_python_protected_coverage_config(
    target: pathlib.Path,
    destination: pathlib.Path,
    base_sha: str,
) -> pathlib.Path | None:
    """Materialize a read-only derived coverage config when protected sources include single files."""
    if not FULL_SHA.fullmatch(base_sha):
        raise ValueError("protected-base SHA is malformed")
    policy_module = _test_policy_module()
    policy, _policy_digest = policy_module.load_policy_from_base(target, base_sha)
    layout = policy_module.resolve_coverage_layout(policy, target)
    if not layout.has_single_file_sources:
        return None
    raw = policy_module.derived_coverage_config_bytes(layout.report_includes)
    root = _prepare_writable(destination)
    config = root / "protected-coverage.ini"
    with config.open("xb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    config.chmod(0o444)
    root.chmod(0o555)
    return config


def _is_node_registry_spec(value: str) -> bool:
    """Recognize only package-registry version/range/tag specs, never alternate sources."""
    if not value or value != value.strip() or len(value) > 200:
        return False
    lowered = value.lower()
    if (
        any(character in value for character in "/\\:@#?&%")
        or lowered.endswith((".tgz", ".tar", ".tar.gz", ".zip"))
        or any(ord(character) < 32 for character in value)
    ):
        return False
    if NODE_REGISTRY_TAG.fullmatch(value):
        return True
    return bool(NODE_REGISTRY_RANGE.fullmatch(value) and re.search(r"[0-9xX*]", value))


def _validate_node_spec_tree(value: Any, label: str, *, depth: int = 0) -> None:
    if depth > 16:
        raise ValueError(f"Node {label} exceeds the closed override depth")
    if isinstance(value, str):
        if not _is_node_registry_spec(value):
            raise ValueError(f"Node {label} may reference only registry version specs")
        return
    if not isinstance(value, Mapping) or len(value) > 1_000:
        raise ValueError(f"Node {label} must be a bounded object or registry version spec")
    for key, child in value.items():
        if not isinstance(key, str) or not key or len(key) > 214 or any(ord(character) < 32 for character in key):
            raise ValueError(f"Node {label} contains an invalid selector")
        _validate_node_spec_tree(child, label, depth=depth + 1)


def _stable_version(value: str) -> tuple[int, int, int]:
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}", value):
        raise ValueError("Node direct override needs a stable numeric version")
    major, minor, patch = value.split(".")
    return int(major), int(minor), int(patch)


def _direct_declarations(package: Mapping[str, Any], names: set[str]) -> dict[str, tuple[str, str]]:
    result: dict[str, tuple[str, str]] = {}
    for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, spec in package.get(group, {}).items():
            if name.lower() not in names:
                continue
            if name not in names or name in result or group not in ("dependencies", "devDependencies"):
                raise ValueError("Node direct override has an ambiguous dependency")
            result[name] = (group, spec)
    if result.keys() != names:
        raise ValueError("Node direct override has no matching dependency")
    return result


def _npm_override_specs(target: pathlib.Path, package: Mapping[str, Any]) -> Mapping[str, Any]:
    """Resolve self-references for validation only. Keep both input files intact."""
    overrides = package["overrides"]
    if not isinstance(overrides, Mapping) or len(overrides) > 1_000:
        raise ValueError("Node npm overrides must be a bounded object")
    names = {key for key, value in overrides.items() if isinstance(value, str) and value.startswith("$")}
    if not names:
        return overrides
    for name in names:
        if not _is_npm_package_name(name) or name.startswith("@") or overrides[name] != "$" + name:
            raise ValueError("Node direct override must reference its own unscoped package")
    direct = _direct_declarations(package, names)
    packages = _read_npm_packages(_node_lock_bytes(target, "package-lock.json"))
    if _direct_declarations(packages[""], names) != direct:
        raise ValueError("Node direct override differs from the lockfile root")
    for path in packages:
        parent, _, name = path.rpartition("/node_modules/")
        if parent and name in names:
            raise ValueError("Node direct override has another installed copy")
    resolved = dict(overrides)
    for name, (_, spec) in direct.items():
        entry = packages.get(f"node_modules/{name}")
        if not entry:
            raise ValueError("Node direct override lacks its installed package")
        floor = _stable_version(spec.removeprefix("^"))
        locked = _stable_version(entry["version"])
        # A caret permits changes only after the leftmost nonzero component.
        fixed = 1 if floor[0] else 2 if floor[1] else 3
        if locked != floor and (not spec.startswith("^") or locked < floor or locked[:fixed] != floor[:fixed]):
            raise ValueError("Node direct override does not match the locked version")
        resolved[name] = spec
    return resolved


def _match_node_manager(manager: str, declared: object) -> str:
    versions = NODE_MANAGERS.get(manager)
    if not versions:
        raise ValueError("unsupported Node package manager")
    allowed = tuple(f"{manager}@{version}" for version in versions)
    if not isinstance(declared, str) or declared not in allowed:
        expected = " or ".join(allowed)
        raise ValueError(f"Node runtime requires exact packageManager {expected}")
    return declared


def _node_configuration(target: pathlib.Path, *, expected_selector: str | None = None) -> tuple[str, str]:
    try:
        package = json.loads(
            _regular_target_file(target, "package.json").read_text(encoding="utf-8"),
            object_pairs_hook=_object_without_duplicates,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise ValueError("Node package.json is unavailable or malformed") from error
    locks = [name for name in NODE_LOCKS if (target / name).exists() or (target / name).is_symlink()]
    if not isinstance(package, Mapping) or len(locks) != 1:
        raise ValueError("Node runtime requires exactly one supported lockfile")
    manager = NODE_LOCKS[locks[0]]
    declaration = _match_node_manager(manager, package.get("packageManager"))
    if expected_selector is not None and declaration != expected_selector:
        raise ValueError(f"Node runtime requires exact packageManager {expected_selector}")
    if manager == "npm" and "workspaces" in package:
        raise ValueError("Node npm root workspaces are unsupported")
    for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        dependencies = package.get(field, {})
        if not isinstance(dependencies, Mapping):
            raise ValueError(f"Node {field} must be an object")
        for value in dependencies.values():
            if not isinstance(value, str) or not _is_node_registry_spec(value):
                raise ValueError("Node dependency manifests may reference only registry packages")
    for field in ("overrides", "resolutions"):
        if field in package:
            specs = (
                _npm_override_specs(target, package) if manager == "npm" and field == "overrides" else package[field]
            )
            _validate_node_spec_tree(specs, field)
    if "pnpm" in package:
        pnpm = package["pnpm"]
        if not isinstance(pnpm, Mapping) or set(pnpm) != {"overrides"}:
            raise ValueError("Node pnpm configuration has unsupported non-registry controls")
        _validate_node_spec_tree(pnpm["overrides"], "pnpm overrides")
    return manager, locks[0]


def _is_npm_registry_url(value: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return False
    return bool(
        parsed.scheme == "https"
        and parsed.hostname == "registry.npmjs.org"
        and parsed.port is None
        and parsed.username is None
        and parsed.password is None
        and parsed.path.startswith("/")
        and len(parsed.path) > 1
        and not parsed.query
        and not parsed.fragment
    )


def _is_npm_registry_artifact_url(value: str) -> bool:
    if not _is_npm_registry_url(value):
        return False
    path = urllib.parse.urlsplit(value).path
    return "/-/" in path and path.endswith(".tgz")


def _is_canonical_sha512_sri(value: str) -> bool:
    prefix = "sha512-"
    if not value.startswith(prefix):
        return False
    try:
        encoded = value.removeprefix(prefix).encode("ascii")
        decoded = base64.b64decode(encoded, validate=True)
    except (UnicodeEncodeError, ValueError, binascii.Error):
        return False
    return len(decoded) == 64 and base64.b64encode(decoded) == encoded


def _is_npm_package_name(value: str) -> bool:
    if re.fullmatch(r"[a-z0-9][a-z0-9._~-]{0,213}", value):
        return True
    return bool(re.fullmatch(r"@[a-z0-9][a-z0-9._~-]{0,99}/[a-z0-9][a-z0-9._~-]{0,99}", value))


def _npm_lock_name(value: str) -> bool:
    # Preserve the spelling of legacy unscoped names without relaxing manifest or scoped names.
    return _is_npm_package_name(value) or bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~-]{0,213}", value))


def _optional_peer_target(spec: str) -> str:
    """Only uninstalled, optional peer declarations may describe a registry alias."""
    target, separator, constraint = spec.removeprefix("npm:").partition("@")
    if not separator or not _is_npm_package_name(target) or len(spec) > 200:
        raise ValueError("Node lockfile has an unsupported peer alias")
    for clause in constraint.split(" || "):
        for part in clause.split(" "):
            if not re.fullmatch(r"(?:[~^]|[<>]=?)?[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?", part):
                raise ValueError("Node lockfile peer alias requires a registry version range")
    return target


def _is_package_lock_path(value: str) -> bool:
    if value == "":
        return True
    parts = value.split("/")
    index = 0
    while index < len(parts):
        if parts[index] != "node_modules" or index + 1 >= len(parts):
            return False
        index += 1
        if parts[index].startswith("@"):
            if (
                index + 1 >= len(parts)
                or parts[index + 1] == "node_modules"
                or not _is_npm_package_name(f"{parts[index]}/{parts[index + 1]}")
            ):
                return False
            index += 2
        else:
            if parts[index].lower() == "node_modules" or not _npm_lock_name(parts[index]):
                return False
            index += 1
    return True


def _validate_lock_spec_mapping(value: Any, label: str, *, transitive: bool, peers: Any) -> None:
    if not isinstance(value, Mapping) or len(value) > 10_000:
        raise ValueError(f"Node lockfile {label} must be a bounded object")
    valid_name = _npm_lock_name if transitive and label == "dependencies" else _is_npm_package_name
    for name, spec in value.items():
        if not isinstance(name, str) or not valid_name(name):
            raise ValueError(f"Node lockfile {label} contains an invalid package name")
        if isinstance(spec, str) and transitive:
            if (
                label == "peerDependencies"
                and name.startswith("@")
                and spec.startswith("npm:")
                and isinstance(peers, Mapping)
                and peers.get(name) == {"optional": True}
            ):
                _optional_peer_target(spec)
                continue
            if label == "dependencies" and re.fullmatch(r"[~^]?[0-9]+\.[0-9]+\.[0-9]+ ", spec):
                spec = spec[:-1]  # Validate the version without rewriting the original bytes.
        if not isinstance(spec, str) or not _is_node_registry_spec(spec):
            raise ValueError(f"Node lockfile {label} contains a non-registry dependency spec")


def _validate_npm_funding(value: Any) -> None:
    """Check inert funding metadata only. Never fetch these URLs."""
    entries = value if isinstance(value, list) else [value]
    if not 1 <= len(entries) <= 8:
        raise ValueError("Node lockfile funding list is empty or oversized")
    for entry in entries:
        if isinstance(entry, Mapping):
            if set(entry) not in ({"url"}, {"type", "url"}):
                raise ValueError("Node lockfile funding descriptor is malformed")
            if "type" in entry and (
                not isinstance(entry["type"], str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", entry["type"])
            ):
                raise ValueError("Node lockfile funding type is malformed")
            entry = entry["url"]
        if (
            not isinstance(entry, str)
            or len(entry) > 2048
            or not re.fullmatch(r"https://[A-Za-z0-9.-]{1,253}(?:/[A-Za-z0-9._~/?&=+-]*)?", entry)
            or any(
                not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in entry.split("/", 3)[2].split(".")
            )
        ):
            raise ValueError("Node lockfile funding URL is malformed")


def _validate_package_lock_entry(path: str, value: Any) -> None:
    if not _is_package_lock_path(path) or not isinstance(value, Mapping) or len(value) > 100:
        raise ValueError("Node lockfile package entry has an invalid closed schema")
    allowed = {
        "bin",
        "cpu",
        "dependencies",
        "deprecated",
        "dev",
        "devDependencies",
        "devOptional",
        "engines",
        "funding",
        "hasInstallScript",
        "integrity",
        "libc",
        "license",
        "name",
        "optional",
        "optionalDependencies",
        "os",
        "peer",
        "peerDependencies",
        "peerDependenciesMeta",
        "resolved",
        "version",
    }
    if path and "workspaces" in value:
        directories = value["workspaces"]
        if (
            not isinstance(directories, list)
            or len(directories) != 1
            or not isinstance(directories[0], str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", directories[0])
        ):
            raise ValueError("Node lockfile invalid transitive workspace metadata")
        allowed.add("workspaces")
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"Node lockfile package entry has an open schema: {sorted(unknown)}")
    for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        if field in value:
            _validate_lock_spec_mapping(
                value[field], field, transitive=bool(path), peers=value.get("peerDependenciesMeta")
            )
    if "engines" in value:
        engines = value["engines"]
        if path and isinstance(engines, list) and len(engines) == 1 and isinstance(engines[0], str):
            legacy = re.fullmatch(r"node >= ([0-9]+\.[0-9]+\.[0-9]+)", engines[0])
            if legacy:
                engines = {"node": ">= " + legacy.group(1)}
        if (
            not isinstance(engines, Mapping)
            or len(engines) > 32
            or any(
                not isinstance(name, str)
                or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name)
                or not isinstance(spec, str)
                or not _is_node_registry_spec(spec)
                for name, spec in engines.items()
            )
        ):
            raise ValueError("Node lockfile engines field is malformed")
    for field in ("dev", "devOptional", "hasInstallScript", "optional", "peer"):
        if field in value and not isinstance(value[field], bool):
            raise ValueError(f"Node lockfile {field} flag is malformed")
    for field in ("cpu", "os"):
        if field in value and (
            not isinstance(value[field], list)
            or len(value[field]) > 64
            or any(
                not isinstance(item, str) or not re.fullmatch(r"!?[A-Za-z0-9._-]{1,64}", item) for item in value[field]
            )
        ):
            raise ValueError(f"Node lockfile {field} list is malformed")
    if "peerDependenciesMeta" in value:
        metadata = value["peerDependenciesMeta"]
        if not isinstance(metadata, Mapping) or len(metadata) > 1_000:
            raise ValueError("Node lockfile peer metadata is malformed")
        for name, settings in metadata.items():
            if (
                not isinstance(name, str)
                or not _is_npm_package_name(name)
                or not isinstance(settings, Mapping)
                or set(settings) != {"optional"}
                or not isinstance(settings["optional"], bool)
            ):
                raise ValueError("Node lockfile peer metadata is malformed")
    for field in ("name", "license", "deprecated"):
        if field in value and (
            not isinstance(value[field], str)
            or not value[field]
            or len(value[field]) > 2_000
            or any(ord(character) < 32 for character in value[field])
        ):
            raise ValueError(f"Node lockfile {field} metadata is malformed")
    if "bin" in value and not isinstance(value["bin"], (str, Mapping)):
        raise ValueError("Node lockfile bin metadata is malformed")
    if "funding" in value:
        _validate_npm_funding(value["funding"])
    if "libc" in value and value["libc"] not in (["glibc"], ["musl"]):
        raise ValueError("Node lockfile libc selector is malformed")

    if "version" in value and (
        not isinstance(value["version"], str) or not NODE_LOCKED_VERSION.fullmatch(value["version"])
    ):
        raise ValueError("Node lockfile contains a non-registry dependency version")
    if "resolved" in value and (
        not isinstance(value["resolved"], str) or not _is_npm_registry_artifact_url(value["resolved"])
    ):
        raise ValueError("Node lockfile contains a non-registry dependency source")
    if "integrity" in value and (
        not isinstance(value["integrity"], str) or not _is_canonical_sha512_sri(value["integrity"])
    ):
        raise ValueError("Node lockfile package integrity is not one canonical sha512 SRI")
    if path and not {"version", "resolved", "integrity"} <= set(value):
        raise ValueError("Node lockfile registry package lacks version, resolution, or integrity")

    if path:
        name = path.removeprefix("node_modules/").split("/node_modules/")[-1]
        version = value["version"]
        expected = f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"
        if not version.isascii() or value.get("name", name) != name or value["resolved"] != expected:
            raise ValueError("Node lockfile registry source does not match package identity")


def _check_npm_identities(packages: Mapping[str, Any]) -> None:
    spellings: dict[str, str] = {}
    installed: set[str] = set()
    aliases: dict[str, str] = {}

    def record(name: str) -> None:
        if spellings.setdefault(name.lower(), name) != name:
            raise ValueError("Node lockfile has conflicting package name casing")

    for path, entry in packages.items():
        if path:
            chain = path.removeprefix("node_modules/").split("/node_modules/")
            for name in chain:
                record(name)
            installed.add(chain[-1])
        for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            for name, spec in entry.get(group, {}).items():
                record(name)
                if spec.startswith("npm:"):
                    target = _optional_peer_target(spec)
                    record(target)
                    if aliases.setdefault(name, target) != target:
                        raise ValueError("Node lockfile has conflicting peer targets")
    if aliases.keys() & installed:
        raise ValueError("Node lockfile cannot install a peer alias")
    if set(aliases.values()) - installed:
        raise ValueError("Node lockfile peer target lacks a registry package")
    if any(name.lower() != name and name not in installed for name in spellings.values()):
        raise ValueError("Node lockfile mixed-case dependency lacks a registry package")


def _validate_package_lock_value(value: Any) -> None:
    if not isinstance(value, Mapping):
        raise ValueError("Node lockfile root must be an object")
    allowed = {"lockfileVersion", "name", "packages", "requires", "version"}
    if set(value) - allowed:
        raise ValueError("Node lockfile root has an open schema")
    if type(value.get("lockfileVersion")) is not int or value["lockfileVersion"] != 3:
        raise ValueError("Node lockfile must use package-lock format v3")
    packages = value.get("packages")
    if not isinstance(packages, Mapping) or "" not in packages or len(packages) > 100_000:
        raise ValueError("Node lockfile v3 packages inventory is missing or oversized")
    if "requires" in value and not isinstance(value["requires"], bool):
        raise ValueError("Node lockfile requires flag is malformed")
    if "name" in value and (not isinstance(value["name"], str) or not _is_npm_package_name(value["name"])):
        raise ValueError("Node lockfile root package name is malformed")
    if "version" in value and (
        not isinstance(value["version"], str) or not NODE_LOCKED_VERSION.fullmatch(value["version"])
    ):
        raise ValueError("Node lockfile root package version is malformed")
    for path, entry in packages.items():
        if not isinstance(path, str):
            raise ValueError("Node lockfile package path is malformed")
        _validate_package_lock_entry(path, entry)
    _check_npm_identities(packages)


def _reject_duplicate_yaml_keys(node: yaml.nodes.Node, *, depth: int = 0) -> int:
    if depth > 32:
        raise ValueError("Node lockfile YAML exceeds the structural depth limit")
    count = 1
    if isinstance(node, yaml.nodes.MappingNode):
        seen: set[str] = set()
        for key_node, value_node in node.value:
            if not isinstance(key_node, yaml.nodes.ScalarNode) or key_node.value in seen:
                raise ValueError("Node lockfile YAML has a duplicate or non-scalar key")
            seen.add(key_node.value)
            count += _reject_duplicate_yaml_keys(value_node, depth=depth + 1)
    elif isinstance(node, yaml.nodes.SequenceNode):
        for child in node.value:
            count += _reject_duplicate_yaml_keys(child, depth=depth + 1)
    if count > 250_000:
        raise ValueError("Node lockfile YAML exceeds the structural node limit")
    return count


def _is_yarn_registry_resolution(value: str) -> bool:
    package, separator, spec = value.rpartition("@npm:")
    return bool(separator and _is_npm_package_name(package) and _is_node_registry_spec(spec))


def _is_yarn_root_workspace_identity(value: str) -> bool:
    package, separator, suffix = value.rpartition("@workspace:")
    return bool(separator and suffix == "." and _is_npm_package_name(package))


def _is_yarn_dependency_range(value: str) -> bool:
    if value.startswith("npm:"):
        rest = value.removeprefix("npm:")
        if _is_node_registry_spec(rest):
            return True
        package, separator, spec = rest.rpartition("@")
        return bool(separator and _is_npm_package_name(package) and _is_node_registry_spec(spec))
    return _is_node_registry_spec(value)


def _validate_yarn_root_workspace(
    value: Mapping[str, Any],
    target: pathlib.Path,
    lowered_text: str,
) -> str | None:
    """Allow Yarn 4's single root @workspace:. identity while rejecting any other workspace: reference."""
    ws_keys = [key for key in value if isinstance(key, str) and "workspace:" in key.lower()]
    if not ws_keys:
        if "workspace:" in lowered_text:
            raise ValueError("Node lockfile contains a non-registry dependency source")
        return None
    if len(ws_keys) != 1 or not _is_yarn_root_workspace_identity(ws_keys[0]):
        raise ValueError("Node lockfile contains a non-registry dependency source")
    root_ws_key = ws_keys[0]
    entry = value[root_ws_key]
    if (
        not isinstance(entry, Mapping)
        or entry.get("resolution") != root_ws_key
        or entry.get("version") != "0.0.0-use.local"
        or entry.get("linkType") != "soft"
    ):
        raise ValueError("Node lockfile contains a non-registry dependency source")
    pkg_file = target / "package.json"
    if pkg_file.exists() or pkg_file.is_symlink():
        try:
            package = json.loads(
                _regular_target_file(target, "package.json").read_text(encoding="utf-8"),
                object_pairs_hook=_object_without_duplicates,
            )
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            raise ValueError("Node package.json is unavailable or malformed") from error
        if not isinstance(package, Mapping) or "workspaces" in package:
            raise ValueError("Node Yarn workspaces are unsupported")
        if "name" in package:
            pkg_name = package["name"]
            if not isinstance(pkg_name, str) or not pkg_name or root_ws_key != f"{pkg_name}@workspace:.":
                raise ValueError("Node lockfile root workspace identity does not match package.json name")
    for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        if group not in entry:
            continue
        deps = entry[group]
        if not isinstance(deps, Mapping):
            raise ValueError("Node lockfile contains a non-registry dependency source")
        for dep_name, dep_spec in deps.items():
            if (
                not isinstance(dep_name, str)
                or not _is_npm_package_name(dep_name)
                or not isinstance(dep_spec, str)
                or not _is_yarn_dependency_range(dep_spec)
            ):
                raise ValueError("Node lockfile contains a non-registry dependency source")
    if lowered_text.count("workspace:") != 2:
        raise ValueError("Node lockfile contains a non-registry dependency source")
    return root_ws_key


def _validate_text_lock_structure(
    value: Any,
    manager: str,
    *,
    path: tuple[str, ...] = (),
    depth: int = 0,
    yarn_root_workspace: str | None = None,
) -> None:
    if depth > 32:
        raise ValueError("Node lockfile exceeds the structural depth limit")
    if isinstance(value, Mapping):
        if len(value) > 100_000:
            raise ValueError("Node lockfile object is oversized")
        for key, child in value.items():
            if not isinstance(key, str) or not key or len(key) > 1_000:
                raise ValueError("Node lockfile contains an invalid structural key")
            if "workspace:" in key.lower() and not (
                manager == "yarn" and yarn_root_workspace is not None and not path and key == yarn_root_workspace
            ):
                raise ValueError("Node lockfile contains a non-registry dependency source")
            lowered = key.lower()
            if lowered in {"overrides", "resolutions"}:
                try:
                    _validate_node_spec_tree(child, f"{manager} lockfile {lowered}")
                except ValueError as error:
                    raise ValueError("Node lockfile contains a non-registry override") from error
            elif lowered in {"from", "tarball"}:
                if not isinstance(child, str) or not _is_npm_registry_artifact_url(child):
                    raise ValueError("Node lockfile contains a non-registry dependency source")
            elif lowered == "resolution":
                if manager == "yarn":
                    is_root_ws = (
                        yarn_root_workspace is not None
                        and path == (yarn_root_workspace,)
                        and child == yarn_root_workspace
                    )
                    if not is_root_ws and (not isinstance(child, str) or not _is_yarn_registry_resolution(child)):
                        raise ValueError("Node lockfile contains a non-registry dependency resolution")
                elif isinstance(child, str):
                    if not _is_npm_registry_artifact_url(child):
                        raise ValueError("Node lockfile contains a non-registry dependency resolution")
                elif not isinstance(child, Mapping):
                    raise ValueError("Node lockfile dependency resolution is malformed")
            elif lowered == "specifier" and (not isinstance(child, str) or not _is_node_registry_spec(child)):
                raise ValueError("Node lockfile contains a non-registry dependency spec")
            elif lowered == "integrity" and (not isinstance(child, str) or not _is_canonical_sha512_sri(child)):
                raise ValueError("Node lockfile package integrity is not one canonical sha512 SRI")
            _validate_text_lock_structure(
                child,
                manager,
                path=(*path, key),
                depth=depth + 1,
                yarn_root_workspace=yarn_root_workspace,
            )
        return
    if isinstance(value, list):
        if len(value) > 100_000:
            raise ValueError("Node lockfile sequence is oversized")
        for child in value:
            _validate_text_lock_structure(
                child,
                manager,
                path=path,
                depth=depth + 1,
                yarn_root_workspace=yarn_root_workspace,
            )
        return
    if isinstance(value, str):
        if "workspace:" in value.lower() and not (
            manager == "yarn"
            and yarn_root_workspace is not None
            and path == (yarn_root_workspace, "resolution")
            and value == yarn_root_workspace
        ):
            raise ValueError("Node lockfile contains a non-registry dependency source")
        return
    if value is not None and not isinstance(value, (int, float, bool)):
        raise ValueError("Node lockfile contains an unsupported YAML value")


def _node_lock_bytes(target: pathlib.Path, lock: str) -> bytes:
    path = _regular_target_file(target, lock)
    with path.open("rb") as stream:
        raw = stream.read(5_000_001)
    if len(raw) > 5_000_000:
        raise ValueError("Node lockfile is oversized")
    return raw


def _read_npm_packages(raw: bytes) -> Mapping[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object_without_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("package-lock.json is malformed") from error
    _validate_package_lock_value(value)
    return value["packages"]


def _validate_node_lock(target: pathlib.Path, lock: str) -> None:
    raw = _node_lock_bytes(target, lock)
    if lock == "package-lock.json":
        _read_npm_packages(raw)
        return
    try:
        text = raw.decode("utf-8")
        node = yaml.compose(text, Loader=yaml.SafeLoader)
        if node is None:
            raise ValueError("Node lockfile YAML is empty")
        _reject_duplicate_yaml_keys(node)
        value = yaml.safe_load(text)
    except (UnicodeDecodeError, yaml.YAMLError) as error:
        raise ValueError("Node lockfile is not bounded valid UTF-8 YAML") from error
    lowered = text.lower()
    if re.search(
        r"(?:git\+|git@|ssh:|file:|link:|github:|gitlab:|bitbucket:|github\.com|gitlab\.com|bitbucket\.org|codeload\.)",
        lowered,
    ):
        raise ValueError("Node lockfile contains a non-registry dependency source")
    if lock != "yarn.lock" and "workspace:" in lowered:
        raise ValueError("Node lockfile contains a non-registry dependency source")
    for url in re.findall(r"https?://[^\s\"']+", text):
        if not _is_npm_registry_url(url.rstrip(",)]}")):
            raise ValueError("Node lockfile contains a non-registry dependency URL")
    if not isinstance(value, Mapping):
        raise ValueError("Node lockfile YAML root must be an object")
    yarn_root_workspace: str | None = None
    if lock == "pnpm-lock.yaml":
        if value.get("lockfileVersion") != "9.0":
            raise ValueError("Node pnpm lockfile must use the supported format 9.0")
        manager = "pnpm"
    else:
        metadata = value.get("__metadata")
        if not isinstance(metadata, Mapping) or metadata.get("version") != 8:
            raise ValueError("Node Yarn lockfile must use the supported metadata version 8")
        manager = "yarn"
        yarn_root_workspace = _validate_yarn_root_workspace(value, target, lowered)
    _validate_text_lock_structure(value, manager, yarn_root_workspace=yarn_root_workspace)


def _materialize_node_build(target: pathlib.Path, directory: pathlib.Path, lock: str) -> None:
    _prepare_writable(directory)
    _validate_node_lock(target, lock)
    if (target / ".yarnrc.yml").exists():
        raise ValueError("candidate Yarn configuration is unsupported at the network boundary")
    for name in ("package.json", lock):
        shutil.copyfile(_regular_target_file(target, name), directory / name)
    if lock == "yarn.lock":
        (directory / ".yarnrc.yml").write_text(
            'nodeLinker: node-modules\nnpmRegistryServer: "https://registry.npmjs.org"\nenableScripts: false\n',
            encoding="utf-8",
        )


def _node_audit_command(manager: str, version: str | None = None) -> list[str]:
    versions = NODE_MANAGERS.get(manager)
    if not versions:
        raise ValueError("unsupported Node package manager")
    selected = versions[0] if version is None else version
    if selected not in versions:
        raise ValueError("unsupported Node package manager version")
    return {
        "npm": [
            "npm",
            "audit",
            "--audit-level=low",
            "--include=prod",
            "--include=dev",
        ],
        "pnpm": [
            "corepack",
            f"pnpm@{selected}",
            "audit",
            "--audit-level=low",
        ],
        "yarn": [
            "corepack",
            f"yarn@{selected}",
            "npm",
            "audit",
            "--all",
            "--recursive",
            "--severity=low",
        ],
    }[manager]


def _npm_manager_verification() -> list[str]:
    (expected,) = NODE_MANAGERS["npm"]
    script = (
        "const fs=require('node:fs');"
        "const p='/usr/local/lib/node_modules/npm/package.json';"
        "const v=JSON.parse(fs.readFileSync(p,'utf8')).version;"
        f"if(v!=='{expected}'){{process.stderr.write('unexpected image-bound npm version\\n');process.exit(86)}}"
    )
    return ["node", "-e", script]


VITEST_VERSION = "4.1.12"
VITEST_INTEGRITY = "sha512-5eWdz2yb3ajxWF3C8C4TjkXl7FGm3n2E/VlazALrQHzK7nYMSGFnCZto0bbPNl77AwkOZVLk0YnBAejUu0NiWA=="


def _check_vitest_pin(root: pathlib.Path) -> None:
    # Called only after closed v3 validation, including exact tarball URL and package identity.
    lock = json.loads(
        _regular_target_file(root, "package-lock.json").read_bytes(), object_pairs_hook=_object_without_duplicates
    )
    package = lock["packages"].get("node_modules/vitest", {})
    if package.get("version") != VITEST_VERSION or package.get("integrity") != VITEST_INTEGRITY:
        raise ValueError("Vitest does not match the platform release and integrity pin")


def _node_output(storage: pathlib.Path) -> pathlib.Path:
    """Let the supervisor read reports without joining the container's group."""
    output = _prepare_writable(storage / "runtime-output" / "data")
    if sys.platform == "linux":
        # The enclosing workspace and tmpfs stay private to the supervisor.
        # Let new files inherit the runner's group across the bind mount.
        output.chmod(0o2777)
        metadata = output.stat()
        if metadata.st_gid != os.getegid() or not metadata.st_mode & stat.S_ISGID:
            raise ValueError("Node output cannot inherit the supervisor group")
    return output


def _node_manager_selection(target: pathlib.Path) -> tuple[str, str, str]:
    """Read only the bounded root packageManager and single lockfile identity."""
    try:
        package = json.loads(
            _regular_target_file(target, "package.json").read_text(encoding="utf-8"),
            object_pairs_hook=_object_without_duplicates,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise ValueError("Node package.json is unavailable or malformed") from error
    locks = [name for name in NODE_LOCKS if (target / name).exists() or (target / name).is_symlink()]
    if not isinstance(package, Mapping) or len(locks) != 1:
        raise ValueError("Node runtime requires exactly one supported lockfile")
    manager = NODE_LOCKS[locks[0]]
    declaration = _match_node_manager(manager, package.get("packageManager"))
    return manager, locks[0], declaration


# Measured against the pinned manager tarballs (pnpm@10.4.1: 1,214 files / 18.8 MiB unpacked;
# pnpm@11.25.0: 455 files / 20.3 MiB unpacked; yarn@4.7.0: 5 files / 2.8 MiB unpacked).
NODE_MANAGER_MAX_FILES = 2_048
NODE_MANAGER_MAX_EXTRACTED_BYTES = 32 * 1024 * 1024


def _make_world_readable_tree(root: pathlib.Path) -> None:
    """Ensure staged read-only container mount trees are traversable by UID 65532."""
    if sys.platform != "linux":
        return
    root.chmod(0o755)
    for current, dirs, files in os.walk(root):
        current_path = pathlib.Path(current)
        for directory in dirs:
            (current_path / directory).chmod(0o755)
        for filename in files:
            (current_path / filename).chmod(0o644)


def _stage_node_manager(
    selector: str,
    archive: pathlib.Path,
    destination: pathlib.Path,
    *,
    script: pathlib.Path | None = None,
) -> tuple[pathlib.Path, str, str, str]:
    """Verify and unpack a signed Node package manager offline without Corepack."""
    manager_verifier = _node_manager_module()
    pin = manager_verifier.PINS.get(selector)
    if pin is None:
        raise ValueError("unsupported exact manager selector")
    basename = pin.package.split("/")[-1]
    source = f"https://registry.npmjs.org/{pin.package}/-/{basename}-{pin.version}.tgz"
    script_source: str | None = None
    if pin.manager == "yarn":
        if script is None:
            raise ValueError("expected the exact Yarn script source and file")
        script_source = f"https://repo.yarnpkg.com/{pin.version}/packages/yarnpkg-cli/bin/yarn.js"
    elif script is not None:
        raise ValueError("unexpected separate executable")

    archive_bytes = _read_regular_file_bounded(
        archive,
        max_bytes=manager_verifier.LIMIT,
        require_single_link=True,
        error_message="invalid Node manager archive",
    )
    if not archive_bytes:
        raise ValueError("invalid Node manager archive")
    script_bytes: bytes | None = None
    if script is not None:
        script_bytes = _read_regular_file_bounded(
            script,
            max_bytes=manager_verifier.LIMIT,
            require_single_link=True,
            error_message="invalid Node manager script",
        )
        if not script_bytes:
            raise ValueError("invalid Node manager script")

    # Verify the immutable bytes read once above so the source path cannot race extraction.
    with tempfile.TemporaryDirectory(prefix="verify-node-mgr-") as temp_dir:
        temp_root = pathlib.Path(temp_dir)
        staged_archive = temp_root / "archive.tgz"
        staged_archive.write_bytes(archive_bytes)
        staged_script: pathlib.Path | None = None
        if script_bytes is not None:
            staged_script = temp_root / "manager.js"
            staged_script.write_bytes(script_bytes)
        try:
            manager_verifier.verify(selector, source, staged_archive, script_source, staged_script)
        except (
            OSError,
            tarfile.TarError,
            EOFError,
            zlib.error,
            json.JSONDecodeError,
            subprocess.SubprocessError,
        ) as error:
            raise ValueError("Node manager archive verification failed") from error

    if destination.exists() or destination.is_symlink():
        raise ValueError("Node manager staging destination already exists")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staged = pathlib.Path(tempfile.mkdtemp(prefix=f".{destination.name}-", dir=destination.parent))
    try:
        staged.chmod(0o755)
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tar:
            if pin.manager == "yarn":
                if script_bytes is None:
                    raise ValueError("expected the exact Yarn script source and file")
                manifest_bytes = manager_verifier._member(tar, "package.json")
                with (staged / "package.json").open("xb") as output:
                    output.write(manifest_bytes)
                entry_dest = staged / pathlib.PurePosixPath(pin.entry)
                entry_dest.parent.mkdir(parents=True, exist_ok=True)
                with entry_dest.open("xb") as output:
                    output.write(script_bytes)
            else:
                seen_paths: set[str] = set()
                extracted_files = 0
                extracted_bytes = 0
                for member in tar.getmembers():
                    raw_name = member.name
                    if raw_name in {"package", "package/"} and member.isdir():
                        continue
                    if (
                        not raw_name.startswith("package/")
                        or "\\" in raw_name
                        or "\0" in raw_name
                        or (raw_name.endswith("/") and not member.isdir())
                    ):
                        raise ValueError("Node manager archive contains an unsafe member path")
                    relative = raw_name.removeprefix("package/")
                    if member.isdir():
                        relative = relative.rstrip("/")
                        if not relative:
                            continue
                    parts = relative.split("/")
                    if len(relative) > 256 or any(part in {"", ".", ".."} for part in parts):
                        raise ValueError("Node manager archive contains an unsafe member path")
                    if member.isdir():
                        continue
                    if not member.isfile():
                        raise ValueError("Node manager archive contains a non-regular entry")
                    lowered = relative.casefold()
                    if lowered in seen_paths:
                        raise ValueError("Node manager archive contains duplicate member paths")
                    seen_paths.add(lowered)
                    extracted_files += 1
                    if extracted_files > NODE_MANAGER_MAX_FILES:
                        raise ValueError("Node manager archive exceeds member count limit")
                    if member.size < 0 or member.size > NODE_MANAGER_MAX_EXTRACTED_BYTES:
                        raise ValueError("Node manager archive member exceeds size limit")
                    extracted_bytes += member.size
                    if extracted_bytes > NODE_MANAGER_MAX_EXTRACTED_BYTES:
                        raise ValueError("Node manager archive exceeds extracted size limit")
                    stream = tar.extractfile(member)
                    if stream is None:
                        raise ValueError("Node manager archive member is unreadable")
                    with stream:
                        payload = stream.read(member.size + 1)
                    if len(payload) != member.size:
                        raise ValueError("Node manager archive member size mismatch")
                    dest_path = staged / pathlib.PurePosixPath(relative)
                    dest_path.parent.mkdir(parents=True, exist_ok=True)
                    with dest_path.open("xb") as output:
                        output.write(payload)
        entry_file = staged / pathlib.PurePosixPath(pin.entry)
        if not (staged / "package.json").is_file() or not entry_file.is_file():
            raise ValueError("Node manager staged payload is missing required entry files")
        _make_world_readable_tree(staged)
        _publish_directory_exclusive(
            staged,
            destination,
            error_message="Node manager staging destination already exists",
        )
    except BaseException:
        shutil.rmtree(staged, ignore_errors=True)
        raise
    return destination, f"/opt/ci-node-manager/{pin.entry}", pin.package, pin.version


def _staged_node_manager_verification(expected_package: str, expected_version: str, expected_entry: str) -> list[str]:
    script = (
        "const fs=require('node:fs');"
        "const p='/opt/ci-node-manager/package.json';"
        "const m=JSON.parse(fs.readFileSync(p,'utf8'));"
        f"if(m.name!=={json.dumps(expected_package)}||m.version!=={json.dumps(expected_version)}"
        f"||!fs.statSync({json.dumps(expected_entry)}).isFile())"
        "{process.stderr.write('unexpected staged Node manager\\n');process.exit(86)}"
    )
    return ["node", "-e", script]


def _check_pnpm_vitest_pin(lock: Mapping[str, Any]) -> None:
    packages = lock.get("packages")
    if not isinstance(packages, Mapping):
        raise ValueError("Vitest does not match the platform release and integrity pin")
    expected_key = f"vitest@{VITEST_VERSION}"
    vitest_keys = [key for key in packages if isinstance(key, str) and key.startswith("vitest@")]
    if vitest_keys != [expected_key]:
        raise ValueError("Vitest does not match the platform release and integrity pin")
    entry = packages[expected_key]
    resolution = entry.get("resolution") if isinstance(entry, Mapping) else None
    if not isinstance(resolution, Mapping) or resolution.get("integrity") != VITEST_INTEGRITY:
        raise ValueError("Vitest does not match the platform release and integrity pin")
    importers = lock.get("importers")
    if not isinstance(importers, Mapping):
        raise ValueError("Vitest does not match the platform release and integrity pin")
    root_importer = importers.get(".")
    if not isinstance(root_importer, Mapping):
        raise ValueError("Vitest does not match the platform release and integrity pin")
    workspace_verifier = _pnpm_workspace_module()
    root_bound = False
    for importer_name, importer in importers.items():
        if not isinstance(importer, Mapping):
            continue
        for group in ("dependencies", "devDependencies", "optionalDependencies"):
            section = importer.get(group)
            if not isinstance(section, Mapping) or "vitest" not in section:
                continue
            dep = section["vitest"]
            version = dep.get("version") if isinstance(dep, Mapping) else None
            if not isinstance(version, str):
                raise ValueError("Vitest does not match the platform release and integrity pin")
            try:
                release = workspace_verifier._release(version)
            except ValueError as error:
                raise ValueError("Vitest does not match the platform release and integrity pin") from error
            if release != VITEST_VERSION:
                raise ValueError("Vitest does not match the platform release and integrity pin")
            if importer_name == ".":
                root_bound = True
    if not root_bound:
        raise ValueError("Vitest does not match the platform release and integrity pin")


def _has_committed_entry(target: pathlib.Path, revision: str | None, relative: str) -> bool:
    """Return True if revision exists in Git and contains relative; fail closed on Git error."""
    if revision is None:
        return False
    if not FULL_SHA.fullmatch(revision):
        raise ValueError("protected Git revision is malformed")
    if not (target / ".git").exists():
        raise ValueError(f"protected Git tree check requires repository metadata for {relative}")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    try:
        output = subprocess.check_output(
            ["git", "--no-replace-objects", "-C", str(target), "ls-tree", "-z", revision, "--", relative],
            env=env,
            stderr=subprocess.PIPE,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(f"protected Git tree check failed for {relative}") from error
    return bool(output)


def _validate_and_stage_pnpm_workspace(
    target: pathlib.Path,
    directory: pathlib.Path,
    *,
    base_sha: str,
    head_sha: str | None,
    expected_manager: str,
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Validate and stage a pnpm workspace strictly through verify_pnpm_workspace."""
    if head_sha is None or not FULL_SHA.fullmatch(head_sha):
        raise ValueError("pnpm workspace runtime requires exact head_sha")
    if not FULL_SHA.fullmatch(base_sha):
        raise ValueError("pnpm workspace runtime requires exact base_sha")
    for forbidden in (".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.js"):
        if (target / forbidden).exists() or (target / forbidden).is_symlink():
            raise ValueError("unsupported package hook")
    workspace_verifier = _pnpm_workspace_module()
    try:
        candidate = workspace_verifier.snapshot(target, head_sha, include_patches=True)
        root_package = json.loads(
            candidate["package.json"].decode("utf-8"),
            object_pairs_hook=_object_without_duplicates,
        )
        if not isinstance(root_package, Mapping) or root_package.get("packageManager") != expected_manager:
            raise ValueError(f"Node runtime requires exact packageManager {expected_manager}")
        workspace_verifier.compare(candidate)
        lock_doc = workspace_verifier._yaml(candidate["pnpm-lock.yaml"])
        workspace_verifier.dependency_graph(lock_doc)
        if base_sha == head_sha:
            workspace_verifier.compare_patches(candidate, candidate)
        else:
            base_snapshot = workspace_verifier.snapshot(target, base_sha, include_patches=True)
            workspace_verifier.compare(base_snapshot)
            workspace_verifier.compare_patches(base_snapshot, candidate)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, yaml.YAMLError, subprocess.SubprocessError) as error:
        raise ValueError("pnpm workspace verification failed") from error

    for relative, expected_bytes in sorted(candidate.items()):
        live_path = _regular_target_file(target, relative)
        live_bytes = _read_regular_file_bounded(
            live_path,
            max_bytes=len(expected_bytes),
            exact_bytes=len(expected_bytes),
            error_message=f"pnpm workspace working tree differs from committed head: {relative}",
        )
        if live_bytes != expected_bytes:
            raise ValueError(f"pnpm workspace working tree differs from committed head: {relative}")

    _prepare_writable(directory)
    staged_files: dict[str, bytes] = {}
    member_dirs: set[pathlib.Path] = set()
    member_rels: list[str] = []
    for relative, raw in sorted(candidate.items()):
        dest = directory / pathlib.PurePosixPath(relative)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as output:
            output.write(raw)
        if pathlib.PurePosixPath(relative).name == "package.json" and dest.parent != directory:
            member_rel = pathlib.PurePosixPath(relative).parent.as_posix()
            if any(
                part == "node_modules" or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", part)
                for part in pathlib.PurePosixPath(member_rel).parts
            ):
                raise ValueError(f"unsupported pnpm workspace member path: {member_rel}")
            member_target_nm = target / pathlib.PurePosixPath(member_rel) / "node_modules"
            if member_target_nm.exists() or member_target_nm.is_symlink():
                raise ValueError(f"pnpm workspace member cannot ship pre-existing node_modules: {member_rel}")
            member_rels.append(member_rel)
            member_nm = dest.parent / "node_modules"
            member_nm.mkdir(exist_ok=True)
            member_dirs.add(member_nm)
            current_dir = dest.parent
            while current_dir != directory:
                member_dirs.add(current_dir)
                current_dir = current_dir.parent
        staged_files[relative] = dest.read_bytes()
    root_nm = directory / "node_modules"
    root_nm.mkdir(exist_ok=True)
    member_dirs.add(root_nm)
    if sys.platform == "linux":
        for member_dir in sorted(member_dirs):
            member_dir.chmod(0o777)
        for current, dirs, files in os.walk(directory):
            current_path = pathlib.Path(current)
            for subdir in dirs:
                subpath = current_path / subdir
                if subpath not in member_dirs:
                    subpath.chmod(0o755)
            for filename in files:
                (current_path / filename).chmod(0o644)
    if staged_files != candidate:
        raise ValueError("pnpm workspace staged files drifted from verified snapshot")
    workspace_verifier.compare(staged_files)
    staged_lock = workspace_verifier._yaml(staged_files["pnpm-lock.yaml"])
    workspace_verifier.dependency_graph(staged_lock)
    return staged_lock, tuple(sorted(member_rels))


NODE_TEST_TARGET_MAX_FILES = 65_536
NODE_TEST_TARGET_MAX_BYTES = 512 * 1024 * 1024


def _stage_node_test_target(
    target: pathlib.Path,
    destination: pathlib.Path,
    member_rels: Sequence[str] = (),
) -> pathlib.Path:
    """Prepare a disposable read-only target view with empty mount points for offline Node tests."""
    if destination.exists() or destination.is_symlink():
        raise ValueError("Node test target destination already exists")
    root_nm = target / "node_modules"
    if root_nm.exists() or root_nm.is_symlink():
        raise ValueError("Node runtime cannot ship pre-existing root node_modules")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staged = pathlib.Path(tempfile.mkdtemp(prefix=f".{destination.name}-", dir=destination.parent))
    try:
        copied_files = 0
        copied_bytes = 0
        executable_files: list[pathlib.Path] = []
        pending: list[pathlib.Path] = [target]
        while pending:
            current = pending.pop()
            try:
                entries = list(current.iterdir())
            except OSError as error:
                raise ValueError("Node target tree is unreadable") from error
            for entry in entries:
                rel_path = entry.relative_to(target)
                if rel_path.parts == (".git",):
                    continue
                if entry.name.casefold() == "node_modules":
                    raise ValueError(f"Node target cannot ship pre-existing node_modules: {rel_path.as_posix()}")
                try:
                    info = entry.lstat()
                except OSError as error:
                    raise ValueError(f"Node target entry is unreadable: {rel_path.as_posix()}") from error
                reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
                is_reparse = bool(reparse_flag and (getattr(info, "st_file_attributes", 0) & reparse_flag))
                is_junction = bool(hasattr(entry, "is_junction") and entry.is_junction())
                if stat.S_ISLNK(info.st_mode) or entry.is_symlink() or is_junction or is_reparse:
                    raise ValueError(f"Node target cannot contain symlinks or junctions: {rel_path.as_posix()}")
                dest_entry = staged / rel_path
                if stat.S_ISDIR(info.st_mode):
                    dest_entry.mkdir(parents=True, exist_ok=True)
                    pending.append(entry)
                    continue
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError(f"Node target contains non-regular file: {rel_path.as_posix()}")
                copied_files += 1
                if copied_files > NODE_TEST_TARGET_MAX_FILES:
                    raise ValueError("Node target file count exceeds limit")
                remaining = NODE_TEST_TARGET_MAX_BYTES - copied_bytes
                data = _read_regular_file_bounded(
                    entry,
                    max_bytes=remaining,
                    error_message=f"Node target file exceeds limit or is non-regular: {rel_path.as_posix()}",
                )
                copied_bytes += len(data)
                dest_entry.parent.mkdir(parents=True, exist_ok=True)
                with dest_entry.open("xb") as output:
                    output.write(data)
                if info.st_mode & 0o111:
                    executable_files.append(dest_entry)
        # Pre-create empty mount destinations so Docker never attempts to create mount points
        # inside a read-only /workspace/target bind mount.
        (staged / "node_modules").mkdir(exist_ok=False)
        for member_rel in member_rels:
            member_dest = staged / pathlib.PurePosixPath(member_rel) / "node_modules"
            member_dest.parent.mkdir(parents=True, exist_ok=True)
            member_dest.mkdir(exist_ok=False)
        _make_world_readable_tree(staged)
        if sys.platform == "linux":
            for exec_file in executable_files:
                exec_file.chmod(0o755)
        _publish_directory_exclusive(
            staged,
            destination,
            error_message="Node test target destination already exists",
        )
    except BaseException:
        shutil.rmtree(staged, ignore_errors=True)
        raise
    return destination


def _offline_node_install_command(manager: str, entry_path: str) -> list[str]:
    if manager == "pnpm":
        return ["node", entry_path, "install", "--frozen-lockfile", "--ignore-scripts"]
    if manager == "yarn":
        return ["node", entry_path, "install", "--immutable"]
    raise ValueError("unsupported offline Node package manager")


def _offline_node_audit_command(manager: str, entry_path: str) -> list[str]:
    if manager == "pnpm":
        return ["node", entry_path, "audit", "--audit-level=low"]
    if manager == "yarn":
        return ["node", entry_path, "npm", "audit", "--all", "--recursive", "--severity=low"]
    raise ValueError("unsupported offline Node package manager")


def node_runtime_plan(
    *,
    storage: pathlib.Path,
    target: pathlib.Path,
    platform: pathlib.Path,
    evidence: pathlib.Path,
    base_sha: str,
    head_sha: str | None = None,
    node_manager_archive: pathlib.Path | None = None,
    node_manager_script: pathlib.Path | None = None,
) -> tuple[list[list[str]], Mapping[str, Any]]:
    verifier = _verifier_module()
    policy = verifier.load_node_policy_from_base(target, base_sha)
    manager, lock, selector = _node_manager_selection(target)
    if manager == "npm":
        if node_manager_archive is not None or node_manager_script is not None:
            raise ValueError("Node manager archive is only supported for pnpm and yarn")
    else:
        if node_manager_archive is None:
            raise ValueError(f"{manager} runtime is blocked until its Corepack artifact is digest-bound")
    base_has_pnpm_workspace = _has_committed_entry(target, base_sha, "pnpm-workspace.yaml")
    head_has_pnpm_workspace = manager == "pnpm" and _has_committed_entry(target, head_sha, "pnpm-workspace.yaml")
    live_has_pnpm_workspace = manager == "pnpm" and (
        (target / "pnpm-workspace.yaml").exists() or (target / "pnpm-workspace.yaml").is_symlink()
    )
    if base_has_pnpm_workspace and (manager != "pnpm" or not live_has_pnpm_workspace):
        raise ValueError("protected pnpm workspace cannot be removed in candidate")
    is_pnpm_workspace = base_has_pnpm_workspace or head_has_pnpm_workspace or live_has_pnpm_workspace
    build_root = storage / "node-build" / "data"
    pnpm_lock_doc: Mapping[str, Any] | None = None
    pnpm_workspace_members: tuple[str, ...] = ()
    test_target = target
    if is_pnpm_workspace:
        pnpm_lock_doc, pnpm_workspace_members = _validate_and_stage_pnpm_workspace(
            target,
            build_root,
            base_sha=base_sha,
            head_sha=head_sha,
            expected_manager=selector,
        )
    else:
        _node_configuration(target, expected_selector=selector)
        _validate_node_lock(target, lock)
        _materialize_node_build(target, build_root, lock)
        # Check the exact staged pair shared by install and audit before either command can run.
        if _node_configuration(build_root, expected_selector=selector) != (manager, lock):
            raise ValueError("Node staged manager does not match the selected lockfile")
        _validate_node_lock(build_root, lock)
        if manager == "pnpm":
            raw_lock = _node_lock_bytes(build_root, lock)
            pnpm_lock_doc = _pnpm_workspace_module()._yaml(raw_lock)
    if manager != "npm":
        test_target = _stage_node_test_target(
            target,
            storage / "node-build" / "target-view",
            pnpm_workspace_members,
        )

    if policy.get("adapter") == "vitest":
        if manager == "npm":
            _check_vitest_pin(build_root)
        elif manager == "pnpm" and isinstance(pnpm_lock_doc, Mapping):
            _check_pnpm_vitest_pin(pnpm_lock_doc)
        else:
            raise ValueError(f"Vitest pin verification is unsupported for {manager} lockfiles")

    manager_extra_mounts: tuple[tuple[pathlib.Path, str, bool], ...] = ()
    if manager == "npm":
        verification_args = _npm_manager_verification()
        install = ["npm", "ci", "--ignore-scripts", "--no-audit", "--fund=false"]
        audit_args = _node_audit_command(manager)
        network_env = {
            "COREPACK_HOME": "/tmp/corepack",
            "NPM_CONFIG_REGISTRY": "https://registry.npmjs.org",
            "NPM_CONFIG_USERCONFIG": "/dev/null",
        }
    else:
        assert_archive = node_manager_archive
        if assert_archive is None:
            raise ValueError(f"{manager} runtime is blocked until its Corepack artifact is digest-bound")
        manager_root, entry_path, expected_pkg, expected_ver = _stage_node_manager(
            selector,
            assert_archive,
            evidence.parent / "verified-node-manager",
            script=node_manager_script,
        )
        manager_extra_mounts = ((manager_root, "/opt/ci-node-manager", True),)
        verification_args = _staged_node_manager_verification(expected_pkg, expected_ver, entry_path)
        install = _offline_node_install_command(manager, entry_path)
        audit_args = _offline_node_audit_command(manager, entry_path)
        network_env = {
            "NPM_CONFIG_REGISTRY": "https://registry.npmjs.org",
            "NPM_CONFIG_USERCONFIG": "/dev/null",
        }

    manager_verification = container_command(
        image=NODE_RUNTIME_IMAGE,
        target=None,
        evidence=None,
        dependencies=None,
        network="none",
        extra_mounts=manager_extra_mounts,
        arguments=verification_args,
        workdir="/tmp",
    )

    runtime_output = _node_output(storage)
    policy_root = evidence.parent / "protected-policy"
    _prepare_writable(policy_root)
    policy_path = policy_root / "node-policy.json"
    policy_path.write_text(json.dumps(policy, sort_keys=True) + "\n", encoding="utf-8")
    policy_root.chmod(0o555)
    policy_path.chmod(0o444)
    dependency = container_command(
        image=NODE_RUNTIME_IMAGE,
        target=None,
        evidence=None,
        dependencies=build_root,
        dependencies_read_only=False,
        network="bridge",
        extra_mounts=manager_extra_mounts,
        arguments=install,
        workdir="/workspace/dependencies",
        environment=network_env,
    )
    audit = container_command(
        image=NODE_RUNTIME_IMAGE,
        target=None,
        evidence=None,
        dependencies=build_root,
        dependencies_read_only=True,
        network="bridge",
        extra_mounts=manager_extra_mounts,
        arguments=audit_args,
        workdir="/workspace/dependencies",
        environment=network_env,
    )
    node_modules = build_root / "node_modules"
    steps = [manager_verification, dependency, audit]
    vitest = policy.get("adapter") == "vitest"
    if vitest:
        # Docker cannot create a nested tmpfs mount point under a read-only bind.
        # Prepare an empty directory in the isolated install, rejecting existing entries.
        steps.append(
            container_command(
                image=NODE_RUNTIME_IMAGE,
                target=None,
                evidence=None,
                dependencies=node_modules,
                dependencies_read_only=False,
                network="none",
                workdir="/workspace/dependencies",
                arguments=["node", "-e", "require('node:fs').mkdirSync('.vite-temp')"],
            )
        )
    test_extra_mounts: list[tuple[pathlib.Path, str, bool]] = [(policy_path, "/workspace/node-policy.json", True)]
    for member_rel in pnpm_workspace_members:
        test_extra_mounts.append(
            (
                build_root / pathlib.PurePosixPath(member_rel) / "node_modules",
                f"/workspace/target/{member_rel}/node_modules",
                True,
            )
        )
    test = container_command(
        vitest_scratch=vitest,
        image=NODE_RUNTIME_IMAGE,
        target=test_target,
        evidence=runtime_output,
        dependencies=node_modules,
        dependencies_destination="/workspace/target/node_modules",
        network="none",
        platform=platform,
        extra_mounts=tuple(test_extra_mounts),
        arguments=[
            "node",
            "/opt/ci-platform/scripts/run_node_test_policy.mjs",
            "--policy",
            "/workspace/node-policy.json",
            "--output",
            "/workspace/runtime-output",
        ],
    )
    return [*steps, test], policy


PESTER_PACKAGE_BYTES = 325233
PESTER_FILES = (
    "Pester.psd1",
    "Pester.psm1",
    "Pester.ps1",
    "Pester.Format.ps1xml",
    "PesterConfiguration.Format.ps1xml",
    "bin/netstandard2.0/Pester.dll",
)


def _stage_pester(package: pathlib.Path, module_root: pathlib.Path) -> None:
    """Extract only the fixed PowerShell Core payload from the authenticated bytes."""
    raw = _read_regular_file_bounded(
        package,
        max_bytes=PESTER_PACKAGE_BYTES,
        exact_bytes=PESTER_PACKAGE_BYTES,
        require_single_link=True,
        error_message="invalid Pester package file",
    )
    if hashlib.sha256(raw).hexdigest() != _verifier_module().PESTER_SHA256:
        raise ValueError("Pester package digest mismatch")
    if module_root.exists() or module_root.is_symlink():
        raise ValueError("Pester staging destination already exists")
    module_root.parent.mkdir(parents=True, exist_ok=True)
    staged = pathlib.Path(tempfile.mkdtemp(prefix=f".{module_root.name}-", dir=module_root.parent))
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for relative in PESTER_FILES:
                dest = staged / "Pester" / "5.7.1" / relative
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open("xb") as output:
                    output.write(archive.read(relative))
        _make_world_readable_tree(staged)
        _publish_directory_exclusive(
            staged,
            module_root,
            error_message="Pester staging destination already exists",
        )
    except BaseException:
        shutil.rmtree(staged, ignore_errors=True)
        raise


def powershell_runtime_plan(
    *,
    target: pathlib.Path,
    platform: pathlib.Path,
    storage: pathlib.Path,
    package: pathlib.Path | None,
) -> list[list[str]]:
    if package is None:
        raise ValueError("PowerShell runtime requires a digest-bound Pester 5.7.1 artifact")
    modules = storage / "target-site" / "data"
    _stage_pester(package, modules)
    runner = platform / "scripts" / "run_pester_policy.ps1"
    output = _prepare_writable(storage / "runtime-output" / "data")
    command = container_command(
        image=POWERSHELL_RUNTIME_IMAGE,
        target=target,
        evidence=output,
        dependencies=modules,
        network="none",
        entrypoint="pwsh",
        environment={"POWERSHELL_TELEMETRY_OPTOUT": "1", "POWERSHELL_UPDATECHECK": "Off"},
        extra_mounts=((runner, "/opt/ci-platform/run_pester_policy.ps1", True),),
        arguments=[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            "/opt/ci-platform/run_pester_policy.ps1",
            "/workspace/dependencies",
            "/workspace/runtime-output/pester-results.xml",
        ],
    )
    command.insert(3, "--pull=never")
    return [command]


def _docker_environment() -> dict[str, str]:
    return {name: value for name, value in os.environ.items() if name not in FORBIDDEN_HOST_ENV}


def _run(
    command: Sequence[str], *, timeout: int = 3600, capture_output: bool = False
) -> subprocess.CompletedProcess[str]:
    # Only the trusted image inspection needs a result. Target output never
    # reaches workflow command processing or a daemon log on the runner.
    if capture_output and list(command[:3]) != ["docker", "image", "inspect"]:
        raise ValueError("only image inspection may return Docker output")
    return subprocess.run(
        list(command),
        check=True,
        timeout=timeout,
        text=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture_output else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=_docker_environment(),
    )


# Measure from the first step, including both checkouts and toolchain setup.
# Leave ten minutes of the 90-minute job for teardown, upload and runner overhead.
RUNTIME_WINDOW_NS = 80 * 60 * 1_000_000_000


def _runtime_deadline(started_ns: str) -> int:
    if not re.fullmatch(r"[1-9][0-9]{0,18}", started_ns) or int(started_ns) > monotonic_ns():
        raise ValueError("invalid runtime start timestamp")
    return int(started_ns) + RUNTIME_WINDOW_NS


def _remaining_seconds(deadline_ns: int) -> int:
    remaining = (deadline_ns - monotonic_ns()) // 1_000_000_000
    if remaining < 1:
        raise TimeoutError("runtime deadline exhausted")
    return min(3600, remaining)


def _run_python_plan(
    plan: Sequence[Sequence[str]], storage: pathlib.Path, target: pathlib.Path, *, deadline_ns: int
) -> None:
    """Run each step on its own, so that a failed one can be named before the storage goes."""
    details = _failure_details_module()
    for step, command in zip(PYTHON_STEPS, plan, strict=True):
        try:
            _run_plan([command], storage, deadline_ns=deadline_ns)
        except Exception as error:
            details.report(step, error, storage / "runtime-output", target)
            raise


def _run_plan(plan: Sequence[Sequence[str]], storage: pathlib.Path, *, deadline_ns: int) -> None:
    for index, command in enumerate(plan):
        if list(command[:2]) == ["docker", "build"]:
            _run(command, timeout=_remaining_seconds(deadline_ns))
            continue
        if list(command[:3]) != ["docker", "run", "--rm"]:
            raise ValueError("unexpected runtime plan step")
        # This path is in the host-only parent, outside both writable mounts.
        cidfile = storage / f"step-{index}.cid"
        timeout = _remaining_seconds(deadline_ns)
        try:
            _run([*command[:3], "--cidfile", str(cidfile), *command[3:]], timeout=timeout)
        except subprocess.TimeoutExpired:
            # Killing the client does not guarantee that the daemon stopped
            # its container. Never guess its ID or stop unrelated containers.
            if not cidfile.is_file():
                raise ValueError("runtime timeout without a confirmed container ID") from None
            container_id = cidfile.read_text(encoding="ascii").strip()
            if not re.fullmatch(r"[a-f0-9]{64}", container_id):
                raise ValueError("runtime timeout with an invalid container ID") from None
            _run(["docker", "container", "rm", "--force", container_id], timeout=30)
            raise
        finally:
            cidfile.unlink(missing_ok=True)
    _remaining_seconds(deadline_ns)


def _image_digest(image: str, *, deadline_ns: int) -> str:
    if "@sha256:" in image:
        return image.split("@", 1)[1]
    result = _run(
        ["docker", "image", "inspect", "--format={{.Id}}", image],
        timeout=min(60, _remaining_seconds(deadline_ns)),
        capture_output=True,
    )
    digest = result.stdout.strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("built runtime image has no immutable image ID")
    return digest


def _canonical_digest(value: Any) -> str:
    return hashlib.sha256(
        (json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    ).hexdigest()


def _promote(
    *,
    deadline_ns: int,
    scratch: pathlib.Path,
    evidence: pathlib.Path,
    payload_files: set[str],
    profile: str,
    base_sha: str,
    head_sha: str,
    platform_sha: str,
    workflow_attempt: int,
    workflow_identity: Mapping[str, str],
    image_digest: str,
    policy_digest: str,
) -> None:
    if evidence.exists() and any(evidence.iterdir()):
        raise ValueError("final runtime evidence directory must start empty")
    evidence.mkdir(parents=True, exist_ok=True)
    evidence.chmod(0o700)
    # Stage on the destination mount. The fresh verifier counts the attestation
    # toward both limits, so check the serialized bundle before exposing any file.
    provenance = {
        "profile": profile,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "platform_sha": platform_sha,
        "workflow_attempt": workflow_attempt,
        "workflow_identity": workflow_identity,
        "policy_digest": policy_digest,
    }
    with tempfile.TemporaryDirectory(dir=evidence, prefix=".promote-") as directory:
        staged = pathlib.Path(directory)
        hashes = {}
        for relative in sorted(payload_files):
            path = staged / relative
            shutil.copyfile(scratch / relative, path)
            hashes[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
        attestation = {
            **provenance,
            "schema_version": 2,
            "status": "captured-after-target-exit",
            "image_digest": image_digest,
            "evidence_sha256": hashes,
        }
        receipt = "runtime-attestation.json"
        (staged / receipt).write_text(
            json.dumps(attestation, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        _verifier_module().verify_attestation(staged, payload_files, **provenance)
        for relative in [*sorted(payload_files), receipt]:
            _remaining_seconds(deadline_ns)
            (staged / relative).replace(evidence / relative)


def execute(
    *,
    started_ns: str,
    target: pathlib.Path,
    platform: pathlib.Path,
    evidence: pathlib.Path,
    profile: str,
    base_sha: str,
    head_sha: str,
    platform_sha: str,
    workflow_attempt: int,
    pester_package: pathlib.Path | None = None,
    node_manager_archive: pathlib.Path | None = None,
    node_manager_script: pathlib.Path | None = None,
) -> None:
    deadline_ns = _runtime_deadline(started_ns)
    _remaining_seconds(deadline_ns)
    if pester_package is not None and profile != "powershell":
        raise ValueError("Pester package is only valid for PowerShell")
    if (node_manager_archive is not None or node_manager_script is not None) and profile != "node":
        raise ValueError("Node manager artifact is only valid for Node")
    if node_manager_script is not None and node_manager_archive is None:
        raise ValueError("Node manager script requires a verified manager archive")
    if any(not FULL_SHA.fullmatch(value) for value in (base_sha, head_sha, platform_sha)):
        raise ValueError("runtime provenance SHA is malformed")
    if workflow_attempt <= 0:
        raise ValueError("workflow attempt must be positive")
    target = target.resolve()
    platform = platform.resolve()
    evidence = evidence.resolve()
    _reject_nonregular_tracked_entries(target)
    target_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip()
    platform_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=platform, text=True).strip()
    if target_head != head_sha or platform_head != platform_sha:
        raise ValueError("runtime checkout provenance does not match the requested target/platform SHA")
    verifier = _verifier_module()
    identity = verifier.read_workflow_identity(os.environ, workflow_attempt)
    if profile in {"python", "critical-ml"}:
        protected_base_manifest = _stage_python_protected_base_manifest(
            target,
            evidence.parent / "protected-python-base",
            base_sha,
        )
        protected_coverage_config = _stage_python_protected_coverage_config(
            target,
            evidence.parent / "protected-python-coverage",
            base_sha,
        )
        scratch = evidence.parent / "extracted-runtime"
        with _bounded_workspace(profile) as storage:
            plan = python_runtime_plan(
                storage=storage,
                target=target,
                platform=platform,
                evidence=evidence,
                protected_base_manifest=protected_base_manifest,
                protected_coverage_config=protected_coverage_config,
                profile=profile,
                base_sha=base_sha,
                head_sha=head_sha,
            )
            _run_python_plan(plan, storage, target, deadline_ns=deadline_ns)
            _extract_payload(storage / "runtime-output" / "data", scratch, verifier.python_payload(profile), verifier)
        policy_digest = verifier.verify_python_evidence(scratch, root=target, profile=profile, base_sha=base_sha)
        _promote(
            deadline_ns=deadline_ns,
            scratch=scratch,
            evidence=evidence,
            payload_files=verifier.python_payload(profile),
            profile=profile,
            base_sha=base_sha,
            head_sha=head_sha,
            platform_sha=platform_sha,
            workflow_attempt=workflow_attempt,
            workflow_identity=identity,
            image_digest=_image_digest(PYTHON_RUNTIME_IMAGE, deadline_ns=deadline_ns),
            policy_digest=policy_digest,
        )
    elif profile == "node":
        scratch = evidence.parent / "extracted-runtime"
        with _bounded_workspace(profile) as storage:
            plan, policy = node_runtime_plan(
                storage=storage,
                target=target,
                platform=platform,
                evidence=evidence,
                base_sha=base_sha,
                head_sha=head_sha,
                node_manager_archive=node_manager_archive,
                node_manager_script=node_manager_script,
            )
            _run_plan(plan, storage, deadline_ns=deadline_ns)
            node_files = verifier.node_payload(policy)
            _extract_payload(storage / "runtime-output" / "data", scratch, node_files, verifier)
        verifier.verify_node_evidence(scratch, policy)
        _promote(
            deadline_ns=deadline_ns,
            scratch=scratch,
            evidence=evidence,
            payload_files=node_files,
            profile=profile,
            base_sha=base_sha,
            head_sha=head_sha,
            platform_sha=platform_sha,
            workflow_attempt=workflow_attempt,
            workflow_identity=identity,
            image_digest=_image_digest(NODE_RUNTIME_IMAGE, deadline_ns=deadline_ns),
            policy_digest=_canonical_digest(policy),
        )
    elif profile == "powershell":
        if pester_package is None:
            raise ValueError("PowerShell runtime requires a digest-bound Pester 5.7.1 artifact")
        inventory = verifier.pester_inventory(target, base_sha, head_sha)
        scratch = evidence.parent / "extracted-runtime"
        with _bounded_workspace(profile) as storage:
            plan = powershell_runtime_plan(target=target, platform=platform, storage=storage, package=pester_package)
            _run_plan(plan, storage, deadline_ns=deadline_ns)
            _extract_payload(storage / "runtime-output" / "data", scratch, verifier.POWERSHELL_EVIDENCE_FILES, verifier)
        policy_digest = verifier.verify_powershell_evidence(scratch, inventory=inventory)
        _promote(
            deadline_ns=deadline_ns,
            scratch=scratch,
            evidence=evidence,
            payload_files=verifier.POWERSHELL_EVIDENCE_FILES,
            profile=profile,
            base_sha=base_sha,
            head_sha=head_sha,
            platform_sha=platform_sha,
            workflow_attempt=workflow_attempt,
            workflow_identity=identity,
            image_digest=_image_digest(POWERSHELL_RUNTIME_IMAGE, deadline_ns=deadline_ns),
            policy_digest=policy_digest,
        )
    elif profile == "baseline":
        scratch = _prepare_writable(evidence.parent / "runtime-output")
        value = {"profile": "baseline", "reason": "no runtime tests", "status": "not-applicable"}
        (scratch / "runtime-not-applicable.json").write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")
        verifier.verify_baseline_evidence(scratch)
        _promote(
            deadline_ns=deadline_ns,
            scratch=scratch,
            evidence=evidence,
            payload_files=verifier.BASELINE_EVIDENCE_FILES,
            profile=profile,
            base_sha=base_sha,
            head_sha=head_sha,
            platform_sha=platform_sha,
            workflow_attempt=workflow_attempt,
            workflow_identity=identity,
            image_digest="sha256:" + hashlib.sha256(b"no-runtime-image\n").hexdigest(),
            policy_digest=hashlib.sha256(b"baseline-runtime-not-applicable-v1\n").hexdigest(),
        )
    else:
        raise ValueError("unsupported runtime profile")
    # The upload step runs only after a timely successful return.
    _remaining_seconds(deadline_ns)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--started-ns", required=True)
    parser.add_argument("--target", type=pathlib.Path, required=True)
    parser.add_argument("--platform", type=pathlib.Path, required=True)
    parser.add_argument("--evidence-dir", type=pathlib.Path, required=True)
    parser.add_argument("--profile", choices=("baseline", "python", "node", "powershell", "critical-ml"), required=True)
    parser.add_argument("--base-sha", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--platform-sha", required=True)
    parser.add_argument("--workflow-attempt", type=int, required=True)
    parser.add_argument("--pester-package", type=pathlib.Path)
    parser.add_argument("--node-manager-archive", type=pathlib.Path)
    parser.add_argument("--node-manager-script", type=pathlib.Path)
    args = parser.parse_args()
    execute(
        started_ns=args.started_ns,
        target=args.target,
        platform=args.platform,
        evidence=args.evidence_dir,
        profile=args.profile,
        base_sha=args.base_sha,
        head_sha=args.head_sha,
        platform_sha=args.platform_sha,
        workflow_attempt=args.workflow_attempt,
        pester_package=args.pester_package,
        node_manager_archive=args.node_manager_archive,
        node_manager_script=args.node_manager_script,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
