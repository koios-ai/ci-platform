"""Read-only local readiness preflight for candidate consumer repositories.

Checks filesystem safety, safe Git configuration, tracked Git entries, consumer
test policy schema and semantics, protected conftest coverage, Python source
inventory, optional quality_debt.yml, profile-specific manifests, pinned secret
scanning, and isolated static/security tools without executing target source
code or modifying the target repository.

This tool is a local diagnostic preflight only. It never authorizes adoption,
ruleset creation, activation, or merge.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import dataclasses
import importlib.metadata
import importlib.util
import io
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import threading
import tokenize
import tomllib
from collections.abc import Iterator, Mapping, Sequence
from types import ModuleType
from typing import Any

import jsonschema

PLATFORM_ROOT = pathlib.Path(__file__).resolve().parents[1]
PROFILES = ("baseline", "python", "node", "powershell", "critical-ml")
PYTHON_PROFILES = {"python", "critical-ml"}
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
ZERO_OID = b"0" * 40
VALID_GIT_ENTRY_MODES = frozenset({b"100644", b"100755", b"120000", b"160000"})
VALID_GIT_TREE_MODE_TYPES = frozenset(
    {
        (b"100644", b"blob"),
        (b"100755", b"blob"),
        (b"120000", b"blob"),
        (b"160000", b"commit"),
        (b"040000", b"tree"),
    }
)
LS_TREE_HEADER = re.compile(rb"^([0-7]{6}) (blob|tree|commit) ([0-9a-f]{40})$")
DIFF_TREE_HEADER = re.compile(rb"^:([0-7]{6}) ([0-7]{6}) ([0-9a-f]{40}) ([0-9a-f]{40}) ([ADMT]|R(?:0[0-9]{2}|100))$")
REPARSE_FLAG = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
PYTHON_SHEBANG = re.compile(rb"#!.*(?:python|pypy|\buv\b)")
PESTER_PATH = re.compile(r"^tests/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.Tests\.ps1$")
RUFF_CODE = re.compile(r"^[A-Z0-9][A-Z0-9-]{0,31}$")
RUFF_FORMAT_OK_LINE = re.compile(r"^([1-9][0-9]*) files? (?:already formatted|left unchanged)$")
RUFF_FORMAT_EXTENSIONS = frozenset({".py", ".pyi", ".pyw", ".ipynb"})
MYPY_CODE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
BANDIT_TEST_ID = re.compile(r"^B[0-9]{3}$")
BANDIT_BENIGN_NOSEC_WARNING = re.compile(
    r"^\[tester\]\tWARNING\tnosec encountered \((B[0-9]{3})\), but no failed test on file (.+):([1-9][0-9]{0,8})$"
)
BANDIT_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "UNDEFINED"})
BANDIT_METRIC_KEYS = (
    "loc",
    "nosec",
    "skipped_tests",
    "SEVERITY.LOW",
    "SEVERITY.MEDIUM",
    "SEVERITY.HIGH",
    "SEVERITY.UNDEFINED",
    "CONFIDENCE.LOW",
    "CONFIDENCE.MEDIUM",
    "CONFIDENCE.HIGH",
    "CONFIDENCE.UNDEFINED",
)
MYPY_JSON_KEYS = frozenset({"file", "line", "column", "message", "hint", "code", "severity"})
FORBIDDEN_GIT_CONFIG_KEYS = frozenset(
    {
        "alias",
        "askpass",
        "attributesfile",
        "clean",
        "credential",
        "editor",
        "external",
        "fsmonitor",
        "hookspath",
        "include",
        "includeif",
        "pager",
        "partialclonefilter",
        "promisor",
        "receivepack",
        "smudge",
        "sshcommand",
        "textconv",
        "uploadpack",
    }
)
FORBIDDEN_GIT_CONFIG_SECTIONS = frozenset({"alias", "credential", "filter", "include", "includeif"})
WINDOWS_INVALID_CHARS = re.compile(r'[<>:"\\|?*]')
WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
MAX_REPORTED_FINDINGS = 20
MAX_POLICY_BYTES = 64 * 1024
MAX_QUALITY_DEBT_BYTES = 256 * 1024
MAX_GIT_CONFIG_BYTES = 256 * 1024
MAX_WALK_DEPTH = 32
MAX_WALK_ENTRIES = 100_000
MAX_SOURCE_FILES = 10_000
MAX_SOURCE_FILE_BYTES = 2_000_000
MAX_SOURCE_TOTAL_BYTES = 25_000_000
SHEBANG_PREFIX_BYTES = 256
GIT_TIMEOUT = 60
TOOL_TIMEOUT = 180
SAFE_GIT_ARGS = (
    "--no-optional-locks",
    "--no-replace-objects",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.untrackedCache=false",
    "-c",
    "core.pager=cat",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "diff.external=",
    "-c",
    "core.attributesFile=",
    "-c",
    "protocol.ext.allow=never",
)
MYPY_PROBE_SENTINEL = "__ci_platform_pep561_probe__"
MYPY_PEP561_DRIVER = (
    "import importlib.util, pathlib, runpy, subprocess, sys\n"
    "trusted = pathlib.Path(sys.argv[1]).resolve()\n"
    "target_site = pathlib.Path(sys.argv[2]).resolve()\n"
    "sentinel = sys.argv[3]\n"
    "args = sys.argv[4:]\n"
    "if not trusted.is_dir() or not target_site.is_dir():\n"
    "    raise SystemExit('mypy site paths are unavailable')\n"
    "sys.path.insert(0, str(trusted))\n"
    "spec = importlib.util.find_spec('mypy')\n"
    "if spec is None or spec.origin is None or trusted not in pathlib.Path(spec.origin).resolve().parents:\n"
    "    raise SystemExit('mypy did not resolve from trusted site-packages')\n"
    "def _probe(cmd, *a, **kw):\n"
    "    if (\n"
    "        isinstance(cmd, (list, tuple))\n"
    "        and len(cmd) == 3\n"
    "        and cmd[0] == sentinel\n"
    "        and pathlib.Path(cmd[1]).name == 'pyinfo.py'\n"
    "        and cmd[2] == 'getsearchdirs'\n"
    "    ):\n"
    "        payload = repr(([], [str(target_site)]))\n"
    "        if kw.get('text') or kw.get('universal_newlines') or kw.get('encoding'):\n"
    "            return payload\n"
    "        return payload.encode('utf-8')\n"
    "    raise RuntimeError('unexpected mypy subprocess probe')\n"
    "subprocess.check_output = _probe\n"
    "sys.argv = ['mypy', *args]\n"
    "runpy.run_module('mypy', run_name='__main__', alter_sys=True)\n"
)

_MODULE_CACHE: dict[str, ModuleType] = {}


@dataclasses.dataclass(frozen=True)
class CheckResult:
    """Single deterministic preflight check outcome."""

    name: str
    status: str
    summary: str
    findings: tuple[str, ...] = ()
    details: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "details": self.details,
            "findings": list(self.findings),
            "name": self.name,
            "status": self.status,
            "summary": self.summary,
        }


@dataclasses.dataclass(frozen=True)
class _ToolRun:
    returncode: int | None
    stdout: str
    stderr: str
    error: str | None = None


def _sanitize_text(value: str, limit: int = 240) -> str:
    cleaned = CONTROL_CHARS.sub(" ", value).strip()
    return cleaned[:limit] + ("..." if len(cleaned) > limit else "")


def _bounded(items: Sequence[str], limit: int = MAX_REPORTED_FINDINGS) -> tuple[str, ...]:
    shown = [_sanitize_text(item) for item in items[:limit]]
    if len(items) > limit:
        shown.append(f"... and {len(items) - limit} more")
    return tuple(shown)


def _is_reparse_point(metadata: os.stat_result) -> bool:
    attributes = int(getattr(metadata, "st_file_attributes", 0))
    return bool(attributes & REPARSE_FLAG)


def _validate_directory(path: pathlib.Path, label: str, *, check_ancestors: bool = True) -> pathlib.Path:
    raw_text = os.fspath(path)
    if not raw_text or "\0" in raw_text or CONTROL_CHARS.search(raw_text):
        raise ValueError(f"{label} path is malformed")
    if ".." in path.parts or any(seg == ".." for seg in re.split(r"[/\\]+", raw_text)):
        raise ValueError(f"{label} path must not contain '..' segments")
    absolute = pathlib.Path(os.path.abspath(path))
    if check_ancestors and absolute.anchor:
        current = pathlib.Path(absolute.anchor)
        for part in absolute.parts[1:]:
            current = current / part
            try:
                metadata = current.lstat()
            except OSError as error:
                raise ValueError(f"{label} is unavailable") from error
            if current.is_symlink() or _is_reparse_point(metadata):
                raise ValueError(f"{label} path traverses or targets a symlink/reparse point")
    try:
        metadata = absolute.lstat()
    except OSError as error:
        raise ValueError(f"{label} is unavailable") from error
    if absolute.is_symlink() or _is_reparse_point(metadata) or not stat.S_ISDIR(metadata.st_mode):
        raise ValueError(f"{label} must be an existing regular non-symlink directory")
    resolved = absolute.resolve(strict=True)
    if check_ancestors and resolved != absolute:
        raise ValueError(f"{label} resolved path differs from lexical directory")
    return resolved


def _resolve_git_pointer_dir(base: pathlib.Path, raw_target: str, label: str) -> pathlib.Path:
    """Resolve an absolute or relative Git pointer directory without collapsing symlinks via '..'."""
    if not raw_target or "\0" in raw_target or CONTROL_CHARS.search(raw_target):
        raise ValueError(f"{label} path is malformed")
    candidate = pathlib.Path(raw_target)
    if candidate.is_absolute():
        return _validate_directory(candidate, label, check_ancestors=True)
    parts = [part for part in re.split(r"[/\\]+", raw_target) if part and part != "."]
    if not parts:
        raise ValueError(f"{label} path is malformed")
    current = base
    seen_forward = False
    for part in parts:
        if part == "..":
            if seen_forward or current.parent == current:
                raise ValueError(f"{label} path contains unsafe parent traversal")
            current = current.parent
        else:
            seen_forward = True
            current = current / part
            try:
                metadata = current.lstat()
            except OSError as error:
                raise ValueError(f"{label} is unavailable") from error
            if current.is_symlink() or _is_reparse_point(metadata):
                raise ValueError(f"{label} path traverses or targets a symlink/reparse point")
    return _validate_directory(current, label, check_ancestors=True)


def _validate_relative_path(relative: str) -> tuple[str, ...]:
    """Validate one portable repository-relative path across raw POSIX and Windows rules."""
    if not relative or "\0" in relative or CONTROL_CHARS.search(relative) or WINDOWS_INVALID_CHARS.search(relative):
        raise ValueError("unsafe relative file path")
    if relative.startswith("/") or relative.endswith("/"):
        raise ValueError("unsafe relative file path")
    raw_parts = relative.split("/")
    if any(part in {"", ".", ".."} for part in raw_parts):
        raise ValueError("unsafe relative file path")
    for part in raw_parts:
        if part.endswith((" ", ".")) or part.split(".", 1)[0].upper() in WINDOWS_RESERVED_NAMES:
            raise ValueError("unsafe relative file path")
    if pathlib.PurePosixPath(relative).is_absolute() or pathlib.PureWindowsPath(relative).is_absolute():
        raise ValueError("unsafe relative file path")
    return tuple(raw_parts)


def _resolve_regular_path_in_root(root: pathlib.Path, relative: str) -> pathlib.Path:
    """Walk every path segment under root without crossing symlinks or reparse points."""
    parts = _validate_relative_path(relative)
    current = root
    for part in parts:
        current = current / part
        try:
            metadata = current.lstat()
        except OSError as error:
            raise ValueError(f"file is unavailable: {_sanitize_text(relative)}") from error
        if current.is_symlink() or _is_reparse_point(metadata):
            raise ValueError(f"file path traverses or targets a symlink/reparse point: {_sanitize_text(relative)}")
    resolved = current.resolve(strict=True)
    if root not in resolved.parents:
        raise ValueError(f"file escapes target root: {_sanitize_text(relative)}")
    return current


def _open_regular_bytes(path: pathlib.Path, label: str, max_bytes: int, *, allow_truncate: bool = False) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"file is unreadable: {_sanitize_text(label)}") from error
    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ValueError(f"path is not a regular file: {_sanitize_text(label)}")
        limit = max_bytes if allow_truncate else max_bytes + 1
        chunks: list[bytes] = []
        total = 0
        while total < limit:
            chunk = os.read(descriptor, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError as error:
        raise ValueError(f"file is unreadable: {_sanitize_text(label)}") from error
    finally:
        os.close(descriptor)
    raw = b"".join(chunks)
    if not allow_truncate and len(raw) > max_bytes:
        raise ValueError(f"file exceeds size limit ({max_bytes} bytes): {_sanitize_text(label)}")
    return raw


def _read_bounded_regular_file(root: pathlib.Path, relative: str, max_bytes: int) -> bytes:
    target_file = _resolve_regular_path_in_root(root, relative)
    return _open_regular_bytes(target_file, relative, max_bytes, allow_truncate=False)


def _read_file_prefix(root: pathlib.Path, relative: str, max_bytes: int) -> bytes:
    target_file = _resolve_regular_path_in_root(root, relative)
    return _open_regular_bytes(target_file, relative, max_bytes, allow_truncate=True)


def _is_regular_target_file(root: pathlib.Path, relative: str) -> bool:
    try:
        candidate = _resolve_regular_path_in_root(root, relative)
        metadata = candidate.lstat()
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(metadata.st_mode)


def _normalize_reported_path(target: pathlib.Path, raw_path: str) -> str | None:
    """Convert a tool-reported filename into a validated relative POSIX path inside target."""
    if not raw_path or "\0" in raw_path or CONTROL_CHARS.search(raw_path):
        return None
    if any(seg == ".." for seg in re.split(r"[/\\]+", raw_path)):
        return None
    normalized = raw_path.replace("\\", "/")
    candidate = pathlib.Path(raw_path)
    if candidate.is_absolute():
        try:
            rel = candidate.resolve().relative_to(target).as_posix()
        except (OSError, ValueError):
            return None
    else:
        rel = normalized.removeprefix("./")
    try:
        _validate_relative_path(rel)
    except ValueError:
        return None
    return rel


def _load_platform_module(name: str, platform_root: pathlib.Path = PLATFORM_ROOT) -> ModuleType:
    """Load an immutable sibling module from the platform scripts directory."""
    scripts_dir = (platform_root / "scripts").resolve(strict=True)
    cache_key = f"{scripts_dir}:{name}"
    cached = _MODULE_CACHE.get(cache_key)
    if cached is not None:
        return cached
    module_path = scripts_dir / f"{name}.py"
    if not module_path.is_file() or module_path.is_symlink():
        raise ValueError(f"immutable platform module is unavailable: {name}")
    spec = importlib.util.spec_from_file_location(f"_ci_preflight_{name}", module_path)
    if spec is None or spec.loader is None:
        raise ValueError(f"immutable platform module could not be loaded: {name}")
    module = importlib.util.module_from_spec(spec)
    scripts_text = str(scripts_dir)
    added = scripts_text not in sys.path
    if added:
        sys.path.insert(0, scripts_text)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(spec.name, None)
        raise
    finally:
        if added and scripts_text in sys.path:
            sys.path.remove(scripts_text)
    _MODULE_CACHE[cache_key] = module
    return module


SAFE_GIT_ENV_OVERRIDES = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_PAGER": "cat",
    "GIT_TERMINAL_PROMPT": "0",
}


def _git_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(SAFE_GIT_ENV_OVERRIDES)
    return env


@contextlib.contextmanager
def _safe_git_environment() -> Iterator[None]:
    """Strip all inherited GIT_* vars and enforce non-locking, no-lazy-fetch settings for delegated calls."""
    previous_git = {key: os.environ[key] for key in list(os.environ) if key.upper().startswith("GIT_")}
    for key in previous_git:
        os.environ.pop(key, None)
    os.environ.update(SAFE_GIT_ENV_OVERRIDES)
    try:
        yield
    finally:
        for key in list(os.environ):
            if key.upper().startswith("GIT_"):
                os.environ.pop(key, None)
        os.environ.update(previous_git)


def _git(root: pathlib.Path, *arguments: str) -> bytes:
    try:
        result = subprocess.run(
            ["git", *SAFE_GIT_ARGS, *arguments],
            cwd=root,
            env=_git_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=GIT_TIMEOUT,
        )
    except subprocess.TimeoutExpired as error:
        raise ValueError(f"git {arguments[0]} timed out") from error
    except OSError as error:
        raise ValueError("git executable is unavailable") from error
    if result.returncode != 0:
        raise ValueError(f"git {arguments[0]} failed (exit {result.returncode})")
    return result.stdout


def _git_blob_prefix(root: pathlib.Path, oid: str, max_bytes: int) -> bytes:
    """Read an exact bounded prefix of a Git blob with deadline and length verification."""
    if not FULL_SHA.fullmatch(oid):
        raise ValueError("Git blob object ID is malformed")
    size_raw = _git(root, "cat-file", "-s", oid).decode("ascii").strip()
    if not re.fullmatch(r"[0-9]{1,12}", size_raw):
        raise ValueError("Git blob size metadata is malformed")
    blob_size = int(size_raw)
    if blob_size == 0:
        return b""
    expected = min(blob_size, max_bytes)
    if blob_size <= MAX_SOURCE_FILE_BYTES:
        blob = _git(root, "cat-file", "blob", oid)
        if len(blob) != blob_size:
            raise ValueError("Git blob read was truncated")
        return blob[:expected]
    try:
        proc = subprocess.Popen(
            ["git", *SAFE_GIT_ARGS, "cat-file", "blob", oid],
            cwd=root,
            env=_git_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as error:
        raise ValueError("git executable is unavailable") from error
    stdout = proc.stdout
    if stdout is None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        raise ValueError("git cat-file stdout is unavailable")
    timed_out = False

    def _kill_on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        proc.kill()

    timer = threading.Timer(GIT_TIMEOUT, _kill_on_timeout)
    timer.daemon = True
    timer.start()
    chunks: list[bytes] = []
    total = 0
    observed_exit: int | None = None
    try:
        while total < expected:
            chunk = stdout.read(expected - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        observed_exit = proc.poll()
    finally:
        timer.cancel()
        stdout.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    if timed_out:
        raise ValueError("git cat-file blob timed out")
    if observed_exit not in (None, 0):
        raise ValueError(f"git cat-file blob failed (exit {observed_exit})")
    prefix = b"".join(chunks)
    if len(prefix) != expected:
        raise ValueError("git cat-file blob prefix read was truncated")
    return prefix


def _run_tool(
    command: Sequence[str],
    *,
    cwd: pathlib.Path,
    timeout: int,
    env: Mapping[str, str] | None = None,
) -> _ToolRun:
    try:
        proc = subprocess.run(
            list(command),
            cwd=cwd,
            env=dict(env) if env is not None else None,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return _ToolRun(None, "", "", f"tool timed out after {timeout}s")
    except OSError:
        return _ToolRun(None, "", "", "tool executable is unavailable")
    try:
        stdout = proc.stdout.decode("utf-8")
        stderr = proc.stderr.decode("utf-8")
    except UnicodeDecodeError:
        return _ToolRun(proc.returncode, "", "", "tool produced non-UTF-8 output")
    return _ToolRun(proc.returncode, stdout, stderr, None)


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"unsupported JSON constant: {token}")


def _strict_json_loads(raw: str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_object_without_duplicates,
        parse_constant=_reject_json_constant,
    )


def _inspect_git_config_bytes(raw: bytes) -> list[str]:
    """Reject Git config directives capable of executing external helpers or loading external configs."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return [".git/config is not valid UTF-8"]
    issues: list[str] = []
    current_section = ""
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("["):
            section_match = re.match(r"^\[\s*([A-Za-z0-9-]+)(?:\s+\"[^\"]*\")?\s*\]", stripped)
            if section_match is None:
                issues.append(f".git/config:{line_no}: malformed section header")
                continue
            current_section = section_match.group(1).lower()
            if current_section in FORBIDDEN_GIT_CONFIG_SECTIONS:
                issues.append(f".git/config:{line_no}: disallowed Git config section '{current_section}'")
            continue
        key = stripped.split("=", 1)[0].strip().lower()
        if key in FORBIDDEN_GIT_CONFIG_KEYS or current_section in FORBIDDEN_GIT_CONFIG_SECTIONS:
            issues.append(f".git/config:{line_no}: disallowed Git config directive '{key}'")
    return issues


def _inspect_git_metadata_safety(target: pathlib.Path) -> list[str]:
    """Verify .git directory/worktree pointer and reject unsafe Git config helper directives before calling git."""
    dot_git = target / ".git"
    try:
        metadata = dot_git.lstat()
    except OSError:
        return [".git metadata is unavailable"]
    if dot_git.is_symlink() or _is_reparse_point(metadata):
        return [".git must not be a symlink or reparse point"]
    config_paths: list[pathlib.Path] = []
    if stat.S_ISDIR(metadata.st_mode):
        config_paths.extend((dot_git / "config", dot_git / "config.worktree"))
    elif stat.S_ISREG(metadata.st_mode):
        try:
            pointer = _open_regular_bytes(dot_git, ".git", 4096).decode("utf-8").strip()
        except (UnicodeDecodeError, ValueError):
            return [".git worktree pointer is unreadable"]
        if not pointer.startswith("gitdir:"):
            return [".git pointer file is malformed"]
        raw_gitdir = pointer.removeprefix("gitdir:").strip()
        try:
            resolved_gitdir = _resolve_git_pointer_dir(target, raw_gitdir, "gitdir")
        except ValueError:
            return [".git worktree gitdir is unavailable or unsafe"]
        config_paths.extend((resolved_gitdir / "config", resolved_gitdir / "config.worktree"))
        commondir_file = resolved_gitdir / "commondir"
        if commondir_file.exists() or commondir_file.is_symlink():
            if commondir_file.is_symlink() or _is_reparse_point(commondir_file.lstat()):
                return [".git commondir pointer is a symlink or reparse point"]
            try:
                rel_common = _open_regular_bytes(commondir_file, "commondir", 4096).decode("utf-8").strip()
                common_dir = _resolve_git_pointer_dir(resolved_gitdir, rel_common, "git commondir")
            except (UnicodeDecodeError, ValueError):
                return [".git commondir is unavailable or unsafe"]
            config_paths.extend((common_dir / "config", common_dir / "config.worktree"))
    else:
        return [".git is neither a regular directory nor a regular worktree pointer"]

    issues: list[str] = []
    checked_any = False
    for cfg in config_paths:
        if not cfg.exists() and not cfg.is_symlink():
            continue
        try:
            cfg_meta = cfg.lstat()
        except OSError:
            issues.append(".git/config is unavailable")
            continue
        if cfg.is_symlink() or _is_reparse_point(cfg_meta) or not stat.S_ISREG(cfg_meta.st_mode):
            issues.append(".git/config must be a regular non-symlink file")
            continue
        try:
            raw = _open_regular_bytes(cfg, ".git/config", MAX_GIT_CONFIG_BYTES)
        except ValueError:
            issues.append(".git/config exceeds size limit or is unreadable")
            continue
        checked_any = True
        issues.extend(_inspect_git_config_bytes(raw))
    if not checked_any and not issues:
        issues.append(".git/config is missing")
    return issues


def _check_filesystem_safety(target: pathlib.Path) -> CheckResult:
    """Reject symlinks, reparse points, non-regular nodes, and unsafe .git config before any tool touches target."""
    issues = _inspect_git_metadata_safety(target)
    pending: list[tuple[pathlib.Path, int]] = [(target, 0)]
    entries_seen = 0
    while pending:
        current, depth = pending.pop()
        if depth > MAX_WALK_DEPTH:
            issues.append(f"working tree exceeds maximum directory depth ({MAX_WALK_DEPTH})")
            break
        try:
            children = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            issues.append("working tree contains an unreadable directory")
            continue
        entries_seen += len(children)
        if entries_seen > MAX_WALK_ENTRIES:
            issues.append(f"working tree exceeds maximum entry limit ({MAX_WALK_ENTRIES})")
            break
        for child in children:
            relative = child.relative_to(target).as_posix()
            if relative == ".git":
                continue
            try:
                metadata = child.lstat()
            except OSError:
                issues.append(f"entry unavailable: {_sanitize_text(relative)}")
                continue
            if child.is_symlink() or _is_reparse_point(metadata):
                issues.append(f"symlink or reparse point rejected: {_sanitize_text(relative)}")
                continue
            if stat.S_ISDIR(metadata.st_mode):
                pending.append((child, depth + 1))
            elif not stat.S_ISREG(metadata.st_mode):
                issues.append(f"non-regular filesystem entry rejected: {_sanitize_text(relative)}")
    if issues:
        return CheckResult(
            "filesystem_safety",
            "fail",
            f"filesystem or Git metadata safety check failed ({len(issues)} issue(s))",
            findings=_bounded(issues),
            details={"entries_scanned": entries_seen, "issue_count": len(issues)},
        )
    return CheckResult(
        "filesystem_safety",
        "pass",
        f"regular working tree ({entries_seen} entries) and safe .git config verified",
        details={"entries_scanned": entries_seen, "issue_count": 0},
    )


def _check_git_tracked_entries(
    target: pathlib.Path,
    warnings: list[str],
    *,
    base_sha: str | None,
) -> tuple[CheckResult, list[str]]:
    try:
        inside = _git(target, "rev-parse", "--is-inside-work-tree").decode("ascii").strip()
        toplevel = pathlib.Path(_git(target, "rev-parse", "--show-toplevel").decode("utf-8").strip()).resolve(
            strict=True
        )
    except (OSError, UnicodeDecodeError, ValueError) as error:
        return CheckResult("git_tracked_entries", "fail", _sanitize_text(str(error))), []
    if inside != "true" or toplevel != target:
        return (
            CheckResult(
                "git_tracked_entries",
                "fail",
                "target must be the exact top-level root of a Git working tree",
            ),
            [],
        )
    try:
        raw = _git(target, "ls-files", "--stage", "-z")
    except ValueError as error:
        return CheckResult("git_tracked_entries", "fail", _sanitize_text(str(error))), []

    if raw and not raw.endswith(b"\0"):
        return CheckResult("git_tracked_entries", "fail", "tracked-file inventory is truncated"), []
    records = raw[:-1].split(b"\0") if raw else []
    tracked: list[str] = []
    seen_tracked: set[str] = set()
    invalid: list[str] = []
    for record in records:
        if not record:
            return CheckResult("git_tracked_entries", "fail", "tracked-file inventory is malformed"), []
        metadata, separator, raw_path = record.partition(b"\t")
        fields = metadata.split()
        if not separator or len(fields) != 3:
            return CheckResult("git_tracked_entries", "fail", "tracked-file inventory is malformed"), []
        mode, oid, stage = fields
        if (
            mode not in VALID_GIT_ENTRY_MODES
            or not re.fullmatch(rb"[0-9a-f]{40}", oid)
            or oid == ZERO_OID
            or not re.fullmatch(rb"[0-3]", stage)
        ):
            return CheckResult("git_tracked_entries", "fail", "tracked-file inventory is malformed"), []
        try:
            relative = raw_path.decode("utf-8")
        except UnicodeDecodeError:
            invalid.append("<non-utf8 path>")
            continue
        if mode not in {b"100644", b"100755"} or stage != b"0":
            mode_text = mode.decode("ascii", errors="replace")
            stage_text = stage.decode("ascii", errors="replace")
            invalid.append(f"{relative} (mode={mode_text}, stage={stage_text})")
            continue
        try:
            _validate_relative_path(relative)
        except ValueError:
            invalid.append(f"{_sanitize_text(relative)} (unsafe path)")
            continue
        if relative in seen_tracked:
            return CheckResult("git_tracked_entries", "fail", "tracked-file inventory contains duplicate paths"), []
        seen_tracked.add(relative)
        tracked.append(relative)

    if invalid:
        return (
            CheckResult(
                "git_tracked_entries",
                "fail",
                f"found {len(invalid)} non-regular, unsafe, or unmerged tracked Git entries",
                findings=_bounded(invalid),
                details={"invalid_count": len(invalid), "tracked_count": len(tracked)},
            ),
            [],
        )
    if not tracked:
        return CheckResult("git_tracked_entries", "fail", "repository has zero tracked files"), []

    try:
        raw_cached = _git(target, "ls-files", "--cached", "-z")
    except ValueError as error:
        return CheckResult("git_tracked_entries", "fail", _sanitize_text(str(error))), []
    if raw_cached and not raw_cached.endswith(b"\0"):
        return CheckResult("git_tracked_entries", "fail", "cached tracked-file inventory is truncated"), []
    cached_records = raw_cached[:-1].split(b"\0") if raw_cached else []
    cached_paths: list[str] = []
    for raw_cached_path in cached_records:
        if not raw_cached_path:
            return CheckResult("git_tracked_entries", "fail", "cached tracked-file inventory is malformed"), []
        try:
            cached_rel = raw_cached_path.decode("utf-8")
        except UnicodeDecodeError:
            return CheckResult("git_tracked_entries", "fail", "cached tracked-file inventory is malformed"), []
        cached_paths.append(cached_rel)
    if len(cached_paths) != len(set(cached_paths)) or cached_paths != tracked:
        return CheckResult("git_tracked_entries", "fail", "tracked-file inventory is incomplete or inconsistent"), []

    if base_sha is None:
        try:
            dirty = _git(target, "status", "--porcelain", "--untracked-files=normal").decode("utf-8")
        except (UnicodeDecodeError, ValueError):
            return CheckResult("git_tracked_entries", "fail", "git status inspection failed"), []
        if dirty.strip():
            warnings.append(
                "working tree has uncommitted or untracked changes; the merge gate evaluates committed blobs "
                "and rejects checkouts that differ from HEAD"
            )

    return (
        CheckResult(
            "git_tracked_entries",
            "pass",
            f"{len(tracked)} regular tracked files",
            details={"tracked_count": len(tracked)},
        ),
        tracked,
    )


def _redact_policy_error(error: Exception) -> str:
    """Ensure no rejected policy values or authorization nonces leak in error summaries."""
    if isinstance(error, (UnicodeDecodeError, json.JSONDecodeError)):
        return "test policy is not valid UTF-8 JSON"
    text = str(error)
    if text.startswith("coverage_sources names both a path and a module:"):
        return "coverage_sources names both a path and a module"
    if text.startswith("coverage_sources single-file entry must be a Python file:"):
        return "coverage_sources single-file entry must be a Python file"
    if text.startswith("coverage_sources resolves to duplicate path:"):
        return "coverage_sources resolves to duplicate path"
    if text.startswith("coverage_sources path is not a regular file or directory:"):
        return "coverage_sources path is not a regular file or directory"
    if text.startswith("coverage_sources module path is not a regular file:"):
        return "coverage_sources module path is not a regular file"
    if text.startswith("test_roots path is not a regular directory:"):
        return "test_roots path is not a regular directory"
    if text == "coverage include pattern list exceeds the bounded limit":
        return "coverage include pattern list exceeds the bounded limit"
    if text.startswith("invalid coverage include pattern:"):
        return "coverage_sources or test_roots produced an invalid coverage include pattern"
    if "accepted_limits" in text:
        return "accepted_limits contains an unapproved or malformed entry"
    if "duplicate JSON key" in text:
        return "test policy contains duplicate JSON keys"
    if "integer 1" in text:
        return "test policy version must be the JSON integer 1"
    if "unexpected_skip_policy" in text:
        return "unexpected_skip_policy must be fail"
    if "overlap" in text:
        return "coverage_sources and test_roots overlap"
    if "outside test_roots" in text:
        return "protected support or critical test paths must stay under test_roots"
    if "missing" in text or "unavailable" in text:
        return "test policy or one of its referenced paths is missing or unavailable"
    if "at least one test root" in text:
        return "Python profile requires at least one test root"
    if "at least one coverage source" in text:
        return "Python profile requires at least one coverage source"
    if "explicit manifest categories" in text:
        return "critical-ml profile requires all five critical_tests categories"
    if "only the python profile may accept a known limit" in text:
        return "only the python profile may set accepted_limits"
    return "test policy failed validation"


def _check_test_policy(
    target: pathlib.Path,
    profile: str,
    tracked_set: frozenset[str],
    platform_root: pathlib.Path,
    warnings: list[str],
) -> tuple[CheckResult, dict[str, Any] | None]:
    test_policy_mod = _load_platform_module("test_policy", platform_root)
    policy_rel: str = test_policy_mod.POLICY_PATH
    if policy_rel not in tracked_set:
        return CheckResult("test_policy", "fail", f"{policy_rel} is not a Git-tracked file"), None
    schema_path = platform_root / "contract" / "test-policy-v1.schema.json"
    try:
        schema = _strict_json_loads(schema_path.read_bytes().decode("utf-8"))
        raw = _read_bounded_regular_file(target, policy_rel, MAX_POLICY_BYTES)
        parsed = test_policy_mod.parse_policy_bytes(raw)
        validator = jsonschema.Draft202012Validator(schema)
        schema_errors = sorted(validator.iter_errors(parsed), key=lambda err: (list(err.path), str(err.validator)))
        if schema_errors:
            formatted = [
                f"{'.'.join(str(p) for p in err.path) or '<root>'}: failed schema constraint '{err.validator}'"
                for err in schema_errors
            ]
            return (
                CheckResult(
                    "test_policy",
                    "fail",
                    f"{policy_rel} failed schema validation ({len(schema_errors)} error(s))",
                    findings=_bounded(formatted),
                ),
                None,
            )
        policy = test_policy_mod.validate_test_policy(parsed, root=target)
        test_policy_mod.validate_profile_policy(policy, profile)
        coverage_layout = (
            test_policy_mod.resolve_coverage_layout(policy, target) if profile in PYTHON_PROFILES else None
        )
        digest = test_policy_mod.canonical_policy_digest(policy)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as error:
        return CheckResult("test_policy", "fail", _redact_policy_error(error)), None

    untracked_refs = [
        path
        for path in [
            *policy["protected_support_files"],
            *(p for cat in sorted(policy["critical_tests"]) for p in policy["critical_tests"][cat]),
        ]
        if path not in tracked_set
    ]
    if untracked_refs:
        return (
            CheckResult(
                "test_policy",
                "fail",
                f"{len(untracked_refs)} referenced protected support/critical test file(s) are not Git-tracked",
                findings=_bounded(untracked_refs),
            ),
            None,
        )

    accepted_configured = bool(policy.get("accepted_limits"))
    if profile == "python" and not accepted_configured:
        warnings.append(
            "accepted_limits is not configured in .github/ci-platform-test-policy.json; the full coverage lane "
            "stays closed unless the maintainer explicitly approves in-process-test-completion"
        )
    return (
        CheckResult(
            "test_policy",
            "pass",
            f"valid tracked v1 policy for {profile} (digest {digest[:12]})",
            details={
                "accepted_limits_configured": accepted_configured,
                "coverage_include_count": (len(coverage_layout.report_includes) if coverage_layout is not None else 0),
                "coverage_sources_count": len(policy["coverage_sources"]),
                "has_single_file_coverage_sources": (
                    coverage_layout.has_single_file_sources if coverage_layout is not None else False
                ),
                "policy_digest": digest,
                "protected_support_files_count": len(policy["protected_support_files"]),
                "test_roots_count": len(policy["test_roots"]),
            },
        ),
        policy,
    )


def _check_protected_conftests(
    target: pathlib.Path,
    policy: Mapping[str, Any] | None,
    tracked_set: frozenset[str],
    platform_root: pathlib.Path,
) -> CheckResult:
    if policy is None:
        return CheckResult("protected_conftests", "fail", "blocked by invalid or missing test_policy")
    test_policy_mod = _load_platform_module("test_policy", platform_root)
    try:
        discovered = test_policy_mod._discover_candidate_conftests(target, policy["test_roots"])
    except (OSError, ValueError):
        return CheckResult("protected_conftests", "fail", "candidate conftest discovery failed")
    protected = {
        path for path in policy["protected_support_files"] if pathlib.PurePosixPath(path).name == "conftest.py"
    }
    unprotected = sorted(discovered - protected)
    untracked = sorted(path for path in discovered if path not in tracked_set)
    findings = [
        *(f"{path}: missing from protected_support_files" for path in unprotected),
        *(f"{path}: conftest.py is not Git-tracked" for path in untracked),
    ]
    if findings:
        return CheckResult(
            "protected_conftests",
            "fail",
            f"{len(findings)} conftest protection issue(s)",
            findings=_bounded(findings),
            details={
                "discovered_count": len(discovered),
                "unprotected_count": len(unprotected),
                "untracked_count": len(untracked),
            },
        )
    return CheckResult(
        "protected_conftests",
        "pass",
        f"all {len(discovered)} discovered conftest.py file(s) are tracked and protected",
        details={"discovered_count": len(discovered), "unprotected_count": 0, "untracked_count": 0},
    )


def _under(path: str, roots: Sequence[str]) -> bool:
    return any(path == root or path.startswith(root + "/") for root in roots)


def _source_resolution_sets(tracked: Sequence[str], sources: Sequence[str]) -> tuple[set[str], set[str], list[str]]:
    """Match evaluate_coverage._source_entries exact directory/file vs <source>.py fallback rules."""
    exact_dirs = {
        "/".join(parts[:idx])
        for path in tracked
        for parts in (pathlib.PurePosixPath(path).parts,)
        for idx in range(1, len(parts))
    }
    exact_paths = set(tracked) | exact_dirs
    ambiguous = sorted(src for src in sources if {src, f"{src}.py"} <= exact_paths)
    fallbacks = set(sources) - exact_paths
    return exact_paths, fallbacks, ambiguous


def _matching_coverage_sources(path: str, sources: Sequence[str], fallbacks: set[str]) -> set[str]:
    matched: set[str] = set()
    for src in sources:
        if src in fallbacks:
            if path == f"{src}.py":
                matched.add(src)
        elif _under(path, [src]):
            matched.add(src)
    return matched


def _check_python_source_bytes(raw: bytes, relative: str) -> str | None:
    """Validate line endings and strict full-file decoding using the declared Python encoding."""
    if b"\r" in raw.replace(b"\r\n", b""):
        return f"{relative}: lone CR line ending"
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    except SyntaxError:
        return f"{relative}: unreadable Python encoding"
    if encoding.lower() not in {"utf-8", "utf-8-sig", "ascii", "us-ascii", "iso-8859-1"}:
        return f"{relative}: unsupported encoding {encoding}"
    try:
        raw.decode(encoding)
    except UnicodeDecodeError:
        return f"{relative}: invalid byte sequence for {encoding}"
    return None


def _has_noncanonical_py_suffix(relative: str) -> bool:
    return relative.lower().endswith(".py") and not relative.endswith(".py")


def _is_hidden_python(target: pathlib.Path, relative: str) -> bool:
    if _has_noncanonical_py_suffix(relative) or relative.lower().endswith(".pyw"):
        return True
    suffix = pathlib.PurePosixPath(relative).suffix.lower()
    if suffix:
        return False
    prefix = _read_file_prefix(target, relative, SHEBANG_PREFIX_BYTES)
    first_line = prefix.split(b"\n", 1)[0]
    return PYTHON_SHEBANG.match(first_line) is not None


def _check_python_source_inventory(
    target: pathlib.Path,
    policy: Mapping[str, Any] | None,
    tracked: Sequence[str],
    warnings: list[str],
) -> CheckResult:
    if policy is None:
        return CheckResult("python_source_inventory", "fail", "blocked by invalid or missing test_policy")
    if not tracked:
        return CheckResult("python_source_inventory", "fail", "blocked by missing tracked file inventory")

    sources = list(policy["coverage_sources"])
    test_roots = list(policy["test_roots"])
    _exact_paths, fallbacks, ambiguous = _source_resolution_sets(tracked, sources)
    if ambiguous:
        return CheckResult(
            "python_source_inventory",
            "fail",
            "coverage_sources names both a path and a module",
            findings=_bounded(ambiguous),
        )

    source_hits: set[str] = set()
    test_hits: set[str] = set()
    source_py_count = 0
    source_py_bytes = 0
    test_py_count = 0
    test_py_bytes = 0
    failures: list[str] = []
    uncovered_py: list[str] = []
    hidden_python: list[str] = []

    for relative in tracked:
        if _has_noncanonical_py_suffix(relative):
            failures.append(f"Python source file must use lowercase .py extension: {relative}")
            continue
        if not relative.endswith(".py"):
            try:
                if _is_hidden_python(target, relative):
                    hidden_python.append(relative)
            except ValueError as error:
                failures.append(_sanitize_text(str(error)))
            continue

        matched_sources = _matching_coverage_sources(relative, sources, fallbacks)
        matched_tests = {root for root in test_roots if _under(relative, [root])}
        try:
            raw = _read_bounded_regular_file(target, relative, MAX_SOURCE_FILE_BYTES)
            size = len(raw)
        except ValueError as error:
            failures.append(_sanitize_text(str(error)))
            continue

        encoding_issue = _check_python_source_bytes(raw, relative)
        if encoding_issue is not None:
            failures.append(encoding_issue)

        if matched_sources:
            source_hits.update(matched_sources)
            source_py_count += 1
            source_py_bytes += size
        if matched_tests:
            test_hits.update(matched_tests)
            test_py_count += 1
            test_py_bytes += size
        if not matched_sources and not matched_tests:
            uncovered_py.append(relative)

    empty_sources = sorted(set(sources) - source_hits)
    if empty_sources:
        failures.extend(f"coverage_sources entry has no tracked .py files: {src}" for src in empty_sources)
    empty_tests = sorted(set(test_roots) - test_hits)
    if empty_tests:
        failures.extend(f"test_roots entry has no tracked .py files: {root}" for root in empty_tests)
    if source_py_count >= MAX_SOURCE_FILES or source_py_bytes > MAX_SOURCE_TOTAL_BYTES:
        failures.append(
            f"coverage_sources inventory exceeds verification limits ({source_py_count} files, {source_py_bytes} bytes)"
        )
    if test_py_count >= MAX_SOURCE_FILES or test_py_bytes > MAX_SOURCE_TOTAL_BYTES:
        failures.append(
            f"test_roots inventory exceeds verification limits ({test_py_count} files, {test_py_bytes} bytes)"
        )

    if uncovered_py:
        sample = ", ".join(_sanitize_text(p) for p in uncovered_py[:5])
        extra = f" (+{len(uncovered_py) - 5} more)" if len(uncovered_py) > 5 else ""
        warnings.append(
            f"{len(uncovered_py)} tracked .py file(s) are outside coverage_sources and test_roots "
            f"(changing them in a PR stops coverage verification): {sample}{extra}"
        )
    if hidden_python:
        sample = ", ".join(_sanitize_text(p) for p in hidden_python[:5])
        warnings.append(
            f"{len(hidden_python)} tracked .pyw or extensionless Python-shebang file(s) found "
            f"(changing them in a PR stops coverage verification): {sample}"
        )

    if failures:
        return CheckResult(
            "python_source_inventory",
            "fail",
            f"Python source/test inventory has {len(failures)} blocking issue(s)",
            findings=_bounded(failures),
            details={
                "hidden_python_count": len(hidden_python),
                "source_py_count": source_py_count,
                "test_py_count": test_py_count,
                "uncovered_py_count": len(uncovered_py),
            },
        )
    return CheckResult(
        "python_source_inventory",
        "pass",
        f"{source_py_count} source .py and {test_py_count} test .py files verified",
        details={
            "hidden_python_count": len(hidden_python),
            "source_py_count": source_py_count,
            "test_py_count": test_py_count,
            "uncovered_py_count": len(uncovered_py),
        },
    )


def _check_quality_debt(
    target: pathlib.Path,
    tracked_set: frozenset[str],
    platform_root: pathlib.Path,
    warnings: list[str],
) -> CheckResult:
    debt_path = target / "quality_debt.yml"
    present_on_disk = debt_path.exists() or debt_path.is_symlink()
    if "quality_debt.yml" not in tracked_set:
        if present_on_disk:
            return CheckResult(
                "quality_debt",
                "fail",
                "quality_debt.yml exists in working tree but is not Git-tracked",
                details={"present": True},
            )
        return CheckResult(
            "quality_debt",
            "pass",
            "absent; platform defaults apply (global_floor=50, diff_floor=95, critical_patch=95)",
            details={"present": False},
        )
    if not present_on_disk:
        return CheckResult(
            "quality_debt",
            "fail",
            "quality_debt.yml is Git-tracked but missing from working tree",
            details={"present": False},
        )
    non_regression_mod = _load_platform_module("policy_non_regression", platform_root)
    coverage_mod = _load_platform_module("evaluate_coverage", platform_root)
    try:
        raw = _read_bounded_regular_file(target, "quality_debt.yml", MAX_QUALITY_DEBT_BYTES)
        non_regression_mod._load_yaml_mapping(raw, "quality_debt.yml")
        parsed = coverage_mod.load_policy_bytes(raw)
    except (ValueError, RecursionError):
        return CheckResult(
            "quality_debt", "fail", "quality_debt.yml failed policy validation", details={"present": True}
        )

    below_defaults = False
    try:
        non_regression_mod.validate_coverage_non_regression(coverage_mod.load_policy(None), parsed)
    except ValueError:
        below_defaults = True
        warnings.append(
            "quality_debt.yml is below platform defaults; permitted only if already present on the protected base"
        )
    return CheckResult(
        "quality_debt",
        "pass",
        (
            f"valid tracked quality_debt.yml (global={parsed.global_floor:g}, "
            f"diff={parsed.diff_floor:g}, critical={parsed.critical_patch_floor:g})"
        ),
        details={
            "below_defaults": below_defaults,
            "critical_patch_floor": parsed.critical_patch_floor,
            "diff_floor": parsed.diff_floor,
            "global_floor": parsed.global_floor,
            "path_groups_count": len(parsed.path_groups),
            "present": True,
        },
    )


def _redact_node_manifest_error(stage: str, error: Exception) -> str:
    """Map Node manifest validation errors to fixed safe hints without echoing raw manifest text."""
    if stage == "node_configuration":
        message = str(error)
        if "packageManager" in message:
            return "package.json packageManager does not match a supported exact pinned manager version"
        if "exactly one supported lockfile" in message:
            return "repository must contain exactly one supported Node lockfile"
        if "package.json is unavailable or malformed" in message:
            return "package.json is missing, unreadable, or malformed JSON"
        if "npm root workspaces" in message:
            return "npm root workspaces are unsupported"
        if "only registry packages" in message or "non-registry" in message:
            return "package.json contains unsupported non-registry dependency or override specs"
        return "package.json or Node lockfile selection failed contract validation"
    if stage == "node_lockfile":
        return "Node lockfile failed integrity, schema, or script-safety validation"
    if stage == "node_policy":
        return ".github/ci-platform-node-test-policy.json failed schema or path validation"
    if stage == "vitest_pin":
        return "Vitest pin or lockfile integrity verification failed"
    return "Node manifest, lockfile, or test policy failed validation"


def _check_profile_manifests(
    target: pathlib.Path,
    profile: str,
    tracked: Sequence[str],
    tracked_set: frozenset[str],
    platform_root: pathlib.Path,
    warnings: list[str],
) -> CheckResult:
    runtime_mod = _load_platform_module("run_isolated_runtime", platform_root)
    if profile in PYTHON_PROFILES:
        if "requirements.txt" not in tracked_set:
            return CheckResult("profile_manifests", "fail", "requirements.txt is missing or not Git-tracked")
        try:
            manifests = runtime_mod.read_python_manifests(target)
            untracked = sorted(p.as_posix() for p in manifests if p.as_posix() not in tracked_set)
            if untracked:
                return CheckResult(
                    "profile_manifests",
                    "fail",
                    f"{len(untracked)} included Python manifest file(s) are not Git-tracked",
                    findings=_bounded(untracked),
                )
            root_text = manifests[pathlib.PurePosixPath("requirements.txt")]
            mode = "wheel-lock" if runtime_mod._has_wheel_hashes(root_text) else "exact-pins"
        except (OSError, ValueError):
            return CheckResult(
                "profile_manifests",
                "fail",
                "Python requirements manifest failed contract validation",
                findings=("requirements.txt or included Python requirements failed pin, hash, or path rules",),
            )
        return CheckResult(
            "profile_manifests",
            "pass",
            f"valid tracked Python requirements graph ({len(manifests)} file(s), mode={mode})",
            details={"manifest_count": len(manifests), "mode": mode},
        )

    if profile == "node":
        verifier_mod = _load_platform_module("verify_runtime_evidence", platform_root)
        node_policy_rel: str = verifier_mod.NODE_POLICY_PATH
        stage = "node_configuration"
        try:
            manager, lock = runtime_mod._node_configuration(target)
            if "package.json" not in tracked_set or lock not in tracked_set:
                return CheckResult(
                    "profile_manifests", "fail", "package.json or selected Node lockfile is not Git-tracked"
                )
            if manager in {"pnpm", "yarn"}:
                return CheckResult(
                    "profile_manifests",
                    "fail",
                    f"{manager} isolated runtime is blocked until Corepack artifacts are digest-bound",
                    details={"lockfile": lock, "manager": manager},
                )
            stage = "node_lockfile"
            runtime_mod._validate_node_lock(target, lock)
            if node_policy_rel not in tracked_set:
                return CheckResult("profile_manifests", "fail", f"{node_policy_rel} is not Git-tracked")
            stage = "node_policy"
            node_policy_raw = _read_bounded_regular_file(target, node_policy_rel, MAX_POLICY_BYTES)
            node_policy_obj = _strict_json_loads(node_policy_raw.decode("utf-8"))
            if not isinstance(node_policy_obj, Mapping):
                raise ValueError("Node test policy root must be a JSON object")
            node_policy = verifier_mod.validate_node_policy(node_policy_obj)
            missing_tests = [
                relative
                for relative in [*node_policy["test_files"], *node_policy.get("vitest_files", {})]
                if relative not in tracked_set or not _is_regular_target_file(target, relative)
            ]
            if missing_tests:
                return CheckResult(
                    "profile_manifests",
                    "fail",
                    f"{len(missing_tests)} declared Node test file(s) missing, untracked, or non-regular",
                    findings=_bounded(missing_tests),
                )
            if node_policy.get("adapter") == "vitest":
                stage = "vitest_pin"
                runtime_mod._check_vitest_pin(target)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as error:
            return CheckResult(
                "profile_manifests",
                "fail",
                "Node manifest, lockfile, or test policy failed validation",
                findings=(_redact_node_manifest_error(stage, error),),
            )
        return CheckResult(
            "profile_manifests",
            "pass",
            f"valid tracked Node manifest ({manager}, {lock}, adapter={node_policy['adapter']})",
            details={
                "adapter": node_policy["adapter"],
                "lockfile": lock,
                "manager": manager,
                "test_files_count": len(node_policy["test_files"]),
                "vitest_files_count": len(node_policy.get("vitest_files", {})),
            },
        )

    if profile == "powershell":
        pester_candidates = [path for path in tracked if path.lower().endswith(".tests.ps1")]
        invalid = [
            path for path in pester_candidates if not PESTER_PATH.fullmatch(path) or len(path.encode("utf-8")) > 512
        ]
        if invalid:
            return CheckResult(
                "profile_manifests",
                "fail",
                "unsupported Pester test path(s) outside tests/**/*.Tests.ps1 contract",
                findings=_bounded(invalid),
            )
        if not 1 <= len(pester_candidates) <= 512:
            count = len(pester_candidates)
            return CheckResult(
                "profile_manifests",
                "fail",
                f"PowerShell profile requires 1..512 tracked tests/**/*.Tests.ps1 files (found {count})",
            )
        if len({path.lower() for path in pester_candidates}) != len(pester_candidates):
            return CheckResult(
                "profile_manifests",
                "fail",
                "PowerShell Pester inventory has case-insensitive duplicate test paths",
            )
        missing_pester = [path for path in pester_candidates if not _is_regular_target_file(target, path)]
        if missing_pester:
            return CheckResult(
                "profile_manifests",
                "fail",
                f"{len(missing_pester)} tracked PowerShell test file(s) missing or non-regular in working tree",
                findings=_bounded(missing_pester),
            )
        warnings.append(
            "hosted PowerShell runtime stays blocked pending digest-bound Pester 5.7.1 provisioning; "
            "offline rehearsal requires --pester-package"
        )
        return CheckResult(
            "profile_manifests",
            "pass",
            f"valid tracked PowerShell Pester inventory ({len(pester_candidates)} file(s))",
            details={"pester_test_count": len(pester_candidates)},
        )

    runner_mod = _load_platform_module("profile_runner", platform_root)
    tracked_structured = [
        path
        for path in tracked
        if pathlib.PurePosixPath(path).suffix.lower() in {".json", ".toml", ".yaml", ".yml"}
        and not runner_mod.EXCLUDED_STRUCTURAL_PARTS.intersection(pathlib.PurePosixPath(path).parts)
    ]
    if not tracked_structured:
        return CheckResult(
            "profile_manifests", "fail", "baseline requires at least one Git-tracked JSON/TOML/YAML file"
        )
    try:
        runner_mod._validate_structured_files(target)
    except (OSError, ValueError, RecursionError):
        return CheckResult(
            "profile_manifests",
            "fail",
            "baseline structured JSON/TOML/YAML validation failed",
            findings=("one or more tracked JSON/TOML/YAML files failed syntax or duplicate-key validation",),
        )
    return CheckResult(
        "profile_manifests",
        "pass",
        f"structured JSON/TOML/YAML files validated ({len(tracked_structured)} tracked)",
        details={"tracked_structured_count": len(tracked_structured)},
    )


def _check_secret_scan(target: pathlib.Path, platform_root: pathlib.Path) -> CheckResult:
    secret_mod = _load_platform_module("secret_scan", platform_root)
    try:
        contract = _strict_json_loads((platform_root / "contract" / "v1.json").read_bytes().decode("utf-8"))
        security = contract["x-merge-gate-v1"]["common_security"]
        config_path = platform_root / security["config"]
        expected_sha = security["config_sha256"]
        with _safe_git_environment():
            findings = secret_mod.scan(target, config=config_path, expected_config_sha256=expected_sha)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        KeyError,
        TypeError,
        ValueError,
        RecursionError,
        subprocess.SubprocessError,
    ):
        return CheckResult("secret_scan", "fail", "secret scan could not complete")

    if findings:
        formatted = [f"{relative}: {rule}" for relative, rule in findings]
        return CheckResult(
            "secret_scan",
            "fail",
            f"detected {len(findings)} high-confidence secret or oversize-file finding(s)",
            findings=_bounded(formatted),
            details={"finding_count": len(findings)},
        )
    return CheckResult("secret_scan", "pass", "no secret findings across tracked files", details={"finding_count": 0})


def _trusted_site() -> pathlib.Path:
    return pathlib.Path(str(importlib.metadata.distribution("ruff").locate_file(""))).resolve(strict=True)


def _verify_platform_tool_pins(platform_root: pathlib.Path) -> tuple[str | None, dict[str, str]]:
    runner_mod = _load_platform_module("profile_runner", platform_root)
    versions: dict[str, str] = {}
    for requirement in sorted(runner_mod.PINNED_PYTHON_TOOLS):
        dist, expected = requirement.split("==", 1)
        try:
            actual = importlib.metadata.version(dist)
        except importlib.metadata.PackageNotFoundError:
            return f"trusted platform tool is missing: {dist}=={expected}", versions
        if actual != expected:
            return f"trusted platform tool version drifted: {dist} (expected {expected})", versions
        versions[dist] = actual
    for relative in ("contract/bandit-v1.ini", "contract/ruff-v1.toml", "contract/mypy-v1.ini"):
        if not (platform_root / relative).is_file():
            return f"immutable platform config is missing: {relative}", versions
    return None, versions


def _validated_trusted_site(target: pathlib.Path) -> pathlib.Path:
    trusted = _trusted_site().resolve(strict=True)
    resolved_target = target.resolve(strict=True)
    if trusted == resolved_target or resolved_target in trusted.parents or trusted in resolved_target.parents:
        raise ValueError("trusted tool site-packages must be outside the target repository")
    exe_path = pathlib.Path(os.path.abspath(sys.executable)).resolve(strict=True)
    if exe_path == resolved_target or resolved_target in exe_path.parents:
        raise ValueError("trusted Python interpreter must be outside the target repository")
    return trusted


def _isolated_module_command(
    target: pathlib.Path, platform_root: pathlib.Path, module: str, *arguments: str
) -> list[str]:
    trusted = _validated_trusted_site(target)
    launcher = (platform_root / "scripts" / "run_module_isolated.py").resolve(strict=True)
    return [
        sys.executable,
        "-I",
        "-B",
        "-S",
        str(launcher),
        "--trusted-site",
        str(trusted),
        "--module",
        module,
        "--",
        *arguments,
    ]


def _ruff_version_matches(stdout: str, expected_version: str, stderr: str = "") -> bool:
    if stderr.strip():
        return False
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if len(lines) != 1:
        return False
    tokens = lines[0].split()
    return len(tokens) == 2 and tokens[0] == "ruff" and tokens[1] == expected_version


def _ruff_command(
    target: pathlib.Path, platform_root: pathlib.Path, expected_version: str, *arguments: str
) -> list[str]:
    """Use the venv's pinned Ruff binary directly so Windows -S venvs resolve cleanly."""
    _validated_trusted_site(target)
    resolved_target = target.resolve(strict=True)
    venv_dir = pathlib.Path(os.path.abspath(sys.executable)).parent
    binary = venv_dir / ("ruff.exe" if os.name == "nt" else "ruff")
    try:
        metadata = binary.lstat()
    except OSError:
        metadata = None
    if (
        metadata is not None
        and not binary.is_symlink()
        and not _is_reparse_point(metadata)
        and stat.S_ISREG(metadata.st_mode)
    ):
        binary_resolved = binary.resolve(strict=True)
        if binary_resolved == resolved_target or resolved_target in binary_resolved.parents:
            raise ValueError("trusted Ruff executable must be outside the target repository")
        probe = _run_tool([str(binary), "--version"], cwd=platform_root, timeout=GIT_TIMEOUT)
        if (
            probe.error is None
            and probe.returncode == 0
            and _ruff_version_matches(probe.stdout, expected_version, probe.stderr)
        ):
            return [str(binary), *arguments]
    fallback_probe_cmd = _isolated_module_command(target, platform_root, "ruff", "--version")
    fallback_probe = _run_tool(fallback_probe_cmd, cwd=platform_root, timeout=GIT_TIMEOUT)
    if (
        fallback_probe.error is None
        and fallback_probe.returncode == 0
        and _ruff_version_matches(fallback_probe.stdout, expected_version, fallback_probe.stderr)
    ):
        return _isolated_module_command(target, platform_root, "ruff", *arguments)
    raise ValueError(f"Ruff executable failed pinned version check (expected {expected_version})")


def _walk_ruff_format_files(target: pathlib.Path, ruff_config_path: pathlib.Path) -> tuple[list[str], list[str]]:
    """Collect relative files covered by ruff format under the pinned ruff-v1.toml configuration."""
    try:
        cfg = tomllib.loads(ruff_config_path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return [], ["pinned ruff-v1.toml is unreadable or invalid TOML"]
    fmt_section = cfg.get("format")
    if (
        cfg.get("respect-gitignore") is not False
        or cfg.get("force-exclude") is not False
        or cfg.get("exclude") != []
        or cfg.get("extend-exclude")
        or cfg.get("include")
        or cfg.get("extend-include")
        or (isinstance(fmt_section, Mapping) and fmt_section.get("exclude"))
    ):
        return [], ["pinned ruff-v1.toml uses unsupported include/exclude settings"]
    files: list[str] = []
    errors: list[str] = []
    pending: list[tuple[pathlib.Path, int]] = [(target, 0)]
    entries_seen = 0
    while pending:
        current, depth = pending.pop()
        if depth > MAX_WALK_DEPTH:
            errors.append(f"working tree exceeds maximum Ruff format scan depth ({MAX_WALK_DEPTH})")
            break
        try:
            children = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            errors.append("working tree contains an unreadable directory")
            continue
        entries_seen += len(children)
        if entries_seen > MAX_WALK_ENTRIES:
            errors.append(f"working tree exceeds maximum Ruff format scan entry limit ({MAX_WALK_ENTRIES})")
            break
        for child in children:
            relative = child.relative_to(target).as_posix()
            if relative == ".git":
                continue
            try:
                metadata = child.lstat()
            except OSError:
                errors.append(f"entry unavailable: {_sanitize_text(relative)}")
                continue
            if child.is_symlink() or _is_reparse_point(metadata):
                errors.append(f"Ruff format scan encountered symlink/reparse point: {_sanitize_text(relative)}")
                continue
            if stat.S_ISDIR(metadata.st_mode):
                pending.append((child, depth + 1))
            elif stat.S_ISREG(metadata.st_mode) and child.suffix in RUFF_FORMAT_EXTENSIONS:
                files.append(relative)
    return sorted(files), errors


def _check_ruff(
    target: pathlib.Path, platform_root: pathlib.Path, expected_version: str
) -> tuple[CheckResult, CheckResult]:
    config_path = (platform_root / "contract" / "ruff-v1.toml").resolve(strict=True)
    config = str(config_path)
    try:
        lint_cmd = _ruff_command(
            target,
            platform_root,
            expected_version,
            "check",
            "--no-cache",
            "--config",
            config,
            "--exclude",
            "./.git",
            "--output-format",
            "json",
            ".",
        )
        fmt_cmd = _ruff_command(
            target,
            platform_root,
            expected_version,
            "format",
            "--check",
            "--no-cache",
            "--config",
            config,
            "--exclude",
            "./.git",
            ".",
        )
    except ValueError as error:
        message = _sanitize_text(str(error))
        return (
            CheckResult("ruff_lint", "fail", f"Ruff v1 lint failed: {message}"),
            CheckResult("ruff_format", "fail", f"Ruff v1 format check failed: {message}"),
        )
    lint_run = _run_tool(lint_cmd, cwd=target, timeout=TOOL_TIMEOUT)
    if lint_run.error is not None:
        lint_result = CheckResult("ruff_lint", "fail", f"Ruff v1 lint failed: {lint_run.error}")
    else:
        try:
            payload = _strict_json_loads(lint_run.stdout)
        except (ValueError, RecursionError):
            payload = None
        if not isinstance(payload, list):
            lint_result = CheckResult(
                "ruff_lint",
                "fail",
                f"Ruff v1 lint returned malformed output (exit {lint_run.returncode})",
                details={"exit_code": lint_run.returncode},
            )
        elif lint_run.stderr.strip():
            lint_result = CheckResult(
                "ruff_lint",
                "fail",
                f"Ruff v1 lint emitted unexpected stderr output (exit {lint_run.returncode})",
                details={"exit_code": lint_run.returncode},
            )
        elif lint_run.returncode == 0 and not payload:
            lint_result = CheckResult("ruff_lint", "pass", "no Ruff v1 lint findings", details={"finding_count": 0})
        else:
            findings: list[str] = []
            for entry in payload:
                if not isinstance(entry, dict):
                    findings.append("<malformed Ruff diagnostic>")
                    continue
                rel = _normalize_reported_path(target, str(entry.get("filename", ""))) or "<unverified-path>"
                loc = entry.get("location")
                row = loc.get("row") if isinstance(loc, dict) else None
                row_str = str(row) if type(row) is int and row >= 1 else "?"
                raw_code = entry.get("code")
                code = raw_code if isinstance(raw_code, str) and RUFF_CODE.fullmatch(raw_code) else "SYNTAX"
                findings.append(f"{rel}:{row_str} [{code}]")
            lint_result = CheckResult(
                "ruff_lint",
                "fail",
                f"Ruff v1 lint failed ({len(findings)} finding(s), exit {lint_run.returncode})",
                findings=_bounded(findings),
                details={"exit_code": lint_run.returncode, "finding_count": len(findings)},
            )

    expected_fmt_files, fmt_walk_errors = _walk_ruff_format_files(target, config_path)
    if fmt_walk_errors:
        fmt_result = CheckResult(
            "ruff_format",
            "fail",
            "Ruff v1 format file inventory discovery failed",
            findings=_bounded(fmt_walk_errors),
        )
        return lint_result, fmt_result

    fmt_run = _run_tool(fmt_cmd, cwd=target, timeout=TOOL_TIMEOUT)
    if fmt_run.error is not None:
        fmt_result = CheckResult("ruff_format", "fail", f"Ruff v1 format check failed: {fmt_run.error}")
    else:
        reformat_files: list[str] = []
        format_anomalies: list[str] = []
        ok_summary_lines = 0
        reported_count: int | None = None
        for line in fmt_run.stdout.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            raw_name: str | None = None
            if stripped.startswith("Would reformat:"):
                raw_name = stripped.removeprefix("Would reformat:").strip()
            elif stripped.startswith("-->"):
                raw_name = stripped.removeprefix("-->").strip().split(":", 1)[0]
            if raw_name is not None:
                fmt_rel = _normalize_reported_path(target, raw_name) or "<unverified-path>"
                if fmt_rel not in reformat_files:
                    reformat_files.append(fmt_rel)
            else:
                ok_match = RUFF_FORMAT_OK_LINE.fullmatch(stripped)
                if ok_match is not None:
                    ok_summary_lines += 1
                    reported_count = int(ok_match.group(1))
                else:
                    format_anomalies.append("<Ruff v1 format diagnostic>")
        expected_fmt_count = len(expected_fmt_files)
        if (
            fmt_run.returncode == 0
            and ok_summary_lines == 1
            and reported_count == expected_fmt_count
            and not reformat_files
            and not format_anomalies
            and not fmt_run.stderr.strip()
        ):
            fmt_result = CheckResult(
                "ruff_format",
                "pass",
                "formatting matches Ruff v1",
                details={
                    "expected_count": expected_fmt_count,
                    "reformat_count": 0,
                    "reported_count": reported_count,
                },
            )
        elif (
            fmt_run.returncode == 0
            and ok_summary_lines == 1
            and not reformat_files
            and not format_anomalies
            and not fmt_run.stderr.strip()
            and reported_count != expected_fmt_count
        ):
            fmt_result = CheckResult(
                "ruff_format",
                "fail",
                f"Ruff v1 formatting file count mismatch (reported {reported_count}, expected {expected_fmt_count})",
                details={
                    "exit_code": fmt_run.returncode,
                    "expected_count": expected_fmt_count,
                    "reformat_count": 0,
                    "reported_count": reported_count,
                },
            )
        else:
            all_fmt_findings = [*reformat_files, *format_anomalies]
            fmt_result = CheckResult(
                "ruff_format",
                "fail",
                (
                    f"Ruff v1 formatting failed ({len(reformat_files)} file(s))"
                    if reformat_files
                    else f"Ruff v1 formatting failed (exit {fmt_run.returncode})"
                ),
                findings=_bounded(all_fmt_findings),
                details={
                    "exit_code": fmt_run.returncode,
                    "expected_count": expected_fmt_count,
                    "reformat_count": len(reformat_files),
                },
            )
    return lint_result, fmt_result


def _walk_python_files(target: pathlib.Path) -> tuple[list[str], list[str]]:
    """Collect relative .py/.pyw files outside .git without following links."""
    files: list[str] = []
    errors: list[str] = []
    pending: list[tuple[pathlib.Path, int]] = [(target, 0)]
    entries_seen = 0
    while pending:
        current, depth = pending.pop()
        if depth > MAX_WALK_DEPTH:
            errors.append(f"working tree exceeds maximum Python scan depth ({MAX_WALK_DEPTH})")
            break
        try:
            children = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            errors.append("working tree contains an unreadable directory")
            continue
        entries_seen += len(children)
        if entries_seen > MAX_WALK_ENTRIES:
            errors.append(f"working tree exceeds maximum Python scan entry limit ({MAX_WALK_ENTRIES})")
            break
        for child in children:
            relative = child.relative_to(target).as_posix()
            if relative == ".git":
                continue
            try:
                metadata = child.lstat()
            except OSError:
                errors.append(f"entry unavailable: {_sanitize_text(relative)}")
                continue
            if child.is_symlink() or _is_reparse_point(metadata):
                errors.append(f"Python scan encountered symlink/reparse point: {_sanitize_text(relative)}")
                continue
            if stat.S_ISDIR(metadata.st_mode):
                pending.append((child, depth + 1))
            elif stat.S_ISREG(metadata.st_mode) and child.suffix.lower() in {".py", ".pyw"}:
                files.append(relative)
    return sorted(files), errors


def _check_security_exceptions(
    target: pathlib.Path,
    platform_root: pathlib.Path,
    *,
    base_sha: str | None,
    warnings: list[str],
) -> CheckResult:
    if base_sha is not None:
        try:
            _validated_trusted_site(target)
        except ValueError as error:
            return CheckResult("security_exceptions", "fail", _sanitize_text(str(error)))
        script = (platform_root / "scripts" / "security_exceptions.py").resolve(strict=True)
        run = _run_tool(
            [sys.executable, "-I", "-B", str(script), "--base-sha", base_sha],
            cwd=target,
            timeout=TOOL_TIMEOUT,
            env=_git_env(),
        )
        if run.error is not None:
            return CheckResult("security_exceptions", "fail", f"security_exceptions.py failed: {run.error}")
        new_warning_count = 0
        error_locations: list[str] = []
        for line in (*run.stdout.splitlines(), *run.stderr.splitlines()):
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("::warning::New or changed security exceptions:"):
                match = re.search(r"(\d+)", stripped)
                new_warning_count = int(match.group(1)) if match else 1
            elif stripped.startswith("::error"):
                loc_match = re.match(r"^::error file=([^,]+),line=(\d+)::", stripped)
                if loc_match:
                    rel = _normalize_reported_path(target, loc_match.group(1)) or "<unverified-path>"
                    error_locations.append(f"{rel}:{loc_match.group(2)}: malformed inline security exception")
                else:
                    error_locations.append("<malformed security_exceptions error annotation>")
        if new_warning_count:
            warnings.append(f"New or changed security exceptions: {new_warning_count}. Each one hides a finding.")
        if run.returncode != 0 or error_locations or run.stderr.strip():
            return CheckResult(
                "security_exceptions",
                "fail",
                f"security_exceptions.py rejected inline security exception(s) (exit {run.returncode})",
                findings=_bounded(error_locations),
                details={"exit_code": run.returncode, "refused_count": len(error_locations)},
            )
        return CheckResult(
            "security_exceptions",
            "pass",
            "inline security exception forms validated against protected base",
            details={"new_or_changed_count": new_warning_count, "refused_count": 0},
        )

    sec_mod = _load_platform_module("security_exceptions", platform_root)
    files, walk_errors = _walk_python_files(target)
    refused: list[str] = list(walk_errors)
    valid_count = 0
    for relative in files:
        try:
            raw = _read_bounded_regular_file(target, relative, MAX_SOURCE_FILE_BYTES)
        except ValueError as error:
            refused.append(_sanitize_text(str(error)))
            continue
        for marker in sec_mod.read_markers(raw):
            if sec_mod.allowed_rules(marker.comment) is None:
                refused.append(f"{relative}:{marker.line}: malformed inline security exception")
            else:
                valid_count += 1
    if refused:
        return CheckResult(
            "security_exceptions",
            "fail",
            f"found {len(refused)} malformed inline security exception(s)",
            findings=_bounded(refused),
            details={"refused_count": len(refused), "valid_count": valid_count},
        )
    return CheckResult(
        "security_exceptions",
        "pass",
        f"all {valid_count} inline security exception(s) follow the strict form",
        details={"refused_count": 0, "valid_count": valid_count},
    )


def _external_temp_root(target: pathlib.Path) -> pathlib.Path:
    """Select and validate a writable OS temp root strictly outside target without probing inside target."""
    configured = [os.environ[name] for name in ("TMPDIR", "TEMP", "TMP") if os.environ.get(name)]
    if configured:
        # Honor the highest-priority configured temp env var fail-closed without creating any probe file.
        candidate = _validate_directory(pathlib.Path(configured[0]), "temporary directory", check_ancestors=True)
        if candidate == target or target in candidate.parents:
            raise ValueError("temporary directory must be outside the target repository")
        return candidate
    if tempfile.tempdir:
        candidate = _validate_directory(pathlib.Path(tempfile.tempdir), "temporary directory", check_ancestors=True)
        if candidate == target or target in candidate.parents:
            raise ValueError("temporary directory must be outside the target repository")
        return candidate
    defaults = (
        [pathlib.Path.home() / "AppData" / "Local" / "Temp"]
        if os.name == "nt"
        else [
            pathlib.Path(os.sep, "tmp"),
            pathlib.Path(os.sep, "var", "tmp"),
            pathlib.Path(os.sep, "usr", "tmp"),
        ]
    )
    for default_dir in defaults:
        try:
            candidate = _validate_directory(default_dir, "temporary directory", check_ancestors=True)
        except ValueError:
            continue
        if candidate != target and target not in candidate.parents and os.access(candidate, os.W_OK):
            return candidate
    raise ValueError("no valid temporary directory outside the target repository is available")


def _validate_bandit_metric_entry(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    return all(type(entry.get(key)) is int and entry[key] >= 0 for key in BANDIT_METRIC_KEYS)


def _bandit_pass_b101_mode(extra_args: Sequence[str]) -> tuple[bool, bool]:
    """Return (only_b101, skip_b101) for the active Bandit pass arguments."""
    only_b101 = False
    skip_b101 = False
    for index in range(len(extra_args) - 1):
        if extra_args[index] == "-t" and extra_args[index + 1] == "B101":
            only_b101 = True
        elif extra_args[index] == "-s" and extra_args[index + 1] == "B101":
            skip_b101 = True
    return only_b101, skip_b101


def _parse_bandit_stderr(
    target: pathlib.Path,
    stderr: str,
    extra_args: Sequence[str],
) -> list[tuple[str, str, int]] | None:
    """Allow only Bandit's benign sibling-node [tester] nosec warnings referencing repo files."""
    if not stderr:
        return []
    normalized = stderr.replace("\r\n", "\n")
    if "\r" in normalized or not normalized.endswith("\n"):
        return None
    lines = normalized[:-1].split("\n")
    if not lines:
        return None
    only_b101, skip_b101 = _bandit_pass_b101_mode(extra_args)
    referenced: list[tuple[str, str, int]] = []
    for line in lines:
        match = BANDIT_BENIGN_NOSEC_WARNING.fullmatch(line)
        if match is None:
            return None
        test_id, raw_path, raw_line = match.group(1), match.group(2), match.group(3)
        if only_b101 and test_id != "B101":
            return None
        if skip_b101 and test_id == "B101":
            return None
        rel = _normalize_reported_path(target, raw_path)
        if rel is None:
            return None
        referenced.append((rel, test_id, int(raw_line)))
    return referenced


_COMPOUND_AST_NODES: tuple[type[ast.AST], ...] = tuple(
    node_type
    for node_type in (
        ast.Module,
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.ClassDef,
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.With,
        ast.AsyncWith,
        ast.Try,
        getattr(ast, "TryStar", None),
        getattr(ast, "Match", None),
    )
    if node_type is not None
)


def _is_contiguous_line_range(line_range: object) -> bool:
    """Return True iff line_range is a non-empty contiguous list of positive integer line numbers."""
    if not isinstance(line_range, list) or not line_range:
        return False
    first = line_range[0]
    last = line_range[-1]
    if type(first) is not int or type(last) is not int or first < 1 or last < first:
        return False
    if last - first + 1 != len(line_range):
        return False
    return all(type(entry) is int and entry == first + offset for offset, entry in enumerate(line_range))


def _probe_bandit_suppressed_findings(
    target: pathlib.Path,
    platform_root: pathlib.Path,
    extra_args: Sequence[str],
    target_files: set[str],
    expected_skipped_by_file: Mapping[str, int],
) -> dict[tuple[str, str], list[tuple[int, int, int, int, int]]] | None:
    """Run Bandit with --ignore-nosec on warning-referenced files to confirm exact suppressed findings."""
    bandit_ini = str((platform_root / "contract" / "bandit-v1.ini").resolve(strict=True))
    try:
        command = _isolated_module_command(
            target,
            platform_root,
            "bandit",
            "--ini",
            bandit_ini,
            "--ignore-nosec",
            *extra_args,
            "-q",
            "-f",
            "json",
            "--",
            *sorted(target_files),
        )
    except ValueError:
        return None
    probe = _run_tool(command, cwd=target, timeout=TOOL_TIMEOUT)
    if probe.error is not None or probe.stderr != "" or probe.returncode != 1 or not probe.stdout.strip():
        return None
    try:
        payload = _strict_json_loads(probe.stdout)
    except (ValueError, RecursionError):
        return None
    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("results"), list)
        or payload.get("errors") != []
        or not isinstance(payload.get("metrics"), dict)
    ):
        return None
    metrics = payload["metrics"]
    totals = metrics.get("_totals")
    if not _validate_bandit_metric_entry(totals):
        return None
    probe_metrics: dict[str, dict[str, int]] = {}
    metric_sums = {key: 0 for key in BANDIT_METRIC_KEYS}
    for raw_key, metric_entry in metrics.items():
        if raw_key == "_totals":
            continue
        if not isinstance(raw_key, str):
            return None
        rel_key = _normalize_reported_path(target, raw_key)
        if rel_key is None or rel_key in probe_metrics or not _validate_bandit_metric_entry(metric_entry):
            return None
        for key in BANDIT_METRIC_KEYS:
            metric_sums[key] += metric_entry[key]
        probe_metrics[rel_key] = metric_entry
    if set(probe_metrics) != target_files:
        return None
    if any(totals[key] != metric_sums[key] for key in BANDIT_METRIC_KEYS):
        return None
    if totals["nosec"] != 0 or totals["skipped_tests"] != 0:
        return None

    only_b101, skip_b101 = _bandit_pass_b101_mode(extra_args)
    total_sev = {sev: 0 for sev in BANDIT_SEVERITIES}
    total_conf = {conf: 0 for conf in BANDIT_SEVERITIES}
    file_sev = {rel_key: {sev: 0 for sev in BANDIT_SEVERITIES} for rel_key in probe_metrics}
    file_conf = {rel_key: {conf: 0 for conf in BANDIT_SEVERITIES} for rel_key in probe_metrics}
    file_counts = {rel_key: 0 for rel_key in probe_metrics}
    suppressed: dict[tuple[str, str], list[tuple[int, int, int, int, int]]] = {}
    for item in payload["results"]:
        if not isinstance(item, dict):
            return None
        rel = _normalize_reported_path(target, str(item.get("filename", "")))
        line_no = item.get("line_number")
        col_offset = item.get("col_offset")
        end_col_offset = item.get("end_col_offset")
        line_range = item.get("line_range")
        test_id = item.get("test_id")
        severity = item.get("issue_severity")
        confidence = item.get("issue_confidence")
        if (
            rel is None
            or rel not in probe_metrics
            or type(line_no) is not int
            or line_no < 1
            or type(col_offset) is not int
            or col_offset < 0
            or type(end_col_offset) is not int
            or end_col_offset < 0
            or not isinstance(line_range, list)
            or not _is_contiguous_line_range(line_range)
            or not isinstance(test_id, str)
            or not BANDIT_TEST_ID.fullmatch(test_id)
            or (only_b101 and test_id != "B101")
            or (skip_b101 and test_id == "B101")
            or not isinstance(severity, str)
            or severity not in BANDIT_SEVERITIES
            or not isinstance(confidence, str)
            or confidence not in BANDIT_SEVERITIES
        ):
            return None
        total_sev[severity] += 1
        total_conf[confidence] += 1
        file_sev[rel][severity] += 1
        file_conf[rel][confidence] += 1
        file_counts[rel] += 1
        suppressed.setdefault((rel, test_id), []).append(
            (line_no, col_offset, end_col_offset, line_range[0], line_range[-1])
        )
    for sev in BANDIT_SEVERITIES:
        if totals[f"SEVERITY.{sev}"] != total_sev[sev] or totals[f"CONFIDENCE.{sev}"] != total_conf[sev]:
            return None
    for rel_key, metric_entry in probe_metrics.items():
        if file_counts[rel_key] != expected_skipped_by_file.get(rel_key):
            return None
        for sev in BANDIT_SEVERITIES:
            if (
                metric_entry[f"SEVERITY.{sev}"] != file_sev[rel_key][sev]
                or metric_entry[f"CONFIDENCE.{sev}"] != file_conf[rel_key][sev]
            ):
                return None
    return suppressed


def _bandit_rule_check_types(sec_mod: ModuleType) -> dict[str, set[str]]:
    """Map every Bandit rule ID to the exact AST hook categories registered by Bandit."""
    manager = sec_mod.extension_loader.MANAGER
    by_rule: dict[str, set[str]] = {}
    for plugin in manager.plugins:
        fn = plugin.plugin
        tid = getattr(fn, "_test_id", None)
        checks = getattr(fn, "_checks", ())
        if isinstance(tid, str):
            by_rule.setdefault(tid, set()).update(str(check) for check in checks)
    for check_type, entries in manager.blacklist.items():
        for entry in entries:
            tid = entry.get("id")
            if isinstance(tid, str):
                by_rule.setdefault(tid, set()).add(str(check_type))
    return by_rule


def _bandit_warning_scope(node: ast.AST, check_types: set[str], parents: Mapping[ast.AST, ast.AST]) -> ast.AST | None:
    """Return the exact AST scope node that Bandit inspects for nosec comments on node for check_types."""
    if "Str" in check_types and isinstance(node, ast.Constant) and isinstance(node.value, str):
        parent = parents.get(node)
        if parent is None or isinstance(parent, ast.Expr):
            return None
        return parent
    if "Bytes" in check_types and isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        parent = parents.get(node)
        if parent is None or isinstance(parent, ast.Expr):
            return None
        return parent
    if "Call" in check_types and isinstance(node, ast.Call):
        return node
    if "Assert" in check_types and isinstance(node, ast.Assert):
        return node
    if "Import" in check_types and isinstance(node, ast.Import):
        return node
    if "ImportFrom" in check_types and isinstance(node, ast.ImportFrom):
        return node
    return None


def _is_same_or_descendant(node: ast.AST, ancestor: ast.AST, parents: Mapping[ast.AST, ast.AST]) -> bool:
    """Return True iff node is ancestor itself or a descendant of ancestor in the AST."""
    current: ast.AST | None = node
    while current is not None:
        if current is ancestor:
            return True
        current = parents.get(current)
    return False


def _validate_bandit_nosec_warnings(
    target: pathlib.Path,
    platform_root: pathlib.Path,
    warnings_list: Sequence[tuple[str, str, int]],
    suppressed_by_file_rule: Mapping[tuple[str, str], Sequence[tuple[int, int, int, int, int]]],
) -> bool:
    """Confirm every allowlisted Bandit [tester] warning matches exact 1-to-1 bound probe finding scopes."""
    if not warnings_list:
        return True
    sec_mod = _load_platform_module("security_exceptions", platform_root)
    rule_check_types = _bandit_rule_check_types(sec_mod)
    by_file: dict[str, list[tuple[str, int]]] = {}
    for rel, test_id, line_no in warnings_list:
        by_file.setdefault(rel, []).append((test_id, line_no))
    for rel, entries in by_file.items():
        try:
            raw = _read_bounded_regular_file(target, rel, MAX_SOURCE_FILE_BYTES)
            tree = ast.parse(raw, filename=rel)
        except (ValueError, SyntaxError, RecursionError):
            return False
        marker_lines_by_rule: dict[str, set[int]] = {}
        for marker in sec_mod.read_markers(raw):
            rules = sec_mod.allowed_rules(marker.comment)
            if rules is None:
                continue
            for rule in rules:
                marker_lines_by_rule.setdefault(rule, set()).add(marker.line)
        parents: dict[ast.AST, ast.AST] = {}
        nodes_by_line: dict[int, list[ast.AST]] = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                parents[child] = node
            node_line = getattr(node, "lineno", None)
            if type(node_line) is int and node_line >= 1:
                nodes_by_line.setdefault(node_line, []).append(node)

        # Resolve EVERY individual probe finding in this file injectively across all rules (no AST node reuse).
        resolved_scopes_by_rule: dict[str, list[tuple[ast.AST, int, int]]] = {}
        warning_rules = {entry_rule for entry_rule, _line_no in entries}
        probe_rules = {p_rule for p_rel, p_rule in suppressed_by_file_rule if p_rel == rel}
        if not warning_rules.issubset(probe_rules):
            return False
        consumed_nodes: set[int] = set()
        for test_id in sorted(probe_rules):
            check_types = rule_check_types.get(test_id)
            suppressed_coords = suppressed_by_file_rule.get((rel, test_id))
            rule_markers = marker_lines_by_rule.get(test_id)
            if not check_types or not suppressed_coords or not rule_markers:
                return False
            scopes_for_rule: list[tuple[ast.AST, int, int]] = []
            for fl, fcol, fend_col, fr_start, fr_end in suppressed_coords:
                matched_fbindings: list[tuple[int, ast.AST, int, int]] = []
                candidate_fnodes: list[ast.AST] = list(nodes_by_line.get(fl, ()))
                if "Call" in check_types and fr_start < fl <= fr_end:
                    candidate_fnodes.extend(
                        call_node
                        for call_node in nodes_by_line.get(fr_start, ())
                        if isinstance(call_node, ast.Call)
                        and any(getattr(kw.value, "lineno", None) == fl for kw in call_node.keywords)
                    )
                for fnode in candidate_fnodes:
                    if getattr(fnode, "col_offset", None) != fcol or getattr(fnode, "end_col_offset", None) != fend_col:
                        continue
                    fscope = _bandit_warning_scope(fnode, check_types, parents)
                    if fscope is None and (
                        ("ExceptHandler" in check_types and isinstance(fnode, ast.ExceptHandler))
                        or ("FunctionDef" in check_types and isinstance(fnode, (ast.FunctionDef, ast.AsyncFunctionDef)))
                    ):
                        fscope = fnode
                    if fscope is None:
                        continue
                    if test_id in warning_rules and (
                        isinstance(fscope, _COMPOUND_AST_NODES) or not isinstance(fscope, (ast.stmt, ast.expr))
                    ):
                        continue
                    fstart = getattr(fscope, "lineno", None)
                    fend = getattr(fscope, "end_lineno", None)
                    if fstart == fr_start and fend == fr_end:
                        matched_fbindings.append((id(fnode), fscope, fstart, fend))
                if len(matched_fbindings) != 1:
                    return False
                node_id, fscope, fstart, fend = matched_fbindings[0]
                if node_id in consumed_nodes:
                    return False
                if fl not in rule_markers and not any(fstart <= ml <= fend for ml in rule_markers):
                    return False
                consumed_nodes.add(node_id)
                scopes_for_rule.append((fscope, fstart, fend))
            resolved_scopes_by_rule[test_id] = scopes_for_rule

        warning_counts: dict[tuple[str, int], int] = {}
        for test_id, line_no in entries:
            warning_counts[(test_id, line_no)] = warning_counts.get((test_id, line_no), 0) + 1

        for (test_id, line_no), warn_count in warning_counts.items():
            check_types = rule_check_types.get(test_id)
            marker_lines = marker_lines_by_rule.get(test_id)
            finding_scopes = resolved_scopes_by_rule.get(test_id)
            if not check_types or not marker_lines or not finding_scopes:
                return False
            eligible_node_ids: set[int] = set()
            candidate_scopes: dict[int, tuple[ast.AST, int, int, list[int]]] = {}
            for node in nodes_by_line.get(line_no, ()):
                if id(node) in consumed_nodes:
                    continue
                scope = _bandit_warning_scope(node, check_types, parents)
                if (
                    scope is None
                    or isinstance(scope, _COMPOUND_AST_NODES)
                    or not isinstance(scope, (ast.stmt, ast.expr))
                ):
                    continue
                start = getattr(scope, "lineno", None)
                end = getattr(scope, "end_lineno", None)
                if not (
                    type(start) is int and type(end) is int and start >= 1 and end >= start and start <= line_no <= end
                ):
                    continue
                scope_markers = [ml for ml in marker_lines if start <= ml <= end]
                if scope_markers:
                    eligible_node_ids.add(id(node))
                    candidate_scopes[id(scope)] = (scope, start, end, scope_markers)
            if not candidate_scopes or warn_count > len(eligible_node_ids):
                return False
            if not all(
                all(
                    any(
                        _is_same_or_descendant(fscope, scope, parents) and fs <= ml <= fe
                        for fscope, fs, fe in finding_scopes
                    )
                    for ml in scope_markers
                )
                for scope, _start, _end, scope_markers in candidate_scopes.values()
            ):
                return False
    return True


def _run_bandit_pass(
    target: pathlib.Path,
    platform_root: pathlib.Path,
    extra_args: Sequence[str],
    expected_files: set[str],
) -> tuple[bool, list[str], str | None]:
    bandit_ini = str((platform_root / "contract" / "bandit-v1.ini").resolve(strict=True))
    try:
        command = _isolated_module_command(
            target,
            platform_root,
            "bandit",
            "--ini",
            bandit_ini,
            "-r",
            ".",
            *extra_args,
            "-q",
            "-f",
            "json",
        )
    except ValueError as error:
        return False, [], _sanitize_text(str(error))
    run = _run_tool(command, cwd=target, timeout=TOOL_TIMEOUT)
    if run.error is not None:
        return False, [], run.error
    stderr_warnings = _parse_bandit_stderr(target, run.stderr, extra_args)
    if stderr_warnings is None:
        return False, [], f"Bandit emitted unexpected stderr output (exit {run.returncode})"
    if not run.stdout.strip():
        return False, [], f"Bandit produced empty output (exit {run.returncode})"
    try:
        payload = _strict_json_loads(run.stdout)
    except (ValueError, RecursionError):
        return False, [], "Bandit produced malformed JSON output"
    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("results"), list)
        or not isinstance(payload.get("errors"), list)
        or not isinstance(payload.get("metrics"), dict)
    ):
        return False, [], "Bandit JSON output is incomplete or malformed"

    metrics = payload["metrics"]
    totals = metrics.get("_totals")
    if not _validate_bandit_metric_entry(totals):
        return False, [], "Bandit JSON metrics._totals is missing or malformed"
    scanned_metrics: dict[str, dict[str, int]] = {}
    metric_sums = {key: 0 for key in BANDIT_METRIC_KEYS}
    for raw_key, metric_entry in metrics.items():
        if raw_key == "_totals":
            continue
        if not isinstance(raw_key, str):
            return False, [], "Bandit JSON metrics contains a non-string key"
        rel_key = _normalize_reported_path(target, raw_key)
        if rel_key is None:
            return False, [], "Bandit JSON metrics contains an unverified file path"
        if rel_key in scanned_metrics:
            return False, [], "Bandit JSON metrics contains duplicate normalized file paths"
        if not _validate_bandit_metric_entry(metric_entry):
            return False, [], "Bandit JSON per-file metrics entry is malformed"
        for key in BANDIT_METRIC_KEYS:
            metric_sums[key] += metric_entry[key]
        scanned_metrics[rel_key] = metric_entry
    if any(totals[key] != metric_sums[key] for key in BANDIT_METRIC_KEYS):
        return False, [], "Bandit JSON metrics._totals does not match per-file totals"
    if totals["nosec"] != 0:
        return False, [], "Bandit JSON metrics reported bare nosec suppressions"
    scanned_files = set(scanned_metrics)
    stderr_paths = {rel for rel, _test_id, _line_no in stderr_warnings}
    if not stderr_paths.issubset(scanned_files):
        return False, [], f"Bandit stderr referenced unscanned file(s) (exit {run.returncode})"
    if any(scanned_metrics[rel]["skipped_tests"] <= 0 for rel in stderr_paths):
        return (
            False,
            [],
            f"Bandit stderr nosec warning referenced file without suppressed findings (exit {run.returncode})",
        )

    findings: list[str] = []
    total_sev_counts = {sev: 0 for sev in BANDIT_SEVERITIES}
    total_conf_counts = {conf: 0 for conf in BANDIT_SEVERITIES}
    file_sev_counts: dict[str, dict[str, int]] = {
        rel_key: {sev: 0 for sev in BANDIT_SEVERITIES} for rel_key in scanned_metrics
    }
    file_conf_counts: dict[str, dict[str, int]] = {
        rel_key: {conf: 0 for conf in BANDIT_SEVERITIES} for rel_key in scanned_metrics
    }
    for item in payload["results"]:
        if not isinstance(item, dict):
            return False, [], "Bandit JSON contains a malformed result entry"
        rel = _normalize_reported_path(target, str(item.get("filename", "")))
        line_no = item.get("line_number")
        test_id = item.get("test_id")
        severity = item.get("issue_severity")
        confidence = item.get("issue_confidence")
        if (
            rel is None
            or type(line_no) is not int
            or line_no < 1
            or not isinstance(test_id, str)
            or not BANDIT_TEST_ID.fullmatch(test_id)
            or not isinstance(severity, str)
            or severity not in BANDIT_SEVERITIES
            or not isinstance(confidence, str)
            or confidence not in BANDIT_SEVERITIES
        ):
            return False, [], "Bandit JSON result entry failed field validation"
        total_sev_counts[severity] += 1
        total_conf_counts[confidence] += 1
        if rel in file_sev_counts:
            file_sev_counts[rel][severity] += 1
            file_conf_counts[rel][confidence] += 1
        findings.append(f"{rel}:{line_no} [{test_id}/{severity}]")

    for sev in BANDIT_SEVERITIES:
        if totals[f"SEVERITY.{sev}"] != total_sev_counts[sev] or totals[f"CONFIDENCE.{sev}"] != total_conf_counts[sev]:
            return False, findings, "Bandit JSON metrics severity/confidence counts disagree with results"
    for rel_key, metric_entry in scanned_metrics.items():
        for sev in BANDIT_SEVERITIES:
            if (
                metric_entry[f"SEVERITY.{sev}"] != file_sev_counts[rel_key][sev]
                or metric_entry[f"CONFIDENCE.{sev}"] != file_conf_counts[rel_key][sev]
            ):
                return False, findings, "Bandit JSON per-file severity/confidence counts disagree with results"

    skipped_files: list[str] = []
    for entry in payload["errors"]:
        if not isinstance(entry, dict):
            return False, [], "Bandit JSON contains a malformed error entry"
        rel = _normalize_reported_path(target, str(entry.get("filename", ""))) or "<unverified-path>"
        skipped_files.append(f"{rel}: unparseable Python file skipped by Bandit")
    if skipped_files:
        return False, [*findings, *skipped_files], f"Bandit skipped {len(skipped_files)} unparseable file(s)"

    missing_from_scan = sorted(expected_files - scanned_files)
    unexpected_in_scan = sorted(scanned_files - expected_files)
    if missing_from_scan or unexpected_in_scan:
        inventory_findings = [
            *findings,
            *(f"{path}: Python file omitted from Bandit scan" for path in missing_from_scan),
            *(f"{path}: unexpected file reported by Bandit scan" for path in unexpected_in_scan),
        ]
        return (
            False,
            inventory_findings,
            f"Bandit file inventory mismatch ({len(missing_from_scan)} missing, {len(unexpected_in_scan)} unexpected)",
        )

    if run.returncode == 0 and not findings:
        if stderr_warnings:
            expected_skipped = {rel: scanned_metrics[rel]["skipped_tests"] for rel in stderr_paths}
            suppressed = _probe_bandit_suppressed_findings(
                target, platform_root, extra_args, stderr_paths, expected_skipped
            )
            if suppressed is None or not _validate_bandit_nosec_warnings(
                target, platform_root, stderr_warnings, suppressed
            ):
                return (
                    False,
                    [],
                    "Bandit stderr nosec warning did not match an enclosing suppressed finding "
                    f"(exit {run.returncode})",
                )
        return True, [], None
    if findings:
        return False, findings, None
    return False, [], f"Bandit exited nonzero ({run.returncode}) without structured findings"


def _check_bandit(
    target: pathlib.Path,
    policy: Mapping[str, Any] | None,
    platform_root: pathlib.Path,
    warnings: list[str],
) -> CheckResult:
    all_python, walk_errors = _walk_python_files(target)
    if walk_errors:
        return CheckResult(
            "bandit", "fail", "Python file discovery failed before Bandit scan", findings=_bounded(walk_errors)
        )
    if policy is None:
        raw_test_roots: list[str] = []
        warnings.append("test_roots unavailable from test_policy; Bandit B101 scanned all directories")
    else:
        raw_test_roots = list(policy["test_roots"])
    test_roots = [f"./{path}/" for path in raw_test_roots]
    expected_all = set(all_python)
    expected_non_test = {path for path in all_python if not _under(path, raw_test_roots)}
    ok_non_assert, findings_non_assert, err_non_assert = _run_bandit_pass(
        target, platform_root, ("-x", "./.git/", "-s", "B101"), expected_all
    )
    assert_excludes = ",".join(["./.git/", *test_roots])
    ok_assert, findings_assert, err_assert = _run_bandit_pass(
        target, platform_root, ("-x", assert_excludes, "-t", "B101"), expected_non_test
    )
    all_findings = [*findings_non_assert, *findings_assert]
    if ok_non_assert and ok_assert:
        return CheckResult(
            "bandit",
            "pass",
            "no Bandit v1 findings across non-assert and non-test-assert passes",
            details={"finding_count": 0},
        )
    detail_note = err_non_assert or err_assert
    summary = (
        f"Bandit v1 failed ({len(all_findings)} finding(s))" if not detail_note else f"Bandit v1 failed ({detail_note})"
    )
    return CheckResult(
        "bandit",
        "fail",
        summary,
        findings=_bounded(all_findings),
        details={"finding_count": len(all_findings)},
    )


def _check_mypy(
    target: pathlib.Path,
    platform_root: pathlib.Path,
    *,
    target_site: pathlib.Path | None,
    warnings: list[str],
) -> CheckResult:
    test_policy_mod = _load_platform_module("test_policy", platform_root)
    mypy_ini = str((platform_root / "contract" / "mypy-v1.ini").resolve(strict=True))
    try:
        src_root = test_policy_mod.python_source_root(target)
    except ValueError:
        return CheckResult("mypy", "fail", "Python source directory layout is invalid")

    try:
        temp_root = _external_temp_root(target)
        trusted = _validated_trusted_site(target)
    except ValueError as error:
        return CheckResult("mypy", "fail", _sanitize_text(str(error)))

    env = {key: value for key, value in os.environ.items() if key != "MYPYPATH"}
    env.update({"TEMP": str(temp_root), "TMP": str(temp_root), "TMPDIR": str(temp_root)})
    if src_root is not None:
        env["MYPYPATH"] = str(src_root)

    with tempfile.TemporaryDirectory(dir=temp_root, prefix="ci-preflight-mypy-") as cache_dir:
        base_args = [
            "--config-file",
            mypy_ini,
            "--no-incremental",
            "--cache-dir",
            cache_dir,
            "--output",
            "json",
            ".",
        ]
        if target_site is None:
            command = _isolated_module_command(target, platform_root, "mypy", "--no-site-packages", *base_args)
        else:
            command = [
                sys.executable,
                "-I",
                "-B",
                "-S",
                "-c",
                MYPY_PEP561_DRIVER,
                str(trusted),
                str(target_site),
                MYPY_PROBE_SENTINEL,
                "--python-executable",
                MYPY_PROBE_SENTINEL,
                *base_args,
            ]
        run = _run_tool(command, cwd=target, timeout=TOOL_TIMEOUT, env=env)

    if run.error is not None:
        return CheckResult("mypy", "fail", f"strict mypy v1 failed: {run.error}")
    if run.stderr.strip():
        return CheckResult(
            "mypy",
            "fail",
            f"strict mypy v1 emitted unexpected stderr output (exit {run.returncode})",
            details={"error_count": 0, "exit_code": run.returncode, "target_site_provided": target_site is not None},
        )
    if run.returncode == 0 and not run.stdout.strip():
        return CheckResult(
            "mypy",
            "pass",
            "strict mypy v1 passed",
            details={"error_count": 0, "target_site_provided": target_site is not None},
        )

    findings: list[str] = []
    saw_import_gap = False
    malformed_lines = 0
    for raw_line in run.stdout.splitlines():
        if not raw_line.strip():
            continue
        try:
            entry = _strict_json_loads(raw_line)
        except (ValueError, RecursionError):
            malformed_lines += 1
            continue
        if not isinstance(entry, dict):
            malformed_lines += 1
            continue
        severity = entry.get("severity")
        file_val = entry.get("file")
        line_no = entry.get("line")
        col_no = entry.get("column")
        message_val = entry.get("message")
        hint_val = entry.get("hint")
        raw_code = entry.get("code")
        if (
            set(entry.keys()) != MYPY_JSON_KEYS
            or not isinstance(severity, str)
            or severity not in {"error", "note", "warning"}
            or not isinstance(file_val, str)
            or not file_val.strip()
            or type(line_no) is not int
            or line_no < -1
            or type(col_no) is not int
            or col_no < -1
            or not isinstance(message_val, str)
            or not message_val.strip()
            or (hint_val is not None and not isinstance(hint_val, str))
            or (raw_code is not None and not isinstance(raw_code, str))
        ):
            malformed_lines += 1
            continue
        if severity != "error":
            continue
        rel = _normalize_reported_path(target, file_val) or "<unverified-path>"
        line_str = str(line_no) if line_no >= 1 else "?"
        code = raw_code if isinstance(raw_code, str) and MYPY_CODE.fullmatch(raw_code) else "error"
        if code in {"import-not-found", "import-untyped"}:
            saw_import_gap = True
        findings.append(f"{rel}:{line_str} [{code}]")

    if malformed_lines:
        return CheckResult(
            "mypy",
            "fail",
            f"strict mypy v1 produced {malformed_lines} malformed diagnostic line(s) (exit {run.returncode})",
            findings=_bounded(findings),
            details={
                "error_count": len(findings),
                "exit_code": run.returncode,
                "malformed_count": malformed_lines,
                "target_site_provided": target_site is not None,
            },
        )
    if run.returncode == 0 and not findings:
        return CheckResult(
            "mypy",
            "pass",
            "strict mypy v1 passed",
            details={"error_count": 0, "target_site_provided": target_site is not None},
        )
    if target_site is None and saw_import_gap:
        warnings.append(
            "mypy reported missing third-party imports or stubs; pass --target-site <site-packages> "
            "to inspect against installed target dependencies under PEP 561"
        )
    summary = (
        f"strict mypy v1 failed ({len(findings)} error(s))"
        if findings
        else f"strict mypy v1 failed with configuration or duplicate-module error (exit {run.returncode})"
    )
    return CheckResult(
        "mypy",
        "fail",
        summary,
        findings=_bounded(findings),
        details={
            "error_count": len(findings),
            "exit_code": run.returncode,
            "target_site_provided": target_site is not None,
        },
    )


def _tree_entries_at_commit(target: pathlib.Path, sha: str) -> dict[str, tuple[bytes, bytes]]:
    if not FULL_SHA.fullmatch(sha):
        raise ValueError("commit SHA is malformed")
    raw = _git(target, "ls-tree", "-r", "-z", "--full-tree", sha)
    if raw and not raw.endswith(b"\0"):
        raise ValueError("commit tree inventory is truncated")
    entries: dict[str, tuple[bytes, bytes]] = {}
    for record in raw[:-1].split(b"\0") if raw else []:
        if not record:
            raise ValueError("commit tree inventory is malformed")
        header, separator, name = record.partition(b"\t")
        header_match = LS_TREE_HEADER.fullmatch(header)
        if (
            not separator
            or not name
            or header_match is None
            or (header_match.group(1), header_match.group(2)) not in VALID_GIT_TREE_MODE_TYPES
            or header_match.group(3) == ZERO_OID
        ):
            raise ValueError("commit tree inventory is malformed")
        path = name.decode("utf-8")
        _validate_relative_path(path)
        if path in entries:
            raise ValueError("commit tree inventory contains duplicate path")
        entries[path] = (header_match.group(1), header_match.group(3))
    return entries


def _tree_paths_at_commit(target: pathlib.Path, sha: str) -> list[str]:
    return sorted(_tree_entries_at_commit(target, sha))


def _git_mode_class(mode: bytes) -> str:
    if mode in {b"100644", b"100755"}:
        return "regular"
    if mode == b"120000":
        return "symlink"
    if mode == b"160000":
        return "gitlink"
    raise ValueError("changed file inventory is malformed")


def _check_changed_python_paths(
    target: pathlib.Path,
    base_sha: str,
    head_sha: str,
    sources: Sequence[str],
    test_roots: Sequence[str],
) -> list[str]:
    """Fail if any Python file changed between base_sha and head_sha violates coverage path rules."""
    ancestors = _git(target, "merge-base", "--all", base_sha, head_sha).split()
    if len(ancestors) != 1:
        raise ValueError("changed files need exactly one merge base")
    merge_base = ancestors[0].decode("ascii")
    if not FULL_SHA.fullmatch(merge_base):
        raise ValueError("merge-base SHA is malformed")
    base_tree = _tree_entries_at_commit(target, merge_base)
    head_tree = _tree_entries_at_commit(target, head_sha)
    head_tracked = sorted(head_tree)
    _exact_paths, fallbacks, ambiguous = _source_resolution_sets(head_tracked, sources)
    if ambiguous:
        raise ValueError("coverage_sources names both a path and a module")

    raw = _git(target, "diff-tree", "-r", "-z", "-M", "--raw", "--no-abbrev", merge_base, head_sha)
    fields = raw.split(b"\0")
    if fields.pop() != b"":
        raise ValueError("changed file inventory is truncated")
    problems: list[str] = []
    consumed_sources: set[str] = set()
    written_dests: dict[str, tuple[bytes, bytes]] = {}
    position = 0
    while position < len(fields):
        header = DIFF_TREE_HEADER.fullmatch(fields[position])
        if header is None:
            raise ValueError("changed file inventory is malformed")
        old_mode, mode, old_blob, new_blob, status = header.groups()
        if status == b"A":
            valid_record = (
                old_mode == b"000000"
                and mode in VALID_GIT_ENTRY_MODES
                and old_blob == ZERO_OID
                and new_blob != ZERO_OID
            )
        elif status == b"D":
            valid_record = (
                old_mode in VALID_GIT_ENTRY_MODES
                and mode == b"000000"
                and old_blob != ZERO_OID
                and new_blob == ZERO_OID
            )
        else:
            valid_record = (
                old_mode in VALID_GIT_ENTRY_MODES
                and mode in VALID_GIT_ENTRY_MODES
                and old_blob != ZERO_OID
                and new_blob != ZERO_OID
                and (
                    _git_mode_class(old_mode) != _git_mode_class(mode)
                    if status == b"T"
                    else _git_mode_class(old_mode) == _git_mode_class(mode)
                )
                and (status[:1] == b"R" or (old_mode, old_blob) != (mode, new_blob))
            )
        if not valid_record:
            raise ValueError("changed file inventory is malformed")
        expected_names = 2 if status[:1] == b"R" else 1
        if position + expected_names >= len(fields):
            raise ValueError("changed file inventory is truncated")
        names = fields[position + 1 : position + 1 + expected_names]
        position += 1 + expected_names
        if any(not item for item in names):
            raise ValueError("changed file inventory contains an empty path")
        decoded_names: list[str] = []
        for raw_name in names:
            try:
                decoded = raw_name.decode("utf-8")
            except UnicodeDecodeError as error:
                raise ValueError("changed file inventory contains a non-UTF-8 path") from error
            _validate_relative_path(decoded)
            decoded_names.append(decoded)
        if status != b"A":
            src = decoded_names[0]
            if src in consumed_sources or base_tree.get(src) != (old_mode, old_blob):
                raise ValueError("changed file inventory is inconsistent with merge-base tree")
            consumed_sources.add(src)
        if status != b"D":
            dest = decoded_names[-1]
            if dest in written_dests or head_tree.get(dest) != (mode, new_blob):
                raise ValueError("changed file inventory is inconsistent with head tree")
            written_dests[dest] = (mode, new_blob)
        if status == b"D":
            continue
        path = decoded_names[-1]
        oid = new_blob.decode("ascii")
        if _has_noncanonical_py_suffix(path):
            problems.append(f"changed Python file must use lowercase .py extension: {path}")
            continue
        if not path.endswith(".py"):
            if mode != b"160000":
                suffix = pathlib.PurePosixPath(path).suffix.lower()
                if suffix == ".pyw" or path.lower().endswith(".pyw"):
                    problems.append(f"changed Python program needs a .py ending: {path}")
                elif not suffix:
                    first = _git_blob_prefix(target, oid, SHEBANG_PREFIX_BYTES).split(b"\n", 1)[0]
                    if PYTHON_SHEBANG.match(first):
                        problems.append(f"changed Python program needs a .py ending: {path}")
            continue
        if mode not in {b"100644", b"100755"} or "\\" in path:
            problems.append(f"changed Python path requires an ordinary tracked file: {path}")
            continue
        if not _matching_coverage_sources(path, sources, fallbacks) and not _under(path, test_roots):
            problems.append(f"changed .py file is outside protected coverage_sources/test_roots: {path}")
            continue
        blob_size_raw = _git(target, "cat-file", "-s", oid).decode("ascii").strip()
        if not re.fullmatch(r"[0-9]{1,12}", blob_size_raw):
            raise ValueError("Git blob size metadata is malformed")
        blob_size = int(blob_size_raw)
        if blob_size > MAX_SOURCE_FILE_BYTES:
            problems.append(f"changed Python file exceeds size limit ({MAX_SOURCE_FILE_BYTES} bytes): {path}")
            continue
        blob = _git(target, "cat-file", "blob", oid)
        if len(blob) != blob_size:
            raise ValueError("Git blob read was truncated")
        issue = _check_python_source_bytes(blob, path)
        if issue is not None:
            problems.append(issue)
    for dest in written_dests:
        if dest in base_tree and dest not in consumed_sources:
            raise ValueError("changed file inventory is inconsistent with merge-base tree")
    reconciled = {entry_path: entry for entry_path, entry in base_tree.items() if entry_path not in consumed_sources}
    reconciled.update(written_dests)
    if reconciled != head_tree:
        raise ValueError("changed file inventory is truncated or inconsistent with commit trees")
    return problems


def _redact_protected_base_error(
    stage: str,
    error: Exception,
    *,
    base_sha: str,
    head_sha: str | None,
) -> str:
    """Map protected-base validation errors to fixed safe hints without echoing raw values or nonces."""
    if stage == "temp_root":
        return "temporary directory outside the target repository is unavailable"
    if stage == "head_sha":
        return "repository HEAD could not be resolved as a 40-character SHA"
    if stage == "non_regression":
        message = str(error)
        if "checkout differs from the commit" in message or "not the exact pull-request head" in message:
            return "working tree checkout differs from committed HEAD"
        if f"commit {base_sha[:12]} has no readable .github/ci-platform-test-policy.json" in message:
            return (
                "protected base commit has no .github/ci-platform-test-policy.json "
                "(expected on first-time adoption before policy lands on main)"
            )
        if head_sha and f"commit {head_sha[:12]} has no readable .github/ci-platform-test-policy.json" in message:
            return "HEAD commit has no readable .github/ci-platform-test-policy.json"
        if "exact Git objects" in message or "SHA is malformed" in message:
            return "protected base or HEAD Git commit objects are unavailable"
        if (
            "protected CI/tool configuration changed" in message
            or "protected pyproject.toml tool configuration changed" in message
        ):
            return "protected CI or tool configuration changed compared to protected base"
        if "Node test policy" in message or "node_test_policy" in message:
            return "Node test policy regressed or failed validation against protected base"
        if (
            "quality_debt.yml" in message
            or "coverage." in message
            or "decreased from" in message
            or "data_quality" in message
            or "docstrings" in message
        ):
            return "quality_debt.yml coverage or policy floor regressed against protected base"
        if (
            "removed protected entries" in message
            or "added weakening entries" in message
            or "test_policy" in message
            or "version downgraded" in message
            or "unexpected_skip_policy" in message
        ):
            return "test policy regressed against protected base"
        return "protected-base non-regression validation failed"
    if stage == "base_profile_policy":
        return "protected-base .github/ci-platform-test-policy.json failed profile validation"
    if stage == "changed_python":
        return "changed Python file inventory failed Git tree consistency validation"
    if stage == "base_node_policy":
        return "protected-base .github/ci-platform-node-test-policy.json is missing or invalid"
    if stage == "pester_inventory":
        return "PowerShell Pester inventory regressed or failed validation against protected base"
    return "protected-base policy or checkout consistency failed"


def _check_protected_base(
    target: pathlib.Path,
    profile: str,
    base_sha: str,
    platform_root: pathlib.Path,
) -> CheckResult:
    if not FULL_SHA.fullmatch(base_sha):
        return CheckResult("protected_base_consistency", "fail", "--base-sha must be a 40-character lowercase hex SHA")
    non_regression_mod = _load_platform_module("policy_non_regression", platform_root)
    test_policy_mod = _load_platform_module("test_policy", platform_root)
    verifier_mod = _load_platform_module("verify_runtime_evidence", platform_root)
    stage = "temp_root"
    head_sha: str | None = None
    try:
        temp_root = _external_temp_root(target)
        stage = "head_sha"
        head_sha = _git(target, "rev-parse", "HEAD").decode("ascii").strip()
        if not FULL_SHA.fullmatch(head_sha):
            raise ValueError("HEAD SHA is malformed")
        with _safe_git_environment():
            stage = "non_regression"
            with tempfile.TemporaryDirectory(dir=temp_root, prefix="ci-preflight-policy-") as tmp_dir:
                output_path = pathlib.Path(tmp_dir) / "non-regression-summary.json"
                non_regression_mod.validate_repository_policy(
                    root=target,
                    base_sha=base_sha,
                    head_sha=head_sha,
                    output=output_path,
                )
            stage = "base_profile_policy"
            base_policy, base_digest = test_policy_mod.load_policy_from_base(target, base_sha)
            test_policy_mod.validate_profile_policy(base_policy, profile)
            if profile in PYTHON_PROFILES:
                stage = "changed_python"
                changed_problems = _check_changed_python_paths(
                    target, base_sha, head_sha, base_policy["coverage_sources"], base_policy["test_roots"]
                )
                if changed_problems:
                    return CheckResult(
                        "protected_base_consistency",
                        "fail",
                        f"{len(changed_problems)} changed Python file(s) violate coverage path rules",
                        findings=_bounded(changed_problems),
                    )
            elif profile == "node":
                stage = "base_node_policy"
                verifier_mod.load_node_policy_from_base(target, base_sha)
            elif profile == "powershell":
                stage = "pester_inventory"
                verifier_mod.pester_inventory(target, base_sha, head_sha)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        return CheckResult(
            "protected_base_consistency",
            "fail",
            "protected-base policy or checkout consistency failed",
            findings=(_redact_protected_base_error(stage, error, base_sha=base_sha, head_sha=head_sha),),
        )

    return CheckResult(
        "protected_base_consistency",
        "pass",
        f"checkout and policy non-regression verified against base {base_sha[:12]}",
        details={"base_policy_digest": base_digest, "base_sha": base_sha, "head_sha": head_sha},
    )


def _expected_check_names(profile: str, *, base_sha: str | None) -> tuple[str, ...]:
    names = ["filesystem_safety", "git_tracked_entries", "test_policy"]
    if profile in PYTHON_PROFILES:
        names.extend(("protected_conftests", "python_source_inventory"))
    names.extend(("quality_debt", "profile_manifests", "secret_scan"))
    if profile in PYTHON_PROFILES:
        names.extend(("ruff_lint", "ruff_format", "security_exceptions", "bandit", "mypy"))
    if base_sha is not None:
        names.append("protected_base_consistency")
    return tuple(names)


def evaluate_readiness(
    target: pathlib.Path,
    *,
    profile: str,
    platform_root: pathlib.Path = PLATFORM_ROOT,
    base_sha: str | None = None,
    target_site: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Run all read-only readiness checks for one candidate repository and profile."""
    if profile not in PROFILES:
        raise ValueError(f"unsupported profile: {profile}")
    if base_sha is not None and not FULL_SHA.fullmatch(base_sha):
        raise ValueError("--base-sha must be a 40-character lowercase hex SHA")
    resolved_target = _validate_directory(target, "target repository", check_ancestors=True)
    resolved_platform = _validate_directory(platform_root, "platform repository", check_ancestors=False)
    if (
        resolved_platform == resolved_target
        or resolved_target in resolved_platform.parents
        or resolved_platform in resolved_target.parents
    ):
        raise ValueError("platform repository and target repository must not overlap")
    resolved_site = (
        _validate_directory(target_site, "target site-packages", check_ancestors=True)
        if target_site is not None
        else None
    )
    if resolved_site is not None and profile not in PYTHON_PROFILES:
        raise ValueError("--target-site is only valid for python and critical-ml profiles")

    expected_names = _expected_check_names(profile, base_sha=base_sha)
    warnings: list[str] = []
    checks: list[CheckResult] = []

    fs_result = _check_filesystem_safety(resolved_target)
    checks.append(fs_result)
    if fs_result.status != "pass":
        for name in expected_names[1:]:
            checks.append(CheckResult(name, "fail", "blocked by failed filesystem_safety check"))
    else:
        git_result, tracked = _check_git_tracked_entries(resolved_target, warnings, base_sha=base_sha)
        checks.append(git_result)
        if git_result.status != "pass":
            for name in expected_names[2:]:
                checks.append(CheckResult(name, "fail", "blocked by failed git_tracked_entries check"))
        else:
            tracked_set = frozenset(tracked)
            policy_result, policy = _check_test_policy(
                resolved_target, profile, tracked_set, resolved_platform, warnings
            )
            checks.append(policy_result)

            if profile in PYTHON_PROFILES:
                checks.append(_check_protected_conftests(resolved_target, policy, tracked_set, resolved_platform))
                checks.append(_check_python_source_inventory(resolved_target, policy, tracked, warnings))

            checks.append(_check_quality_debt(resolved_target, tracked_set, resolved_platform, warnings))
            checks.append(
                _check_profile_manifests(resolved_target, profile, tracked, tracked_set, resolved_platform, warnings)
            )
            checks.append(_check_secret_scan(resolved_target, resolved_platform))

            if profile in PYTHON_PROFILES:
                pin_error, versions = _verify_platform_tool_pins(resolved_platform)
                if pin_error is None:
                    try:
                        _validated_trusted_site(resolved_target)
                    except ValueError as error:
                        pin_error = _sanitize_text(str(error))
                if pin_error is not None:
                    for name in ("ruff_lint", "ruff_format", "security_exceptions", "bandit", "mypy"):
                        checks.append(CheckResult(name, "fail", pin_error))
                else:
                    lint_result, fmt_result = _check_ruff(resolved_target, resolved_platform, versions["ruff"])
                    checks.append(lint_result)
                    checks.append(fmt_result)
                    checks.append(
                        _check_security_exceptions(
                            resolved_target, resolved_platform, base_sha=base_sha, warnings=warnings
                        )
                    )
                    checks.append(_check_bandit(resolved_target, policy, resolved_platform, warnings))
                    checks.append(
                        _check_mypy(resolved_target, resolved_platform, target_site=resolved_site, warnings=warnings)
                    )

            if base_sha is not None:
                checks.append(_check_protected_base(resolved_target, profile, base_sha, resolved_platform))

    observed_names = tuple(item.name for item in checks)
    if observed_names != expected_names or any(item.status not in {"pass", "fail"} for item in checks):
        raise ValueError("internal preflight check inventory is incomplete or inconsistent")

    failed = [item.name for item in checks if item.status != "pass"]
    return {
        "authority": "local-diagnostic-preflight-only",
        "base_sha": base_sha,
        "checks": [item.to_dict() for item in checks],
        "failed_checks": failed,
        "passed": not failed,
        "profile": profile,
        "schema_version": 1,
        "warnings": warnings,
    }


def format_report(report: Mapping[str, Any]) -> str:
    """Render a deterministic human-readable preflight summary."""
    lines = [
        "LOCAL DIAGNOSTIC PREFLIGHT ONLY: does not authorize adoption, ruleset creation, or merge.",
        f"Profile: {report['profile']}" + (f" (base {report['base_sha'][:12]})" if report.get("base_sha") else ""),
    ]
    for check in report["checks"]:
        badge = "PASS" if check["status"] == "pass" else "FAIL"
        lines.append(f"[{badge}] {check['name']}: {check['summary']}")
        for finding in check.get("findings", ()):
            lines.append(f"  - {finding}")
    warnings = report.get("warnings", ())
    if warnings:
        lines.append("Warnings:")
        for warning in warnings:
            lines.append(f"  - {warning}")
    total = len(report["checks"])
    failed = report["failed_checks"]
    if report["passed"]:
        lines.append(f"Result: PASS ({total}/{total} local preflight checks passed; non-authoritative)")
    else:
        lines.append(f"Result: FAIL ({len(failed)}/{total} local preflight checks failed: {', '.join(failed)})")
    return "\n".join(lines) + "\n"


class _CLIUsageError(ValueError):
    """Raised when command-line argument parsing fails so JSON mode stays structured."""


class _PreflightArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        raise _CLIUsageError(message)


def _emit_cli_error(message: str, *, as_json: bool, profile: str | None) -> int:
    clean = _sanitize_text(message)
    if as_json:
        payload: dict[str, Any] = {
            "authority": "local-diagnostic-preflight-only",
            "error": clean,
            "passed": False,
            "schema_version": 1,
        }
        if profile is not None:
            payload["profile"] = profile
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"Preflight error: {clean}", file=sys.stderr)
    return 2


def _nonempty_path_arg(raw: str) -> pathlib.Path:
    if not raw or not raw.strip() or "\0" in raw or CONTROL_CHARS.search(raw):
        raise argparse.ArgumentTypeError("path must be a non-empty valid filesystem path")
    return pathlib.Path(raw)


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in raw_argv
    parser = _PreflightArgumentParser(
        description="Read-only local readiness preflight for a candidate Koios CI consumer repository.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--target", type=_nonempty_path_arg, required=True, help="Path to the candidate repository checkout."
    )
    parser.add_argument("--profile", choices=PROFILES, required=True, help="Target merge-gate profile.")
    parser.add_argument("--base-sha", help="Optional 40-hex protected base commit for base/head consistency checks.")
    parser.add_argument(
        "--target-site",
        type=_nonempty_path_arg,
        help="Optional site-packages directory for PEP 561 mypy resolution (Python profiles only).",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit deterministic JSON output.")
    try:
        args = parser.parse_args(raw_argv)
    except _CLIUsageError as error:
        return _emit_cli_error(str(error), as_json=wants_json, profile=None)
    try:
        report = evaluate_readiness(
            args.target,
            profile=args.profile,
            base_sha=args.base_sha,
            target_site=args.target_site,
        )
    except (OSError, ValueError) as error:
        return _emit_cli_error(str(error), as_json=args.as_json, profile=args.profile)
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_report(report), end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
