"""Pure, fail-closed policy model for the immutable merge-gate v1 workflows."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from queue import Empty, Queue
from types import ModuleType
from typing import Any, BinaryIO

fcntl: ModuleType | None
if sys.platform != "win32":
    import fcntl as _fcntl

    fcntl = _fcntl
else:
    fcntl = None

PROFILES = {"baseline", "python", "node", "powershell", "critical-ml"}
PROFILE_WORKFLOWS = {
    "baseline": ".github/workflows/merge-gate-v1.yml",
    "python": ".github/workflows/merge-gate-python-v1.yml",
    "node": ".github/workflows/merge-gate-node-v1.yml",
    "powershell": ".github/workflows/merge-gate-powershell-v1.yml",
    "critical-ml": ".github/workflows/merge-gate-critical-ml-v1.yml",
}
# Later releases add the other profiles. See x-first-release in contract/v1.json.
RELEASED_PROFILES = {"python"}
SHA = re.compile(r"^[0-9a-f]{40}$")
WORKFLOW_REPOSITORY = "koios-ai/ci-platform"
WORKFLOW_BRANCH = re.compile(r"refs/heads/[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}")
MAX_CHANGED_PATHS = 5_000
MAX_DIFF_BYTES = 2_000_000
MAX_EVENT_BYTES = 4 * 1024 * 1024
MAX_JSON_INT_DIGITS = 100
MAX_GIT_DIAGNOSTIC_BYTES = 8_192
DEPENDABOT_USER = {
    "login": "dependabot[bot]",
    "id": 49699333,
    "node_id": "MDM6Qm90NDk2OTkzMzM=",
    "type": "Bot",
}
DEPENDENCY_FILE = re.compile(
    r"^(?:"
    r"package(?:-lock)?\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|"
    r"pyproject\.toml|poetry\.lock|uv\.lock|Pipfile(?:\.lock)?|pdm\.lock|"
    r"(?:requirements|constraints)(?:[-_.][A-Za-z0-9_.-]+)?\.txt|"
    r"(?:requirements|constraints)/[A-Za-z0-9_./-]+\.txt|"
    r"powershell\.lock\.json"
    r")$"
)


def execution_lanes(profile: str) -> dict[str, bool | str]:
    """Return explicit required/N/A lane policy for one immutable profile."""
    if profile not in PROFILES:
        raise ValueError("unsupported profile")
    native = profile in {"node", "powershell"}
    python_profile = profile in {"python", "critical-ml"}
    security_extension_required = python_profile or profile == "node"
    coverage_required = python_profile
    security_reason = ""
    coverage_reason = ""
    if profile == "baseline":
        security_reason = "baseline performs data-structure validation and has no executable dependency lane"
        coverage_reason = "baseline has no executable source coverage surface"
    elif profile == "powershell":
        security_reason = "no centrally owned PowerShell dependency scanner is policy-approved in v1"
        coverage_reason = "no centrally owned PowerShell coverage policy is policy-approved in v1"
    elif profile == "node":
        coverage_reason = "no centrally owned Node coverage policy is policy-approved in v1"
    return {
        "native": native,
        "python_dependencies": python_profile,
        "python_tests": python_profile,
        "bandit": python_profile,
        "python_coverage": python_profile,
        "deterministic_status": "required",
        "security_status": "required",
        "security_extension_status": "required" if security_extension_required else "not-applicable",
        "coverage_status": "required" if coverage_required else "not-applicable",
        "security_reason": security_reason,
        "coverage_reason": coverage_reason,
    }


def _mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} is malformed")
    return value


def _workflow_provenance(context: dict[str, Any], profile: str) -> None:
    """Bind repository, path and commit.

    For a ruleset workflow GitHub reports the branch it was selected from, even
    when the rule pins a commit. The reference therefore cannot prove the pin:
    review_evidence.py reads the live branch rules for that.
    """
    sha = context.get("workflow_sha")
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise ValueError("workflow SHA is malformed")
    expected_path = PROFILE_WORKFLOWS[profile]
    source, _, revision = str(context.get("workflow_ref")).partition("@")
    if (
        context.get("workflow_repository") != WORKFLOW_REPOSITORY
        or context.get("workflow_file_path") != expected_path
        or source != f"{WORKFLOW_REPOSITORY}/{expected_path}"
        or (revision != sha and not WORKFLOW_BRANCH.fullmatch(revision))
    ):
        raise ValueError("workflow provenance is malformed or does not match profile")


def _mentions_dependabot(identity: Any) -> bool:
    if not isinstance(identity, dict):
        return False
    return (
        identity.get("id") == DEPENDABOT_USER["id"]
        or identity.get("node_id") == DEPENDABOT_USER["node_id"]
        or (isinstance(identity.get("login"), str) and identity["login"].casefold() == DEPENDABOT_USER["login"])
    )


def _exact_dependabot(identity: Any) -> bool:
    return (
        isinstance(identity, dict)
        and type(identity.get("id")) is int
        and all(identity.get(field) == value for field, value in DEPENDABOT_USER.items())
    )


def _bot_run(runtime: dict[str, Any]) -> bool:
    return any(
        isinstance(value, str) and value.casefold() == DEPENDABOT_USER["login"]
        for value in (runtime.get("GITHUB_ACTOR"), runtime.get("GITHUB_TRIGGERING_ACTOR"))
    ) or runtime.get("GITHUB_ACTOR_ID") == str(DEPENDABOT_USER["id"])


def _dependabot_scope(context: dict[str, Any], runtime: dict[str, Any]) -> str | None:
    """Describe an exact dependency change for diagnostics only. Never grant admission."""
    event = context["event"]
    changed_files = context.get("changed_files")
    pull = event["pull_request"]
    repository = event["repository"]
    name = repository.get("full_name")
    if (
        not _exact_dependabot(pull.get("user"))
        or not _exact_dependabot(event.get("sender"))
        or type(event.get("number")) is not int
        or event["number"] != pull["number"]
        or not isinstance(name, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", name)
        or name.split("/")[1] in {".", ".."}
    ):
        return None
    if (
        event.get("action") not in ("opened", "synchronize", "reopened")
        or pull.get("draft") is not False
        or context.get("checked_out_sha") != pull["head"]["sha"]
        or runtime.get("GITHUB_ACTOR") != DEPENDABOT_USER["login"]
        or runtime.get("GITHUB_ACTOR_ID") != str(DEPENDABOT_USER["id"])
        or runtime.get("GITHUB_TRIGGERING_ACTOR") != DEPENDABOT_USER["login"]
        or runtime.get("GITHUB_REPOSITORY") != name
        or runtime.get("GITHUB_REPOSITORY_ID") != str(repository["id"])
        or runtime.get("GITHUB_REF") != f"refs/pull/{pull['number']}/merge"
    ):
        return None
    for field in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        value = runtime.get(field)
        if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", value):
            return None
    for side in ("base", "head"):
        repo = pull[side].get("repo")
        if (
            not isinstance(repo, dict)
            or type(repo.get("id")) is not int
            or repo["id"] != repository["id"]
            or repo.get("full_name") != name
        ):
            return None
    paths = dependency_paths(changed_files)
    if not paths:
        return None
    payload = json.dumps(
        {
            "event_name": "pull_request",
            "action": event["action"],
            "workflow_ref": context["workflow_ref"],
            "workflow_sha": context["workflow_sha"],
            "run_id": runtime["GITHUB_RUN_ID"],
            "run_attempt": runtime["GITHUB_RUN_ATTEMPT"],
            "actor": runtime["GITHUB_ACTOR"],
            "actor_id": runtime["GITHUB_ACTOR_ID"],
            "triggering_actor": runtime["GITHUB_TRIGGERING_ACTOR"],
            "author": DEPENDABOT_USER,
            "sender": DEPENDABOT_USER,
            "repository_id": repository["id"],
            "repository": name,
            "pull_request_number": pull["number"],
            "base_sha": pull["base"]["sha"],
            "head_sha": pull["head"]["sha"],
            "changed_files": sorted(paths),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def dependency_paths(changed_files: Any) -> set[str] | None:
    """Validate the entire inventory, including both sides of copies and moves."""
    if not isinstance(changed_files, list) or not 1 <= len(changed_files) <= MAX_CHANGED_PATHS:
        return None
    paths: set[str] = set()
    for path in changed_files:
        if (
            not isinstance(path, str)
            or path in paths
            or not DEPENDENCY_FILE.fullmatch(path)
            or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            return None
        paths.add(path)
    return paths


def _pull_request_blocker(context: dict[str, Any], event: dict[str, Any], profile: str) -> tuple[str, str]:
    """Return the blocker, if any, and the diagnostic Dependabot digest."""
    pull_request = event["pull_request"]
    # A draft is admitted here. The admission job stops its first attempt, and the
    # live review readers reject a pull request that is still a draft.
    if type(pull_request.get("draft")) is not bool or event.get("action") == "ready_for_review":
        return "draft-to-ready-hosted-rerun-canary", ""
    runtime = _mapping(context.get("runtime", {}), "runtime")
    if _mentions_dependabot(pull_request.get("user")) or _mentions_dependabot(event.get("sender")) or _bot_run(runtime):
        digest = _dependabot_scope(context, runtime)
        if digest is None:
            return "dependabot-identity-or-scope-unverified", ""
        return "dependabot-no-secret-finalization", digest
    if profile not in RELEASED_PROFILES:
        return "profile-not-in-first-release", ""
    return "", ""


def evaluate(context: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one GitHub event without network calls, secrets, or mutable state."""
    profile = context.get("default_profile")
    requested_profile = context.get("requested_profile", profile)
    if profile not in PROFILES or requested_profile != profile:
        raise ValueError("profile selection is not source-owned")
    profile = str(profile)
    _workflow_provenance(context, profile)
    if "providers" in context or "final_candidate" in context:
        raise ValueError("review evidence is read live and is never a scope input")

    event_name = context.get("event_name")
    if event_name not in {"pull_request", "merge_group"}:
        raise ValueError("unsupported merge-gate event")
    event = _mapping(context.get("event"), "event")
    repository = _mapping(event.get("repository"), "repository")
    repository_id = repository.get("id")
    if type(repository_id) is not int or repository_id <= 0:
        raise ValueError("repository id is malformed")

    lanes = execution_lanes(profile)
    result: dict[str, Any] = {
        "profile": profile,
        "admitted": False,
        "draft": False,
        "dependabot_scope_digest": "",
        **lanes,
    }

    if event_name == "merge_group":
        merge_group = _mapping(event.get("merge_group"), "merge_group")
        head_sha = merge_group.get("head_sha")
        base_sha = merge_group.get("base_sha")
        if not isinstance(head_sha, str) or not SHA.fullmatch(head_sha):
            raise ValueError("merge-group head SHA is malformed")
        if not isinstance(base_sha, str) or not SHA.fullmatch(base_sha):
            raise ValueError("merge-group base SHA is malformed")
        result.update(
            {
                "head_sha": head_sha,
                "base_sha": base_sha,
                "concurrency_group": f"merge-gate-v1-{profile}-{repository_id}-merge-{head_sha}",
                "blocker": "merge-group-ai-mapping-canary",
            }
        )
        return result

    pull_request = _mapping(event.get("pull_request"), "pull request")
    head = _mapping(pull_request.get("head"), "pull-request head")
    base = _mapping(pull_request.get("base"), "pull-request base")
    head_sha = head.get("sha")
    base_sha = base.get("sha")
    number = pull_request.get("number")
    if not isinstance(head_sha, str) or not SHA.fullmatch(head_sha):
        raise ValueError("pull-request head SHA is malformed")
    if not isinstance(base_sha, str) or not SHA.fullmatch(base_sha):
        raise ValueError("pull-request base SHA is malformed")
    if type(number) is not int or number <= 0:
        raise ValueError("pull-request number is malformed")
    head_repository = _mapping(head.get("repo"), "pull-request head repository")
    if head_repository.get("id") != repository.get("id") or head_repository.get("full_name") != repository.get(
        "full_name"
    ):
        raise ValueError("fork pull requests are explicitly unsupported by merge-gate v1")
    result.update(
        {
            "head_sha": head_sha,
            "base_sha": base_sha,
            "draft": pull_request.get("draft") is not False,
            "concurrency_group": f"merge-gate-v1-{profile}-{repository_id}-pr-{number}",
        }
    )
    result["blocker"], result["dependabot_scope_digest"] = _pull_request_blocker(context, event, profile)
    result["admitted"] = result["blocker"] == ""
    return result


def _bounded_git(
    command: list[str], *, cwd: Path, timeout: float, stdout_limit: int
) -> subprocess.CompletedProcess[bytes]:
    """Drain both pipes concurrently, with hard read limits and one deadline."""
    deadline = time.monotonic() + timeout
    started_readers: set[str] = set()
    process = subprocess.Popen(
        command,
        cwd=cwd,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=sys.platform != "win32",
    )
    try:
        if process.stdout is None or process.stderr is None:
            raise RuntimeError("Git subprocess pipes are unavailable")
        results: Queue[tuple[str, bytes | OSError]] = Queue()

        def drain(stream: BinaryIO, name: str, limit: int) -> None:
            try:
                with stream:
                    payload = stream.read(limit + 1)
            except OSError as error:
                results.put((name, error))
            else:
                results.put((name, payload))

        limits = {"stdout": stdout_limit, "stderr": MAX_GIT_DIAGNOSTIC_BYTES}
        for name, stream in (("stdout", process.stdout), ("stderr", process.stderr)):
            threading.Thread(target=drain, args=(stream, name, limits[name]), daemon=True).start()
            started_readers.add(name)

        captured: dict[str, bytes] = {}
        for _ in limits:
            try:
                name, output = results.get(timeout=max(0, deadline - time.monotonic()))
            except Empty as error:
                raise subprocess.TimeoutExpired(command, timeout) from error
            if isinstance(output, OSError):
                raise ValueError("Git output could not be read") from output
            if len(output) > limits[name]:
                raise ValueError(f"Git {name} output exceeds the byte limit")
            captured[name] = output
        code = process.wait(timeout=max(0, deadline - time.monotonic()))
        if time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired(command, timeout)
        return subprocess.CompletedProcess(command, code, captured["stdout"], captured["stderr"])
    finally:
        try:
            if process.returncode is None:
                try:
                    if sys.platform == "win32":
                        if process.poll() is None:
                            process.kill()
                    else:
                        os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=2)
        finally:
            # Started readers own their pipes. Closing those pipes here can block.
            for name, unowned_pipe in (("stdout", process.stdout), ("stderr", process.stderr)):
                if unowned_pipe is not None and name not in started_readers:
                    unowned_pipe.close()


def _changed_files(target_root: Path, event_name: str, event: dict[str, Any]) -> list[str]:
    if event_name != "pull_request":
        return []
    pull_request = _mapping(event.get("pull_request"), "pull request")
    base = _mapping(pull_request.get("base"), "pull-request base").get("sha")
    head = _mapping(pull_request.get("head"), "pull-request head").get("sha")
    if not isinstance(base, str) or not SHA.fullmatch(base) or not isinstance(head, str) or not SHA.fullmatch(head):
        raise ValueError("pull-request diff SHAs are malformed")
    if _exact_dependabot(pull_request.get("user")):
        # A merge-base diff alone can hide a stale base or intermediate commits.
        commit = _bounded_git(
            [*_GIT, "cat-file", "commit", head], cwd=target_root, timeout=10, stdout_limit=MAX_DIFF_BYTES
        )
        headers, separator, _ = commit.stdout.partition(b"\n\n")
        parents = [line for line in headers.split(b"\n") if line.startswith(b"parent ")]
        if commit.returncode or commit.stderr or not separator or parents != [b"parent " + base.encode("ascii")]:
            return []
        return _diff_paths(target_root, base, head, dependency_only=True)
    return git_changed_files(target_root, base, head)


_GIT = ("git", "--no-replace-objects", "-c", "core.fsmonitor=false")


def _dependency_status(record: str) -> str | None:
    """Only ordinary file blobs may participate in a dependency diagnostic."""
    match = re.fullmatch(
        r":(100644|000000) (100644|000000) ([0-9a-f]{40}) ([0-9a-f]{40}) ([ADM]|[CR](?:0[5-9][0-9]|100))",
        record,
    )
    if not match:
        return None
    old_mode, new_mode, old_id, new_id, status = match.groups()
    for mode, oid, absent in ((old_mode, old_id, status == "A"), (new_mode, new_id, status == "D")):
        if (mode == "000000") != absent or (oid == "0" * 40) != absent:
            return None
    return status


def git_changed_files(target_root: Path, base: str, head: str) -> list[str]:
    """Derive the canonical path set from the exact commits and their unique merge base."""
    if not SHA.fullmatch(base) or not SHA.fullmatch(head):
        raise ValueError("pull-request diff SHAs are malformed")
    merge_bases = _bounded_git(
        [*_GIT, "merge-base", "--all", base, head],
        cwd=target_root,
        timeout=20,
        stdout_limit=MAX_GIT_DIAGNOSTIC_BYTES,
    )
    if merge_bases.returncode or merge_bases.stderr or not re.fullmatch(rb"[0-9a-f]{40}\r?\n", merge_bases.stdout):
        raise ValueError("pull-request diff requires a unique merge base")
    merge_base = merge_bases.stdout.decode("ascii").strip()
    return _diff_paths(target_root, merge_base, head, dependency_only=False)


def _diff_paths(target_root: Path, merge_base: str, head: str, *, dependency_only: bool) -> list[str]:
    completed = _bounded_git(
        [
            *_GIT,
            "-c",
            "diff.renameLimit=5000",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            *(["--raw", "--no-abbrev"] if dependency_only else ["--name-status"]),
            "-z",
            "--find-renames=50%",
            "--find-copies=50%",
            "--find-copies-harder",
            "--diff-filter=ACDMRTUXB",
            merge_base,
            head,
            "--",
        ],
        cwd=target_root,
        timeout=40,
        stdout_limit=MAX_DIFF_BYTES,
    )
    completed.check_returncode()
    if completed.stderr:
        raise ValueError("Git did not produce a complete pull-request diff")
    fields = completed.stdout.split(b"\0")
    if not fields or fields[-1] != b"":
        raise ValueError("pull-request diff output is malformed")
    fields.pop()
    seen: set[str] = set()
    index = 0
    while index < len(fields):
        try:
            status = fields[index].decode("ascii")
        except UnicodeDecodeError as error:
            raise ValueError("pull-request diff status is malformed") from error
        index += 1
        if dependency_only:
            operation = _dependency_status(status)
            if operation is None:
                return []
            status = operation
        elif not re.fullmatch(r"[ACDMRTUXB](?:[0-9]{1,3})?", status):
            raise ValueError("pull-request diff status is malformed")
        path_count = 2 if status[0] in {"C", "R"} else 1
        if index + path_count > len(fields):
            raise ValueError("pull-request diff paths are malformed")
        for raw_path in fields[index : index + path_count]:
            try:
                path = raw_path.decode("utf-8")
            except UnicodeDecodeError as error:
                raise ValueError("pull-request diff path is not UTF-8") from error
            if any(component in {"", ".", ".."} for component in path.split("/")) or any(
                character in path for character in "\\\r\n"
            ):
                raise ValueError("pull-request diff path is unsafe")
            seen.add(path)
            if len(seen) > MAX_CHANGED_PATHS:
                raise ValueError("pull-request diff has too many changed paths")
        index += path_count
    return sorted(seen)


def _read_event_json(path: Path) -> dict[str, Any]:
    """Read one bounded regular event payload without following links or duplicate keys."""
    if not hasattr(os, "O_NOFOLLOW"):
        try:
            pre = path.lstat()
        except OSError as error:
            raise ValueError("event payload is unavailable") from error
        if path.is_symlink() or not stat.S_ISREG(pre.st_mode):
            raise ValueError("event payload is not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError("event payload is unavailable") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("event payload is not a regular file")
        if metadata.st_size > MAX_EVENT_BYTES:
            raise ValueError("event payload is oversized")
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_EVENT_BYTES:
            chunk = os.read(descriptor, min(65_536, MAX_EVENT_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_EVENT_BYTES:
            raise ValueError("event payload is oversized")
        if total != metadata.st_size:
            raise ValueError("event payload changed during read")
        raw = b"".join(chunks)
    finally:
        os.close(descriptor)

    class _DuplicateKeyError(ValueError):
        pass

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise _DuplicateKeyError("event payload repeats a JSON key")
        return result

    def bounded_int(text: str) -> int:
        if len(text.lstrip("-")) > MAX_JSON_INT_DIGITS:
            raise ValueError("event payload integer exceeds digit limit")
        return int(text)

    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_int=bounded_int)
    except _DuplicateKeyError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise ValueError("event payload is malformed") from error
    return _mapping(parsed, "event")


def _append_github_output(path: Path, lines: list[str]) -> None:
    """Append validated output lines to one regular non-symlink step-private file.

    On POSIX runners, O_NOFOLLOW refuses symlink races atomically and an exclusive
    advisory flock serializes stat, append, and rollback truncation against cooperating
    writers. On platforms without O_NOFOLLOW, new files use O_CREAT | O_EXCL and existing
    files verify (st_dev, st_ino) against preliminary lstat metadata (best-effort on a
    platform lacking kernel O_NOFOLLOW), assuming single-writer step ownership.
    """
    pre: os.stat_result | None = None
    has_nofollow = hasattr(os, "O_NOFOLLOW")
    if not has_nofollow:
        try:
            pre = path.lstat()
        except FileNotFoundError:
            pre = None
        except OSError as error:
            raise ValueError("merge-gate output path is unavailable") from error
        if pre is not None and (path.is_symlink() or not stat.S_ISREG(pre.st_mode)):
            raise ValueError("merge-gate output path is not a regular file")
    flags = (
        os.O_WRONLY
        | os.O_APPEND
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    if has_nofollow:
        flags |= os.O_CREAT
    elif pre is None:
        flags |= os.O_CREAT | os.O_EXCL
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as error:
        raise ValueError("merge-gate output path is unavailable") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("merge-gate output path is not a regular file")
        if pre is not None and (metadata.st_dev, metadata.st_ino) != (pre.st_dev, pre.st_ino):
            raise ValueError("merge-gate output path changed during open")
        if fcntl is not None:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            metadata = os.fstat(descriptor)
        original_size = metadata.st_size
        encoded = "".join(lines).encode("utf-8")
        view = memoryview(encoded)
        try:
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise ValueError("merge-gate output write failed")
                view = view[written:]
        except Exception:
            with contextlib.suppress(OSError):
                os.ftruncate(descriptor, original_size)
            raise
    finally:
        os.close(descriptor)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--event-path", type=Path, required=True)
    parser.add_argument("--event-name", required=True)
    parser.add_argument("--workflow-repository", required=True)
    parser.add_argument("--workflow-sha", required=True)
    parser.add_argument("--workflow-ref", required=True)
    parser.add_argument("--workflow-file-path", required=True)
    parser.add_argument("--default-profile", required=True)
    parser.add_argument("--target-root", type=Path)
    parser.add_argument("--github-output", type=Path, required=True)
    args = parser.parse_args()
    event = _read_event_json(args.event_path)
    context = {
        "event_name": args.event_name,
        "runtime": {
            name: os.environ.get(name)
            for name in (
                "GITHUB_ACTOR",
                "GITHUB_ACTOR_ID",
                "GITHUB_TRIGGERING_ACTOR",
                "GITHUB_REPOSITORY",
                "GITHUB_REPOSITORY_ID",
                "GITHUB_REF",
                "GITHUB_RUN_ID",
                "GITHUB_RUN_ATTEMPT",
            )
        },
        "event": event,
        "workflow_repository": args.workflow_repository,
        "workflow_sha": args.workflow_sha,
        "workflow_ref": args.workflow_ref,
        "workflow_file_path": args.workflow_file_path,
        "default_profile": args.default_profile,
    }
    if args.target_root is not None:
        context["changed_files"] = _changed_files(args.target_root, args.event_name, event)
        if args.event_name == "pull_request":
            # The target checkout is the PR head, not GitHub's temporary merge ref.
            checkout = _bounded_git(
                ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", "rev-parse", "--verify", "HEAD^{commit}"],
                cwd=args.target_root,
                timeout=10,
                stdout_limit=128,
            )
            if not checkout.returncode and not checkout.stderr and re.fullmatch(rb"[0-9a-f]{40}\r?\n", checkout.stdout):
                context["checked_out_sha"] = checkout.stdout[:40].decode("ascii")
    result = evaluate(context)
    keys = (
        "head_sha",
        "base_sha",
        "profile",
        "concurrency_group",
        "admitted",
        "blocker",
        "draft",
        "native",
        "deterministic_status",
        "security_status",
        "security_extension_status",
        "coverage_status",
        "security_reason",
        "coverage_reason",
        "dependabot_scope_digest",
    )
    lines: list[str] = []
    for key in keys:
        value = result[key]
        if isinstance(value, bool):
            text = str(value).lower()
        elif isinstance(value, str):
            text = value
        else:
            raise ValueError(f"merge-gate output field {key} is malformed")
        if "\n" in text or "\r" in text:
            raise ValueError(f"merge-gate output field {key} contains a line break")
        lines.append(f"{key}={text}\n")
    _append_github_output(args.github_output, lines)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
