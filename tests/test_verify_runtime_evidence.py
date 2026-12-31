from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_runtime_evidence.py"


def load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("verify_runtime_evidence_hardening", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _git(repo: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    return subprocess.check_output(
        ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "-c", "core.autocrlf=false", *args],
        cwd=repo,
        env=env,
        text=True,
    ).strip()


def test_json_and_regular_reader_reject_constants_hardlinks_reparse_and_swaps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()

    nan_file = tmp_path / "nan.json"
    nan_file.write_text('{"value": NaN}', encoding="utf-8")
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        module._json(nan_file)

    deep_file = tmp_path / "deep.json"
    deep_file.write_text("[" * 10_000 + "]" * 10_000, encoding="utf-8")
    with pytest.raises(ValueError, match="malformed"):
        module._json(deep_file)

    valid = tmp_path / "ok.json"
    valid.write_text('{"ok": true}', encoding="utf-8")
    assert module._json(valid) == {"ok": True}

    hardlink = tmp_path / "hardlink.json"
    os.link(valid, hardlink)
    with pytest.raises(ValueError, match="missing or oversized"):
        module._json(valid)
    hardlink.unlink()

    with monkeypatch.context() as patch:
        patch.setattr(
            module.pathlib.Path,
            "is_symlink",
            lambda _self: (_ for _ in ()).throw(PermissionError("denied")),
        )
        with pytest.raises(ValueError, match="is missing"):
            module._json(valid)

    with monkeypatch.context() as patch:
        patch.setattr(module, "_is_reparse_point", lambda _meta: True)
        with pytest.raises(ValueError, match="missing or oversized"):
            module._json(valid)

    with monkeypatch.context() as patch:
        patch.setattr(module.os.path, "samestat", lambda _a, _b: False)
        with pytest.raises(ValueError, match="missing or oversized"):
            module._json(valid)

    if not hasattr(os, "O_NOFOLLOW"):
        real_lstat = os.lstat

        def zero_inode(path: Path) -> Any:
            result = real_lstat(path)
            return type(
                "ZeroInoStat",
                (),
                {
                    "st_mode": result.st_mode,
                    "st_ino": 0,
                    "st_dev": result.st_dev,
                    "st_nlink": result.st_nlink,
                    "st_size": result.st_size,
                    "st_file_attributes": getattr(result, "st_file_attributes", 0),
                },
            )()

        with monkeypatch.context() as patch:
            patch.setattr(module.os, "lstat", zero_inode)
            with pytest.raises(ValueError, match="non-symlink regular file"):
                module._json(valid)

    if sys.platform != "win32":
        symlink = tmp_path / "sym.json"
        symlink.symlink_to(valid)
        with pytest.raises(ValueError, match="missing or oversized"):
            module._json(symlink)


def test_validate_bundle_rejects_reparse_point_root_and_entry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    item = evidence / "runtime-not-applicable.json"
    item.write_text('{"profile":"baseline","reason":"no runtime tests","status":"not-applicable"}', encoding="utf-8")

    with monkeypatch.context() as patch:
        patch.setattr(module, "_is_reparse_point", lambda _meta: True)
        with pytest.raises(ValueError, match="directory is missing"):
            module.validate_bundle(evidence, module.BASELINE_EVIDENCE_FILES)

    calls = 0

    def second_is_reparse(_meta: object) -> bool:
        nonlocal calls
        calls += 1
        return calls >= 2

    with monkeypatch.context() as patch:
        patch.setattr(module, "_is_reparse_point", second_is_reparse)
        with pytest.raises(ValueError, match="non-regular entry"):
            module.validate_bundle(evidence, module.BASELINE_EVIDENCE_FILES)

    with monkeypatch.context() as patch:
        patch.setattr(
            module.pathlib.Path,
            "resolve",
            lambda _self, strict=False: (_ for _ in ()).throw(PermissionError("denied")),
        )
        with pytest.raises(ValueError, match="directory is unavailable"):
            module.validate_bundle(evidence, module.BASELINE_EVIDENCE_FILES)

    with monkeypatch.context() as patch:
        patch.setattr(
            module.os,
            "scandir",
            lambda _root: (_ for _ in ()).throw(PermissionError("denied")),
        )
        with pytest.raises(ValueError, match="directory is unavailable"):
            module.validate_bundle(evidence, module.BASELINE_EVIDENCE_FILES)


def test_load_node_policy_from_base_hardens_git_and_handles_dangling_or_reparse_targets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    _git(tmp_path, "init", "-q")
    policy_path = tmp_path / ".github" / "ci-platform-node-test-policy.json"
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    test_file = tmp_path / "tests" / "unit" / "sample.test.mjs"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text("console.log('ok');\n", encoding="utf-8")
    policy_payload = {
        "adapter": "node-test",
        "test_files": ["tests/unit/sample.test.mjs"],
        "unexpected_skip_policy": "fail",
        "version": 1,
    }
    policy_path.write_text(json.dumps(policy_payload), encoding="utf-8")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    base_sha = _git(tmp_path, "rev-parse", "HEAD")
    tree_sha = _git(tmp_path, "rev-parse", "HEAD^{tree}")

    monkeypatch.setenv("GIT_DIR", str(ROOT / ".git"))
    assert module.load_node_policy_from_base(tmp_path, base_sha) == policy_payload

    with pytest.raises(ValueError, match="unavailable"):
        module.load_node_policy_from_base(tmp_path, tree_sha)

    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_NODE_POLICY_BYTES", 10)
        with pytest.raises(ValueError, match="oversized"):
            module.load_node_policy_from_base(tmp_path, base_sha)

    with monkeypatch.context() as patch:
        patch.setattr(module, "_is_reparse_point", lambda _meta: True)
        with pytest.raises(ValueError, match="absent or non-regular"):
            module.load_node_policy_from_base(tmp_path, base_sha)

    if sys.platform != "win32":
        test_file.unlink()
        test_file.symlink_to(tmp_path / "missing-target.mjs")
        with pytest.raises(ValueError, match="absent or non-regular"):
            module.load_node_policy_from_base(tmp_path, base_sha)
        test_file.unlink()
        test_file.write_text("console.log('ok');\n", encoding="utf-8")

    blob_oid = _git(tmp_path, "rev-parse", f"{base_sha}:.github/ci-platform-node-test-policy.json")
    _git(tmp_path, "update-index", "--cacheinfo", f"120000,{blob_oid},.github/ci-platform-node-test-policy.json")
    _git(tmp_path, "commit", "-qm", "symlink node policy")
    symlink_sha = _git(tmp_path, "rev-parse", "HEAD")
    with pytest.raises(ValueError, match="regular tracked file"):
        module.load_node_policy_from_base(tmp_path, symlink_sha)

    for error in (PermissionError("denied"), RuntimeError("Symlink loop")):
        with monkeypatch.context() as patch:
            patch.setattr(
                module.pathlib.Path,
                "resolve",
                lambda _self, strict=False, err=error: (_ for _ in ()).throw(err),
            )
            with pytest.raises(ValueError, match="unavailable"):
                module.load_node_policy_from_base(tmp_path, base_sha)


def test_pester_paths_and_platform_checkout_strip_git_env_and_require_commits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    _git(tmp_path, "init", "-q")
    test_file = tmp_path / "tests" / "Sample.Tests.ps1"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text("Describe 'x' {}\n", encoding="utf-8")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    head = _git(tmp_path, "rev-parse", "HEAD")
    tree = _git(tmp_path, "rev-parse", "HEAD^{tree}")

    monkeypatch.setenv("GIT_DIR", str(ROOT / ".git"))
    assert module._pester_paths(tmp_path, head) == {"tests/Sample.Tests.ps1"}
    subdir = tmp_path / "nested" / "dir"
    subdir.mkdir(parents=True)
    assert module._pester_paths(subdir, head) == {"tests/Sample.Tests.ps1"}
    module.verify_platform_checkout(tmp_path, head)

    def fake_tree_git(_root: Path, *args: str) -> bytes:
        if args == ("rev-parse", "HEAD"):
            return head.encode("ascii")
        if args[:2] == ("cat-file", "-t"):
            return b"tree\n"
        if args and args[0] == "status":
            return b""
        raise AssertionError(f"unexpected git args: {args}")

    with monkeypatch.context() as patch:
        patch.setattr(module, "_git", fake_tree_git)
        with pytest.raises(ValueError, match="workflow revision"):
            module.verify_platform_checkout(tmp_path, head)

    with pytest.raises(ValueError, match="invalid Pester revision"):
        module._pester_paths(tmp_path, tree)

    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_PESTER_TREE_BYTES", 8)
        with pytest.raises(ValueError, match="oversized"):
            module._pester_paths(tmp_path, head)

    # Streaming oversized output must stop collecting at max_bytes + 1 and terminate the subprocess.
    stream_state = {"bytes_read": 0, "closed": False, "killed": False, "waited": False}

    class _FakeOversizedStdout:
        def read(self, size: int = -1) -> bytes:
            chunk = b"x" * (size if size > 0 else 65_536)
            stream_state["bytes_read"] += len(chunk)
            if stream_state["bytes_read"] > 200_000:
                raise AssertionError("unbounded buffering exceeded streaming cap")
            return chunk

        def close(self) -> None:
            stream_state["closed"] = True

    class _FakeOversizedPopen:
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            self.stdout = _FakeOversizedStdout()
            self.returncode: int | None = None

        def kill(self) -> None:
            stream_state["killed"] = True
            self.returncode = -9

        def wait(self, timeout: float | None = None) -> int:
            stream_state["waited"] = True
            self.returncode = -9 if self.returncode is None else self.returncode
            return self.returncode

        def poll(self) -> int | None:
            return self.returncode

    real_popen = module.subprocess.Popen

    def fake_oversized_popen(command: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(command, list) and "ls-tree" in command:
            return _FakeOversizedPopen(command, *args, **kwargs)
        return real_popen(command, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_PESTER_TREE_BYTES", 100_000)
        patch.setattr(module.subprocess, "Popen", fake_oversized_popen)
        with pytest.raises(ValueError, match="oversized"):
            module._pester_paths(tmp_path, head)
    assert stream_state["bytes_read"] == 100_001
    assert stream_state["closed"]
    assert stream_state["killed"]
    assert stream_state["waited"]

    # Timer.start() failure still closes stdout, terminates and reaps the subprocess, and normalizes to ValueError.
    timer_fail_state = {"closed": False, "killed": False, "waited": False}

    class _FakeTimerFailStdout:
        def read(self, _size: int = -1) -> bytes:
            raise AssertionError("read must not run after timer start failure")

        def close(self) -> None:
            timer_fail_state["closed"] = True

    class _FakeTimerFailPopen:
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            self.stdout = _FakeTimerFailStdout()
            self.returncode: int | None = None

        def kill(self) -> None:
            timer_fail_state["killed"] = True
            self.returncode = -9

        def wait(self, timeout: float | None = None) -> int:
            timer_fail_state["waited"] = True
            self.returncode = -9 if self.returncode is None else self.returncode
            return self.returncode

    class _FailingTimer:
        def __init__(self, _interval: float, _fn: object) -> None:
            self.daemon = False

        def start(self) -> None:
            raise RuntimeError("can't start new thread")

        def cancel(self) -> None:
            pass

        def is_alive(self) -> bool:
            return False

        def join(self, timeout: float | None = None) -> None:
            raise AssertionError("join must not be called for an unstarted timer")

    def fake_timer_fail_popen(command: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(command, list) and "ls-tree" in command:
            return _FakeTimerFailPopen(command, *args, **kwargs)
        return real_popen(command, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(module.subprocess, "Popen", fake_timer_fail_popen)
        patch.setattr(module.threading, "Timer", _FailingTimer)
        with pytest.raises(ValueError, match="unavailable"):
            module._pester_paths(tmp_path, head)
    assert timer_fail_state == {"closed": True, "killed": True, "waited": True}

    # A first wait timeout during oversized-output cleanup retries kill+wait rather than skipping reap,
    # and persistent wait failures preserve the cleanup failure note on the raised error.
    retry_state = {"kills": 0, "waits": 0, "closed": False}

    class _FakeRetryStdout:
        def read(self, size: int = -1) -> bytes:
            return b"y" * (size if size > 0 else 65_536)

        def close(self) -> None:
            retry_state["closed"] = True

    class _FakeRetryWaitPopen:
        def __init__(self, fail_all: bool) -> None:
            self.stdout = _FakeRetryStdout()
            self.fail_all = fail_all

        def kill(self) -> None:
            retry_state["kills"] += 1

        def wait(self, timeout: float | None = None) -> int:
            retry_state["waits"] += 1
            if self.fail_all or retry_state["waits"] == 1:
                raise subprocess.TimeoutExpired(["git"], timeout or 5)
            return -9

    def fake_retry_popen(fail_all: bool) -> Any:
        def _factory(command: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(command, list) and "ls-tree" in command:
                return _FakeRetryWaitPopen(fail_all=fail_all)
            return real_popen(command, *args, **kwargs)

        return _factory

    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_PESTER_TREE_BYTES", 8)
        patch.setattr(module.subprocess, "Popen", fake_retry_popen(fail_all=False))
        with pytest.raises(ValueError, match="oversized") as exc_info:
            module._pester_paths(tmp_path, head)
    assert retry_state == {"kills": 2, "waits": 2, "closed": True}
    assert not getattr(exc_info.value, "__notes__", [])

    retry_state.update({"kills": 0, "waits": 0, "closed": False})
    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_PESTER_TREE_BYTES", 8)
        patch.setattr(module.subprocess, "Popen", fake_retry_popen(fail_all=True))
        with pytest.raises(ValueError, match="oversized") as exc_info:
            module._pester_paths(tmp_path, head)
    assert retry_state == {"kills": 3, "waits": 2, "closed": True}
    assert any("git subprocess cleanup failed" in note for note in getattr(exc_info.value, "__notes__", []))

    with monkeypatch.context() as patch:
        patch.setattr(
            module,
            "_git_bounded_stdout",
            lambda _root, *_args, **_kw: b"100644 blob " + b"a" * 40 + b"\ttests/Sample.Tests.ps1",
        )
        with pytest.raises(ValueError, match="truncated"):
            module._pester_paths(tmp_path, head)

    def missing_ls_tree_popen(command: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(command, list) and "ls-tree" in command:
            raise FileNotFoundError("git missing")
        return real_popen(command, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(module.subprocess, "Popen", missing_ls_tree_popen)
        with pytest.raises(ValueError, match="unavailable"):
            module._pester_paths(tmp_path, head)

    with monkeypatch.context() as patch:
        patch.setattr(
            module.subprocess,
            "check_output",
            lambda *_a, **_kw: (_ for _ in ()).throw(FileNotFoundError("git missing")),
        )
        with pytest.raises(ValueError, match="unavailable"):
            module._pester_paths(tmp_path, head)
        with pytest.raises(ValueError, match="workflow revision"):
            module.verify_platform_checkout(tmp_path, head)


def test_verify_attestation_hashes_payload_via_bounded_regular_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    payload_file = evidence / "runtime-not-applicable.json"
    payload_bytes = b'{"profile":"baseline","reason":"no runtime tests","status":"not-applicable"}'
    payload_file.write_bytes(payload_bytes)
    attestation = {
        "base_sha": "a" * 40,
        "evidence_sha256": {"runtime-not-applicable.json": hashlib.sha256(payload_bytes).hexdigest()},
        "head_sha": "b" * 40,
        "image_digest": module.NO_RUNTIME_IMAGE_DIGEST,
        "platform_sha": "c" * 40,
        "policy_digest": "d" * 64,
        "profile": "baseline",
        "schema_version": 2,
        "status": "captured-after-target-exit",
        "workflow_attempt": 1,
        "workflow_identity": {"event_name": "pull_request", "repository_id": "123", "run_id": "456"},
    }
    (evidence / "runtime-attestation.json").write_text(json.dumps(attestation), encoding="utf-8")

    # 1. Valid payload succeeds and returns the bound image digest.
    assert (
        module.verify_attestation(
            evidence,
            module.BASELINE_EVIDENCE_FILES,
            profile="baseline",
            base_sha="a" * 40,
            head_sha="b" * 40,
            platform_sha="c" * 40,
            workflow_attempt=1,
            workflow_identity=attestation["workflow_identity"],
            policy_digest="d" * 64,
        )
        == module.NO_RUNTIME_IMAGE_DIGEST
    )

    # 2. Pass directory and attestation checks, then fail descriptor identity on the payload read.
    payload_ino = payload_file.lstat().st_ino
    payload_failed = False
    real_samestat = module.os.path.samestat

    def fail_on_payload(left: Any, right: Any) -> bool:
        nonlocal payload_failed
        if getattr(left, "st_ino", None) == payload_ino or getattr(right, "st_ino", None) == payload_ino:
            payload_failed = True
            return False
        return real_samestat(left, right)

    with monkeypatch.context() as patch:
        patch.setattr(module.os.path, "samestat", fail_on_payload)
        with pytest.raises(ValueError, match=r"runtime-not-applicable\.json"):
            module.verify_attestation(
                evidence,
                module.BASELINE_EVIDENCE_FILES,
                profile="baseline",
                base_sha="a" * 40,
                head_sha="b" * 40,
                platform_sha="c" * 40,
                workflow_attempt=1,
                workflow_identity=attestation["workflow_identity"],
                policy_digest="d" * 64,
            )
    assert payload_failed

    # 3. Tampered payload fails with a digest mismatch after bounded reading.
    payload_file.write_bytes(b'{"profile":"baseline","reason":"tampered","status":"not-applicable"}')
    with pytest.raises(ValueError, match="runtime evidence digest mismatch"):
        module.verify_attestation(
            evidence,
            module.BASELINE_EVIDENCE_FILES,
            profile="baseline",
            base_sha="a" * 40,
            head_sha="b" * 40,
            platform_sha="c" * 40,
            workflow_attempt=1,
            workflow_identity=attestation["workflow_identity"],
            policy_digest="d" * 64,
        )


def test_verify_node_evidence_reads_tap_via_bounded_regular_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    evidence = tmp_path / "node-evidence"
    evidence.mkdir()
    policy = {
        "adapter": "node-test",
        "test_files": ["tests/sample.test.mjs"],
        "unexpected_skip_policy": "fail",
        "version": 1,
    }
    counts = {"failed": 0, "passed": 1, "skipped": 0, "tests": 1, "todo": 0}
    summary = {
        "adapter": "node-test",
        "per_file": {"tests/sample.test.mjs": counts},
        "schema_version": 1,
        "status": "passed",
        "test_files": ["tests/sample.test.mjs"],
        "totals": counts,
    }
    (evidence / "node-test-summary.json").write_text(json.dumps(summary), encoding="utf-8")
    (evidence / "node-test.tap").write_text(
        "### tests/sample.test.mjs\n# tests 1\n# pass 1\n# fail 0\n# skipped 0\n# todo 0\n",
        encoding="utf-8",
    )

    module.verify_node_evidence(evidence, policy)

    # Pass directory and summary checks, then fail descriptor identity on the TAP read.
    tap_ino = (evidence / "node-test.tap").lstat().st_ino
    tap_failed = False
    real_samestat = module.os.path.samestat

    def fail_on_tap(left: Any, right: Any) -> bool:
        nonlocal tap_failed
        if getattr(left, "st_ino", None) == tap_ino or getattr(right, "st_ino", None) == tap_ino:
            tap_failed = True
            return False
        return real_samestat(left, right)

    with monkeypatch.context() as patch:
        patch.setattr(module.os.path, "samestat", fail_on_tap)
        with pytest.raises(ValueError, match="Node TAP evidence"):
            module.verify_node_evidence(evidence, policy)
    assert tap_failed


def test_main_normalizes_checkout_head_lookup_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    monkeypatch.setattr(module.sys, "flags", type("Flags", (), {"isolated": True})())
    monkeypatch.setattr(
        module.sys,
        "argv",
        [
            "verify_runtime_evidence.py",
            "--root",
            str(tmp_path),
            "--evidence-dir",
            str(tmp_path),
            "--profile",
            "baseline",
            "--base-sha",
            "a" * 40,
            "--head-sha",
            "b" * 40,
            "--platform-sha",
            "c" * 40,
            "--workflow-attempt",
            "1",
            "--coverage-output",
            str(tmp_path / "cov.json"),
        ],
    )
    monkeypatch.setenv("GITHUB_REPOSITORY_ID", "123")
    monkeypatch.setenv("GITHUB_RUN_ID", "456")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setattr(module, "verify_platform_checkout", lambda _root, _sha: None)
    monkeypatch.setattr(
        module,
        "_git",
        lambda *_a, **_kw: (_ for _ in ()).throw(FileNotFoundError("git missing")),
    )
    with pytest.raises(ValueError, match="checkout HEAD is unavailable"):
        module.main()

    monkeypatch.setattr(
        module,
        "_git",
        lambda _root, *args: (b"b" * 40) if args == ("rev-parse", "HEAD") else b"tree\n",
    )
    with pytest.raises(ValueError, match="does not match runtime provenance"):
        module.main()


def test_read_regular_file_closes_descriptor_and_normalizes_close_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    valid = tmp_path / "data.json"
    valid.write_text('{"ok": true}', encoding="utf-8")

    # Premature EOF returning fewer bytes than metadata.st_size fails closed.
    read_calls = 0

    def short_read(_fd: int, _n: int) -> bytes:
        nonlocal read_calls
        read_calls += 1
        return b'{"ok"' if read_calls == 1 else b""

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "read", short_read)
        with pytest.raises(ValueError, match="truncated or modified"):
            module._json(valid)

    closed: list[int] = []
    real_close = module.os.close

    def track_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "read", lambda _fd, _n: (_ for _ in ()).throw(OSError("io fail")))
        patch.setattr(module.os, "close", track_close)
        with pytest.raises(ValueError, match="is missing"):
            module._json(valid)
    assert len(closed) == 1

    def failing_close(fd: int) -> None:
        real_close(fd)
        raise OSError("close fail")

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "close", failing_close)
        with pytest.raises(ValueError, match="is missing"):
            module._json(valid)

    with monkeypatch.context() as patch:
        patch.setattr(module.os.path, "samestat", lambda _a, _b: False)
        patch.setattr(module.os, "close", failing_close)
        with pytest.raises(ValueError, match="missing or oversized"):
            module._json(valid)


def test_validate_bundle_rejects_native_windows_ntfs_junction(tmp_path: Path) -> None:
    if sys.platform != "win32":
        return
    module = load_module()
    real_dir = tmp_path / "real_evidence"
    real_dir.mkdir()
    (real_dir / "runtime-not-applicable.json").write_text(
        '{"profile":"baseline","reason":"no runtime tests","status":"not-applicable"}',
        encoding="utf-8",
    )
    junction = tmp_path / "junction_evidence"
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(real_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    try:
        with pytest.raises(ValueError, match="directory is missing"):
            module.validate_bundle(junction, module.BASELINE_EVIDENCE_FILES)
    finally:
        if junction.exists():
            os.rmdir(junction)


def test_validate_bundle_scans_incrementally_and_normalizes_scandir_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    evidence = tmp_path / "evidence"
    evidence.mkdir()

    class _FakeEntry:
        def __init__(self, name: str) -> None:
            self.name = name

    class _LazyScandir:
        def __init__(self) -> None:
            self.closed = False
            self.step = 0

        def __enter__(self) -> _LazyScandir:
            return self

        def __exit__(self, *_exc: object) -> None:
            self.closed = True

        def __iter__(self) -> _LazyScandir:
            return self

        def __next__(self) -> _FakeEntry:
            self.step += 1
            if self.step == 1:
                return _FakeEntry("unexpected.txt")
            raise AssertionError("validate_bundle must fail on the first unexpected entry without scanning further")

    scanner = _LazyScandir()
    with monkeypatch.context() as patch:
        patch.setattr(module.os, "scandir", lambda _root: scanner)
        with pytest.raises(ValueError, match="closed allowlist"):
            module.validate_bundle(evidence, module.BASELINE_EVIDENCE_FILES)
    assert scanner.closed
    assert scanner.step == 1

    with monkeypatch.context() as patch:
        patch.setattr(
            module.os,
            "scandir",
            lambda _root: (_ for _ in ()).throw(PermissionError("denied")),
        )
        with pytest.raises(ValueError, match="directory is unavailable"):
            module.validate_bundle(evidence, module.BASELINE_EVIDENCE_FILES)


def test_main_validates_and_attests_single_payload_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    payload_bytes = b'{"profile":"baseline","reason":"no runtime tests","status":"not-applicable"}'
    payload_path = evidence / "runtime-not-applicable.json"
    payload_path.write_bytes(payload_bytes)
    attestation = {
        "base_sha": "a" * 40,
        "evidence_sha256": {"runtime-not-applicable.json": hashlib.sha256(payload_bytes).hexdigest()},
        "head_sha": "b" * 40,
        "image_digest": module.NO_RUNTIME_IMAGE_DIGEST,
        "platform_sha": "c" * 40,
        "policy_digest": hashlib.sha256(b"baseline-runtime-not-applicable-v1\n").hexdigest(),
        "profile": "baseline",
        "schema_version": 2,
        "status": "captured-after-target-exit",
        "workflow_attempt": 1,
        "workflow_identity": {"event_name": "pull_request", "repository_id": "123", "run_id": "456"},
    }
    (evidence / "runtime-attestation.json").write_text(json.dumps(attestation), encoding="utf-8")

    read_counts: dict[str, int] = {}
    real_read = module._read_regular_file

    def track_and_mutate(path: Path, **kwargs: Any) -> bytes:
        read_counts[path.name] = read_counts.get(path.name, 0) + 1
        raw = real_read(path, **kwargs)
        if path.name == "runtime-not-applicable.json":
            # Mutate the file on disk immediately after the single snapshot read; neither
            # semantic validation nor attestation hashing may reopen the mutated file.
            path.write_bytes(b'{"profile":"baseline","reason":"mutated","status":"not-applicable"}')
        return raw

    monkeypatch.setattr(module.sys, "flags", type("Flags", (), {"isolated": True})())
    monkeypatch.setattr(
        module.sys,
        "argv",
        [
            "verify_runtime_evidence.py",
            "--root",
            str(tmp_path),
            "--evidence-dir",
            str(evidence),
            "--profile",
            "baseline",
            "--base-sha",
            "a" * 40,
            "--head-sha",
            "b" * 40,
            "--platform-sha",
            "c" * 40,
            "--workflow-attempt",
            "1",
            "--coverage-output",
            str(tmp_path / "cov.json"),
        ],
    )
    monkeypatch.setenv("GITHUB_REPOSITORY_ID", "123")
    monkeypatch.setenv("GITHUB_RUN_ID", "456")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setattr(module, "verify_platform_checkout", lambda _root, _sha: None)
    monkeypatch.setattr(
        module,
        "_git",
        lambda _root, *args: (b"b" * 40) if args == ("rev-parse", "HEAD") else b"commit\n",
    )
    monkeypatch.setattr(module, "_read_regular_file", track_and_mutate)
    assert module.main() == 0
    assert read_counts == {"runtime-not-applicable.json": 1, "runtime-attestation.json": 1}

    # Passing a mutated snapshot whose bytes differ from the attestation digest must fail closed,
    # and supplying payload without attestation_bytes is rejected as an incomplete snapshot.
    att_raw = (evidence / "runtime-attestation.json").read_bytes()
    mutated_snapshot = {
        "runtime-not-applicable.json": b'{"profile":"baseline","reason":"tampered","status":"not-applicable"}'
    }
    with pytest.raises(ValueError, match="snapshot is incomplete"):
        module.verify_attestation(
            evidence,
            module.BASELINE_EVIDENCE_FILES,
            profile="baseline",
            base_sha="a" * 40,
            head_sha="b" * 40,
            platform_sha="c" * 40,
            workflow_attempt=1,
            workflow_identity=attestation["workflow_identity"],
            policy_digest=attestation["policy_digest"],
            payload=mutated_snapshot,
        )
    with pytest.raises(ValueError, match="digest mismatch"):
        module.verify_attestation(
            evidence,
            module.BASELINE_EVIDENCE_FILES,
            profile="baseline",
            base_sha="a" * 40,
            head_sha="b" * 40,
            platform_sha="c" * 40,
            workflow_attempt=1,
            workflow_identity=attestation["workflow_identity"],
            policy_digest=attestation["policy_digest"],
            payload=mutated_snapshot,
            attestation_bytes=att_raw,
        )

    # An evidence directory missing runtime-attestation.json fails closed at initial snapshot inventory.
    (evidence / "runtime-attestation.json").unlink()
    with pytest.raises(ValueError, match="closed allowlist"):
        module._snapshot_bundle(evidence, module.BASELINE_EVIDENCE_FILES)


def test_main_python_profile_stages_attested_coverage_json_and_xml_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    evidence = tmp_path / "py_evidence"
    evidence.mkdir()
    base_sha = "a" * 40
    head_sha = "b" * 40
    platform_sha = "c" * 40
    policy = {
        "disabled_plugins": [],
        "marker_exclusions": [],
        "protected_support_files": [],
        "registered_markers": [],
        "test_roots": ["tests"],
    }
    policy_digest = "d" * 64
    coverage_json = b'{"files": {}, "totals": {"percent_covered": 100.0}}'
    coverage_xml = b'<?xml version="1.0" ?><coverage></coverage>'
    junit_xml = (
        b'<testsuite tests="1" errors="0" failures="0" skipped="0">'
        b'<testcase classname="tests.test_ok" name="test_ok"/></testsuite>'
    )
    policy_summary = json.dumps(
        {
            "base_sha": base_sha,
            "critical_command": [],
            "disabled_plugins": [],
            "full_command": ["pytest"],
            "marker_exclusions": [],
            "policy_digest": policy_digest,
            "profile": "python",
            "protected_support_files": [],
            "registered_markers": [],
            "status": "passed",
            "test_counts": {"errors": 0, "failures": 0, "skipped": 0, "tests": 1},
            "test_roots": ["tests"],
            "unexpected_skip_policy": "fail",
        }
    ).encode("utf-8")
    critical_summary = json.dumps(
        {
            "categories": {},
            "profile": "python",
            "selected_tests": [],
            "status": "not-applicable",
        }
    ).encode("utf-8")
    files = {
        "coverage.json": coverage_json,
        "coverage.xml": coverage_xml,
        "pytest-junit.xml": junit_xml,
        "test-policy-summary.json": policy_summary,
        "critical-safety-summary.json": critical_summary,
    }
    for name, raw in files.items():
        (evidence / name).write_bytes(raw)
    attestation = {
        "base_sha": base_sha,
        "evidence_sha256": {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()},
        "head_sha": head_sha,
        "image_digest": "sha256:" + "e" * 64,
        "platform_sha": platform_sha,
        "policy_digest": policy_digest,
        "profile": "python",
        "schema_version": 2,
        "status": "captured-after-target-exit",
        "workflow_attempt": 1,
        "workflow_identity": {"event_name": "pull_request", "repository_id": "123", "run_id": "456"},
    }
    (evidence / "runtime-attestation.json").write_text(json.dumps(attestation), encoding="utf-8")

    read_counts: dict[str, int] = {}
    real_read = module._read_regular_file

    def track_and_mutate(path: Path, **kwargs: Any) -> bytes:
        read_counts[path.name] = read_counts.get(path.name, 0) + 1
        raw = real_read(path, **kwargs)
        if path.name == "coverage.json":
            path.write_bytes(b'{"mutated": true}')
        elif path.name == "coverage.xml":
            path.write_bytes(b"<mutated/>")
        return raw

    staged_observed: dict[str, bytes] = {}

    def fake_evaluate_run(command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        idx = command.index("--coverage-json")
        staged_json = Path(command[idx + 1])
        staged_xml = staged_json.with_name("coverage.xml")
        assert staged_json.parent != evidence
        staged_observed["coverage.json"] = staged_json.read_bytes()
        staged_observed["coverage.xml"] = staged_xml.read_bytes()
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(module.sys, "flags", type("Flags", (), {"isolated": True})())
    monkeypatch.setattr(
        module.sys,
        "argv",
        [
            "verify_runtime_evidence.py",
            "--root",
            str(tmp_path),
            "--evidence-dir",
            str(evidence),
            "--profile",
            "python",
            "--base-sha",
            base_sha,
            "--head-sha",
            head_sha,
            "--platform-sha",
            platform_sha,
            "--workflow-attempt",
            "1",
            "--coverage-output",
            str(tmp_path / "cov.json"),
        ],
    )
    monkeypatch.setenv("GITHUB_REPOSITORY_ID", "123")
    monkeypatch.setenv("GITHUB_RUN_ID", "456")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setattr(module, "verify_platform_checkout", lambda _root, _sha: None)
    monkeypatch.setattr(module, "_protected_policy", lambda _root, _sha, _prof: (policy, policy_digest))
    monkeypatch.setattr(
        module,
        "_git",
        lambda _root, *args: head_sha.encode("ascii") if args == ("rev-parse", "HEAD") else b"commit\n",
    )
    monkeypatch.setattr(module, "_read_regular_file", track_and_mutate)
    monkeypatch.setattr(module.subprocess, "run", fake_evaluate_run)

    assert module.main() == 0
    assert read_counts == {**{name: 1 for name in files}, "runtime-attestation.json": 1}
    assert staged_observed == {"coverage.json": coverage_json, "coverage.xml": coverage_xml}

    # Combined payload + attestation byte limit matches validate_bundle() in snapshot mode too.
    att_bytes = (evidence / "runtime-attestation.json").read_bytes()
    payload_total = sum(len(raw) for raw in files.values())
    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_BUNDLE_BYTES", payload_total + len(att_bytes) - 1)
        with pytest.raises(ValueError, match="bundle is oversized"):
            module.verify_attestation(
                evidence,
                module.PYTHON_EVIDENCE_FILES,
                profile="python",
                base_sha=base_sha,
                head_sha=head_sha,
                platform_sha=platform_sha,
                workflow_attempt=1,
                workflow_identity=attestation["workflow_identity"],
                policy_digest=policy_digest,
                payload=files,
                attestation_bytes=att_bytes,
            )

    # Restore original payload bytes for staging error-normalization tests.
    for name, raw in files.items():
        (evidence / name).write_bytes(raw)
    monkeypatch.setattr(module, "_read_regular_file", real_read)

    # Replacing the evidence directory between inventory scan and file capture fails closed.
    swapped_evidence = tmp_path / "swapped_evidence"
    swapped_evidence.mkdir()
    backup_evidence = tmp_path / "backup_evidence"
    for name, raw in files.items():
        (swapped_evidence / name).write_bytes(raw)
    (swapped_evidence / "runtime-attestation.json").write_bytes(att_bytes)
    (swapped_evidence / "unexpected.txt").write_bytes(b"sneaky")
    seen_dir_fds: list[int | None] = []
    swapped_dir = False

    def swap_dir_during_capture(path: Path, **kwargs: Any) -> bytes:
        nonlocal swapped_dir
        seen_dir_fds.append(kwargs.get("dir_fd"))
        raw = real_read(path, **kwargs)
        if not swapped_dir and path.name == "runtime-attestation.json":
            swapped_dir = True
            evidence.rename(backup_evidence)
            swapped_evidence.rename(evidence)
        return raw

    try:
        with monkeypatch.context() as patch:
            patch.setattr(module, "_read_regular_file", swap_dir_during_capture)
            with pytest.raises(ValueError, match="directory changed during capture"):
                module._snapshot_bundle(evidence, module.PYTHON_EVIDENCE_FILES)
        if sys.platform == "linux":
            assert module._supports_dir_fd()
        if module._supports_dir_fd():
            assert seen_dir_fds and all(isinstance(fd, int) for fd in seen_dir_fds)
    finally:
        if backup_evidence.exists():
            if evidence.exists():
                evidence.rename(swapped_evidence)
            backup_evidence.rename(evidence)

    with monkeypatch.context() as patch:
        patch.setattr(
            module.tempfile,
            "TemporaryDirectory",
            lambda **_kw: (_ for _ in ()).throw(OSError("temp dir full")),
        )
        with pytest.raises(ValueError, match="verified coverage staging failed"):
            module.main()

    real_write_bytes = module.pathlib.Path.write_bytes
    with monkeypatch.context() as patch:
        patch.setattr(
            module.pathlib.Path,
            "write_bytes",
            lambda self, data: (
                (_ for _ in ()).throw(OSError("disk full"))
                if self.name == "coverage.xml"
                else real_write_bytes(self, data)
            ),
        )
        with pytest.raises(ValueError, match="verified coverage staging failed"):
            module.main()

    real_tempdir = module.tempfile.TemporaryDirectory

    class _CleanupFailTempDir:
        def __init__(self, **kwargs: Any) -> None:
            self._inner = real_tempdir(**kwargs)
            self.name = self._inner.name

        def cleanup(self) -> None:
            self._inner.cleanup()
            raise OSError("cleanup failed")

    with monkeypatch.context() as patch:
        patch.setattr(module.tempfile, "TemporaryDirectory", _CleanupFailTempDir)
        with pytest.raises(ValueError, match="verified coverage staging cleanup failed"):
            module.main()

    # Subprocess failures from evaluate_coverage.py normalize to ValueError while still cleaning up staging.
    for exc, expected_msg in (
        (FileNotFoundError("python missing"), "coverage evaluation could not launch"),
        (subprocess.TimeoutExpired(["evaluate_coverage.py"], 300), "coverage evaluation timed out"),
        (subprocess.CalledProcessError(2, ["evaluate_coverage.py"]), "coverage evaluation failed with exit code 2"),
    ):
        with monkeypatch.context() as patch:
            patch.setattr(
                module.subprocess,
                "run",
                lambda *_a, err=exc, **_kw: (_ for _ in ()).throw(err),
            )
            with pytest.raises(ValueError, match=expected_msg):
                module.main()

    # Simultaneous evaluation failure and temp-directory cleanup failure preserve both diagnostics.
    with monkeypatch.context() as patch:
        patch.setattr(module.tempfile, "TemporaryDirectory", _CleanupFailTempDir)
        patch.setattr(
            module.subprocess,
            "run",
            lambda *_a, **_kw: (_ for _ in ()).throw(subprocess.CalledProcessError(2, ["evaluate_coverage.py"])),
        )
        with pytest.raises(ValueError, match="coverage evaluation failed with exit code 2") as combo_exc:
            module.main()
    assert any(
        "verified coverage staging cleanup failed: cleanup failed" in note
        for note in getattr(combo_exc.value, "__notes__", ())
    )


def test_main_node_profile_validates_and_attests_single_snapshot_and_rejects_empty_tap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    evidence = tmp_path / "node_evidence"
    evidence.mkdir()
    base_sha = "a" * 40
    head_sha = "b" * 40
    platform_sha = "c" * 40
    node_policy = {
        "adapter": "node-test",
        "test_files": ["tests/sample.test.mjs"],
        "unexpected_skip_policy": "fail",
        "version": 1,
    }
    policy_digest = hashlib.sha256(
        (json.dumps(node_policy, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    ).hexdigest()
    summary_bytes = json.dumps(
        {
            "adapter": "node-test",
            "per_file": {
                "tests/sample.test.mjs": {"failed": 0, "passed": 1, "skipped": 0, "tests": 1, "todo": 0},
            },
            "schema_version": 1,
            "status": "passed",
            "test_files": ["tests/sample.test.mjs"],
            "totals": {"failed": 0, "passed": 1, "skipped": 0, "tests": 1, "todo": 0},
        }
    ).encode("utf-8")
    tap_bytes = b"### tests/sample.test.mjs\n# tests 1\n# pass 1\n# fail 0\n# skipped 0\n# todo 0\n"
    (evidence / "node-test-summary.json").write_bytes(summary_bytes)
    (evidence / "node-test.tap").write_bytes(tap_bytes)
    attestation = {
        "base_sha": base_sha,
        "evidence_sha256": {
            "node-test-summary.json": hashlib.sha256(summary_bytes).hexdigest(),
            "node-test.tap": hashlib.sha256(tap_bytes).hexdigest(),
        },
        "head_sha": head_sha,
        "image_digest": module.NODE_IMAGE_DIGEST,
        "platform_sha": platform_sha,
        "policy_digest": policy_digest,
        "profile": "node",
        "schema_version": 2,
        "status": "captured-after-target-exit",
        "workflow_attempt": 1,
        "workflow_identity": {"event_name": "pull_request", "repository_id": "123", "run_id": "456"},
    }
    (evidence / "runtime-attestation.json").write_text(json.dumps(attestation), encoding="utf-8")

    read_counts: dict[str, int] = {}
    real_read = module._read_regular_file

    def track_and_mutate_tap(path: Path, **kwargs: Any) -> bytes:
        read_counts[path.name] = read_counts.get(path.name, 0) + 1
        raw = real_read(path, **kwargs)
        if path.name == "node-test.tap":
            path.write_bytes(b"### tests/sample.test.mjs\n# tests 0\n# pass 0\n# fail 1\n# skipped 0\n# todo 0\n")
        return raw

    monkeypatch.setattr(module.sys, "flags", type("Flags", (), {"isolated": True})())
    monkeypatch.setattr(
        module.sys,
        "argv",
        [
            "verify_runtime_evidence.py",
            "--root",
            str(tmp_path),
            "--evidence-dir",
            str(evidence),
            "--profile",
            "node",
            "--base-sha",
            base_sha,
            "--head-sha",
            head_sha,
            "--platform-sha",
            platform_sha,
            "--workflow-attempt",
            "1",
            "--coverage-output",
            str(tmp_path / "cov.json"),
        ],
    )
    monkeypatch.setenv("GITHUB_REPOSITORY_ID", "123")
    monkeypatch.setenv("GITHUB_RUN_ID", "456")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setattr(module, "verify_platform_checkout", lambda _root, _sha: None)
    monkeypatch.setattr(module, "load_node_policy_from_base", lambda _root, _sha: node_policy)
    monkeypatch.setattr(
        module,
        "_git",
        lambda _root, *args: head_sha.encode("ascii") if args == ("rev-parse", "HEAD") else b"commit\n",
    )
    monkeypatch.setattr(module, "_read_regular_file", track_and_mutate_tap)

    assert module.main() == 0
    assert read_counts == {
        "node-test-summary.json": 1,
        "node-test.tap": 1,
        "runtime-attestation.json": 1,
    }

    # Empty TAP content in snapshot mode fails closed.
    with pytest.raises(ValueError, match="Node TAP evidence is empty or oversized"):
        module.verify_node_evidence(
            evidence,
            node_policy,
            payload={"node-test-summary.json": summary_bytes, "node-test.tap": b""},
        )


def test_main_powershell_and_critical_ml_validate_and_attest_single_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    base_sha = "a" * 40
    head_sha = "b" * 40
    platform_sha = "c" * 40

    # PowerShell snapshot mode reads pester-results.xml and runtime-attestation.json exactly once.
    ps_evidence = tmp_path / "ps_evidence"
    ps_evidence.mkdir()
    inventory = ["tests/Sample.Tests.ps1"]
    pester_xml = (
        b'<testsuites name="Pester" tests="1" errors="0" failures="0" disabled="0">'
        b'<testsuite name="/workspace/target/tests/Sample.Tests.ps1" '
        b'package="/workspace/target/tests/Sample.Tests.ps1" tests="1" errors="0" '
        b'failures="0" skipped="0" disabled="0">'
        b'<properties><property name="framework-version" value="5.7.1"/></properties>'
        b'<testcase classname="/workspace/target/tests/Sample.Tests.ps1" name="ok" status="Passed"/>'
        b"</testsuite></testsuites>"
    )
    (ps_evidence / "pester-results.xml").write_bytes(pester_xml)
    ps_policy_digest = hashlib.sha256(
        (
            json.dumps(
                {"adapter": "pester-all-tests-v1", "files": inventory, "sha256": module.PESTER_SHA256},
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
    ).hexdigest()
    ps_att = {
        "base_sha": base_sha,
        "evidence_sha256": {"pester-results.xml": hashlib.sha256(pester_xml).hexdigest()},
        "head_sha": head_sha,
        "image_digest": module.POWERSHELL_IMAGE_DIGEST,
        "platform_sha": platform_sha,
        "policy_digest": ps_policy_digest,
        "profile": "powershell",
        "schema_version": 2,
        "status": "captured-after-target-exit",
        "workflow_attempt": 1,
        "workflow_identity": {"event_name": "pull_request", "repository_id": "123", "run_id": "456"},
    }
    (ps_evidence / "runtime-attestation.json").write_text(json.dumps(ps_att), encoding="utf-8")

    ps_reads: dict[str, int] = {}
    real_read = module._read_regular_file

    def track_ps(path: Path, **kwargs: Any) -> bytes:
        ps_reads[path.name] = ps_reads.get(path.name, 0) + 1
        raw = real_read(path, **kwargs)
        if path.name == "pester-results.xml":
            path.write_bytes(b"<mutated/>")
        return raw

    monkeypatch.setattr(module.sys, "flags", type("Flags", (), {"isolated": True})())
    monkeypatch.setenv("GITHUB_REPOSITORY_ID", "123")
    monkeypatch.setenv("GITHUB_RUN_ID", "456")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setattr(module, "verify_platform_checkout", lambda _root, _sha: None)
    monkeypatch.setattr(
        module,
        "_git",
        lambda _root, *args: head_sha.encode("ascii") if args == ("rev-parse", "HEAD") else b"commit\n",
    )
    with monkeypatch.context() as patch:
        patch.setattr(
            module.sys,
            "argv",
            [
                "verify_runtime_evidence.py",
                "--root",
                str(tmp_path),
                "--evidence-dir",
                str(ps_evidence),
                "--profile",
                "powershell",
                "--base-sha",
                base_sha,
                "--head-sha",
                head_sha,
                "--platform-sha",
                platform_sha,
                "--workflow-attempt",
                "1",
                "--coverage-output",
                str(tmp_path / "cov.json"),
            ],
        )
        patch.setattr(module, "pester_inventory", lambda _root, _b, _h: inventory)
        patch.setattr(module, "_read_regular_file", track_ps)
        assert module.main() == 0
    assert ps_reads == {"pester-results.xml": 1, "runtime-attestation.json": 1}

    # Critical-ML snapshot mode reads every payload file and runtime-attestation.json exactly once.
    ml_evidence = tmp_path / "ml_evidence"
    ml_evidence.mkdir()
    ml_policy = {
        "critical_tests": {
            "leakage": ["tests/test_leakage.py"],
            "lineage": [],
            "model": [],
            "parity": [],
            "schema": [],
        },
        "disabled_plugins": [],
        "marker_exclusions": [],
        "protected_support_files": [],
        "registered_markers": [],
        "test_roots": ["tests"],
    }
    ml_policy_digest = "f" * 64
    crit_junit = (
        b'<testsuite tests="1" errors="0" failures="0" skipped="0">'
        b'<testcase classname="tests.test_leakage" name="test_ok"/></testsuite>'
    )
    crit_collection = json.dumps({"nodeids": ["tests/test_leakage.py::test_ok"]}).encode("utf-8")
    crit_summary = json.dumps(
        {
            "categories": ml_policy["critical_tests"],
            "collected_by_file": {"tests/test_leakage.py": 1},
            "collection_digest": hashlib.sha256(b"tests/test_leakage.py::test_ok\n").hexdigest(),
            "collection_test_count": 1,
            "junit_digest": hashlib.sha256(crit_junit).hexdigest(),
            "profile": "critical-ml",
            "selected_tests": ["tests/test_leakage.py"],
            "status": "passed",
            "test_counts": {"errors": 0, "failures": 0, "skipped": 0, "tests": 1},
        }
    ).encode("utf-8")
    ml_policy_summary = json.dumps(
        {
            "base_sha": base_sha,
            "critical_command": ["pytest"],
            "disabled_plugins": [],
            "full_command": ["pytest"],
            "marker_exclusions": [],
            "policy_digest": ml_policy_digest,
            "profile": "critical-ml",
            "protected_support_files": [],
            "registered_markers": [],
            "status": "passed",
            "test_counts": {"errors": 0, "failures": 0, "skipped": 0, "tests": 1},
            "test_roots": ["tests"],
            "unexpected_skip_policy": "fail",
        }
    ).encode("utf-8")
    ml_files = {
        "coverage.json": b'{"files": {}, "totals": {"percent_covered": 100.0}}',
        "coverage.xml": b'<?xml version="1.0" ?><coverage></coverage>',
        "critical-collection.json": crit_collection,
        "critical-junit.xml": crit_junit,
        "critical-safety-summary.json": crit_summary,
        "pytest-junit.xml": crit_junit,
        "test-policy-summary.json": ml_policy_summary,
    }
    for name, raw in ml_files.items():
        (ml_evidence / name).write_bytes(raw)
    ml_att = {
        "base_sha": base_sha,
        "evidence_sha256": {name: hashlib.sha256(raw).hexdigest() for name, raw in ml_files.items()},
        "head_sha": head_sha,
        "image_digest": "sha256:" + "e" * 64,
        "platform_sha": platform_sha,
        "policy_digest": ml_policy_digest,
        "profile": "critical-ml",
        "schema_version": 2,
        "status": "captured-after-target-exit",
        "workflow_attempt": 1,
        "workflow_identity": {"event_name": "pull_request", "repository_id": "123", "run_id": "456"},
    }
    (ml_evidence / "runtime-attestation.json").write_text(json.dumps(ml_att), encoding="utf-8")

    ml_reads: dict[str, int] = {}

    def track_ml(path: Path, **kwargs: Any) -> bytes:
        ml_reads[path.name] = ml_reads.get(path.name, 0) + 1
        raw = real_read(path, **kwargs)
        if path.name == "critical-junit.xml":
            path.write_bytes(b"<mutated/>")
        return raw

    with monkeypatch.context() as patch:
        patch.setattr(
            module.sys,
            "argv",
            [
                "verify_runtime_evidence.py",
                "--root",
                str(tmp_path),
                "--evidence-dir",
                str(ml_evidence),
                "--profile",
                "critical-ml",
                "--base-sha",
                base_sha,
                "--head-sha",
                head_sha,
                "--platform-sha",
                platform_sha,
                "--workflow-attempt",
                "1",
                "--coverage-output",
                str(tmp_path / "cov.json"),
            ],
        )
        patch.setattr(module, "_protected_policy", lambda _root, _s, _p: (ml_policy, ml_policy_digest))
        patch.setattr(module, "_read_regular_file", track_ml)
        patch.setattr(
            module.subprocess,
            "run",
            lambda command, **_kw: subprocess.CompletedProcess(command, 0),
        )
        assert module.main() == 0
    assert ml_reads == {**{name: 1 for name in ml_files}, "runtime-attestation.json": 1}
