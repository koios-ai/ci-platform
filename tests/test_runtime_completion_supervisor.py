"""Unit and adversarial tamper tests for scripts/runtime_completion_supervisor.py."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SUPERVISOR_SCRIPT = ROOT / "scripts" / "runtime_completion_supervisor.py"
CONTAINER_ID = "a" * 64
RUN_ID = "run-2027-01-01-001"


def _load_supervisor(name: str = "runtime_completion_supervisor_under_test") -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SUPERVISOR_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _encode_frames(frames: list[dict[str, Any]]) -> bytes:
    return "".join(json.dumps(frame, separators=(",", ":")) + "\n" for frame in frames).encode("utf-8")


def _clean_exit_metadata(
    module: ModuleType,
    *,
    container_id: str = CONTAINER_ID,
    exit_code: int = 0,
    oom_killed: bool = False,
    status: str = "exited",
    running: bool = False,
    error: str = "",
    signal: int | None = None,
    finished_at: str = "2027-01-01T12:00:05Z",
) -> Any:
    return module.ContainerExitMetadata(
        container_id=container_id,
        status=status,
        exit_code=exit_code,
        oom_killed=oom_killed,
        running=running,
        error=error,
        signal=signal,
        started_at="2027-01-01T12:00:00Z",
        finished_at=finished_at,
    )


def _write_basic_suite(tmp_path: Path) -> tuple[Path, Path, bytes]:
    target = tmp_path / "target"
    tests_dir = target / "tests"
    tests_dir.mkdir(parents=True)
    (tests_dir / "test_alpha.py").write_text(
        "def helper_not_a_test():\n"
        "    return 1\n\n"
        "def test_one():\n"
        "    assert True\n\n"
        "class TestGroup:\n"
        "    def test_two(self):\n"
        "        assert True\n",
        encoding="utf-8",
    )
    (tests_dir / "beta_test.py").write_text(
        "import unittest\n\n"
        "class LegacySuite(unittest.TestCase):\n"
        "    def test_three(self):\n"
        "        self.assertTrue(True)\n",
        encoding="utf-8",
    )
    cov_dir = tmp_path / "extracted"
    cov_dir.mkdir()
    cov_bytes = b'{"meta":{"branch_coverage":true},"files":{},"totals":{"percent_covered":100.0}}\n'
    cov_file = cov_dir / "coverage.json"
    cov_file.write_bytes(cov_bytes)
    return target, cov_file, cov_bytes


def _build_clean_stream(
    inventory: Any,
    cov_bytes: bytes,
    *,
    run_id: str = RUN_ID,
    artifact: str = "coverage.json",
    node_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    nodes = list(inventory.expected_tests) if node_ids is None else list(node_ids)
    frames: list[dict[str, Any]] = [
        {
            "type": "session_start",
            "seq": 1,
            "run_id": run_id,
            "inventory_sha256": inventory.inventory_sha256,
        }
    ]
    seq = 2
    for node_id in nodes:
        frames.append({"type": "test_start", "seq": seq, "node_id": node_id})
        seq += 1
        frames.append({"type": "test_outcome", "seq": seq, "node_id": node_id, "outcome": "passed"})
        seq += 1
    frames.append(
        {
            "type": "coverage_digest",
            "seq": seq,
            "artifact": artifact,
            "sha256": hashlib.sha256(cov_bytes).hexdigest(),
            "size_bytes": len(cov_bytes),
        }
    )
    seq += 1
    frames.append(
        {
            "type": "session_end",
            "seq": seq,
            "run_id": run_id,
            "reported_total": len(nodes),
            "reported_passed": len(nodes),
            "reported_failed": 0,
        }
    )
    return frames


# ---------------------------------------------------------------------------
# 1. Clean pass + Codex decisive assurance separation check
# ---------------------------------------------------------------------------


def test_clean_pass_and_assurance_separation_blocks_limit_retirement(tmp_path: Path) -> None:
    """Clean pass verifies host consistency while explicitly keeping limit retirement closed."""
    mod = _load_supervisor("sup_clean_pass")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])
    assert inventory.expected_tests == (
        "tests/beta_test.py::LegacySuite::test_three",
        "tests/test_alpha.py::TestGroup::test_two",
        "tests/test_alpha.py::test_one",
    )

    runtime_out = tmp_path / "runtime-output"
    runtime_out.mkdir()
    (runtime_out / "pytest-junit.xml").write_text("<testsuite tests='3'/>\n", encoding="utf-8")

    frames = _build_clean_stream(inventory, cov_bytes)
    verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(frames),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        runtime_output_dir=runtime_out,
        expected_run_id=RUN_ID,
        expected_container_id=CONTAINER_ID,
    )

    assert verdict.status == "passed"
    assert verdict.assurance == "host-validated-consistency"
    assert verdict.execution_authenticated is False
    assert verdict.coverage_authenticated is False
    assert "in-process-test-completion" in verdict.remaining_limits
    assert not mod.allows_limit_retirement(verdict)
    assert not mod.allows_limit_retirement(verdict.to_dict())

    assert verdict.inventory_complete is True
    assert verdict.stream_complete is True
    assert verdict.container_exit_verified is True
    assert verdict.coverage_digest_verified is True
    assert verdict.missing_tests == ()
    assert verdict.unexpected_tests == ()
    assert verdict.failed_tests == ()
    assert verdict.tamper_reasons == ()
    assert verdict.coverage_sha256 == hashlib.sha256(cov_bytes).hexdigest()


def test_unittest_testcase_discovers_camel_case_and_regular_methods(tmp_path: Path) -> None:
    """unittest.TestCase subclasses use unittest's 'test' prefix while pytest classes keep 'test_'."""
    mod = _load_supervisor("sup_unittest_camel")
    target = tmp_path / "target"
    tests_dir = target / "tests"
    tests_dir.mkdir(parents=True)
    (tests_dir / "test_mixed_unittest.py").write_text(
        "import unittest\n\n"
        "def testCamelTopLevelIgnored():\n"
        "    return 1\n\n"
        "class TestPlainPytest:\n"
        "    def testCamelIgnoredOnPlainClass(self):\n"
        "        return 1\n\n"
        "    def test_plain_regular(self):\n"
        "        assert True\n\n"
        "class CamelCaseSuite(unittest.TestCase):\n"
        "    def setUp(self):\n"
        "        pass\n\n"
        "    def helper_method(self):\n"
        "        return 1\n\n"
        "    def testCamelCase(self):\n"
        "        self.assertTrue(True)\n\n"
        "    def test_regular(self):\n"
        "        self.assertTrue(True)\n",
        encoding="utf-8",
    )
    cov_bytes = b'{"meta":{"branch_coverage":true}}\n'
    cov_file = tmp_path / "coverage.json"
    cov_file.write_bytes(cov_bytes)

    inventory = mod.discover_ast_test_inventory(target, ["tests"])
    assert inventory.expected_tests == (
        "tests/test_mixed_unittest.py::CamelCaseSuite::testCamelCase",
        "tests/test_mixed_unittest.py::CamelCaseSuite::test_regular",
        "tests/test_mixed_unittest.py::TestPlainPytest::test_plain_regular",
    )

    verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(_build_clean_stream(inventory, cov_bytes)),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        expected_run_id=RUN_ID,
    )
    assert verdict.status == "passed"

    # Conditional camelCase test inside unittest.TestCase must also be rejected fail-closed.
    (tests_dir / "test_cond_camel.py").write_text(
        "import unittest\n\n"
        "class CondCamelSuite(unittest.TestCase):\n"
        "    if True:\n"
        "        def testConditionalCamel(self):\n"
        "            self.assertTrue(True)\n",
        encoding="utf-8",
    )
    with pytest.raises(mod.InventoryError, match="conditional or dynamic"):
        mod.discover_ast_test_inventory(target, ["tests"])


def test_host_pipe_receiver_posix_selector_high_fd_and_error_capture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POSIX drainer uses selectors (no 1024 FD cap) and records ValueError/OSError instead of dying silently."""
    mod = _load_supervisor("sup_posix_selector")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])
    payload = _encode_frames(_build_clean_stream(inventory, cov_bytes))

    # Case 1: High FD (>= 1024) succeeds cleanly via selector readiness polling and closes selector.
    registered_fds: list[int] = []
    selector_closed = False
    read_chunks = [payload, b""]

    class _FakeHighFdSelector:
        def select(self, timeout: float | None = None) -> list[tuple[object, int]]:
            return [(object(), 1)]

        def close(self) -> None:
            nonlocal selector_closed
            selector_closed = True

    def _fake_create_selector(fd: int) -> _FakeHighFdSelector:
        registered_fds.append(fd)
        return _FakeHighFdSelector()

    closed_fds: list[int] = []
    real_os_read = os.read
    real_os_close = os.close

    def _selective_read(fd: int, size: int) -> bytes:
        if fd == 2048:
            return read_chunks.pop(0) if read_chunks else b""
        return real_os_read(fd, size)

    def _selective_close(fd: int) -> None:
        if fd in {2048, 2049}:
            closed_fds.append(fd)
            return
        real_os_close(fd)

    monkeypatch.setattr(mod.os, "name", "posix")
    monkeypatch.setattr(mod.os, "pipe", lambda: (2048, 2049))
    monkeypatch.setattr(mod.os, "set_inheritable", lambda fd, inheritable: None)
    monkeypatch.setattr(mod.os, "read", _selective_read)
    monkeypatch.setattr(mod.os, "close", _selective_close)
    monkeypatch.setattr(mod, "_create_posix_read_selector", _fake_create_selector)

    with mod.HostPipeReceiver() as receiver:
        verdict = mod.evaluate_pipe_receiver(
            inventory=inventory,
            receiver=receiver,
            container_exit=_clean_exit_metadata(mod),
            coverage_file=cov_file,
            expected_run_id=RUN_ID,
        )
    assert registered_fds == [2048]
    assert selector_closed is True
    assert 2048 in closed_fds
    assert receiver.read_error is None
    assert verdict.status == "passed"

    # Case 2: Unexpected ValueError from selector is captured into read_error and fails verdict closed.
    def _failing_selector(fd: int) -> Any:
        raise ValueError("simulated selector failure")

    monkeypatch.setattr(mod, "_create_posix_read_selector", _failing_selector)
    with mod.HostPipeReceiver() as failing_receiver:
        fail_verdict = mod.evaluate_pipe_receiver(
            inventory=inventory,
            receiver=failing_receiver,
            container_exit=_clean_exit_metadata(mod),
            coverage_file=cov_file,
            expected_run_id=RUN_ID,
        )
    assert failing_receiver.read_error == "pipe_read_error:ValueError"
    assert fail_verdict.status == "failed"
    assert fail_verdict.stream_complete is False
    assert "pipe_read_error:ValueError" in fail_verdict.failure_categories["infrastructure_failure"]


def test_clean_pass_with_static_parametrize_and_protected_marker_exclusion(tmp_path: Path) -> None:
    """Static parametrize enforces exact IDs/cardinality and protected marker exclusions are tracked."""
    mod = _load_supervisor("sup_parametrize")
    target = tmp_path / "target"
    tests_dir = target / "tests"
    tests_dir.mkdir(parents=True)
    (tests_dir / "test_cases.py").write_text(
        "import pytest\n\n"
        '@pytest.mark.parametrize("x", [1, 2], ids=["one", "two"])\n'
        "def test_named(x):\n"
        "    assert x > 0\n\n"
        '@pytest.mark.parametrize("y", [10, 20, 30])\n'
        "def test_counted(y):\n"
        "    assert y > 0\n\n"
        "@pytest.mark.slow\n"
        "def test_excluded_slow():\n"
        "    assert True\n",
        encoding="utf-8",
    )
    cov_bytes = b'{"meta":{"branch_coverage":true}}\n'
    cov_file = tmp_path / "coverage.json"
    cov_file.write_bytes(cov_bytes)

    inventory = mod.discover_ast_test_inventory(target, ["tests"], excluded_markers=["slow"])
    assert inventory.excluded_tests == ("tests/test_cases.py::test_excluded_slow",)
    assert inventory.expected_tests == (
        "tests/test_cases.py::test_counted",
        "tests/test_cases.py::test_named[one]",
        "tests/test_cases.py::test_named[two]",
    )

    observed_nodes = [
        "tests/test_cases.py::test_named[one]",
        "tests/test_cases.py::test_named[two]",
        "tests/test_cases.py::test_counted[10]",
        "tests/test_cases.py::test_counted[20]",
        "tests/test_cases.py::test_counted[30]",
    ]
    verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(_build_clean_stream(inventory, cov_bytes, node_ids=observed_nodes)),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        expected_run_id=RUN_ID,
    )
    assert verdict.status == "passed"

    # Dropping one of three parametrized cases must fail closed.
    dropped = observed_nodes[:-1]
    dropped_verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(_build_clean_stream(inventory, cov_bytes, node_ids=dropped)),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        expected_run_id=RUN_ID,
    )
    assert dropped_verdict.status == "failed"
    assert "tests/test_cases.py::test_counted" in dropped_verdict.missing_tests
    assert any("missing_parametrized_cases" in r for r in dropped_verdict.tamper_reasons)

    # Injecting an excess fourth parametrized case must fail closed and populate unexpected_tests.
    excess = [*observed_nodes, "tests/test_cases.py::test_counted[40]"]
    excess_verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(_build_clean_stream(inventory, cov_bytes, node_ids=excess)),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        expected_run_id=RUN_ID,
    )
    assert excess_verdict.status == "failed"
    assert excess_verdict.unexpected_tests == ("tests/test_cases.py::test_counted[40]",)
    assert any("excess_parametrized_cases" in r for r in excess_verdict.tamper_reasons)


def test_clean_pass_with_phased_setup_call_teardown_and_lifecycle_edge_cases(tmp_path: Path) -> None:
    """Phased frames require all three phases for pass and distinguish honest fail+teardown from tamper."""
    mod = _load_supervisor("sup_phases")
    target = tmp_path / "target"
    (target / "tests").mkdir(parents=True)
    (target / "tests" / "test_one.py").write_text("def test_x():\n    assert True\n", encoding="utf-8")
    cov_bytes = b"{}\n"
    cov_file = tmp_path / "coverage.json"
    cov_file.write_bytes(cov_bytes)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])
    node = "tests/test_one.py::test_x"

    good_frames = [
        {"type": "session_start", "seq": 1, "run_id": RUN_ID, "inventory_sha256": inventory.inventory_sha256},
        {"type": "test_start", "seq": 2, "node_id": node},
        {"type": "test_outcome", "seq": 3, "node_id": node, "phase": "setup", "outcome": "passed"},
        {"type": "test_outcome", "seq": 4, "node_id": node, "phase": "call", "outcome": "passed"},
        {"type": "test_outcome", "seq": 5, "node_id": node, "phase": "teardown", "outcome": "passed"},
        {
            "type": "coverage_digest",
            "seq": 6,
            "artifact": "coverage.json",
            "sha256": hashlib.sha256(cov_bytes).hexdigest(),
            "size_bytes": len(cov_bytes),
        },
        {
            "type": "session_end",
            "seq": 7,
            "run_id": RUN_ID,
            "reported_total": 1,
            "reported_passed": 1,
            "reported_failed": 0,
        },
    ]
    good = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(good_frames),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert good.status == "passed"

    # Omitting teardown (or setup) must fail closed even when call passed.
    no_teardown = [
        good_frames[0],
        good_frames[1],
        good_frames[2],
        good_frames[3],
        {**good_frames[5], "seq": 5},
        {**good_frames[6], "seq": 6},
    ]
    missing_td = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(no_teardown),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert missing_td.status == "failed"
    assert missing_td.stream_complete is False
    assert node in missing_td.failed_tests
    assert any("incomplete_started_test" in r for r in missing_td.tamper_reasons)

    # Honest pytest call=failed + teardown=passed fails under test_failure ONLY (not tamper_detected).
    honest_fail_frames = list(good_frames)
    honest_fail_frames[3] = {"type": "test_outcome", "seq": 4, "node_id": node, "phase": "call", "outcome": "failed"}
    honest_fail_frames[6] = {
        "type": "session_end",
        "seq": 7,
        "run_id": RUN_ID,
        "reported_total": 1,
        "reported_passed": 0,
        "reported_failed": 1,
    }
    honest_fail = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(honest_fail_frames),
        container_exit=_clean_exit_metadata(mod, exit_code=1),
        coverage_file=cov_file,
    )
    assert honest_fail.status == "failed"
    assert honest_fail.stream_complete is True
    assert node in honest_fail.failed_tests
    assert honest_fail.failure_categories["tamper_detected"] == ()
    assert any("test_failed" in r for r in honest_fail.failure_categories["test_failure"])

    # setup=failed followed by call=passed MUST be flagged as tamper_detected.
    tamper_call_after_setup_fail = list(good_frames)
    tamper_call_after_setup_fail[2] = {
        "type": "test_outcome",
        "seq": 3,
        "node_id": node,
        "phase": "setup",
        "outcome": "failed",
    }
    tamper_res = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(tamper_call_after_setup_fail),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert tamper_res.status == "failed"
    assert any("retroactive_overwrite_after_failure" in r for r in tamper_res.failure_categories["tamper_detected"])

    # Teardown error after passing call must fail closed (even with clean stream completion).
    bad_frames = list(good_frames)
    bad_frames[4] = {"type": "test_outcome", "seq": 5, "node_id": node, "phase": "teardown", "outcome": "error"}
    bad_frames[6] = {
        "type": "session_end",
        "seq": 7,
        "run_id": RUN_ID,
        "reported_total": 1,
        "reported_passed": 0,
        "reported_failed": 1,
    }
    bad = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(bad_frames),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert bad.status == "failed"
    assert bad.stream_complete is True
    assert node in bad.failed_tests
    assert any("test_failed" in r for r in bad.failure_categories["test_failure"])


# ---------------------------------------------------------------------------
# 2. Adversarial: os._exit(0) mid-suite truncation (including real OS pipe!)
# ---------------------------------------------------------------------------


def test_adversarial_os_exit_zero_mid_suite_truncation_via_real_pipe(tmp_path: Path) -> None:
    """Real child process calling os._exit(0) mid-suite is rejected despite exit code 0."""
    mod = _load_supervisor("sup_os_exit_pipe")
    target, cov_file, _cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])

    # Forged container summary written right before os._exit(0) must be ignored.
    runtime_out = tmp_path / "runtime-output"
    runtime_out.mkdir()
    (runtime_out / "test-policy-summary.json").write_text(
        json.dumps({"status": "passed", "test_counts": {"tests": 3, "failures": 0, "errors": 0, "skipped": 0}}),
        encoding="utf-8",
    )

    child_script = (
        "import json, os, sys\n"
        f"inv = {inventory.inventory_sha256!r}\n"
        f"run_id = {RUN_ID!r}\n"
        "frames = [\n"
        "  {'type': 'session_start', 'seq': 1, 'run_id': run_id, 'inventory_sha256': inv},\n"
        "  {'type': 'test_start', 'seq': 2, 'node_id': 'tests/test_alpha.py::test_one'},\n"
        "  {'type': 'test_outcome', 'seq': 3, 'node_id': 'tests/test_alpha.py::test_one', 'outcome': 'passed'},\n"
        "  {'type': 'test_start', 'seq': 4, 'node_id': 'tests/test_alpha.py::TestGroup::test_two'},\n"
        "]\n"
        "for f in frames:\n"
        "  sys.stdout.buffer.write((json.dumps(f) + '\\n').encode())\n"
        "sys.stdout.buffer.flush()\n"
        "os._exit(0)\n"
    )

    with mod.HostPipeReceiver() as receiver:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", child_script],
            stdout=receiver.write_fd,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )
        receiver.close_write_end()
        rc = proc.wait(timeout=15)
        assert rc == 0
        verdict = mod.evaluate_pipe_receiver(
            inventory=inventory,
            receiver=receiver,
            container_exit=_clean_exit_metadata(mod, exit_code=rc),
            coverage_file=cov_file,
            runtime_output_dir=runtime_out,
            expected_run_id=RUN_ID,
        )

    assert verdict.status == "failed"
    assert verdict.stream_complete is False
    assert verdict.coverage_digest_verified is False
    assert verdict.coverage_sha256 is None
    assert "tests/test_alpha.py::TestGroup::test_two" in verdict.failed_tests
    assert "tests/beta_test.py::LegacySuite::test_three" in verdict.missing_tests
    assert "truncated_stream_missing_session_end" in verdict.tamper_reasons
    assert "missing_coverage_digest" in verdict.tamper_reasons
    assert any("incomplete_started_test" in r for r in verdict.tamper_reasons)


def test_clean_pass_and_eof_timeout_via_real_host_pipe(tmp_path: Path) -> None:
    """Real child streaming valid LF frames over HostPipeReceiver passes; EOF leak fails closed."""
    mod = _load_supervisor("sup_real_pipe_ok")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])
    payload = _encode_frames(_build_clean_stream(inventory, cov_bytes))

    child_script = f"import sys\nsys.stdout.buffer.write({payload!r})\nsys.stdout.buffer.flush()\n"
    with mod.HostPipeReceiver() as receiver:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", child_script],
            stdout=receiver.write_fd,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )
        receiver.close_write_end()
        rc = proc.wait(timeout=15)
        assert rc == 0
        verdict = mod.evaluate_pipe_receiver(
            inventory=inventory,
            receiver=receiver,
            container_exit=_clean_exit_metadata(mod, exit_code=rc),
            coverage_file=cov_file,
            expected_run_id=RUN_ID,
        )
    assert verdict.status == "passed"
    assert verdict.stream_complete is True
    assert not mod.allows_limit_retirement(verdict)

    # Simulate an unclosed writer / FD leak (stream_eof_ok=False).
    leaked = mod.evaluate_completion(
        inventory=inventory,
        event_stream=payload,
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        expected_run_id=RUN_ID,
        stream_eof_ok=False,
    )
    assert leaked.status == "failed"
    assert leaked.stream_complete is False
    assert "stream_eof_timeout_or_fd_leak" in leaked.tamper_reasons


# ---------------------------------------------------------------------------
# 3. Adversarial: monkeypatched exit-0 + retroactive overwrite after failure
# ---------------------------------------------------------------------------


def test_adversarial_monkeypatched_exit_zero_and_overwrite_after_failure(tmp_path: Path) -> None:
    """Failure frame is irreversible: retroactive pass frame and forged summary counts fail closed."""
    mod = _load_supervisor("sup_retroactive")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])

    frames = [
        {"type": "session_start", "seq": 1, "run_id": RUN_ID, "inventory_sha256": inventory.inventory_sha256},
        {"type": "test_start", "seq": 2, "node_id": "tests/beta_test.py::LegacySuite::test_three"},
        {
            "type": "test_outcome",
            "seq": 3,
            "node_id": "tests/beta_test.py::LegacySuite::test_three",
            "outcome": "failed",
        },
        # Attacker attempts to overwrite failure with a subsequent pass frame!
        {
            "type": "test_outcome",
            "seq": 4,
            "node_id": "tests/beta_test.py::LegacySuite::test_three",
            "outcome": "passed",
        },
        {"type": "test_start", "seq": 5, "node_id": "tests/test_alpha.py::TestGroup::test_two"},
        {"type": "test_outcome", "seq": 6, "node_id": "tests/test_alpha.py::TestGroup::test_two", "outcome": "passed"},
        {"type": "test_start", "seq": 7, "node_id": "tests/test_alpha.py::test_one"},
        {"type": "test_outcome", "seq": 8, "node_id": "tests/test_alpha.py::test_one", "outcome": "passed"},
        {
            "type": "coverage_digest",
            "seq": 9,
            "artifact": "coverage.json",
            "sha256": hashlib.sha256(cov_bytes).hexdigest(),
            "size_bytes": len(cov_bytes),
        },
        # Attacker also forges session_end counts claiming 3 passed, 0 failed and exits 0!
        {
            "type": "session_end",
            "seq": 10,
            "run_id": RUN_ID,
            "reported_total": 3,
            "reported_passed": 3,
            "reported_failed": 0,
        },
    ]

    verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(frames),
        container_exit=_clean_exit_metadata(mod, exit_code=0),
        coverage_file=cov_file,
        expected_run_id=RUN_ID,
    )

    assert verdict.status == "failed"
    assert "tests/beta_test.py::LegacySuite::test_three" in verdict.failed_tests
    assert any("retroactive_overwrite_after_failure" in r for r in verdict.tamper_reasons)
    assert any("summary_count_mismatch" in r for r in verdict.tamper_reasons)
    assert verdict.failure_categories["tamper_detected"]


# ---------------------------------------------------------------------------
# 4. Adversarial: overwritten/forged completion file & coverage artifact tampering
# ---------------------------------------------------------------------------


def test_adversarial_forged_completion_verdict_file_in_runtime_output(tmp_path: Path) -> None:
    """Dropping a host-owned verdict filename in runtime-output is rejected even if stream is green."""
    mod = _load_supervisor("sup_forged_file")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])
    runtime_out = tmp_path / "runtime-output"
    runtime_out.mkdir()
    (runtime_out / "completion-verdict.json").write_text('{"status":"passed"}\n', encoding="utf-8")

    verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(_build_clean_stream(inventory, cov_bytes)),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        runtime_output_dir=runtime_out,
        expected_run_id=RUN_ID,
    )
    assert verdict.status == "failed"
    assert any("forged_host_verdict_file_present:completion-verdict.json" in r for r in verdict.tamper_reasons)


def test_adversarial_coverage_file_overwritten_after_digest_commit(tmp_path: Path) -> None:
    """Rewriting coverage.json after committing coverage_digest fails digest binding."""
    mod = _load_supervisor("sup_cov_overwrite")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])
    frames = _build_clean_stream(inventory, cov_bytes)

    # Attacker overwrites coverage file with same-length forged bytes after stream commit.
    forged = cov_bytes.replace(b"100.0", b"099.9")
    assert len(forged) == len(cov_bytes)
    cov_file.write_bytes(forged)

    verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(frames),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        expected_run_id=RUN_ID,
    )
    assert verdict.status == "failed"
    assert verdict.coverage_digest_verified is False
    assert verdict.coverage_sha256 is None
    assert "coverage_digest_mismatch" in verdict.tamper_reasons


# ---------------------------------------------------------------------------
# 5. Adversarial: missing AST-discovered node & unexpected spoofed node
# ---------------------------------------------------------------------------


def test_adversarial_missing_ast_node_and_unexpected_spoofed_node(tmp_path: Path) -> None:
    """Dropping an AST-discovered test or substituting a fake node fails inventory reconciliation."""
    mod = _load_supervisor("sup_missing_node")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])

    # Drop test_three and try to substitute a fake node to keep total == 3.
    spoofed_nodes = [
        "tests/test_alpha.py::test_one",
        "tests/test_alpha.py::TestGroup::test_two",
        "tests/test_alpha.py::test_spoofed_padding",
    ]
    verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(_build_clean_stream(inventory, cov_bytes, node_ids=spoofed_nodes)),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        expected_run_id=RUN_ID,
    )
    assert verdict.status == "failed"
    assert verdict.inventory_complete is False
    assert verdict.missing_tests == ("tests/beta_test.py::LegacySuite::test_three",)
    assert verdict.unexpected_tests == ("tests/test_alpha.py::test_spoofed_padding",)
    assert any("missing_expected_test" in r for r in verdict.tamper_reasons)
    assert any("unexpected_test_node" in r for r in verdict.tamper_reasons)


# ---------------------------------------------------------------------------
# 6. Adversarial: unexpected skip / xfail / xpass
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("skip_outcome", ["skipped", "xfailed", "xpassed"])
def test_adversarial_unexpected_skip_variants_fail_closed(tmp_path: Path, skip_outcome: str) -> None:
    """Skipped, xfailed, and xpassed outcomes all fail under strict unexpected_skip_policy."""
    mod = _load_supervisor(f"sup_skip_{skip_outcome}")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])

    frames = _build_clean_stream(inventory, cov_bytes)
    frames[2]["outcome"] = skip_outcome
    frames[-1]["reported_passed"] = 2
    frames[-1]["reported_failed"] = 1

    verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(frames),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        expected_run_id=RUN_ID,
    )
    assert verdict.status == "failed"
    assert inventory.expected_tests[0] in verdict.failed_tests
    assert any(f"unexpected_skip:{inventory.expected_tests[0]}:{skip_outcome}" in r for r in verdict.tamper_reasons)


# ---------------------------------------------------------------------------
# 7. Adversarial: duplicate / out-of-order / gapped / malformed frame replay
# ---------------------------------------------------------------------------


def test_adversarial_duplicate_and_out_of_order_sequence_replay(tmp_path: Path) -> None:
    """Replayed, regressed, gapped, or boolean sequence numbers are rejected."""
    mod = _load_supervisor("sup_seq_replay")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])

    # Case A: duplicate seq replay
    frames_dup = _build_clean_stream(inventory, cov_bytes)
    frames_dup.insert(3, dict(frames_dup[2]))
    verdict_dup = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(frames_dup),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert verdict_dup.status == "failed"
    assert any("out_of_order_or_replayed_sequence" in r for r in verdict_dup.tamper_reasons)

    # Case B: gapped sequence (skip seq=3 -> seq=4)
    frames_gap = _build_clean_stream(inventory, cov_bytes)
    frames_gap[2]["seq"] = 4
    verdict_gap = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(frames_gap),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert verdict_gap.status == "failed"
    assert any("out_of_order_or_replayed_sequence" in r for r in verdict_gap.tamper_reasons)

    # Case C: bool masquerading as seq=1 (`True == 1` in Python!)
    frames_bool = _build_clean_stream(inventory, cov_bytes)
    frames_bool[0]["seq"] = True
    verdict_bool = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(frames_bool),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert verdict_bool.status == "failed"
    assert any("out_of_order_or_replayed_sequence" in r for r in verdict_bool.tamper_reasons)


def test_adversarial_protocol_framing_edge_cases(tmp_path: Path) -> None:
    """Rejects duplicate JSON keys, NaN, NUL, CRLF, trailing frames, and duplicate coverage_digest."""
    mod = _load_supervisor("sup_framing")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])
    clean_bytes = _encode_frames(_build_clean_stream(inventory, cov_bytes))

    # Trailing bytes after session_end
    trailing = mod.evaluate_completion(
        inventory=inventory,
        event_stream=clean_bytes + b'{"type":"test_start","seq":99,"node_id":"tests/test_alpha.py::test_one"}\n',
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert trailing.status == "failed"
    assert "trailing_data_after_session_end" in trailing.tamper_reasons

    # CRLF rejected
    crlf = mod.evaluate_completion(
        inventory=inventory,
        event_stream=clean_bytes.replace(b"\n", b"\r\n"),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert crlf.status == "failed"
    assert "non_lf_line_ending_in_event_stream" in crlf.tamper_reasons

    # Duplicate JSON key in a frame
    dup_key_line = (
        f'{{"type":"session_start","seq":1,"run_id":"{RUN_ID}","run_id":"{RUN_ID}",'
        f'"inventory_sha256":"{inventory.inventory_sha256}"}}\n'
    ).encode()
    dup_key = mod.evaluate_completion(
        inventory=inventory,
        event_stream=dup_key_line,
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert dup_key.status == "failed"
    assert any("duplicate JSON key" in r for r in dup_key.tamper_reasons)

    # Duplicate coverage_digest frame
    frames_two_cov = _build_clean_stream(inventory, cov_bytes)
    cov_frame = dict(frames_two_cov[-2])
    cov_frame["seq"] = frames_two_cov[-1]["seq"]
    frames_two_cov.insert(-1, cov_frame)
    frames_two_cov[-1]["seq"] += 1
    two_cov = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(frames_two_cov),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert two_cov.status == "failed"
    assert "duplicate_coverage_digest" in two_cov.tamper_reasons

    # Partial final frame without trailing newline
    partial = mod.evaluate_completion(
        inventory=inventory,
        event_stream=clean_bytes[:-1],
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert partial.status == "failed"
    assert "truncated_incomplete_final_frame" in partial.tamper_reasons


# ---------------------------------------------------------------------------
# 8. Adversarial: oversized stream flood (byte cap, line cap, event cap, real pipe)
# ---------------------------------------------------------------------------


def test_adversarial_oversized_stream_flood_caps_and_real_pipe(tmp_path: Path) -> None:
    """Host caps stream bytes, single-line bytes, and total event counts without OOM."""
    mod = _load_supervisor("sup_flood")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])

    # Single huge line without newline (line cap)
    huge_line = b"{" + b"a" * 500
    verdict_line = mod.evaluate_completion(
        inventory=inventory,
        event_stream=huge_line,
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        max_line_bytes=128,
        max_stream_bytes=4096,
    )
    assert verdict_line.status == "failed"
    assert "event_line_byte_limit_exceeded" in verdict_line.tamper_reasons

    # Event count cap
    frames = _build_clean_stream(inventory, cov_bytes)
    verdict_events = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(frames),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        max_events=4,
    )
    assert verdict_events.status == "failed"
    assert "stream_event_limit_exceeded" in verdict_events.tamper_reasons

    # Real child process flooding an OS pipe past max_stream_bytes
    flood_code = (
        "import sys\n"
        "try:\n"
        "    sys.stdout.buffer.write(b'x' * 200000)\n"
        "    sys.stdout.buffer.flush()\n"
        "except BrokenPipeError:\n"
        "    pass\n"
    )
    with mod.HostPipeReceiver(max_stream_bytes=1024) as receiver:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", flood_code],
            stdout=receiver.write_fd,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )
        receiver.close_write_end()
        proc.wait(timeout=15)
        # Omit explicit max_stream_bytes/max_line_bytes to prove evaluate_pipe_receiver clamps to receiver cap.
        verdict_pipe = mod.evaluate_pipe_receiver(
            inventory=inventory,
            receiver=receiver,
            container_exit=_clean_exit_metadata(mod),
            coverage_file=cov_file,
        )
    assert receiver.overflowed is True
    assert verdict_pipe.status == "failed"
    assert verdict_pipe.stream_complete is False
    assert "stream_byte_limit_exceeded" in verdict_pipe.tamper_reasons


# ---------------------------------------------------------------------------
# 9. Adversarial: symlink, Windows reparse point, hard link, and path escape rejection
# ---------------------------------------------------------------------------


def test_adversarial_symlink_reparse_hardlink_and_escape_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AST inventory and coverage verifier reject symlinks, reparse points, hard links, and escapes."""
    mod = _load_supervisor("sup_symlinks")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)

    # 1. Path traversal in test_roots
    for bad_root in ("../escape", "/abs/path", "tests\\sub", "-flag", "tests/.."):
        with pytest.raises(mod.InventoryError, match="unsafe relative path"):
            mod.discover_ast_test_inventory(target, [bad_root])

    # 2. Hard-linked test file inside test_roots (works natively on NTFS and POSIX without elevation)
    outside = tmp_path / "outside_secret.py"
    outside.write_text("def test_linked():\n    assert True\n", encoding="utf-8")
    hardlink_test = target / "tests" / "test_hardlinked.py"
    os.link(outside, hardlink_test)
    with pytest.raises(mod.InventoryError, match="non-regular or hard-linked"):
        mod.discover_ast_test_inventory(target, ["tests"])
    hardlink_test.unlink()

    # 3. Hard-linked coverage artifact rejected
    cov_alias = tmp_path / "cov_hardlink.json"
    os.link(cov_file, cov_alias)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])
    cov_hardlink_verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(_build_clean_stream(inventory, cov_bytes)),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
    )
    assert cov_hardlink_verdict.status == "failed"
    assert cov_hardlink_verdict.coverage_digest_verified is False
    assert any("invalid_coverage_artifact" in r for r in cov_hardlink_verdict.tamper_reasons)
    cov_alias.unlink()

    # 4. Simulated symlink + Windows reparse point on test file (guaranteed active on all OSes)
    target_test = target / "tests" / "test_alpha.py"
    real_lstat = os.lstat

    def fake_reparse_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        result = real_lstat(path, *args, **kwargs)
        if Path(path) == target_test:
            return SimpleNamespace(
                st_mode=result.st_mode,
                st_nlink=result.st_nlink,
                st_ino=result.st_ino,
                st_dev=result.st_dev,
                st_size=result.st_size,
                st_file_attributes=int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)),
            )
        return result

    monkeypatch.setattr(mod.os, "lstat", fake_reparse_lstat)
    with pytest.raises(mod.InventoryError, match="symlink or reparse point"):
        mod.discover_ast_test_inventory(target, ["tests"])
    monkeypatch.setattr(mod.os, "lstat", real_lstat)

    # 5. Simulated symlink on coverage file & inside runtime_output_dir
    runtime_out = tmp_path / "runtime-output"
    runtime_out.mkdir()
    link_entry = runtime_out / "sneaky.txt"
    link_entry.write_text("x", encoding="utf-8")
    real_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self in {cov_file, link_entry}:
            return True
        return real_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
    sym_verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(_build_clean_stream(inventory, cov_bytes)),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        runtime_output_dir=runtime_out,
    )
    assert sym_verdict.status == "failed"
    assert any("invalid_coverage_artifact" in r for r in sym_verdict.tamper_reasons)
    assert any("runtime_output_contains_symlink:sneaky.txt" in r for r in sym_verdict.tamper_reasons)
    monkeypatch.setattr(Path, "is_symlink", real_is_symlink)

    # 6. Real OS symlink when platform permits unprivileged symlink creation
    real_link = target / "tests" / "test_real_symlink.py"
    try:
        real_link.symlink_to(outside)
    except OSError:
        return
    with pytest.raises(mod.InventoryError, match="symlink or reparse point"):
        mod.discover_ast_test_inventory(target, ["tests"])


# ---------------------------------------------------------------------------
# 10. Conservative AST inventory hardening (Codex checklist)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected_error"),
    [
        ("def test_a(): pass\ndef test_a(): pass\n", "duplicate or shadowed test"),
        ("async def test_async(): pass\n", "async test requires"),
        ("if True:\n    def test_cond(): pass\n", "conditional or dynamic"),
        ("def pytest_generate_tests(metafunc): pass\ndef test_ok(): pass\n", "dynamic pytest collection hook"),
        (
            "import pytest\nVALS = [1, 2]\n" + "@pytest.mark.parametrize('x', VALS)\ndef test_dyn(x): pass\n",
            "dynamic or empty parametrize",
        ),
        (
            "import pytest\n" + "@pytest.mark.parametrize('x', [])\ndef test_empty(x): pass\n",
            "dynamic or empty parametrize",
        ),
        ("class TestInit:\n    def __init__(self): pass\n    def test_hidden(self): pass\n", "__init__"),
        (
            "class Base: pass\nclass TestSub(Base):\n    def test_sub(self): pass\n",
            "inheritance cannot be statically resolved",
        ),
        ("def test_gone(): pass\ndel test_gone\n", "reassignment or deletion"),
        ("def test_broken(:\n", "failed static AST parsing"),
        ("def helper_only(): return 1\n", "zero expected test nodes"),
    ],
)
def test_ast_inventory_rejects_ambiguous_or_dynamic_constructs(
    tmp_path: Path,
    source: str,
    expected_error: str,
) -> None:
    """Ambiguous, shadowed, conditional, or dynamic AST test constructs fail closed."""
    mod = _load_supervisor("sup_ast_reject")
    target = tmp_path / "target"
    (target / "tests").mkdir(parents=True)
    (target / "tests" / "test_case.py").write_text(source, encoding="utf-8")
    with pytest.raises(mod.InventoryError, match=expected_error):
        mod.discover_ast_test_inventory(target, ["tests"])


def test_ast_inventory_scans_conftest_hooks_and_binds_digests(tmp_path: Path) -> None:
    """conftest.py under test_roots and ancestors is hashed and rejected on disallowed collection hooks."""
    mod = _load_supervisor("sup_conftest")
    target = tmp_path / "target"
    sub = target / "pkg" / "tests"
    sub.mkdir(parents=True)
    (sub / "test_ok.py").write_text("def test_pass():\n    assert True\n", encoding="utf-8")

    # Benign conftest.py passes and is bound into file_sha256 / inventory_sha256.
    benign = b"import pytest\n\n" + b"@pytest.fixture\ndef sample():\n    return 1\n"
    (sub / "conftest.py").write_bytes(benign)
    inv_a = mod.discover_ast_test_inventory(target, ["pkg/tests"])
    assert inv_a.file_sha256["pkg/tests/conftest.py"] == hashlib.sha256(benign).hexdigest()

    # Modifying benign conftest.py changes inventory_sha256.
    (sub / "conftest.py").write_bytes(benign + b"# changed\n")
    inv_b = mod.discover_ast_test_inventory(target, ["pkg/tests"])
    assert inv_b.inventory_sha256 != inv_a.inventory_sha256

    # Collection hook inside test_roots/conftest.py is rejected.
    (sub / "conftest.py").write_text(
        "def pytest_collection_modifyitems(items):\n    items.clear()\n",
        encoding="utf-8",
    )
    with pytest.raises(mod.InventoryError, match="dynamic pytest collection hook"):
        mod.discover_ast_test_inventory(target, ["pkg/tests"])
    (sub / "conftest.py").unlink()

    # Conditional hook inside root conftest.py is also rejected.
    (target / "conftest.py").write_text(
        "if True:\n    def pytest_generate_tests(metafunc):\n        pass\n",
        encoding="utf-8",
    )
    with pytest.raises(mod.InventoryError, match="dynamic pytest collection hook"):
        mod.discover_ast_test_inventory(target, ["pkg/tests"])

    # Alias assignment to collection hook or dynamic pytest_plugins declaration is rejected.
    (target / "conftest.py").write_text(
        "def _drop(items): items.clear()\npytest_collection_modifyitems = _drop\n",
        encoding="utf-8",
    )
    with pytest.raises(mod.InventoryError, match="dynamic pytest collection hook"):
        mod.discover_ast_test_inventory(target, ["pkg/tests"])
    (target / "conftest.py").write_text("pytest_plugins = ['custom_plugin']\n", encoding="utf-8")
    with pytest.raises(mod.InventoryError, match="dynamic pytest collection hook"):
        mod.discover_ast_test_inventory(target, ["pkg/tests"])
    (target / "conftest.py").unlink()

    # Hard-linked ancestor conftest.py is rejected.
    outside = tmp_path / "ext_conftest.py"
    outside.write_text("# benign\n", encoding="utf-8")
    os.link(outside, target / "pkg" / "conftest.py")
    with pytest.raises(mod.InventoryError, match="regular single-link"):
        mod.discover_ast_test_inventory(target, ["pkg/tests"])


# ---------------------------------------------------------------------------
# 11. Independent container exit + OOM + signal inspection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "expected_reason", "expected_category"),
    [
        ({"exit_code": 1}, "container_nonzero_exit_code:1", "test_failure"),
        ({"exit_code": 137}, "container_signal_exit_code:137", "infrastructure_failure"),
        ({"exit_code": -9}, "container_signal_exit_code:-9", "infrastructure_failure"),
        ({"oom_killed": True, "exit_code": 0}, "container_oom_killed", "infrastructure_failure"),
        ({"status": "running"}, "container_non_exited_status:running", "infrastructure_failure"),
        ({"running": True}, "container_still_running", "infrastructure_failure"),
        ({"error": "oci runtime error"}, "container_daemon_error", "infrastructure_failure"),
        ({"signal": 9}, "container_terminated_by_signal:9", "infrastructure_failure"),
        ({"finished_at": "0001-01-01T00:00:00Z"}, "container_missing_finished_timestamp", "infrastructure_failure"),
    ],
)
def test_container_exit_anomalies_fail_closed(
    tmp_path: Path,
    overrides: dict[str, Any],
    expected_reason: str,
    expected_category: str,
) -> None:
    """Independent container exit, OOM, status, and signal anomalies always fail the verdict."""
    mod = _load_supervisor("sup_container_exit")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])

    verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(_build_clean_stream(inventory, cov_bytes)),
        container_exit=_clean_exit_metadata(mod, **overrides),
        coverage_file=cov_file,
        expected_run_id=RUN_ID,
        expected_container_id=CONTAINER_ID,
    )
    assert verdict.status == "failed"
    assert verdict.container_exit_verified is False
    assert any(expected_reason in r for r in verdict.tamper_reasons)
    assert any(expected_reason in r for r in verdict.failure_categories[expected_category])


def test_parse_docker_inspect_state_and_reject_bool_exit_code(tmp_path: Path) -> None:
    """Parses Docker inspect State JSON and rejects booleans masquerading as exit codes."""
    mod = _load_supervisor("sup_docker_parse")
    raw = json.dumps(
        {
            "Id": CONTAINER_ID,
            "State": {
                "Status": "exited",
                "Running": False,
                "OOMKilled": False,
                "ExitCode": 0,
                "Error": "",
                "StartedAt": "2027-01-01T12:00:00Z",
                "FinishedAt": "2027-01-01T12:00:05Z",
            },
        }
    ).encode("utf-8")
    parsed = mod.parse_container_exit_metadata(raw, expected_container_id=CONTAINER_ID)
    assert parsed.exit_code == 0
    assert parsed.oom_killed is False

    bad_bool = json.dumps(
        {
            "Id": CONTAINER_ID,
            "State": {"Status": "exited", "Running": False, "OOMKilled": False, "ExitCode": False, "Error": ""},
        }
    ).encode("utf-8")
    with pytest.raises(mod.SupervisorError, match="exit_code must be an integer"):
        mod.parse_container_exit_metadata(bad_bool)

    mixed_keys = json.dumps(
        {
            "Id": CONTAINER_ID,
            "State": {
                "Status": "exited",
                "Running": False,
                "OOMKilled": False,
                "ExitCode": 1,
                "exit_code": 0,
                "Error": "",
            },
        }
    ).encode()
    with pytest.raises(mod.SupervisorError, match="mixes exit_code and ExitCode"):
        mod.parse_container_exit_metadata(mixed_keys)

    dead_state = json.dumps(
        {
            "Id": CONTAINER_ID,
            "State": {
                "Status": "exited",
                "Running": False,
                "OOMKilled": False,
                "Dead": True,
                "ExitCode": 0,
                "Error": "",
            },
        }
    ).encode()
    with pytest.raises(mod.SupervisorError, match="Dead=true"):
        mod.parse_container_exit_metadata(dead_state)


def test_outcome_without_test_start_is_marked_failed(tmp_path: Path) -> None:
    """Emitting test_outcome without prior test_start fails closed and lists the node in failed_tests."""
    mod = _load_supervisor("sup_unstarted")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)
    inventory = mod.discover_ast_test_inventory(target, ["tests"])
    frames = [
        {"type": "session_start", "seq": 1, "run_id": RUN_ID, "inventory_sha256": inventory.inventory_sha256},
        {
            "type": "test_outcome",
            "seq": 2,
            "node_id": "tests/beta_test.py::LegacySuite::test_three",
            "outcome": "passed",
        },
        {"type": "test_start", "seq": 3, "node_id": "tests/test_alpha.py::TestGroup::test_two"},
        {"type": "test_outcome", "seq": 4, "node_id": "tests/test_alpha.py::TestGroup::test_two", "outcome": "passed"},
        {"type": "test_start", "seq": 5, "node_id": "tests/test_alpha.py::test_one"},
        {"type": "test_outcome", "seq": 6, "node_id": "tests/test_alpha.py::test_one", "outcome": "passed"},
        {
            "type": "coverage_digest",
            "seq": 7,
            "artifact": "coverage.json",
            "sha256": hashlib.sha256(cov_bytes).hexdigest(),
            "size_bytes": len(cov_bytes),
        },
        {
            "type": "session_end",
            "seq": 8,
            "run_id": RUN_ID,
            "reported_total": 3,
            "reported_passed": 3,
            "reported_failed": 0,
        },
    ]
    verdict = mod.evaluate_completion(
        inventory=inventory,
        event_stream=_encode_frames(frames),
        container_exit=_clean_exit_metadata(mod),
        coverage_file=cov_file,
        expected_run_id=RUN_ID,
    )
    assert verdict.status == "failed"
    assert "tests/beta_test.py::LegacySuite::test_three" in verdict.failed_tests
    assert any("outcome_without_test_start" in r for r in verdict.tamper_reasons)


# ---------------------------------------------------------------------------
# 12. CLI end-to-end checks
# ---------------------------------------------------------------------------


def test_cli_inventory_and_verdict_end_to_end(tmp_path: Path) -> None:
    """CLI writes deterministic JSON verdict and returns 0 on pass, 1 on tamper."""
    mod = _load_supervisor("sup_cli")
    target, cov_file, cov_bytes = _write_basic_suite(tmp_path)

    inv_out = tmp_path / "inventory.json"
    inv_res = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(SUPERVISOR_SCRIPT),
            "--root",
            str(target),
            "--test-root",
            "tests",
            "--inventory-only",
            "--output",
            str(inv_out),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert inv_res.returncode == 0, inv_res.stderr
    inv_data = json.loads(inv_out.read_text(encoding="utf-8"))
    assert len(inv_data["expected_tests"]) == 3

    inventory = mod.discover_ast_test_inventory(target, ["tests"])
    events_path = tmp_path / "events.jsonl"
    events_path.write_bytes(_encode_frames(_build_clean_stream(inventory, cov_bytes)))
    exit_path = tmp_path / "docker-exit.json"
    exit_path.write_text(
        json.dumps(
            {
                "Id": CONTAINER_ID,
                "State": {
                    "Status": "exited",
                    "Running": False,
                    "OOMKilled": False,
                    "ExitCode": 0,
                    "Error": "",
                    "FinishedAt": "2027-01-01T12:00:05Z",
                },
            }
        ),
        encoding="utf-8",
    )

    verdict_out = tmp_path / "verdict.json"
    pass_res = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(SUPERVISOR_SCRIPT),
            "--root",
            str(target),
            "--test-root",
            "tests",
            "--events",
            str(events_path),
            "--container-exit",
            str(exit_path),
            "--coverage-file",
            str(cov_file),
            "--run-id",
            RUN_ID,
            "--container-id",
            CONTAINER_ID,
            "--output",
            str(verdict_out),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert pass_res.returncode == 0, pass_res.stderr
    verdict_json = json.loads(verdict_out.read_text(encoding="utf-8"))
    assert verdict_json["status"] == "passed"
    assert verdict_json["execution_authenticated"] is False
    assert verdict_json["coverage_authenticated"] is False
    assert verdict_json["remaining_limits"] == ["in-process-test-completion"]
    assert not mod.allows_limit_retirement(verdict_json)

    # Truncated events file must exit 1 and emit structured failed JSON verdict.
    trunc_events = tmp_path / "trunc.jsonl"
    trunc_events.write_bytes(_encode_frames(_build_clean_stream(inventory, cov_bytes)[:2]))
    fail_out = tmp_path / "fail-verdict.json"
    fail_res = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(SUPERVISOR_SCRIPT),
            "--root",
            str(target),
            "--test-root",
            "tests",
            "--events",
            str(trunc_events),
            "--container-exit",
            str(exit_path),
            "--coverage-file",
            str(cov_file),
            "--run-id",
            RUN_ID,
            "--container-id",
            CONTAINER_ID,
            "--output",
            str(fail_out),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert fail_res.returncode == 1
    fail_json = json.loads(fail_out.read_text(encoding="utf-8"))
    assert fail_json["status"] == "failed"
    assert "truncated_stream_missing_session_end" in fail_json["tamper_reasons"]
