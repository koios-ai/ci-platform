from __future__ import annotations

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
linux_only = pytest.mark.skipif(sys.platform == "win32", reason="the gate runs tests on Linux only")


def load_module(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def target(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    files = {
        "tests/test_orders.py": "class TestTotals:\n    def test_rounding(self): ...\n\ndef test_import(): ...\n",
        "tests/a/b.py": "def test_same(): ...\n",
        "tests/a.b.py": "def test_same(): ...\n",
        "src/total.py": "",
        "src/odd 'name'.py": "",
    }
    for name, source in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(source, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "-c", "core.autocrlf=false", "add", "."], cwd=root, check=True)
    (root / "src/untracked.py").write_text("", encoding="utf-8")
    for folder in ("data", "types"):
        (tmp_path / "output" / folder).mkdir(parents=True)
    return root


def shown(target: Path, capsys: pytest.CaptureFixture[str], step: str, error: Exception | int = 1) -> list[str]:
    """Return the report without the two lines that switch workflow commands off and on."""
    if isinstance(error, int):
        error = subprocess.CalledProcessError(error, "docker")
    load_module("failure_details").report(step, error, target.parent / "output", target)
    lines = capsys.readouterr().out.splitlines()
    token = lines[0].removeprefix("::stop-commands::")
    assert len(token) == 32 and lines[-1] == f"::{token}::"
    assert not any("::" in line or '"' in line or "'" in line for line in lines[1:-1])
    return lines[1:-1]


def case(name: str, classname: str = "", outcome: str = "failure") -> str:
    values = {"&": "&amp;", "<": "&lt;", '"': "&quot;", "\n": "&#10;"}
    for old, new in values.items():
        name = name.replace(old, new)
    return f'<testcase classname="{classname}" name="{name}"><{outcome} message="secret">secret</{outcome}></testcase>'


def write_tests(target: Path, *cases: str, name: str = "pytest-junit.xml") -> None:
    raw = f"<testsuites><testsuite>{''.join(cases)}</testsuite></testsuites>"
    (target.parent / "output/data" / name).write_text(raw, encoding="utf-8")


def write_types(target: Path, *records: Any) -> None:
    text = "\n".join(record if isinstance(record, str) else json.dumps(record) for record in records)
    text = text.replace("&", "&amp;").replace("<", "&lt;")
    raw = f'<testsuite><testcase><failure message="x">{text}</failure></testcase></testsuite>'
    (target.parent / "output/types/mypy.xml").write_text(raw, encoding="utf-8")


def test_failed_tests_are_named_without_their_values(target: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_tests(
        target,
        '<testcase classname="tests.test_orders" name="test_import"/>',
        case("test_rounding[::error::x\n::add-mask::y]", "tests.test_orders.TestTotals"),
        case("test_rounding[secret]", "tests.test_orders.TestTotals"),
        case("test_import", "tests.test_orders", "error"),
        case("tests.test_orders", outcome="error"),
        case("test_import", "tests.test_orders", "skipped"),
    )
    assert shown(target, capsys, "tests") == [
        "Gate step failed: tests",
        "  tests/test_orders.py TestTotals.test_rounding: failed (2 cases)",
        "  tests/test_orders.py test_import: error",
        "  tests/test_orders.py: error",
        "  tests/test_orders.py test_import: skipped",
        "  4 of 4 shown",
    ]


@pytest.mark.parametrize(
    ("name", "classname", "line"),
    [
        ("c2VjcmV0", "tests.test_orders", "  tests/test_orders.py: failed"),
        ("test_import", "tests.test_orders.Invented", "  tests/test_orders.py: failed"),
        ("test_import", "tests.test_orders.TestTotals", "  tests/test_orders.py: failed"),
        ("test_rounding", "tests.test_orders", "  tests/test_orders.py: failed"),
        ("test_", "tests.test_orders", "  tests/test_orders.py: failed"),
        ("test_import\n::error::x", "tests.test_orders", "  tests/test_orders.py: failed"),
        ("test_same", "tests.a.b", "  unknown test file: failed"),
        ("test_import", "tests.missing", "  unknown test file: failed"),
        ('File "x.py", line 1', "", "  unknown test file: failed"),
        ("", "", "  unknown test file: failed"),
    ],
)
def test_an_invented_test_name_is_not_shown(
    target: Path, capsys: pytest.CaptureFixture[str], name: str, classname: str, line: str
) -> None:
    write_tests(target, case(name, classname))
    assert shown(target, capsys, "tests") == ["Gate step failed: tests", line, "  1 of 1 shown"]


@pytest.mark.parametrize(
    ("source", "suffix"),
    [
        (b"# def test_total(): pass\n", ""),
        (b'"""def test_total(): pass"""\n', ""),
        (b'example = "def test_total(): pass"\n', ""),
        (b"def test_total(): pass\n" + b" " * 2_000_001, ""),
        (b"async def test_total(): pass\n", " test_total"),
        (b"\xef\xbb\xbfdef test_total(): pass\n", " test_total"),
        (b"# coding: latin-1\nname = '\xe9'\ndef test_total(): pass\n", " test_total"),
        (b"# coding: utf-7\n#+AAo-def test_other(): pass\n", ""),
        (b"# coding: utf-7\n# +AAo-def test_total(): pass\n", " test_total"),
        (b"# coding: unknown\ndef test_total(): pass\n", ""),
        (b"def test_total(): pass\nx = " + b"-" * 200_000 + b"1\n", ""),
        (b"if True:\n    def test_total(): pass\n", " test_total"),
        (b"try:\n    import x\nexcept ImportError:\n    def test_total(): pass\n", " test_total"),
        (b"def outer():\n    def test_total(): pass\n", ""),
    ],
    ids=[
        "comment",
        "docstring",
        "string",
        "incomplete-read",
        "async",
        "byte-order-mark",
        "declared-encoding",
        "other-name-in-utf-7",
        "same-name-in-utf-7",
        "unknown-encoding",
        "extreme-nesting",
        "if",
        "try",
        "inner-function",
    ],
)
def test_definition_evidence(target: Path, capsys: pytest.CaptureFixture[str], source: bytes, suffix: str) -> None:
    (target / "tests/test_orders.py").write_bytes(source)
    write_tests(target, case("test_total[case01]", "tests.test_orders"))
    assert shown(target, capsys, "tests")[1] == f"  tests/test_orders.py{suffix}: failed"


def test_method_names_stay_with_their_declaring_class(target: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (target / "tests/test_orders.py").write_text(
        "class TestTax:\n    async def test_total(self): ...\nclass TestShipping: ...\n", encoding="utf-8"
    )
    write_tests(
        target, case("test_total", "tests.test_orders.TestShipping"), case("test_total", "tests.test_orders.TestTax")
    )
    assert shown(target, capsys, "tests")[1:3] == [
        "  tests/test_orders.py: failed",
        "  tests/test_orders.py TestTax.test_total: failed",
    ]


def test_an_inherited_method_is_named(target: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (target / "tests/test_orders.py").write_text(
        "class Base:\n    def test_total(self): ...\nclass Middle(Base): ...\n"
        "class TestTax(other.Mixin, Middle): ...\nclass TestLoop(TestLoop): ...\n",
        encoding="utf-8",
    )
    classes = ("TestTax", "TestLoop", "Missing")
    write_tests(target, *(case("test_total", f"tests.test_orders.{name}") for name in classes))
    assert shown(target, capsys, "tests")[1:3] == [
        "  tests/test_orders.py TestTax.test_total: failed",
        "  tests/test_orders.py: failed (2 cases)",
    ]


def test_long_names_and_long_class_chains_stay_bounded(target: Path, capsys: pytest.CaptureFixture[str]) -> None:
    names = [letter * 90 for letter in "ABC"]
    nested = "".join(f"{'    ' * depth}class {name}:\n" for depth, name in enumerate(names))
    chain = "".join(f"class C{number}(C{number - 1}): ...\n" for number in range(1, 50))
    source = f"{nested}            def test_total(self): ...\nclass C0:\n    def test_total(self): ...\n{chain}"
    (target / "tests/test_orders.py").write_text(source, encoding="utf-8")
    write_tests(target, *(case("test_total", f"tests.test_orders.{name}") for name in (".".join(names), "C5", "C49")))
    assert shown(target, capsys, "tests")[1:4] == [
        f"  tests/test_orders.py {'.'.join(names)[:200]}: failed",
        "  tests/test_orders.py C5.test_total: failed",
        "  tests/test_orders.py: failed",
    ]


def test_work_does_not_grow_with_what_the_pull_request_supplies(
    target: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A class with very many bases, very many failures and a very long name.
    bases = ", ".join(f"B{number}" for number in range(60_000))
    source = f"class Base:\n    def test_total(self): ...\nclass TestMany(Base, {bases}): ...\n"
    (target / "tests/test_orders.py").write_text(source, encoding="utf-8")
    many = [case("test_total", "tests.test_orders.TestMany"), case("test_other", "tests.test_orders.TestMany")] * 2_000
    write_tests(target, *many, case("x", "a." * 2_000_000))
    assert shown(target, capsys, "tests")[1:] == [
        "  tests/test_orders.py TestMany.test_total: failed (2000 cases)",
        "  tests/test_orders.py: failed (2000 cases)",
        "  unknown test file: failed",
        "  3 of 3 shown",
    ]


def test_a_slow_report_is_given_up(target: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_tests(target, case("test_import", "tests.test_orders"))
    details = load_module("failure_details")
    details.MAX_SECONDS = 0
    details.report("tests", subprocess.CalledProcessError(1, "docker"), target.parent / "output", target)
    assert capsys.readouterr().out.splitlines()[1:-1] == ["Gate step failed: tests", "  no details available"]


def test_a_failure_only_in_the_critical_run_is_named(target: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_tests(target, '<testcase classname="tests.test_orders" name="test_import"/>')
    write_tests(target, case("test_import", "tests.test_orders"), name=".ci-platform-critical-pytest-junit.xml")
    assert shown(target, capsys, "tests")[1] == "  tests/test_orders.py test_import: failed"


def test_type_errors_show_file_line_and_code(target: Path, capsys: pytest.CaptureFixture[str]) -> None:
    error = {"file": "src/total.py", "line": 41, "message": "secret", "code": "no-untyped-def", "severity": "error"}
    write_types(
        target,
        error,
        error,
        {**error, "line": -1, "code": None},
        {**error, "file": "src/odd 'name'.py", "code": "::error::"},
        {**error, "severity": "note"},
        {**error, "file": "src/untracked.py"},
        {**error, "file": "../total.py"},
        {**error, "line": True},
        {**error, "line": "41"},
        [error],
        "src/total.py:1: error: secret  [syntax]",
        "[" * 100_000,
    )
    assert shown(target, capsys, "types") == [
        "Gate step failed: types",
        "  src/total.py:41 [no-untyped-def]",
        "  src/total.py [unknown]",
        "  src/odd??name?.py:41 [unknown]",
        "  3 of 3 shown",
    ]


def test_the_report_is_short(target: Path, capsys: pytest.CaptureFixture[str]) -> None:
    error = {"file": "src/total.py", "message": "", "code": "misc", "severity": "error"}
    write_types(target, *({**error, "line": line} for line in range(1, 501)))
    lines = shown(target, capsys, "types")
    assert len(lines) == 22 and lines[-1] == "  20 of 500 shown"


@pytest.mark.parametrize("step", ["tests", "types"])
def test_a_stop_without_a_recorded_failure_says_so(target: Path, capsys: pytest.CaptureFixture[str], step: str) -> None:
    lines = shown(target, capsys, step)
    assert len(lines) == 2 and lines[1].startswith("  no ")
    assert "is recorded" in lines[1]


@pytest.mark.parametrize(
    ("step", "error", "line"),
    [
        ("tests", 125, "Gate step failed: tests"),
        ("tests", 137, "Gate step failed: tests"),
        ("tests", -9, "Gate step failed: tests"),
        ("types", 6, "Gate step failed: types"),
        ("tests", subprocess.TimeoutExpired("docker", 1), "Gate step failed: tests (time limit)"),
        ("types", TimeoutError(), "Gate step failed: types (time limit)"),
        ("tests", ValueError("secret"), "Gate step failed: tests"),
        ("dependency audit", 1, "Gate step failed: dependency audit"),
    ],
)
def test_other_stops_show_only_the_step(
    target: Path, capsys: pytest.CaptureFixture[str], step: str, error: Exception | int, line: str
) -> None:
    write_tests(target, case("test_import", "tests.test_orders"))
    assert shown(target, capsys, step, error) == [line]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_a_document_type_is_refused_in_every_encoding(
    target: Path, capsys: pytest.CaptureFixture[str], encoding: str
) -> None:
    raw = f'<?xml version="1.0" encoding="{encoding}"?><!DOCTYPE x [<!ENTITY a "b">]><testsuite/>'
    (target.parent / "output/data/pytest-junit.xml").write_text(raw, encoding=encoding)
    assert shown(target, capsys, "tests")[1:] == ["  no details available"]


@pytest.mark.parametrize(
    "raw", [b"", b"<testsuite>", b"\0", b" " * 10_000_001], ids=["empty", "cut", "binary", "oversized"]
)
def test_a_broken_or_oversized_result_is_not_shown(
    target: Path, capsys: pytest.CaptureFixture[str], raw: bytes
) -> None:
    (target.parent / "output/data/pytest-junit.xml").write_bytes(raw)
    assert shown(target, capsys, "tests")[1:] == ["  no details available"]


@linux_only
@pytest.mark.parametrize("kind", ["link", "pipe", "folder"])
def test_a_result_that_is_no_regular_file_neither_blocks_nor_redirects(
    target: Path, capsys: pytest.CaptureFixture[str], kind: str
) -> None:
    path = target.parent / "output/data/pytest-junit.xml"
    if kind == "link":
        write_tests(target, case("test_import", "tests.test_orders"), name="other.xml")
        path.symlink_to("other.xml")
    elif kind == "pipe":
        os.mkfifo(path)
    else:
        path.mkdir()
    assert shown(target, capsys, "tests")[1:] == ["  no details available"]


def test_the_original_error_stays_the_result(
    target: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = load_module("run_isolated_runtime")
    details = runtime._failure_details_module()
    monkeypatch.setattr(runtime, "_failure_details_module", lambda: details)
    ran = []

    def fail_types(command: list[str], **_: object) -> None:
        ran.append(command[-1])
        if command[-1] == "types":
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(runtime, "_run", fail_types)
    plan = [["docker", "build", "build"], *(["docker", "run", "--rm", step] for step in ("a", "b", "types", "tests"))]
    deadline = runtime.monotonic_ns() + 60 * 10**9
    with pytest.raises(subprocess.CalledProcessError):
        runtime._run_python_plan(plan, target.parent, target, deadline_ns=deadline)
    assert ran == ["build", "a", "b", "types"]
    assert "Gate step failed: types" in capsys.readouterr().out

    # Not even a broken report may replace the error.
    monkeypatch.setattr(details, "_read_details", lambda *_: 1 / 0)
    monkeypatch.setattr(details.secrets, "token_hex", lambda _: 1 / 0)
    with pytest.raises(subprocess.CalledProcessError):
        runtime._run_python_plan(plan, target.parent, target, deadline_ns=deadline)


def test_read_result_rejects_directory_without_leaking_fd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    details = load_module("failure_details")
    folder = tmp_path / "result-dir"
    folder.mkdir()
    opened: list[int] = []
    closed: list[int] = []
    real_open = os.open
    real_close = os.close

    def track_open(path: object, flags: int, *args: Any) -> int:
        fd = real_open(path, flags, *args)  # type: ignore[arg-type]
        opened.append(fd)
        return fd

    def track_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    monkeypatch.setattr(details.os, "open", track_open)
    monkeypatch.setattr(details.os, "close", track_close)

    with pytest.raises(ValueError, match="bounded regular file"):
        details._read_result(folder)
    assert closed == opened


def test_definitions_refuses_non_regular_target_file(tmp_path: Path) -> None:
    details = load_module("failure_details")
    folder = tmp_path / "fake.py"
    folder.mkdir()
    assert details._definitions(folder) == {}
    if sys.platform != "win32":
        import signal

        real = tmp_path / "real.py"
        real.write_text("def test_hidden(): ...\n", encoding="utf-8")
        link = tmp_path / "link.py"
        link.symlink_to(real)
        pipe = tmp_path / "pipe.py"
        os.mkfifo(pipe)
        assert details._definitions(link) == {}

        class _FifoBlockedError(BaseException):
            pass

        def _timeout(_signum: int, _frame: Any) -> None:
            raise _FifoBlockedError("FIFO read blocked")

        previous = signal.signal(signal.SIGALRM, _timeout)
        signal.alarm(5)
        try:
            assert details._definitions(pipe) == {}
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)


def test_read_regular_bytes_rejects_size_change_during_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    details = load_module("failure_details")
    sample = tmp_path / "sample.xml"
    sample.write_bytes(b"<a/>")
    real_fstat = os.fstat

    class StaleStat:
        def __init__(self, real: os.stat_result) -> None:
            self.st_mode = real.st_mode
            self.st_size = 10

    monkeypatch.setattr(details.os, "fstat", lambda fd: StaleStat(real_fstat(fd)))
    with pytest.raises(ValueError, match="file size changed"):
        details._read_regular_bytes(sample, 1024)
