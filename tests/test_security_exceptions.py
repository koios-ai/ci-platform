from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest
from bandit.core import manager

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "security_exceptions.py"
GOOD = "# nosec B602 # fixed command, no input"
CALL = "subprocess.run(command, shell=True)"


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("security_exceptions", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git(target: Path, *arguments: str) -> str:
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    command = ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "-c", "core.autocrlf=false"]
    return subprocess.check_output([*command, *arguments], cwd=target, env=env, text=True).strip()


def commit(target: Path) -> str:
    git(target, "init", "-q")
    git(target, "add", "--all")
    git(target, "commit", "-qm", "base", "--allow-empty")
    return git(target, "rev-parse", "HEAD")


def check(target: Path, base: str) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-I", "-B", str(SCRIPT), "--base-sha", base]
    return subprocess.run(command, cwd=target, check=False, capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize(
    ("comment", "rules"),
    [
        (GOOD, {"B602"}),
        ("# nosec B602, B607 # fixed command", {"B602", "B607"}),
        ("# noqa: S602  # nosec B602 # fixed command", {"B602"}),
        # Bandit stops at the second "#", so words such as "eval" or "random" add no rule.
        ("# nosec B602 # eval and random B307 are gone", {"B602"}),
        ("# nosec B602 # fixed command # nosec", {"B602"}),
    ],
)
def test_a_strict_exception_means_the_same_to_bandit(comment: str, rules: set[str]) -> None:
    assert set(load().allowed_rules(comment)) == rules
    assert manager._parse_nosec_comment(comment) == rules


def test_annotation_example_is_accepted() -> None:
    checker = load()
    example = checker.FORM.split("'")[1]
    assert checker.allowed_rules(example) == ["B603"]
    assert manager._parse_nosec_comment(example) == {"B603"}


@pytest.mark.parametrize(
    "comment",
    [
        # Bandit takes each of these as "ignore every rule here".
        "# nosec",
        "#nosec",
        "# nosec # fixed command",
        "# nosec: fixed command",
        "# nosec because it is fixed",
        "# nosec B999 # fixed command",
        "# nosec b602 # fixed command",
        "# nosec B6O2 # fixed command",
        "# nosecurity problem here",
        "# explained elsewhere # nosec",
        # These name a rule, but the text around it adds another one or is not strict.
        "# nosec B602 -- eval is fixed",
        "# nosec B602 B607 # fixed command",
        "# nosec B602,B607 # fixed command",
        "# nosec: B602 # fixed command",
        "#nosec B602 # fixed command",
        "#\tnosec B602 # fixed command",
        "# nosec subprocess_popen_with_shell_equals_true # fixed command",
        "# nosec B602, B999 # fixed command",
    ],
)
def test_a_loose_exception_is_refused(comment: str) -> None:
    """Catches an exception that silences more than it says."""
    assert manager._parse_nosec_comment(comment) is not None
    assert load().allowed_rules(comment) is None


@pytest.mark.parametrize(
    "comment",
    [
        "# nosec B602",
        "# nosec B602 #",
        "# nosec B602 # ok",
        "# nosec B602 # --- ... 123 456",
        "# nosec B602 # fixed \u202ecommand",
        # Bandit ignores another spelling, so the comment promises something that it does not do.
        "# NOSEC B602 # fixed command",
        "# NoSec",
    ],
)
def test_an_exception_without_a_readable_reason_is_refused(comment: str) -> None:
    assert load().allowed_rules(comment) is None


def test_only_comments_count_and_keep_their_statement() -> None:
    source = f'''"""Block text with # nosec inside."""
TEXT = "# nosec"
RAW = r"""
# nosec
"""
NAME = f"{{TEXT}} # nosec"
subprocess.run(
    command,  # an ordinary comment
    shell=True,  {GOOD}
)
if TEXT:
    {CALL}  # nosec
'''
    markers = load().read_markers(source.encode())

    assert [(marker.line, marker.comment) for marker in markers] == [(9, GOOD), (12, "# nosec")]
    assert markers[0].statement == "subprocess . run ( command , shell = True , )"


@pytest.mark.parametrize("source", ["# nosec\nVALUE = (\n", "# nosec\nif True:\n    A = 1\n  B = 2\n"])
def test_an_unreadable_file_keeps_the_exceptions_before_the_error(source: str) -> None:
    assert [marker.comment for marker in load().read_markers(source.encode())] == ["# nosec"]


def test_an_encoded_comment_is_read_like_bandit_reads_it() -> None:
    source = b"# coding: utf-7\nVALUE = 1  # +AG4-osec\n"
    assert [marker.comment for marker in load().read_markers(source)] == ["# nosec"]


@pytest.mark.parametrize("name", ["app.py", "tests/test_app.py", "app.pyw", "venv/app.py", ".tox/app.py", "a b;ü.py"])
def test_every_scanned_file_is_checked(tmp_path: Path, name: str) -> None:
    base = commit(tmp_path)
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{CALL}  # nosec\n", encoding="utf-8")

    result = check(tmp_path, base)

    assert result.returncode == 1, result.stderr
    assert "::error::Security exceptions in the wrong form: 1." in result.stdout
    shown = name.replace(" ", "?").replace(";", "?").replace("ü", "?")
    assert f"::error file={shown},line=1::Write '# nosec B603 # fixed command, no input'" in result.stdout


@pytest.mark.parametrize(
    ("changed", "reported"),
    [
        # An unchanged exception stays quiet, also when it moves to another line.
        (f"import subprocess\n{CALL}  {GOOD}\n", False),
        (f"import subprocess\n\n\nVALUE = 1\n{CALL}  {GOOD}\n", False),
        (f"import subprocess\ndef run():\n    {CALL}  {GOOD}\n", False),
        # A second one, a changed one and an old comment on another call are reported.
        (f"import subprocess\n{CALL}  {GOOD}\n{CALL}  {GOOD}\n", True),
        (f"import subprocess\n{CALL}  {GOOD} at all\n", True),
        (f"import subprocess\n{CALL.replace('command', 'text')}  {GOOD}\n", True),
        (f"import subprocess\nsubprocess.run(\n    text,\n    shell=True,  {GOOD}\n)\n", True),
    ],
)
def test_a_new_or_reused_exception_is_reported(tmp_path: Path, changed: str, reported: bool) -> None:
    """Catches an exception that enters or changes without a visible sign."""
    path = tmp_path / "app.py"
    path.write_text(f"import subprocess\n{CALL}  {GOOD}\n", encoding="utf-8")
    base = commit(tmp_path)
    path.write_text(changed, encoding="utf-8")

    result = check(tmp_path, base)

    assert result.returncode == 0, result.stderr
    assert ("::warning::New or changed security exceptions: 1." in result.stdout) is reported
    assert ("::warning file=app.py,line=" in result.stdout) is reported
    assert reported or not result.stdout


def test_many_new_exceptions_all_reach_the_log(tmp_path: Path) -> None:
    base = commit(tmp_path)
    (tmp_path / "app.py").write_text(f"{CALL}  {GOOD}\n" * 30, encoding="utf-8")

    lines = check(tmp_path, base).stdout.splitlines()

    # GitHub shows ten annotations for a step. The first one gives the number of all.
    assert lines[0] == "::warning::New or changed security exceptions: 30. Each one hides a finding."
    assert sum(line.startswith("::warning") for line in lines) == 10
    assert [line.split(": ")[0] for line in lines if line.startswith("app.py:")] == [
        f"app.py:{number}" for number in range(1, 31)
    ]


@pytest.mark.parametrize("base", ["main", "", "a" * 39])
def test_a_missing_base_stops_the_check(tmp_path: Path, base: str) -> None:
    result = check(tmp_path, base)
    assert result.returncode == 1
    assert "protected-base SHA" in result.stderr


def test_an_unknown_base_stops_the_check(tmp_path: Path) -> None:
    commit(tmp_path)
    (tmp_path / "app.py").write_text(f"{CALL}  {GOOD}\n", encoding="utf-8")
    assert check(tmp_path, "a" * 40).returncode != 0
