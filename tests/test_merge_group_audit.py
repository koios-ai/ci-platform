"""Queue history comparisons are diagnostic only. All Git objects are synthetic."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import audit_merge_group as audit
finally:
    sys.path.pop(0)


def test_merge_chain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}

    def git(*args: str) -> str:
        return (
            subprocess.check_output(
                ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", *args],
                cwd=tmp_path,
                env=env,
                input=b"",
                timeout=15,
            )
            .decode()
            .strip()
        )

    git("init", "--object-format=sha1", "-q")
    tree = git("mktree")

    def commit(name: str, *parents: str) -> str:
        return git("commit-tree", tree, "-m", name, *(arg for parent in parents for arg in ("-p", parent)))

    # Same tree throughout. PR 1 advances after entering the queue. Its
    # follow-up eventually reaches main via PR 3, never through PR 1.
    base = commit("base")
    a = commit("a", base)
    b = commit("b", base)
    newer = commit("follow-up", a)
    one = commit("first", base, a)
    two = commit("second", one, b)
    later = commit("third", two, newer)
    side = commit("side", base, two)
    octopus = commit("octopus", base, a, b)
    first = f"1:{a}:{a}:{one}"
    second = f"2:{b}:{b}:{two}"
    git("merge-base", "--is-ancestor", newer, later)
    monkeypatch.setenv("GIT_DIR", str(ROOT / ".git"))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "invalid")
    audit.compare(tmp_path, later, base, two, [first, second])
    audit.compare(tmp_path, one, base, one, [first])
    audit.compare(tmp_path, later, two, later, [f"3:{newer}:{newer}:{later}"])

    for tip, start, group, members in (
        (later, base, one, [f"1:{a}:{newer}:{one}"]),
        (later, base, one, [f"1:{newer}:{newer}:{one}"]),
        (later, base, two, [first]),
        (later, base, two, [second]),
        (later, base, two, [second, first]),
        (later, base, two, [first, first, second]),
        (later, base, two, [first, f"1:{b}:{b}:{two}"]),
        (later, base, two, [first, f"2:{a}:{a}:{two}"]),
        (later, base, two, [first, f"2:{b}:{b}:{one}"]),
        (later, base, two, []),
        (later, one, two, [first, second]),
        (later, base, one, [first, second]),
        (side, base, two, [first, second]),
        (one, base, two, [first, second]),
        (octopus, base, octopus, [f"1:{a}:{a}:{octopus}"]),
        (a, base, a, [f"1:{b}:{b}:{a}"]),
        (tree, base, one, [first]),
        ("f" * 40, base, one, [first]),
    ):
        with pytest.raises(ValueError):
            audit.compare(tmp_path, tip, start, group, members)

    fake = commit("fake", base, newer)
    git("replace", one, fake)
    audit.compare(tmp_path, later, base, one, [first])
    with pytest.raises(ValueError):
        audit.compare(tmp_path, later, base, one, [f"1:{newer}:{newer}:{one}"])
    (tmp_path / ".git/info").mkdir(exist_ok=True)
    (tmp_path / ".git/info/grafts").write_text(f"{one} {base} {newer}\n", encoding="ascii")
    with pytest.raises(ValueError):
        audit.compare(tmp_path, later, base, one, [f"1:{newer}:{newer}:{one}"])


@pytest.mark.parametrize("value", ["HEAD", "--all", "a" * 39, "A" * 40, "0" * 40, "f" * 40 + "\n", "a" * 41])
def test_bad_ids_are_rejected(value: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="commit ID"):
        audit.compare(tmp_path, value, "b" * 40, "c" * 40, ["1:" + ":".join(["a" * 40] * 3)])


@pytest.mark.parametrize("member", ["", "0", "01", "-1", "2:4", "1:HEAD:HEAD:main", "1 " * 150])
def test_malformed_member(member: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match=r"member|commit ID"):
        audit.compare(tmp_path, "d" * 40, "b" * 40, "c" * 40, [member])


def test_cli_uses_only_recorded_revisions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base, head, group = ("1" * 40, "2" * 40, "3" * 40)
    monkeypatch.setattr(audit, "_history", lambda *_: {group: [base, head]})
    args = ["audit", "--repo", str(tmp_path), "--main", group, "--base", base, "--group", group]
    member = ["--member", f"1:{head}:{head}:{group}"]
    monkeypatch.setattr(sys, "argv", args + member)
    assert audit.main() == 0
    assert "Diagnostic only" in capsys.readouterr().out
    monkeypatch.setattr(sys, "argv", [*args, "--member", f"1:{head}:{base}:{group}"])
    assert audit.main() == 1
    assert "observed head differs" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", [*args, "--main", head, *member])
    with pytest.raises(SystemExit) as exc:
        audit.main()
    assert exc.value.code == 2
