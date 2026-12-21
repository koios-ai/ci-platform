"""Offline upgrade rehearsals never grant approval to a consumer."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import template_upgrade as upgrade
finally:
    sys.path.pop(0)

OLD, NEW = "1" * 40, "2" * 40


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sources() -> dict[str, bytes]:
    root = ROOT / "templates/consumer"
    # Other tests may import the evaluator and leave untracked bytecode beside it.
    return {name: (root / name).read_bytes() for name in upgrade.FILES}


def test_upgrade_and_rollback_bind_all_templates() -> None:
    old = sources()
    assert len(old) == 12
    new = {**old, ".coderabbit.yaml": old[".coderabbit.yaml"] + b"\n"}
    raw = upgrade.propose(OLD, old, NEW, new)
    for pin, files in ((OLD, old), (NEW, new), (OLD, old)):
        actual = upgrade.compare(raw, digest(raw), pin, files)
        assert set(actual) == set(old)
        for name, body in files.items():
            assert actual[name] == body.replace(b"__CI_PLATFORM_FULL_SHA__", pin.encode())
    with pytest.raises(ValueError):
        upgrade.compare(raw, digest(raw), OLD, new)
    with pytest.raises(ValueError):
        upgrade.compare(raw, digest(raw), NEW, old)


@pytest.mark.parametrize("pin", ["main", "0" * 40, "F" * 40, "a" * 39, "a" * 41, OLD])
def test_reject_ambiguous_revision_pair(pin: str) -> None:
    with pytest.raises(ValueError):
        upgrade.propose(OLD, sources(), pin, sources())


def test_independent_digest_and_revision_required() -> None:
    files = sources()
    raw = upgrade.propose(OLD, files, NEW, files)
    with pytest.raises(ValueError):
        upgrade.compare(raw, "0" * 64, NEW, files)
    with pytest.raises(ValueError):
        upgrade.compare(raw, digest(raw), "3" * 40, files)
    with pytest.raises(ValueError):
        upgrade.compare(raw + b" ", digest(raw), OLD, files)


@pytest.mark.parametrize("change", ["extra", "missing", "empty", "large", "changed", "rendered"])
def test_require_exact_template_inventory(change: str) -> None:
    files = sources()
    raw = upgrade.propose(OLD, files, NEW, files)
    key = ".github/workflows/final-required.yml"
    if change == "extra":
        files["extra"] = b"unexpected"
    elif change == "missing":
        del files[key]
    elif change == "empty":
        files[key] = b""
    elif change == "large":
        files[key] = b"x" * 1_000_001
    elif change == "changed":
        files[key] += b" "
    else:
        files[key] = files[key].replace(b"__CI_PLATFORM_FULL_SHA__", OLD.encode())
    with pytest.raises(ValueError):
        upgrade.compare(raw, digest(raw), NEW, files)


@pytest.mark.parametrize("change", ["field", "third", "duplicate", "version", "raw", "rendered", "unused", "identical"])
def test_even_matching_digest_cannot_expand_schema(change: str) -> None:
    files = sources()
    document = json.loads(upgrade.propose(OLD, files, NEW, files))
    if change == "field":
        document["override"] = True
    elif change == "third":
        document["revisions"]["3" * 40] = document["revisions"][NEW]
    elif change == "version":
        document["version"] = True
    elif change == "unused":
        del document["revisions"][OLD][".coderabbit.yaml"]
    elif change in ("raw", "rendered"):
        document["revisions"][NEW][".coderabbit.yaml"][change] = "b" * 64
    raw = json.dumps(document).encode()
    if change == "duplicate":
        raw = raw.replace(b'"raw":', b'"raw":"bad","raw":', 1)
    if change == "identical":
        raw = raw.replace(OLD.encode(), NEW.encode())
    with pytest.raises(ValueError):
        upgrade.compare(raw, digest(raw), NEW, files)


def test_git_objects_are_independent_of_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}

    def git(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=tmp_path, env=env, text=True, timeout=30).strip()

    git("init", "-q")
    git("config", "core.autocrlf", "false")
    files = sources()
    folder = tmp_path / "templates/consumer"
    for name, body in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    git("add", "templates")
    git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-qm", "template fixture")
    pin = git("rev-parse", "HEAD")
    (folder / ".coderabbit.yaml").write_bytes(b"edited")
    monkeypatch.setenv("GIT_DIR", str(ROOT / ".git"))
    assert upgrade.read_templates(tmp_path, pin) == files
    git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "tag", "-a", "fixture", "-m", "fixture")
    with pytest.raises(ValueError):
        upgrade.read_templates(tmp_path, git("rev-parse", "fixture"))

    (folder / "extra").write_bytes(b"unexpected")
    git("add", "templates/consumer/extra")
    git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-qm", "extra template")
    with pytest.raises(ValueError, match="unexpected template tree entry"):
        upgrade.read_templates(tmp_path, git("rev-parse", "HEAD"))


def test_git_executable_requires_absolute_search_path(monkeypatch: pytest.MonkeyPatch) -> None:
    assert Path(upgrade._git_executable()).is_absolute()
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", "tools"]))
    with pytest.raises(ValueError, match="absolute search path"):
        upgrade._git_executable()


def test_committed_consumer_transition(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}

    def git(*args: str) -> str:
        return subprocess.check_output(
            [upgrade._git_executable(), *args], cwd=tmp_path, env=env, text=True, timeout=30
        ).strip()

    git("init", "-q")
    git("config", "core.autocrlf", "false")
    git("config", "user.email", "ci@example.invalid")
    git("config", "user.name", "CI")
    git("config", "commit.gpgsign", "false")
    old = sources()
    new = {**old, ".coderabbit.yaml": old[".coderabbit.yaml"] + b"\n"}
    raw = upgrade.propose(OLD, old, NEW, new)
    before = upgrade.compare(raw, digest(raw), OLD, old)
    after = upgrade.compare(raw, digest(raw), NEW, new)

    def commit(pin: str, files: dict[str, bytes]) -> str:
        for name, body in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        (tmp_path / upgrade.LOCK).write_bytes(json.dumps({"contract_version": 1, "sha": pin}).encode())
        git("add", ".")
        git("commit", "-qm", "offline fixture")
        return git("rev-parse", "HEAD")

    policy = ".github/ci-platform-test-policy.json"
    base = commit(OLD, {**before, policy: before[policy] + b"\n"})
    head = commit(NEW, {**after, policy: before[policy] + b"\n"})
    rollback = commit(OLD, {**before, policy: before[policy] + b"\n"})
    changed = commit(NEW, after)
    stale = commit(OLD, {**before, ".coderabbit.yaml": after[".coderabbit.yaml"]})
    (tmp_path / ".coderabbit.yaml").write_bytes(b"dirty checkout")
    monkeypatch.setenv("GIT_DIR", str(ROOT / ".git"))
    upgrade.check_transition(tmp_path, base, head, OLD, NEW, before, after)
    upgrade.check_transition(tmp_path, head, rollback, NEW, OLD, after, before)
    with pytest.raises(ValueError, match="outside"):
        upgrade.check_transition(tmp_path, rollback, changed, OLD, NEW, before, after)
    with pytest.raises(ValueError, match="template mismatch"):
        upgrade.check_transition(tmp_path, changed, stale, NEW, OLD, after, before)
    with pytest.raises(ValueError, match="parent"):
        upgrade.check_transition(tmp_path, base, changed, OLD, NEW, before, after)
    with pytest.raises(ValueError, match="lock"):
        upgrade.check_transition(tmp_path, base, head, NEW, OLD, after, before)
