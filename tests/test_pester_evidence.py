"""Offline checks for the pinned PowerShell adapter. No module or network access."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import run_isolated_runtime as runtime
    import verify_runtime_evidence as verify
finally:
    sys.path.pop(0)


def test_pester_stages_only_verified_core_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert verify.PESTER_SHA256 == "4a27904c6814a5fbe4758f8e49861f6a1994aee77b71165a5c43c0371ba6c580"
    assert runtime.PESTER_PACKAGE_BYTES == 325233
    assert runtime.POWERSHELL_RUNTIME_IMAGE.endswith("@" + verify.POWERSHELL_IMAGE_DIGEST)
    package = tmp_path / "module.nupkg"
    target = tmp_path / "repo"
    target.mkdir()
    storage = tmp_path / "scratch"
    (storage / "target-site").mkdir(parents=True)
    stream = io.BytesIO()
    files = (
        "Pester.psd1",
        "Pester.psm1",
        "Pester.ps1",
        "Pester.Format.ps1xml",
        "PesterConfiguration.Format.ps1xml",
        "bin/netstandard2.0/Pester.dll",
    )
    with zipfile.ZipFile(stream, "w") as archive:
        for relative in files:
            archive.writestr(relative, relative.encode())
        archive.writestr("not-needed.txt", b"unrelated")
    raw = stream.getvalue()
    monkeypatch.setattr(runtime, "PESTER_PACKAGE_BYTES", len(raw))
    monkeypatch.setattr(runtime, "_verifier_module", lambda: verify)
    monkeypatch.setattr(verify, "PESTER_SHA256", hashlib.sha256(raw).hexdigest())
    staged = storage / "target-site" / "data"
    for broken in (raw[:-1], raw + b"x", b"x" + raw[1:]):
        package.write_bytes(broken)
        with pytest.raises(ValueError, match="Pester package"):
            runtime._stage_pester(package, staged)
        assert not staged.exists()
    package.write_bytes(raw)
    (cmd,) = runtime.powershell_runtime_plan(target=target, platform=ROOT, storage=storage, package=package)
    module = staged / "Pester" / "5.7.1"
    assert {p.relative_to(module).as_posix() for p in module.rglob("*") if p.is_file()} == set(files)
    for name in files:
        assert (module / name).read_bytes() == name.encode()
    if sys.platform == "linux":
        import stat

        assert stat.S_IMODE(staged.stat().st_mode) == 0o755
        assert stat.S_IMODE((module / "Pester.psd1").stat().st_mode) == 0o644
    assert cmd[:4] == ["docker", "run", "--rm", "--pull=never"]
    assert cmd[cmd.index("--network") + 1] == "none"
    assert cmd[cmd.index("--entrypoint") + 1] == "pwsh"
    assert cmd[cmd.index("--user") + 1] == "65532:65532"
    assert "--read-only" in cmd and "-NoProfile" in cmd and "-NonInteractive" in cmd
    assert any(arg.endswith("dst=/workspace/dependencies,readonly") for arg in cmd)
    assert any(arg.endswith("dst=/workspace/target,readonly") for arg in cmd)
    assert any(arg.endswith("dst=/opt/ci-platform/run_pester_policy.ps1,readonly") for arg in cmd)
    assert str(package) not in "\0".join(cmd)
    script = (ROOT / "scripts/run_pester_policy.ps1").read_text(encoding="utf-8")
    assert '$configuration.TestResult.OutputFormat = "JUnitXml"' in script
    assert all(term in script for term in ("FailedBlocksCount", "FailedContainersCount", "InconclusiveCount"))
    assert not any(term in script.lower() for term in ("install-module", "save-module", "invoke-webrequest"))


def test_pester_inventory_covers_base_and_new_files(tmp_path: Path) -> None:
    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "-c", "commit.gpgsign=false", *args],
            cwd=tmp_path,
            text=True,
        ).strip()

    git("init", "--quiet")
    folder = tmp_path / "tests" / "sub"
    folder.mkdir(parents=True)
    a = folder / "A.Tests.ps1"
    a.write_text("# suite A", encoding="utf-8")
    git("add", "tests")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    (folder / "B.Tests.ps1").write_text("# suite B", encoding="utf-8")
    git("add", "tests")
    git("commit", "-qm", "add")
    head = git("rev-parse", "HEAD")
    assert verify.pester_inventory(tmp_path, base, head) == ["tests/sub/A.Tests.ps1", "tests/sub/B.Tests.ps1"]
    with pytest.raises(ValueError, match="protected Pester"):
        verify.pester_inventory(tmp_path, head, base)
    with pytest.raises(ValueError, match="revision"):
        verify.pester_inventory(tmp_path, base, "HEAD")
    (folder / "other.tests.ps1").write_text("# ambiguous casing", encoding="utf-8")
    git("add", "tests")
    git("commit", "-qm", "case")
    with pytest.raises(ValueError, match="unsupported Pester"):
        verify.pester_inventory(tmp_path, base, git("rev-parse", "HEAD"))


A = "tests/sub/A.Tests.ps1"
B = "tests/B.Tests.ps1"


def report() -> str:
    suites = []
    for path in (A, B):
        name = f"/workspace/target/{path}"
        suites.append(
            f'<testsuite name="{name}" package="{name}" tests="1" failures="0" errors="0" skipped="0" disabled="0">'
            '<properties><property name="framework-version" value="5.7.1"/></properties>'
            f'<testcase name="suite.example" classname="{name}" status="Passed"/></testsuite>'
        )
    return (
        '<testsuites name="Pester" tests="2" errors="0" failures="0" disabled="0">' + "".join(suites) + "</testsuites>"
    )


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('tests="2"', 'tests="1"'),
        ('disabled="0"', 'disabled="1"'),
        ('failures="0"', 'failures="1"'),
        ('skipped="0"', 'skipped="1"'),
        ('tests="1"', 'tests="0"'),
        ('status="Passed"', 'status="Inconclusive"'),
        ('status="Passed"', 'status="NotRun"'),
        ('status="Passed"', ""),
        ('value="5.7.1"', 'value="5.7.0"'),
        ("framework-version", "other"),
        ('name="Pester"', 'name="other"'),
        ('classname="/workspace', 'classname="/other'),
        ('package="/workspace', 'package="/other'),
        ("</testsuites>", "<extra/></testsuites>"),
        ("<testsuites ", "<!DOCTYPE testsuites><testsuites "),
        ("<testsuites ", "<test-results "),
    ],
)
def test_pester_rejects_inconsistent_results(tmp_path: Path, old: str, new: str) -> None:
    assert old in report()
    (tmp_path / "pester-results.xml").write_text(report().replace(old, new, 1), encoding="utf-8")
    with pytest.raises(ValueError):
        verify.verify_powershell_evidence(tmp_path, inventory=[A, B])


def test_pester_binds_exact_files_package_and_image(tmp_path: Path) -> None:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    xml = scratch / "pester-results.xml"
    xml.write_text(report(), encoding="utf-8")
    for inventory in [[], [A], [A, B, "tests/C.Tests.ps1"], [A, A]]:
        with pytest.raises(ValueError):
            verify.verify_powershell_evidence(scratch, inventory=inventory)
    digest = verify.verify_powershell_evidence(scratch, inventory=sorted([A, B]))
    evidence = tmp_path / "evidence"
    provenance = dict(
        profile="powershell",
        base_sha="a" * 40,
        head_sha="b" * 40,
        platform_sha="c" * 40,
        workflow_attempt=1,
        workflow_identity={"repository_id": "44", "run_id": "741", "event_name": "push"},
        policy_digest=digest,
    )
    runtime._promote(
        deadline_ns=runtime.monotonic_ns() + 60 * 10**9,
        scratch=scratch,
        evidence=evidence,
        payload_files=verify.POWERSHELL_EVIDENCE_FILES,
        image_digest=verify.POWERSHELL_IMAGE_DIGEST,
        **provenance,
    )
    verify.verify_attestation(evidence, verify.POWERSHELL_EVIDENCE_FILES, **provenance)
    with pytest.raises(ValueError, match="provenance"):
        verify.verify_attestation(
            evidence, verify.POWERSHELL_EVIDENCE_FILES, **{**provenance, "policy_digest": "0" * 64}
        )
    path = evidence / "runtime-attestation.json"
    value = json.loads(path.read_bytes())
    value["image_digest"] = "sha256:" + "0" * 64
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(ValueError, match="PowerShell runtime image"):
        verify.verify_attestation(evidence, verify.POWERSHELL_EVIDENCE_FILES, **provenance)


def test_stage_pester_rejects_directory_hardlink_symlink_and_cleans_up_on_bad_zip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Catches lstat/open TOCTOU and partial staging leaks in _stage_pester."""
    import os

    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("Pester.psd1", b"partial only")
    incomplete_zip = stream.getvalue()
    monkeypatch.setattr(runtime, "PESTER_PACKAGE_BYTES", len(incomplete_zip))
    monkeypatch.setattr(runtime, "_verifier_module", lambda: verify)
    monkeypatch.setattr(verify, "PESTER_SHA256", hashlib.sha256(incomplete_zip).hexdigest())

    staged = tmp_path / "staged"
    # Directory input must fail cleanly without creating staged directory.
    directory = tmp_path / "as_dir"
    directory.mkdir()
    with pytest.raises(ValueError, match="invalid Pester package"):
        runtime._stage_pester(directory, staged)
    assert not staged.exists()

    # Hard-linked file (st_nlink > 1) must be rejected via fstat on the open descriptor.
    package = tmp_path / "module.nupkg"
    package.write_bytes(incomplete_zip)
    hardlink = tmp_path / "module-link.nupkg"
    os.link(package, hardlink)
    try:
        with pytest.raises(ValueError, match="invalid Pester package"):
            runtime._stage_pester(package, staged)
        assert not staged.exists()
    finally:
        hardlink.unlink()

    # Symlink input must be rejected (real symlink on POSIX; mocked is_symlink on Windows).
    if hasattr(os, "O_NOFOLLOW"):
        symlink = tmp_path / "symlink.nupkg"
        symlink.symlink_to(package)
        with pytest.raises(ValueError, match="invalid Pester package"):
            runtime._stage_pester(symlink, staged)
        assert not staged.exists()
    else:
        original = Path.is_symlink
        monkeypatch.setattr(Path, "is_symlink", lambda self: self == package or original(self))
        with pytest.raises(ValueError, match="invalid Pester package"):
            runtime._stage_pester(package, staged)
        monkeypatch.setattr(Path, "is_symlink", original)
        assert not staged.exists()

    # Missing required member in archive cleans up partial staged output.
    with pytest.raises(KeyError):
        runtime._stage_pester(package, staged)
    assert not staged.exists()
    assert not list(tmp_path.glob(".staged-*"))

    # Existing destination is never overwritten.
    staged.mkdir()
    with pytest.raises(ValueError, match="already exists"):
        runtime._stage_pester(package, staged)
