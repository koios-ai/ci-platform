from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import tarfile
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def verifier() -> ModuleType:
    spec = importlib.util.spec_from_file_location("manager", ROOT / "scripts" / "verify_node_manager.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_registry_signatures_bind_name_version_and_bytes(verifier: ModuleType) -> None:
    assert set(verifier.PINS) == {"pnpm@10.4.1", "pnpm@11.25.0", "yarn@4.7.0"}
    for selector, pin in verifier.PINS.items():
        assert selector == f"{pin.manager}@{pin.version}"
        verifier.verify_signature(pin)
    yarn = verifier.PINS["yarn@4.7.0"]
    assert yarn.package == "@yarnpkg/cli-dist"
    for change in (
        {"package": "yarn"},
        {"version": "4.7.1"},
        {"integrity": verifier.PINS["pnpm@10.4.1"].integrity},
        {"signature": verifier.PINS["pnpm@11.25.0"].signature},
    ):
        with pytest.raises(ValueError, match="signature"):
            verifier.verify_signature(yarn._replace(**change))


@pytest.mark.parametrize("selector", ["pnpm@9.12.0", "pnpm@latest", "pnpm@10", "yarn@^4", "@yarnpkg/cli-dist@4.7.0"])
def test_unapproved_selector_fails_before_read(verifier: ModuleType, tmp_path: Path, selector: str) -> None:
    with pytest.raises(ValueError, match="selector"):
        verifier.verify(selector, "https://example.invalid", tmp_path / "absent")


def test_registry_url_and_file_are_independent_checks(verifier: ModuleType, tmp_path: Path) -> None:
    tar = tmp_path / "artifact.tgz"
    selector = "pnpm@10.4.1"
    url = "https://registry.npmjs.org/pnpm/-/pnpm-10.4.1.tgz"
    for wrong in (url + "?extra", url.replace("10.4.1", "11.25.0"), url.replace("https:", "http:")):
        with pytest.raises(ValueError, match="source"):
            verifier.verify(selector, wrong, tar)
    tar.write_bytes(b"not the approved bytes")
    with pytest.raises(ValueError, match="digest"):
        verifier.verify(selector, url, tar)
    with pytest.raises(ValueError, match="unexpected"):
        verifier.verify(selector, url, tar, url, tar)
    with pytest.raises(ValueError, match="regular"):
        verifier.verify(selector, url, tmp_path)


def test_yarn_requires_the_direct_script_and_matching_url(verifier: ModuleType, tmp_path: Path) -> None:
    selector = "yarn@4.7.0"
    url = "https://registry.npmjs.org/@yarnpkg/cli-dist/-/cli-dist-4.7.0.tgz"
    for source, file in [(None, None), ("https://example.invalid/yarn.js", tmp_path)]:
        with pytest.raises(ValueError, match="script"):
            verifier.verify(selector, url, tmp_path / "absent", source, file)


def test_yarn_compares_the_actual_executable(verifier: ModuleType) -> None:
    output = io.BytesIO()
    script = b"fixture only\n"
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        member = tarfile.TarInfo("package/bin/yarn.js")
        member.size = len(script)
        archive.addfile(member, io.BytesIO(script))
    payload = output.getvalue()
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
        entry = verifier._member(tar, "bin/yarn.js")
    assert verifier.yarn_digest(entry, script) == hashlib.sha512(script).hexdigest()
    for wrong in (payload, script + b"\n", b""):
        with pytest.raises(ValueError, match="script"):
            verifier.yarn_digest(entry, wrong)


@pytest.mark.parametrize(
    ("selector", "url", "script_source"),
    [
        ("pnpm@10.4.1", "https://registry.npmjs.org/pnpm/-/pnpm-10.4.1.tgz", None),
        ("pnpm@11.25.0", "https://registry.npmjs.org/pnpm/-/pnpm-11.25.0.tgz", None),
        (
            "yarn@4.7.0",
            "https://registry.npmjs.org/@yarnpkg/cli-dist/-/cli-dist-4.7.0.tgz",
            "https://repo.yarnpkg.com/4.7.0/packages/yarnpkg-cli/bin/yarn.js",
        ),
    ],
)
def test_archive_is_bound_to_the_verified_pin(
    verifier: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    selector: str,
    url: str,
    script_source: str | None,
) -> None:
    """Exercise the byte checks separately from the real registry signatures above."""
    pin = verifier.PINS[selector]
    script = tmp_path / "yarn.js" if script_source is not None else None
    entry = b"fixture only"
    if script is not None:
        script.write_bytes(entry)
    path = tmp_path / "input.tgz"
    checked = []
    monkeypatch.setattr(verifier, "verify_signature", checked.append)
    manifest = {"name": pin.package, "version": pin.version, "bin": {pin.manager: pin.entry}}
    for field in ("name", "version", "bin", None):
        body = json.dumps(manifest if field is None else {**manifest, field: {} if field == "bin" else "other"})
        with tarfile.open(path, "w:gz") as archive:
            for name, payload in (("package.json", body.encode()), (pin.entry, entry)):
                member = tarfile.TarInfo("package/" + name)
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
        data = path.read_bytes()
        digest = hashlib.sha512(data).digest()
        expected = pin._replace(integrity="sha512-" + base64.b64encode(digest).decode())
        monkeypatch.setitem(verifier.PINS, selector, expected)
        if field is not None:
            with pytest.raises(ValueError, match="identity"):
                verifier.verify(selector, url, path, script_source, script)
        else:
            result = verifier.verify(selector, url, path, script_source, script)
            if script is None:
                assert result == digest.hex()
            else:
                assert result == hashlib.sha512(entry).hexdigest()
                assert result != digest.hex()
                script.write_bytes(entry + b"\n")
                with pytest.raises(ValueError, match="script differs"):
                    verifier.verify(selector, url, path, script_source, script)
                script.write_bytes(entry)
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            with pytest.raises(ValueError, match="digest"):
                verifier.verify(selector, url, path, script_source, script)
        assert checked[-1] == expected


def test_read_rejects_empty_oversized_non_regular_and_closes_fd(
    verifier: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    import sys

    empty = tmp_path / "empty.tgz"
    empty.write_bytes(b"")
    with pytest.raises(ValueError, match="bounded regular file"):
        verifier._read(empty)

    oversized = tmp_path / "oversized.tgz"
    oversized.write_bytes(b"x" * 17)
    monkeypatch.setattr(verifier, "LIMIT", 16)
    with pytest.raises(ValueError, match="bounded regular file"):
        verifier._read(oversized)
    monkeypatch.undo()

    shrunk = tmp_path / "shrunk.tgz"
    shrunk.write_bytes(b"abc")
    real_fstat = os.fstat

    class StaleStat:
        def __init__(self, real: os.stat_result) -> None:
            self.st_mode = real.st_mode
            self.st_size = 10

    monkeypatch.setattr(verifier.os, "fstat", lambda fd: StaleStat(real_fstat(fd)))
    with pytest.raises(ValueError, match="file size changed"):
        verifier._read(shrunk)
    monkeypatch.undo()

    folder = tmp_path / "dir.tgz"
    folder.mkdir()
    opened: list[int] = []
    closed: list[int] = []
    real_open = os.open
    real_close = os.close

    def track_open(path: object, flags: int, *args: object) -> int:
        fd = real_open(path, flags, *args)  # type: ignore[arg-type]
        opened.append(fd)
        return fd

    def track_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    monkeypatch.setattr(verifier.os, "open", track_open)
    monkeypatch.setattr(verifier.os, "close", track_close)
    with pytest.raises(ValueError, match="bounded regular file"):
        verifier._read(folder)
    assert closed == opened

    if sys.platform != "win32":
        import signal

        real = tmp_path / "real.tgz"
        real.write_bytes(b"data")
        link = tmp_path / "link.tgz"
        link.symlink_to(real)
        pipe = tmp_path / "pipe.tgz"
        os.mkfifo(pipe)
        with pytest.raises(ValueError, match="bounded regular file"):
            verifier._read(link)

        class _FifoBlockedError(BaseException):
            pass

        def _timeout(_signum: int, _frame: object) -> None:
            raise _FifoBlockedError("FIFO read blocked")

        previous = signal.signal(signal.SIGALRM, _timeout)
        signal.alarm(5)
        try:
            with pytest.raises(ValueError, match="bounded regular file"):
                verifier._read(pipe)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)


def test_verify_rejects_duplicate_json_keys_and_truncated_member(
    verifier: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    selector = "pnpm@10.4.1"
    url = "https://registry.npmjs.org/pnpm/-/pnpm-10.4.1.tgz"
    pin = verifier.PINS[selector]
    dup_manifest = (
        f'{{"name":"{pin.package}","version":"0.0.0","version":"{pin.version}","bin":{{"{pin.manager}":"{pin.entry}"}}}}'
    ).encode()
    path = tmp_path / "dup.tgz"
    with tarfile.open(path, "w:gz") as archive:
        for name, payload in (("package.json", dup_manifest), (pin.entry, b"x")):
            member = tarfile.TarInfo("package/" + name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    digest = hashlib.sha512(path.read_bytes()).digest()
    monkeypatch.setattr(verifier, "verify_signature", lambda _pin: None)
    monkeypatch.setitem(verifier.PINS, selector, pin._replace(integrity="sha512-" + base64.b64encode(digest).decode()))
    with pytest.raises(ValueError, match="repeats a JSON key"):
        verifier.verify(selector, url, path)

    huge_manifest = b'{"name":"' + pin.package.encode() + b'","n":' + b"9" * 200 + b"}"
    huge_path = tmp_path / "huge.tgz"
    with tarfile.open(huge_path, "w:gz") as archive:
        for name, payload in (("package.json", huge_manifest), (pin.entry, b"x")):
            member = tarfile.TarInfo("package/" + name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    huge_digest = hashlib.sha512(huge_path.read_bytes()).digest()
    monkeypatch.setitem(
        verifier.PINS, selector, pin._replace(integrity="sha512-" + base64.b64encode(huge_digest).decode())
    )
    with pytest.raises(ValueError, match="malformed"):
        verifier.verify(selector, url, huge_path)

    class TruncatedTar:
        def getmembers(self) -> list[tarfile.TarInfo]:
            info = tarfile.TarInfo("package/bin/pnpm.cjs")
            info.size = 10
            return [info]

        def extractfile(self, _member: tarfile.TarInfo) -> io.BytesIO:
            return io.BytesIO(b"short")

    with pytest.raises(ValueError, match="size mismatch"):
        verifier._member(TruncatedTar(), "bin/pnpm.cjs")


def test_main_handles_corrupt_gzip_cleanly(
    verifier: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import sys

    selector = "pnpm@10.4.1"
    url = "https://registry.npmjs.org/pnpm/-/pnpm-10.4.1.tgz"
    corrupt = tmp_path / "corrupt.tgz"
    # Valid gzip header followed by truncated body triggers EOFError / zlib.error inside tarfile.
    corrupt.write_bytes(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00")
    digest = hashlib.sha512(corrupt.read_bytes()).digest()
    monkeypatch.setattr(verifier, "verify_signature", lambda _pin: None)
    monkeypatch.setitem(
        verifier.PINS,
        selector,
        verifier.PINS[selector]._replace(integrity="sha512-" + base64.b64encode(digest).decode()),
    )
    entered: list[str] = []
    real_verify = verifier.verify

    def spy_verify(*args: object, **kwargs: object) -> str:
        entered.append(str(args[0]))
        return real_verify(*args, **kwargs)

    monkeypatch.setattr(verifier, "verify", spy_verify)
    monkeypatch.setattr(sys, "argv", ["verify_node_manager.py", selector, url, str(corrupt)])
    with pytest.raises(SystemExit) as caught:
        verifier.main()
    assert caught.value.code == 2
    assert entered == [selector]
    err = capsys.readouterr().err
    assert "error:" in err
    assert "required" not in err and "unrecognized" not in err


def test_node_manager_pins_match_profile_and_runtime_selectors(verifier: ModuleType) -> None:
    """Catches drift between verify_node_manager.PINS and profile/runtime manager allowlists."""
    loaded: dict[str, ModuleType] = {}
    for name in ("profile_runner", "run_isolated_runtime"):
        spec = importlib.util.spec_from_file_location(f"parity_{name}", ROOT / "scripts" / f"{name}.py")
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        loaded[name] = mod

    profile_runner = loaded["profile_runner"]
    runtime = loaded["run_isolated_runtime"]

    assert profile_runner.MANAGER_VERSIONS == runtime.NODE_MANAGERS
    assert runtime.NODE_MANAGERS["npm"] == ("10.9.2",)
    non_npm_selectors = {
        f"{manager}@{version}"
        for manager, versions in runtime.NODE_MANAGERS.items()
        if manager != "npm"
        for version in versions
    }
    assert non_npm_selectors == set(verifier.PINS)
