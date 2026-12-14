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


def test_archive_is_bound_to_the_verified_pin(
    verifier: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise the byte checks separately from the real registry signatures above."""
    selector = "pnpm@10.4.1"
    pin = verifier.PINS[selector]
    url = "https://registry.npmjs.org/pnpm/-/pnpm-10.4.1.tgz"
    path = tmp_path / "input.tgz"
    checked = []
    monkeypatch.setattr(verifier, "verify_signature", checked.append)
    manifest = {"name": pin.package, "version": pin.version, "bin": {pin.manager: pin.entry}}
    for field in ("name", "version", "bin", None):
        body = json.dumps(manifest if field is None else {**manifest, field: {} if field == "bin" else "other"})
        with tarfile.open(path, "w:gz") as archive:
            for name, payload in (("package.json", body.encode()), (pin.entry, b"fixture only")):
                member = tarfile.TarInfo("package/" + name)
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
        data = path.read_bytes()
        digest = hashlib.sha512(data).digest()
        expected = pin._replace(integrity="sha512-" + base64.b64encode(digest).decode())
        monkeypatch.setitem(verifier.PINS, selector, expected)
        if field is not None:
            with pytest.raises(ValueError, match="identity"):
                verifier.verify(selector, url, path)
        else:
            assert verifier.verify(selector, url, path) == digest.hex()
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            with pytest.raises(ValueError, match="digest"):
                verifier.verify(selector, url, path)
        assert checked[-1] == expected
