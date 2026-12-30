"""Verify pre-fetched manager bytes offline. Never install, execute or enable a manager."""

from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
import zlib
from pathlib import Path
from typing import Any, NamedTuple

# Public npm ECDSA P-256 key checked against the registry and Corepack on 2026-12-14.
# SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U
REGISTRY_KEY = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEY6Ya7W++7aUPzvMTrezH6Ycx3c+HOK"
    "YCcNGybJZSCJq/fd7Qa8uuAKtdIkUQtQiEKERhAmE5lMMJhP8OkDOa2g=="
)
LIMIT = 8 * 1024 * 1024
MAX_JSON_INT_DIGITS = 100


class Pin(NamedTuple):
    manager: str
    package: str
    version: str
    entry: str
    integrity: str
    signature: str


PINS = {
    "pnpm@10.4.1": Pin(
        "pnpm",
        "pnpm",
        "10.4.1",
        "bin/pnpm.cjs",
        "sha512-x1O2w616+hOvOI+m2AgDWgCOMOqZk/WMZmPivF/yFnmqg02wlJhxKapNSIuG31f3tjSYGy+CfNysxpjMDPuIrw==",
        "MEYCIQDbcyRXEEpUvMj22WsicmOsvx+ctqHZv1vLScf3/247EAIhANfMkRDNAHdtTDNZ34BVH2z2z0Ef8o5VK4osH6ES9RHW",
    ),
    "pnpm@11.25.0": Pin(
        "pnpm",
        "pnpm",
        "11.25.0",
        "bin/pnpm.mjs",
        "sha512-XN6SW08HX3Jetx+64YpC/+eEUkeJ8ZthxzHLhyHsKKruFg4BqNWvT+2ypCzb8wDv4j2zVrDUoXtNY+EfirfJVg==",
        "MEQCIG1s8MYOOtOsFvXABSqlLfMzctzUZYkfuims0EL1kixlAiB104r2XvW2tMQfjnFjhjfAV0NVO6uq7Gz/6YhrZU0piQ==",
    ),
    "yarn@4.7.0": Pin(
        "yarn",
        "@yarnpkg/cli-dist",
        "4.7.0",
        "bin/yarn.js",
        "sha512-ZoeS3BHcJkSnp4zyCfxIrRhxzOAPLwBeARmQJZFeiqadIbZhRCE9YHsIwgZEe2XnZT8dtuVh4r22aY7e+Gv5Vg==",
        "MEQCIE7zNDsCyZBkrO7mITXWAXOEGNIZH+N/6dIzK3TMaq8GAiAYoLjaG9bFIAJNZoFDZ16xJCn7JlkHx4t9Vynbki3sGw==",
    ),
}


def verify_signature(pin: Pin) -> None:
    """Use only the trusted host Node crypto library. No downloaded input becomes code."""
    node = shutil.which("node")
    if not node:
        raise ValueError("trusted Node is required for signature validation")
    script = """
        const crypto = require('node:crypto');
        const [key, message, sig] = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
        const ok = crypto.verify('sha256', Buffer.from(message),
          {key: Buffer.from(key, 'base64'), format: 'der', type: 'spki'}, Buffer.from(sig, 'base64'));
        if (!ok) process.exit(1);
        process.stdout.write('verified');
    """
    message = f"{pin.package}@{pin.version}:{pin.integrity}"
    result = subprocess.run(
        [node, "--no-addons", "-e", script],
        cwd=Path(__file__).resolve().parent,
        env={k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ},
        input=json.dumps([REGISTRY_KEY, message, pin.signature]).encode(),
        capture_output=True,
        timeout=10,
        check=False,
    )
    if result.returncode or result.stdout != b"verified":
        raise ValueError("invalid registry signature")


class _DuplicateKeyError(ValueError):
    pass


def _bounded_int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_JSON_INT_DIGITS:
        raise ValueError("package manifest integer exceeds digit limit")
    return int(text)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _DuplicateKeyError("package manifest repeats a JSON key")
    return result


def _read(path: Path) -> bytes:
    if not hasattr(os, "O_NOFOLLOW"):
        pre = path.lstat()
        if path.is_symlink() or not stat.S_ISREG(pre.st_mode):
            raise ValueError("expected a bounded regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno in {errno.ELOOP, errno.EISDIR}:
            raise ValueError("expected a bounded regular file") from error
        raise
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= LIMIT:
            raise ValueError("expected a bounded regular file")
        chunks: list[bytes] = []
        total = 0
        while total <= LIMIT:
            chunk = os.read(descriptor, min(65_536, LIMIT + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
    finally:
        os.close(descriptor)
    if len(data) != info.st_size or len(data) > LIMIT:
        raise ValueError("file size changed")
    return data


def _member(tar: tarfile.TarFile, name: str) -> bytes:
    matches = [m for m in tar.getmembers() if m.name == "package/" + name]
    if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= LIMIT:
        raise ValueError("expected one regular archive member")
    stream = tar.extractfile(matches[0])
    if stream is None:
        raise ValueError("unreadable archive member")
    with stream:
        data = stream.read(LIMIT + 1)
    if len(data) != matches[0].size or len(data) > LIMIT:
        raise ValueError("archive member size mismatch")
    return data


def yarn_digest(entry: bytes, script: bytes) -> str:
    if entry != script:
        raise ValueError("Yarn script differs from signed package")
    return hashlib.sha512(script).hexdigest()


def verify(
    selector: str, source: str, archive: Path, script_source: str | None = None, script: Path | None = None
) -> str:
    pin = PINS.get(selector)
    if pin is None:
        raise ValueError("unsupported exact manager selector")
    basename = pin.package.split("/")[-1]
    if source != f"https://registry.npmjs.org/{pin.package}/-/{basename}-{pin.version}.tgz":
        raise ValueError("unexpected archive source")
    if pin.manager == "yarn":
        if (
            script is None
            or script_source != f"https://repo.yarnpkg.com/{pin.version}/packages/yarnpkg-cli/bin/yarn.js"
        ):
            raise ValueError("expected the exact Yarn script source and file")
    elif script is not None or script_source is not None:
        raise ValueError("unexpected separate executable")

    verify_signature(pin)
    data = _read(archive)
    digest = hashlib.sha512(data).digest()
    if pin.integrity != "sha512-" + base64.b64encode(digest).decode("ascii"):
        raise ValueError("archive digest mismatch")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        try:
            manifest = json.loads(
                _member(tar, "package.json").decode("utf-8"),
                object_pairs_hook=_unique_object,
                parse_int=_bounded_int,
            )
        except _DuplicateKeyError:
            raise
        except (UnicodeDecodeError, ValueError, RecursionError) as error:
            raise ValueError("package manifest is malformed") from error
        if (
            not isinstance(manifest, dict)
            or manifest.get("name") != pin.package
            or manifest.get("version") != pin.version
            or not isinstance(manifest.get("bin"), dict)
            or manifest["bin"].get(pin.manager) != pin.entry
        ):
            raise ValueError("unexpected package identity or executable")
        entry = _member(tar, pin.entry)
    if script is not None:
        return yarn_digest(entry, _read(script))
    return digest.hex()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("selector")
    parser.add_argument("source")
    parser.add_argument("archive", type=Path)
    parser.add_argument("--script-source")
    parser.add_argument("--script", type=Path)
    args = parser.parse_args()
    try:
        digest = verify(args.selector, args.source, args.archive, args.script_source, args.script)
    except (OSError, ValueError, EOFError, zlib.error, tarfile.TarError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    print(f"{args.selector} sha512.{digest}")


if __name__ == "__main__":
    main()
