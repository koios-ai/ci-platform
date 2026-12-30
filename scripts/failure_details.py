"""Name the failed step, test or type error of a red run without showing its output.

The pull request controls every result file read here. Only names and positions of
tracked files are shown, cleaned and shortened, and never a message, value or output.
"""

from __future__ import annotations

import ast
import json
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
import warnings
import xml.etree.ElementTree as ET
from collections.abc import Iterator

MAX_RESULT_BYTES = 10_000_000
MAX_SOURCE_BYTES = 2_000_000
MAX_LINES = 20
MAX_PATH = 200
MAX_ADDRESS = 1_000
MAX_CLASSES = 20
# The pull request decides how much there is to read, so the reading gets its own process.
MAX_SECONDS = 60
DEFINITION = re.compile(r"[A-Za-z0-9_]{1,100}")
ERROR_CODE = re.compile(r"[a-z-]{1,40}")
# The full run comes first. The critical run starts only after it has passed.
TEST_RESULTS = ("pytest-junit.xml", ".ci-platform-critical-pytest-junit.xml")
TYPE_RESULT = "mypy.xml"
OUTCOMES = {"failure": "failed", "error": "error", "skipped": "skipped"}
UNKNOWN_FILE = "unknown test file"


class _NoDoctype(ET.TreeBuilder):
    """Refuse a document type in the parser, because a text search misses other encodings."""

    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise ValueError("result file declares a document type")


def _read_regular_bytes(path: pathlib.Path, limit: int) -> bytes | None:
    """Read one bounded regular file. A link or a pipe can neither redirect nor block it."""
    if not hasattr(os, "O_NOFOLLOW"):
        try:
            pre = path.lstat()
        except FileNotFoundError:
            return None
        except OSError as error:
            raise ValueError("file is not a bounded regular file") from error
        if path.is_symlink() or not stat.S_ISREG(pre.st_mode):
            raise ValueError("file is not a bounded regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise ValueError("file is not a bounded regular file") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
            raise ValueError("file is not a bounded regular file")
        chunks: list[bytes] = []
        total = 0
        while total <= limit:
            chunk = os.read(descriptor, min(65_536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            raise ValueError("file is too large")
        if total != metadata.st_size:
            raise ValueError("file size changed")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _read_result(path: pathlib.Path) -> ET.Element | None:
    """Read one bounded regular XML result file without following links or pipes."""
    raw = _read_regular_bytes(path, MAX_RESULT_BYTES)
    if raw is None:
        return None
    return ET.fromstring(raw, parser=ET.XMLParser(target=_NoDoctype()))  # nosec B314 # bounded file, document types refused


def _tracked_python(target: pathlib.Path) -> list[str]:
    raw = subprocess.run(["git", "ls-files", "-z"], cwd=target, check=True, capture_output=True, timeout=30).stdout
    paths = (name.decode("utf-8", errors="replace") for name in raw.split(b"\0"))
    return [path for path in paths if path.endswith((".py", ".pyi"))]


def _clean_path(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9_./-]", "?", path)[:MAX_PATH]


def _type_errors(result: ET.Element, tracked: set[str]) -> Iterator[str]:
    for failure in result.iter("failure"):
        for line in (failure.text or "").splitlines():
            try:
                record = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(record, dict) or record.get("severity") != "error":
                continue
            path, number, code = (record.get(field) for field in ("file", "line", "code"))
            if not isinstance(path, str) or path not in tracked or type(number) is not int:
                continue
            shown = code if isinstance(code, str) and ERROR_CODE.fullmatch(code) else "unknown"
            # Mypy reports line -1 when an error has no position.
            position = f":{number}" if 0 < number < 10_000_000 else ""
            yield f"{_clean_path(path)}{position} [{shown}]"


def _test_file(address: str, modules: dict[str, list[str]]) -> tuple[str | None, list[str]]:
    """Find the one tracked file behind a dotted JUnit address and the names after it."""
    if len(address) > MAX_ADDRESS:
        return None, []
    parts = address.split(".")
    found = [
        (path, parts[length:])
        for length in range(1, len(parts) + 1)
        for path in modules.get(".".join(parts[:length]), [])
    ]
    return found[0] if len(found) == 1 else (None, [])


def _nested(node: ast.stmt) -> Iterator[list[ast.stmt]]:
    """List the blocks of a statement such as if, try, with or match."""
    for field in ("body", "orelse", "finalbody"):
        yield getattr(node, field, [])
    for part in (*getattr(node, "handlers", []), *getattr(node, "cases", [])):
        yield part.body


def _definitions(path: pathlib.Path) -> dict[str, list[str]]:
    """List what a file defines, and for a class the first names it inherits from.

    Only such names are shown, so a run cannot spell out other text.
    """
    try:
        source = _read_regular_bytes(path, MAX_SOURCE_BYTES)
        if source is None:
            return {}
        # The parser gets the bytes, so it applies the encoding that the file declares.
        # Its warnings may include source text. Keep the report limited to names.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (OSError, ValueError, SyntaxError, RecursionError, MemoryError):
        return {}
    # Keep methods with their class. A union of names could attribute a method
    # to another class in the same file or show it as a module-level function.
    found: dict[str, list[str]] = {}
    scopes: list[tuple[str, list[ast.stmt]]] = [("", tree.body)]
    while scopes:
        prefix, body = scopes.pop()
        for node in body:
            if not isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                scopes.extend((prefix, block) for block in _nested(node))
                continue
            if not DEFINITION.fullmatch(node.name) or len(prefix) > MAX_ADDRESS:
                continue
            bases = found.setdefault(prefix + node.name, [])
            if isinstance(node, ast.ClassDef):
                bases.extend(base.id for base in node.bases[:MAX_CLASSES] if isinstance(base, ast.Name))
                scopes.append((prefix + node.name + ".", node.body))
    return found


def _is_defined(qualified: str, defined: dict[str, list[str]]) -> bool:
    """Accept a name that the file defines, also when a class inherits it within the file."""
    if qualified in defined:
        return True
    owner, _, name = qualified.rpartition(".")
    classes = [owner]
    # A class may name itself or a very long chain, so the search visits only a few.
    for position in range(MAX_CLASSES):
        if position == len(classes):
            return False
        current = classes[position]
        if f"{current}.{name}" in defined:
            return True
        scope = current.rpartition(".")[0]
        for base in defined.get(current, [])[:MAX_CLASSES]:
            # A base stands next to the class or at the top of the file.
            for candidate in dict.fromkeys((f"{scope}.{base}" if scope else base, base)):
                if len(classes) < MAX_CLASSES and candidate not in classes:
                    classes.append(candidate)
    return False


def _failed_tests(result: ET.Element, target: pathlib.Path, modules: dict[str, list[str]]) -> Iterator[str]:
    defined: dict[str, dict[str, list[str]]] = {}
    for case in result.iter("testcase"):
        outcome = next((text for tag, text in OUTCOMES.items() if case.find(tag) is not None), None)
        if outcome is None:
            continue
        # pytest puts the values of a parametrized test behind the first bracket.
        name = case.get("name", "").partition("[")[0]
        address = ".".join(part for part in (case.get("classname", ""), name) if part)
        path, names = _test_file(address, modules)
        if path is None:
            yield f"{UNKNOWN_FILE}: {outcome}"
            continue
        if path not in defined:
            defined[path] = _definitions(target / path)
        qualified = ".".join(names)
        shown = f" {qualified[:MAX_PATH]}" if _is_defined(qualified, defined[path]) else ""
        yield f"{_clean_path(path)}{shown}: {outcome}"


def _details(step: str, output: pathlib.Path, target: pathlib.Path) -> list[str]:
    tracked = _tracked_python(target)
    lines: dict[str, int] = {}
    if step == "types":
        result = _read_result(output / "types" / TYPE_RESULT)
        entries = iter(()) if result is None else _type_errors(result, set(tracked))
        for entry in entries:
            lines.setdefault(entry, 1)
        missing = "no type error with a position is recorded, run Mypy locally"
    else:
        modules: dict[str, list[str]] = {}
        for path in tracked:
            if path.endswith(".py"):
                # The same steps as in pytest: slashes become dots, then the ending goes.
                modules.setdefault(path.replace("/", ".").removesuffix(".py"), []).append(path)
        for name in TEST_RESULTS:
            result = _read_result(output / "data" / name)
            for entry in iter(()) if result is None else _failed_tests(result, target, modules):
                lines[entry] = lines.get(entry, 0) + 1
        missing = "no failed test is recorded, a rule of the platform may have stopped the run"
    if not lines:
        return [missing]
    shown = [f"{entry} ({count} cases)" if count > 1 else entry for entry, count in list(lines.items())[:MAX_LINES]]
    return [*shown, f"{len(shown)} of {len(lines)} shown"]


def _read_details(step: str, output: pathlib.Path, target: pathlib.Path) -> list[str]:
    """Collect the details in a process of their own, so that no input can hold up the original error."""
    command = [sys.executable, "-I", "-B", __file__, step, str(output), str(target)]
    result = subprocess.run(command, check=True, capture_output=True, timeout=MAX_SECONDS)
    return result.stdout.decode("ascii").splitlines()


def report(step: str, error: Exception, output: pathlib.Path, target: pathlib.Path) -> None:
    """Print what failed. Never raise, so the original error always stays the result."""
    try:
        timeout = isinstance(error, (subprocess.TimeoutExpired, TimeoutError))
        lines = [f"Gate step failed: {step}" + (" (time limit)" if timeout else "")]
        # Docker itself uses 125 and above. After those the container may have written nothing.
        returncode = error.returncode if isinstance(error, subprocess.CalledProcessError) else 0
        if step in {"types", "tests"} and 1 <= returncode <= 5:
            try:
                lines.extend(f"  {line}" for line in _read_details(step, output, target))
            except Exception:
                lines.append("  no details available")
        # No line can start a workflow command. This is a second barrier.
        token = secrets.token_hex(16)
        print("\n".join([f"::stop-commands::{token}", *lines, f"::{token}::"]), flush=True)
    except Exception:
        return


if __name__ == "__main__":
    print("\n".join(_details(sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))))
