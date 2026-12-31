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
SCRIPT = ROOT / "scripts" / "evaluate_coverage.py"


def load_module() -> ModuleType:
    assert SCRIPT.is_file()
    spec = importlib.util.spec_from_file_location("evaluate_coverage", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_default_and_generic_critical_policy_values_are_fail_closed(tmp_path: Path) -> None:
    module = load_module()
    defaults = module.load_policy(None)
    assert defaults.global_floor == 50
    assert defaults.diff_floor == 95
    assert defaults.critical_patch_floor == 95

    registry = tmp_path / "quality_debt.yml"
    registry.write_text(
        """
coverage:
  global_floor: 50
  diff_floor: 95
  critical_patch:
    target: 97
    paths: [src/critical_contract.py, src/training/]
  path_groups:
    src/training: {floor: 45, target: 85}
""",
        encoding="utf-8",
    )
    policy = module.load_policy(registry)
    assert policy.critical_patch_floor == 97
    assert policy.critical_paths == (
        "src/critical_contract.py",
        "src/training",
    )
    assert policy.path_groups["src/training"].floor == 45


def test_changed_python_file_missing_from_coverage_is_not_treated_as_100() -> None:
    module = load_module()
    report = {
        "totals": {"percent_covered": 99},
        "files": {},
    }
    with pytest.raises(ValueError, match="absent from coverage"):
        module.evaluate_report(
            report,
            changed_lines={"src/new_logic.py": {1, 2}},
            existing_python_paths={"src/new_logic.py"},
            policy=module.load_policy(None),
        )


def measured(report: dict[str, Any]) -> dict[str, Any]:
    """Complete line-only examples with the counters emitted by branch mode."""
    report["meta"] = {"branch_coverage": True}
    totals: dict[str, int] = {}
    for entry in report["files"].values():
        entry.update(executed_branches=[], missing_branches=[])
        summary = entry["summary"]
        summary.update(
            num_branches=0,
            covered_branches=0,
            missing_branches=0,
            missing_lines=len(entry["missing_lines"]),
            excluded_lines=len(entry["excluded_lines"]),
        )
        for k, v in summary.items():
            if k != "percent_covered":
                totals[k] = totals.get(k, 0) + v
        summary["percent_covered"] = 100 * summary["covered_lines"] / summary["num_statements"]
    report["totals"] = {**totals, "percent_covered": 100 * totals["covered_lines"] / totals["num_statements"]}
    return report


def test_diff_critical_and_path_group_floors_are_semantic() -> None:
    module = load_module()
    report: dict[str, Any] = {
        "totals": {"percent_covered": 90},
        "files": {
            "src/training/model.py": {
                "executed_lines": [1, 2, 3],
                "missing_lines": [4],
                "excluded_lines": [],
                "summary": {"covered_lines": 3, "num_statements": 4},
            },
            "src/widget.py": {
                "executed_lines": [1, 2],
                "missing_lines": [],
                "excluded_lines": [],
                "summary": {"covered_lines": 2, "num_statements": 2},
            },
        },
    }
    policy = module.CoveragePolicy(
        global_floor=50,
        diff_floor=40,
        critical_patch_floor=80,
        critical_paths=("src/training/",),
        path_groups={"src/training": module.PathGroupPolicy(floor=70, target=85)},
    )
    with pytest.raises(ValueError, match="critical patch"):
        module.evaluate_report(
            measured(report),
            changed_lines={"src/training/model.py": {1, 4}},
            existing_python_paths={"src/training/model.py"},
            policy=policy,
        )

    report["files"]["src/training/model.py"]["executed_lines"] = [1, 2, 3, 4]
    report["files"]["src/training/model.py"]["missing_lines"] = []
    report["files"]["src/training/model.py"]["summary"] = {
        "covered_lines": 4,
        "num_statements": 4,
    }
    summary = module.evaluate_report(
        measured(report),
        changed_lines={"src/training/model.py": {1, 4}},
        existing_python_paths={"src/training/model.py"},
        policy=policy,
    )
    assert summary["diff_coverage"] == 100
    assert summary["critical_patch_coverage"] == 100
    assert summary["path_groups"]["src/training"]["coverage"] == 100


def test_changed_excluded_executable_line_is_never_treated_as_covered() -> None:
    module = load_module()
    report = {
        "totals": {"percent_covered": 100},
        "files": {
            "src/training/model.py": {
                "executed_lines": [1],
                "missing_lines": [],
                "excluded_lines": [2],
                "summary": {"covered_lines": 1, "num_statements": 1},
            }
        },
    }
    with pytest.raises(ValueError, match="excluded changed lines"):
        module.evaluate_report(
            measured(report),
            changed_lines={"src/training/model.py": {2}},
            existing_python_paths={"src/training/model.py"},
            policy=module.load_policy(None),
        )


def test_changed_non_statement_line_does_not_inflate_patch_denominator() -> None:
    module = load_module()
    report = {
        "totals": {"percent_covered": 100},
        "files": {
            "src/widget.py": {
                "executed_lines": [1],
                "missing_lines": [],
                "excluded_lines": [],
                "summary": {"covered_lines": 1, "num_statements": 1},
            }
        },
    }
    summary = module.evaluate_report(
        measured(report),
        changed_lines={"src/widget.py": {2}},
        existing_python_paths={"src/widget.py"},
        policy=module.load_policy(None),
    )
    assert summary["diff_coverage"] == 100
    assert summary["excluded_changed_lines"] == 0


def test_malformed_critical_and_path_group_policy_is_rejected(
    tmp_path: Path,
) -> None:
    module = load_module()
    for index, body in enumerate(
        (
            "coverage: {global_floor: 50, diff_floor: 95, critical_patch: nope}",
            """
coverage:
  global_floor: 50
  diff_floor: 95
  critical_patch: {target: 95, paths: []}
""",
            """
coverage:
  global_floor: 50
  diff_floor: 95
  path_groups: {src/training: {floor: 101}}
""",
        )
    ):
        path = tmp_path / f"invalid-{index}.yml"
        path.write_text(body, encoding="utf-8")
        with pytest.raises(ValueError):
            module.load_policy(path)


def test_summary_is_json_serializable() -> None:
    module = load_module()
    report = {
        "totals": {"percent_covered": 100},
        "files": {
            "src/widget.py": {
                "executed_lines": [1],
                "missing_lines": [],
                "excluded_lines": [],
                "summary": {"covered_lines": 1, "num_statements": 1},
            }
        },
    }
    summary = module.evaluate_report(
        measured(report),
        changed_lines={"src/widget.py": {1}},
        existing_python_paths={"src/widget.py"},
        policy=module.load_policy(None),
    )
    assert json.loads(json.dumps(summary))["status"] == "passed"


def branch_report() -> dict[str, Any]:
    counts = dict(
        covered_lines=3,
        num_statements=4,
        missing_lines=1,
        excluded_lines=0,
        num_branches=2,
        covered_branches=1,
        missing_branches=1,
        percent_covered=100 * 4 / 6,
    )
    return {
        "meta": {"branch_coverage": True},
        "totals": counts.copy(),
        "files": {
            "src/a.py": {
                "executed_lines": [1, 2, 3],
                "missing_lines": [4],
                "excluded_lines": [],
                "executed_branches": [[2, 3]],
                "missing_branches": [[2, 4]],
                "summary": counts.copy(),
            }
        },
    }


def scheduled_result(report: dict[str, Any]) -> dict[str, Any]:
    module = load_module()
    return module.evaluate_report(
        report, changed_lines={}, existing_python_paths=set(), policy=module.load_policy(None)
    )


@pytest.mark.parametrize(
    "change",
    [
        "empty",
        "percentage",
        "count",
        "branch",
        "bool",
        "repeated",
        "overlap",
        "disabled",
        "negative",
        "missing",
        "unchanged",
        "zero",
    ],
)
def test_full_report_checked_even_without_a_patch(change: str) -> None:
    report = branch_report()
    assert scheduled_result(report)["global_coverage"] == pytest.approx(100 * 4 / 6)
    row = report["files"]["src/a.py"]
    if change == "empty":
        report["files"].clear()
        report["totals"]["percent_covered"] = 100
    elif change == "percentage":
        report["totals"]["percent_covered"] = 100
    elif change == "count":
        report["totals"]["num_statements"] = 3
    elif change == "branch":
        row["summary"]["covered_branches"] = 2
    elif change == "bool":
        row["summary"]["missing_lines"] = True
    elif change == "repeated":
        row["executed_branches"] = [[2, 3], [2, 3]]
    elif change == "overlap":
        row["executed_branches"] = [[2, 4]]
    elif change == "disabled":
        report["meta"]["branch_coverage"] = False
    elif change == "negative":
        row["missing_branches"] = [[-2, 4]]
    elif change == "missing":
        del row["missing_branches"]
    elif change == "unchanged":
        row["missing_lines"] = [1]
    else:
        for key in ("executed_lines", "missing_lines", "executed_branches", "missing_branches"):
            row[key] = []
        for counts in (row["summary"], report["totals"]):
            counts.update(dict.fromkeys(counts, 0))
            counts["percent_covered"] = 100
    with pytest.raises(ValueError):
        scheduled_result(report)


def test_branch_exit_uses_signed_destination() -> None:
    report = branch_report()
    report["files"]["src/a.py"]["missing_branches"] = [[2, -1]]
    assert scheduled_result(report)["global_coverage"] == pytest.approx(100 * 4 / 6)


def fixture_environment() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith(("GIT_", "COVERAGE_"))}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    return env


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True, env=fixture_environment()).strip()


def measure(source: str, filename: str, env: dict[str, str]) -> dict[str, Any]:
    config = str(ROOT / "contract/coverage-v1.ini")
    for args in (
        ["run", "--rcfile", config, "--source", source, filename],
        ["json", "--rcfile", config],
        ["xml", "--rcfile", config],
    ):
        subprocess.run([sys.executable, "-I", "-B", "-m", "coverage", *args], check=True, timeout=30, env=env)
    return json.loads(Path("coverage.json").read_bytes())


def measure_together(sources: list[str], filename: str) -> dict[str, Any]:
    """Measure and report in one process, like pytest-cov, so that the XML drops each source folder."""
    program = (
        "import coverage, runpy, sys\n"
        "config, script, *sources = sys.argv[1:]\n"
        "run = coverage.Coverage(config_file=config, source=sources)\n"
        "run.start()\n"
        "runpy.run_path(script)\n"
        "run.stop()\n"
        "run.json_report(outfile='coverage.json')\n"
        "run.xml_report(outfile='coverage.xml')\n"
    )
    config = str(ROOT / "contract/coverage-v1.ini")
    command = [sys.executable, "-I", "-B", "-c", program, config, filename, *sources]
    subprocess.run(command, check=True, timeout=30, env=fixture_environment())
    report: dict[str, Any] = json.loads(Path("coverage.json").read_bytes())
    return report


def test_static_inventory_matches_measured_branch_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import copy

    module = load_module()
    monkeypatch.chdir(tmp_path)
    env = fixture_environment()
    src = tmp_path / "src"
    src.mkdir()
    (src / "__init__.py").write_text("", encoding="utf-8")
    (src / "example.py").write_text("def f(x):\n    if x:\n        return 2\n    return 3\nf(True)\n", encoding="utf-8")
    (src / "silent.py").write_text("raise RuntimeError('must never import')\n", encoding="utf-8")

    git("init", "-q")
    Path("tests").mkdir()
    Path("tests/unit.py").write_text("def test_example(): pass\n", encoding="utf-8")
    Path(".github").mkdir()
    Path(".github/ci-platform-test-policy.json").write_text(
        json.dumps(
            {
                "version": 1,
                "test_roots": ["tests"],
                "marker_exclusions": [],
                "registered_markers": [],
                "disabled_plugins": [],
                "protected_support_files": [],
                "coverage_sources": ["src"],
                "critical_tests": {name: [] for name in ("schema", "parity", "model", "leakage", "lineage")},
                "unexpected_skip_policy": "fail",
            }
        ),
        encoding="utf-8",
    )
    git("add", "tests", ".github", "src/__init__.py")
    git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-qm", "base")
    before = git("rev-parse", "HEAD")
    git("add", "src")
    git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-qm", "fixture")
    head = git("rev-parse", "HEAD")
    report = measure("src", "src/example.py", env)
    assert scheduled_result(report)["global_coverage"] == pytest.approx(100 * 5 / 8)

    def check(value: dict[str, Any]) -> None:
        module._check_source_inventory(value, head, ["src"], [])

    check(report)
    omitted = copy.deepcopy(report)
    del omitted["files"][str(Path("src/silent.py"))]
    with pytest.raises(ValueError, match="inventory"):
        check(omitted)
    with pytest.raises(ValueError, match="no tracked"):
        module._check_source_inventory(report, head, ["src", "elsewhere"], [])
    for key, value in (("missing_lines", [42]), ("missing_branches", [[2, 42]]), ("excluded_lines", [43])):
        changed = copy.deepcopy(report)
        changed["files"][str(Path("src/example.py"))][key] = value
        with pytest.raises(ValueError, match="tracked source"):
            check(changed)
    with pytest.raises(ValueError, match="ambiguous"):
        json.loads('{"files":{},"files":{}}', object_pairs_hook=module._unique_items)

    # A schedule has no patch. Dropping an unimported file and recomputing
    # every total still cannot make it a complete source inventory.
    def invoke(base: str, data: dict[str, Any], error: str = "") -> None:
        Path("candidate.json").write_text(json.dumps(data), encoding="utf-8")
        out = Path("result.json")
        out.unlink(missing_ok=True)
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                str(SCRIPT),
                "--profile",
                "python",
                "--base-sha",
                base,
                "--head-sha",
                head,
                "--coverage-json",
                "candidate.json",
                "--output",
                str(out),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if error:
            assert result.returncode != 0 and error in result.stderr, result.stderr
            assert not out.exists()
        else:
            assert result.returncode == 0, result.stderr
            assert json.loads(out.read_bytes())["global_coverage"] == pytest.approx(62.5)

    invoke(head, report)
    xml = Path("coverage.xml")
    reference = xml.read_bytes()
    for before_xml, after_xml in (
        (b'missing-branches="4"', b'missing-branches="5"'),
        (b"50% (1/2)", b"100% (2/2)"),
        (b'branch="true"', b'branch="false"'),
        (b'hits="1"', b'hits="0"'),
        (b'number="2"', b'number="1"'),
        (b'lines-valid="6"', b'lines-valid="5"'),
        (b'branches-covered="1"', b'branches-covered="2"'),
        (b'filename="src/example.py"', b'filename="src/other.py"'),
        (b"<source>", b"<source>unknown/"),
        (b"<coverage ", b"<!DOCTYPE coverage><coverage "),
        (b"<coverage ", b"<!doctype coverage><coverage "),
    ):
        altered = reference.replace(before_xml, after_xml, 1)
        assert reference != altered
        with pytest.raises(ValueError, match="XML"):
            module._check_xml(report, altered, ["src"])
    with pytest.raises(ValueError, match="XML"):
        module._check_xml(
            report,
            '<?xml version="1.0" encoding="utf-16"?><!DOCTYPE coverage><coverage/>'.encode("utf-16"),
            ["src"],
        )
    import xml.etree.ElementTree as ET

    for encoding in ("utf-8", "utf-16"):
        doctype_xml = f'<?xml version="1.0" encoding="{encoding}"?><!DOCTYPE coverage [<!ENTITY a "b">]><coverage/>'
        with pytest.raises(ValueError, match="document type"):
            ET.fromstring(doctype_xml.encode(encoding), parser=ET.XMLParser(target=module._NoDoctype()))
    xml.write_bytes(reference.replace(b'hits="1"', b'hits="0"', 1))
    invoke(head, report, "XML")
    xml.write_bytes(reference)
    invoke(before, report, "diff coverage")
    adjusted = copy.deepcopy(omitted)
    adjusted["totals"] = adjusted["files"][str(Path("src/example.py"))]["summary"].copy()
    assert scheduled_result(adjusted)["global_coverage"] > 62.5
    invoke(head, adjusted, "inventory")
    # Candidate checkout edits must not change the independently parsed source.
    (src / "silent.py").write_text("", encoding="utf-8")
    check(report)


@pytest.mark.parametrize("case", ["sibling", "no-branch", "namespace"])
def test_inventory_against_producer_discovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    module = load_module()
    monkeypatch.chdir(tmp_path)
    env = fixture_environment()
    Path("app").mkdir()
    Path("app/__init__.py").write_bytes(b"")
    Path("app/run.py").write_bytes(
        b"def f(x):\n    if x:  # pragma: no branch\n        return 2\n    return 3\nf(True)\n"
    )
    if case == "sibling":
        Path("app.py").write_bytes(b"raise RuntimeError('sibling')\n")
        Path("other.py").write_bytes(b"VALUE=1\n")
    if case == "namespace":
        Path("app/ns").mkdir()
        Path("app/ns/unused.py").write_bytes(b"raise RuntimeError('unimported')\n")
    git("init", "-q")
    git("add", ".")
    git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "-qm", "fixture")
    head = git("rev-parse", "HEAD")
    report = measure("app", "app/run.py", env)
    if case == "namespace":
        assert str(Path("app/ns/unused.py")) not in report["files"]
        with pytest.raises(ValueError, match="inventory"):
            module._check_source_inventory(report, head, ["app"], [])
        return
    if case == "sibling":
        assert set(module._tracked_sources(head, ["other"])) == {"other.py"}
        assert "app.py" not in report["files"]
        with pytest.raises(ValueError, match="both a path and a module"):
            module._check_source_inventory(report, head, ["app"], [])
        return
    module._check_source_inventory(report, head, ["app"], [])
    module._check_xml(report, Path("coverage.xml").read_bytes(), ["app"])
    if case == "no-branch":
        record = report["files"][str(Path("app/run.py"))]
        assert record["missing_branches"] == [] and record["executed_branches"] == [[2, 3]]
        record["executed_branches"] = [[2, 99]]
        scheduled_result(report)
        module._check_xml(report, Path("coverage.xml").read_bytes(), ["app"])
        with pytest.raises(ValueError, match="tracked source"):
            module._check_source_inventory(report, head, ["app"], [])


def commit_files(files: dict[str, bytes | None]) -> str:
    for name, content in files.items():
        if content is None:
            Path(name).unlink()
        else:
            Path(name).parent.mkdir(parents=True, exist_ok=True)
            Path(name).write_bytes(content)
    git("add", "--all")
    git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "--quiet", "--allow-empty", "-m", "x")
    return git("rev-parse", "HEAD")


@pytest.fixture
def history(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.chdir(tmp_path)
    git("init", "--quiet")
    body = b"".join(b"VALUE_%d = %d\n" % (number, number) for number in range(1, 9))
    return commit_files({"src/a.py": body, "src/gone.py": b"OLD = 1\n", "src/notes.txt": body})


CHANGED = b"VALUE_1 = 1\nVALUE_2 = 20\n" + b"".join(b"VALUE_%d = %d\n" % (n, n) for n in range(3, 9)) + b"NEW = 9\n"


@pytest.mark.parametrize("attribute", [None, "* -diff", "*.py binary", "* diff=custom", "*.py -text"])
def test_changed_lines_ignore_attributes_of_the_target(history: str, attribute: str | None) -> None:
    files: dict[str, bytes | None] = {"src/a.py": CHANGED, "src/gone.py": None}
    if attribute:
        files[".gitattributes"] = attribute.encode() + b"\n"
    assert load_module().changed_python_lines(history, commit_files(files)) == {"src/a.py": {2, 9}}


POSIX_NAME = pytest.mark.skipif(os.name == "nt", reason="Windows cannot store this file name")


@pytest.mark.parametrize(
    "name",
    [
        "src/gr\u00f6\u00dfe.py",
        "src/with space.py",
        pytest.param('src/quo"te.py', marks=POSIX_NAME),
        pytest.param("src/tab\there.py", marks=POSIX_NAME),
    ],
)
def test_changed_lines_keep_unusual_file_names(history: str, name: str) -> None:
    changed = load_module().changed_python_lines(history, commit_files({name: b"A = 1\nB = 2\n"}))
    assert changed == {name: {1, 2}}


def test_content_that_looks_like_a_diff_header_changes_nothing(history: str) -> None:
    source = b'TEXT = """\n++ b/src/other.py\n@@ -1 +900 @@\n"""\nA = 1\n'
    changed = load_module().changed_python_lines(history, commit_files({"src/gone.py": source}))
    assert changed == {"src/gone.py": {1, 2, 3, 4, 5}}


@pytest.mark.parametrize(
    ("before", "after", "lines"),
    [
        (b"A = 1\n", b"A = 1", {1}),
        (b"A = 1", b"A = 1\n", {1}),
        (b"A = 1\n\n\n", b"A = 1\n\n", set()),
        (b"A = 1\n", b"A = 1\n\nB = 2", {2, 3}),
        (b"A = 1\n", b"", set()),
        (b"", b"A = 1\n", {1}),
    ],
)
def test_final_newlines_and_blank_lines_reconcile(history: str, before: bytes, after: bytes, lines: set[int]) -> None:
    base = commit_files({"src/b.py": before})
    assert load_module().changed_python_lines(base, commit_files({"src/b.py": after})) == {"src/b.py": lines}


def test_renames_keep_their_history_but_text_turned_into_code_is_new(history: str) -> None:
    module = load_module()
    text = Path("src/notes.txt").read_bytes()
    moved = commit_files({"src/a.py": None, "src/moved.py": CHANGED})
    assert module.changed_python_lines(history, moved) == {"src/moved.py": {2, 9}}
    code = commit_files({"src/notes.txt": None, "src/notes.py": text})
    assert module.changed_python_lines(moved, code) == {"src/notes.py": set(range(1, 9))}


@pytest.mark.parametrize("source", [b"A = 1\rB = 2\n", b"A = 1\r"])
def test_ambiguous_line_endings_are_rejected(history: str, source: bytes) -> None:
    with pytest.raises(ValueError, match="ambiguous line endings"):
        load_module().changed_python_lines(history, commit_files({"src/b.py": source}))
    assert load_module().changed_python_lines(history, commit_files({"src/b.py": b"A = 1\r\n"}))


@pytest.mark.parametrize(
    ("source", "accepted"),
    [
        (b"# coding: utf-7\n# note +AAo-HIDDEN = 1\n", False),
        (b"#!/usr/bin/env python\n# -*- coding: cp037 -*-\nA = 1\n", False),
        (b"# coding: unknown-8\nA = 1\n", False),
        (b"# \xff\nA = 1\n", False),
        (b"\xef\xbb\xbfA = 1\n", True),
        (b"# coding: latin-1\nA = '\xff'\n", True),
        (b"# coding: ascii\nA = 1\n", True),
    ],
)
def test_only_encodings_with_the_same_line_numbers_are_accepted(history: str, source: bytes, accepted: bool) -> None:
    head = commit_files({"src/b.py": source})
    if accepted:
        lines = set(range(1, source.count(b"\n") + 1))
        assert load_module().changed_python_lines(history, head) == {"src/b.py": lines}
    else:
        with pytest.raises(ValueError, match="encoding"):
            load_module().changed_python_lines(history, head)


def test_oversized_changes_stop_before_they_are_read(history: str, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    original = module._source_git

    def sized(*args: str, objects: bytes = b"") -> bytes:
        assert args[:2] != ("cat-file", "--batch")
        return b"60000000\n" if args[0] == "cat-file" else original(*args, objects=objects)

    head = commit_files({"src/b.py": b"A = 1\n"})
    monkeypatch.setattr(module, "_source_git", sized)
    with pytest.raises(ValueError, match="verification limits"):
        module.changed_python_lines(history, head)


def test_symbolic_links_and_unrelated_histories_are_rejected(history: str) -> None:
    Path("src/link.py").symlink_to("a.py")
    with pytest.raises(ValueError, match="ordinary tracked files"):
        load_module().changed_python_lines(history, commit_files({}))
    git("checkout", "--quiet", "--orphan", "other")
    with pytest.raises((ValueError, subprocess.CalledProcessError)):
        load_module().changed_python_lines(history, commit_files({}))


def test_line_ranges_that_do_not_reconcile_are_rejected(history: str, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    head = commit_files({"src/a.py": CHANGED})
    original = module._source_git

    def shortened(*args: str, objects: bytes = b"") -> bytes:
        output: bytes = original(*args, objects=objects)
        return output[: output.rindex(b"@@ -")] if args[0] == "diff" else output

    monkeypatch.setattr(module, "_source_git", shortened)
    with pytest.raises(ValueError, match="do not reconcile"):
        module.changed_python_lines(history, head)


MOVED = {
    "app/old.py": b"A = 1\nB = 2\nC = 3\n",
    "checks/test_old.py": b"D = 1\nE = 2\nF = 3\n",
    "tools/old.py": b"G = 1\nH = 2\nI = 3\n",
}


@pytest.mark.parametrize(
    ("origin", "target", "lines"),
    [
        ("app/old.py", "app/new.py", set()),
        ("checks/test_old.py", "checks/deep/test_new.py", set()),
        ("checks/test_old.py", "app/new.py", {1, 2, 3}),
        ("tools/old.py", "app/new.py", {1, 2, 3}),
        ("app/old.py", "checks/test_new.py", {1, 2, 3}),
        ("tools/old.py", "checks/helper.py", {1, 2, 3}),
    ],
)
def test_a_move_into_other_measured_code_counts_in_full(
    history: str, origin: str, target: str, lines: set[int]
) -> None:
    """Catches old unmeasured lines that enter the product as an unchanged rename."""
    base = commit_files(dict(MOVED))
    head = commit_files({origin: None, target: MOVED[origin]})
    assert load_module().changed_python_lines(base, head, ["app"], ["checks"]) == {target: lines}


def rows(**files: tuple[int, int]) -> dict[str, Any]:
    """Build a report from the number of covered and missed lines of each file."""
    return measured(
        {
            "files": {
                name.replace("__", "/") + ".py": {
                    "executed_lines": list(range(1, hit + 1)),
                    "missing_lines": list(range(hit + 1, hit + missed + 1)),
                    "excluded_lines": [],
                    "summary": {"covered_lines": hit, "num_statements": hit + missed},
                }
                for name, (hit, missed) in files.items()
            }
        }
    )


def result(
    report: dict[str, Any], changed: dict[str, set[int]], failure_lines: dict[str, set[int]] | None = None
) -> dict[str, Any]:
    module = load_module()
    value: dict[str, Any] = module.evaluate_report(
        report,
        changed_lines=changed,
        existing_python_paths=set(changed),
        policy=module.load_policy(None),
        test_roots=["checks"],
        test_failure_lines=failure_lines,
    )
    return value


def test_tests_and_product_are_held_to_the_floors_separately() -> None:
    changed = {"app/a.py": {1, 2}, "checks/test_a.py": set(range(1, 101))}
    passed = result(rows(app__a=(2, 0), checks__test_a=(100, 0)), changed)
    assert (passed["diff_coverage"], passed["test_diff_coverage"]) == (100.0, 100.0)
    with pytest.raises(ValueError, match="diff coverage 50"):
        result(rows(app__a=(1, 1), checks__test_a=(100, 0)), changed)
    # Product code in a test file is measured like any other.
    with pytest.raises(ValueError, match="diff coverage 50"):
        result(rows(app__a=(100, 0), checks__test_a=(1, 1)), {"app/a.py": {1}, "checks/test_a.py": {1, 2}})


def test_only_pure_failure_reports_are_left_out_of_tests() -> None:
    source = b"""if not a:
    raise AssertionError()
if not b:
    raise AssertionError(
        "text"
    )
if not c: raise AssertionError
if not d:
    work(); raise AssertionError()
if not e:
    raise ValueError()
raise
raise errors.AssertionError()
raise AssertionError("one", "two")
raise AssertionError
raise AssertionError(compute())
raise AssertionError(f"{compute()}")
raise AssertionError("text" + compute())
raise AssertionError(*compute())
raise AssertionError(**compute())
raise AssertionError("text") from compute()
raise AssertionError([compute()])
try: work()
except pick(1): raise AssertionError("no")
match a:
    case Point(x=1) if pick(1): raise AssertionError("no")
"""
    assert load_module()._failure_lines(source) == {2, 4, 14, 15}


def test_failure_lines_are_left_out_of_tests_only() -> None:
    report = rows(app__a=(1, 1), checks__test_a=(1, 1))
    left_out = {"app/a.py": {2}, "checks/test_a.py": {2}}
    assert result(report, {"checks/test_a.py": {1, 2}}, left_out)["test_diff_coverage"] == 100.0
    with pytest.raises(ValueError, match="diff coverage 50"):
        result(report, {"app/a.py": {1, 2}}, left_out)


def test_an_excluded_failure_line_still_blocks() -> None:
    report = rows(app__a=(2, 0), checks__test_a=(1, 0))
    report["files"]["checks/test_a.py"]["excluded_lines"] = [2]
    report = measured(report)
    with pytest.raises(ValueError, match="excluded changed lines"):
        result(report, {"checks/test_a.py": {2}}, {"checks/test_a.py": {2}})


def test_tests_do_not_raise_the_global_coverage() -> None:
    assert result(rows(app__a=(6, 4), checks__test_a=(90, 0)), {})["global_coverage"] == 60.0
    with pytest.raises(ValueError, match="global coverage 40"):
        result(rows(app__a=(4, 6), checks__test_a=(90, 0)), {})
    with pytest.raises(ValueError, match="no measured statements"):
        result(rows(checks__test_a=(90, 0)), {})


@pytest.mark.parametrize("path", ["tools/run.py", "setup.py", "application/new.py", "checks/helper.py"])
def test_every_changed_python_file_must_be_measured(path: str) -> None:
    with pytest.raises(ValueError, match="absent from coverage report"):
        result(rows(app__a=(2, 0), checks__test_a=(2, 0)), {path: {1}})


def test_a_folder_cannot_replace_a_protected_module(history: str) -> None:
    module = load_module()
    head = commit_files({"example/__init__.py": b"", "example.py": b"A = 2\n"})
    with pytest.raises(ValueError, match="both a path and a module"):
        module._tracked_sources(head, ["example"])
    assert set(module._tracked_sources(commit_files({"example.py": None}), ["example"])) == {"example/__init__.py"}


def test_mirrored_test_names_are_told_apart(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Uses the real producer, whose XML drops the source folder from every name."""
    module = load_module()
    monkeypatch.chdir(tmp_path)
    git("init", "-q")
    head = commit_files(
        {
            "app/pkg/__init__.py": b"",
            "app/pkg/run.py": b"def f(x):\n    if x:\n        return 2\n    return 3\n",
            "checks/pkg/__init__.py": b"",
            "checks/pkg/run.py": b"import runpy\nf = runpy.run_path('app/pkg/run.py')['f']\nassert f(True) == 2\n",
            "checks/data/broken.py": b"never imported\n",
        }
    )
    report = measure_together(["app", "checks"], "checks/pkg/run.py")
    assert str(Path("checks/data/broken.py")) not in report["files"]
    raw = Path("coverage.xml").read_bytes()
    assert raw.count(b'filename="pkg/run.py"') == 2
    module._check_source_inventory(report, head, ["app"], ["checks"])
    module._check_xml(report, raw, ["app", "checks"])
    with pytest.raises(ValueError, match="inventory"):
        module._check_source_inventory(report, head, ["app"], [])
    with pytest.raises(ValueError, match=r"ambiguous|disagrees"):
        module._check_xml(report, raw.replace(b'hits="0"', b'hits="1"'), ["app", "checks"])


@pytest.mark.parametrize(
    ("line", "error"),
    [
        (b"raise AssertionError('no')", ""),
        (b"raise AssertionError(len('no'))", "diff coverage 75"),
        (b"raise AssertionError('no')  # pragma: no cover", "excluded changed lines"),
    ],
)
def test_the_command_leaves_out_only_plain_failure_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, line: bytes, error: str
) -> None:
    monkeypatch.chdir(tmp_path)
    git("init", "-q")
    policy = {
        "version": 1,
        "test_roots": ["checks"],
        "marker_exclusions": [],
        "registered_markers": [],
        "disabled_plugins": [],
        "protected_support_files": [],
        "coverage_sources": ["app"],
        "critical_tests": {name: [] for name in ("schema", "parity", "model", "leakage", "lineage")},
        "unexpected_skip_policy": "fail",
    }
    base = commit_files(
        {
            ".github/ci-platform-test-policy.json": json.dumps(policy).encode(),
            "app/__init__.py": b"",
            "app/a.py": b"def f(x):\n    return x\n",
        }
    )
    check = b"import runpy\nif not runpy.run_path('app/a.py')['f'](True):\n    %b\nDONE = True\n" % line
    head = commit_files({"checks/run.py": check})
    measure("app,checks", "checks/run.py", fixture_environment())
    arguments = ["--profile", "python", "--base-sha", base, "--head-sha", head]
    arguments += ["--coverage-json", "coverage.json", "--output", "result.json"]
    completed = subprocess.run(
        [sys.executable, "-I", "-B", str(SCRIPT), *arguments],
        env=fixture_environment(),
        capture_output=True,
        text=True,
        timeout=30,
    )
    if error:
        assert completed.returncode != 0 and error in completed.stderr, completed.stderr
        assert not Path("result.json").exists()
    else:
        assert completed.returncode == 0, completed.stderr
        assert json.loads(Path("result.json").read_bytes())["test_diff_coverage"] == 100.0


STATEMENT = b"""A = 1
B = call(
    1,
    2,

    3,
)
if (
    A
    and B
):
    C = 3
TEXT = '''
one
two
'''
"""


@pytest.mark.parametrize(
    ("before", "after", "lines"),
    [
        (b"    2,\n", b"    22,\n", {2, 4}),
        (b"    2,\n", b"", {2}),
        (b"    and B\n", b"    or B\n", {8, 10}),
        (b"two\n", b"three\n", {13, 15}),
        (b"    C = 3\n", b"    C = 4\n", {12}),
        (b"A = 1\n", b"", set()),
        (b"    C = 3\nTEXT", b"    C = 3\n# note\nTEXT", {13}),
    ],
)
def test_a_change_inside_a_statement_counts_on_its_first_line(
    history: str, before: bytes, after: bytes, lines: set[int]
) -> None:
    """Catches an edited later line of an untested statement that counts as no change."""
    assert STATEMENT.count(before) == 1
    base = commit_files({"app/a.py": STATEMENT})
    head = commit_files({"app/a.py": STATEMENT.replace(before, after)})
    assert load_module().changed_python_lines(base, head, ["app"]) == {"app/a.py": lines}


@pytest.mark.parametrize(
    ("origin", "target", "lines"),
    [
        ("app/a.py", "app/critical/a.py", {1, 2}),
        ("app/critical/a.py", "app/critical/b.py", set()),
        ("app/critical/a.py", "app/a.py", set()),
        ("app/a.py", "app/b.py", set()),
    ],
)
def test_a_move_into_a_critical_path_counts_in_full(history: str, origin: str, target: str, lines: set[int]) -> None:
    source = b"A = 1\nB = 2\n"
    base = commit_files({origin: source})
    head = commit_files({origin: None, target: source})
    changed = load_module().changed_python_lines(base, head, ["app"], [], ["app/critical/"])
    assert changed == {target: lines}


@pytest.mark.parametrize(
    ("path", "source", "stops"),
    [
        ("app/tool", b"#!/usr/bin/env python3\nprint(1)\n", True),
        ("app/tool", b"#!/usr/bin/env -S uv run --script\nprint(1)\n", True),
        ("app/tool", b"#!/usr/bin/pypy3\nprint(1)\n", True),
        ("app/tool.pyw", b"print(1)\n", True),
        ("app/tool", b"#!/bin/sh\npython -V\n", False),
        ("app/LICENSE", b"text\n", False),
        ("app/notes.txt", b"#!/usr/bin/env python3\n", False),
    ],
)
def test_a_python_program_needs_a_recognizable_name(history: str, path: str, source: bytes, stops: bool) -> None:
    head = commit_files({path: source})
    if stops:
        with pytest.raises(ValueError, match=r"needs a \.py ending"):
            load_module().changed_python_lines(history, head, ["app"])
    else:
        assert load_module().changed_python_lines(history, head, ["app"]) == {}


@pytest.mark.parametrize(("path", "stops"), [("tools/x.py", True), ("tools/x", False)])
def test_a_submodule_cannot_take_a_python_name(history: str, path: str, stops: bool) -> None:
    git("update-index", "--add", "--cacheinfo", f"160000,{history},{path}")
    git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "commit", "--quiet", "-m", "x")
    head = git("rev-parse", "HEAD")
    if stops:
        with pytest.raises(ValueError, match="ordinary tracked files"):
            load_module().changed_python_lines(history, head, ["app"])
    else:
        assert load_module().changed_python_lines(history, head, ["app"]) == {}


def test_colliding_xml_names_need_matching_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Uses real reports in which product and test files share a name, with equal and with different data."""
    module = load_module()
    monkeypatch.chdir(tmp_path)
    git("init", "-q")
    commit_files(
        {
            "app/same.py": b"A = 1\n",
            "app/other.py": b"A = 1\nif A:\n    B = 2\n",
            "checks/same.py": b"A = 1\n",
            "checks/other.py": b"A = 1\nif not A:\n    B = 2\n",
            "checks/run.py": b"import runpy\nfor name in ('same', 'other'):\n"
            b"    for part in ('app', 'checks'):\n        runpy.run_path(f'{part}/{name}.py')\n",
        }
    )
    report = measure_together(["app", "checks"], "checks/run.py")
    raw = Path("coverage.xml").read_bytes()
    assert raw.count(b'filename="same.py"') == raw.count(b'filename="other.py"') == 2
    module._check_xml(report, raw, ["app", "checks"])
    altered = json.loads(json.dumps(report))
    row = altered["files"][str(Path("checks/other.py"))]
    row["executed_lines"], row["missing_lines"] = [1, 2, 3], []
    with pytest.raises(ValueError, match=r"ambiguous|disagrees"):
        module._check_xml(altered, raw, ["app", "checks"])


def test_every_test_file_must_have_been_collected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_module()
    monkeypatch.chdir(tmp_path)
    git("init", "-q")
    files: dict[str, bytes | None] = {
        "app/__init__.py": b"",
        "checks/test_run.py": b"A = 1\n",
        "checks/helper.py": b"A = 1\n",
        "checks/test_empty.py": b"",
    }
    head = commit_files(files)
    report = measure("app,checks", "checks/test_run.py", fixture_environment())
    module._check_source_inventory(report, head, ["app"], ["checks"])
    for name in ("checks/test_lost.py", "checks/deep/lost_test.py"):
        with pytest.raises(ValueError, match="missing from the coverage report"):
            module._check_source_inventory(report, commit_files({**files, name: b"A = 1\n"}), ["app"], ["checks"])
        Path(name).unlink()


def missed_floor(files: dict[str, tuple[set[int], set[int]]], critical: tuple[str, ...] = ()) -> str:
    """Return the message for changed files given as (executed, missing) lines."""
    rows = {
        path: {"executed_lines": sorted(ran), "missing_lines": sorted(missed), "excluded_lines": []}
        for path, (ran, missed) in files.items()
    }
    module = load_module()
    policy = module._coverage_policy(None)._replace(critical_paths=critical)
    changed = {path: ran | missed for path, (ran, missed) in files.items()}
    with pytest.raises(ValueError) as error:
        module._patch_coverage(rows, changed, policy, {})
    return str(error.value)


def test_a_missed_floor_names_the_changed_lines_that_never_ran() -> None:
    message = missed_floor({"src/b.py": ({1}, {3, 4, 5, 9}), "src/a.py": ({1}, {2}), "src/ran.py": ({1, 2}, set())})
    assert message.endswith("is below floor 95.00. Changed lines that never ran: src/a.py:2; src/b.py:3-5,9")


def test_a_missed_critical_floor_names_only_critical_lines() -> None:
    ran = set(range(1, 400))
    message = missed_floor({"src/schema.py": ({1}, {2}), "src/other.py": (ran, {400})}, critical=("schema",))
    assert message.startswith("critical patch coverage 50.00")
    assert message.endswith("never ran: src/schema.py:2")


def test_the_named_lines_stay_short_and_cannot_steer_the_log() -> None:
    message = missed_floor({"src/a\n::stop-commands::x\u202e.py": ({1}, {2})})
    assert message.endswith("never ran: src/a???stop-commands??x?.py:2")
    message = missed_floor({f"src/f{number:02}.py": (set(), set(range(1, 101, 2))) for number in range(30)})
    assert message.endswith(
        "src/f19.py:" + ",".join(str(n) for n in range(1, 41, 2)) + " and 30 more places; 10 more files"
    )
    assert "\n" not in message


def test_xml_source_prefixes_allow_only_single_file_immediate_parent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single-file coverage_sources allow only their immediate parent dir as XML <source>."""
    module = load_module()
    monkeypatch.chdir(tmp_path)
    git("init", "-q")
    head = commit_files(
        {
            "02-sample/clean_expenses.py": b"def f():\n    return 1\n",
            "02-sample/tests/test_clean.py": b"def test_ok():\n    assert True\n",
            "app/main.py": b"X = 1\n",
            "app/core/sub.py": b"Y = 2\n",
            "root_mod.py": b"Z = 3\n",
        }
    )
    prefixes = module._xml_source_prefixes(
        head,
        ["02-sample/clean_expenses", "app/main.py", "app/core", "root_mod"],
        ["02-sample/tests"],
    )
    assert prefixes == ["02-sample", "app", "app/core", "02-sample/tests"]

    report = {
        "files": {
            "02-sample/clean_expenses.py": {
                "executed_lines": [1, 2],
                "missing_lines": [],
                "excluded_lines": [],
                "executed_branches": [],
                "missing_branches": [],
                "summary": {"num_statements": 2, "covered_lines": 2, "num_branches": 0, "covered_branches": 0},
            }
        },
        "totals": {"num_statements": 2, "covered_lines": 2, "num_branches": 0, "covered_branches": 0},
    }
    good_xml = (
        b'<coverage lines-valid="2" lines-covered="2" branches-valid="0" branches-covered="0">'
        b"<sources><source>/workspace/target/02-sample</source></sources>"
        b'<packages><package name="."><classes>'
        b'<class name="clean_expenses.py" filename="clean_expenses.py">'
        b'<lines><line number="1" hits="1"/><line number="2" hits="1"/></lines>'
        b"</class></classes></package></packages></coverage>"
    )
    module._check_xml(report, good_xml, prefixes)

    for bad_source in ("/workspace/target/02-sample/clean_expenses", "/workspace/target/other"):
        bad_xml = good_xml.replace(b"/workspace/target/02-sample", bad_source.encode("utf-8"))
        with pytest.raises(ValueError, match="unexpected coverage XML source"):
            module._check_xml(report, bad_xml, prefixes)


def test_check_xml_is_order_independent_when_parent_and_child_sources_share_init_files() -> None:
    """Prevents greedy stealing when coverage.py's set order mixes stripped and prefixed __init__.py names."""
    module = load_module()
    empty_row = {
        "executed_lines": [],
        "missing_lines": [],
        "excluded_lines": [],
        "executed_branches": [],
        "missing_branches": [],
        "summary": {"num_statements": 0, "covered_lines": 0, "num_branches": 0, "covered_branches": 0},
    }
    report = {
        "files": {
            "01-sample/after/__init__.py": empty_row,
            "01-sample/before/__init__.py": empty_row,
            "03-sample/tests/__init__.py": empty_row,
        },
        "totals": {"num_statements": 0, "covered_lines": 0, "num_branches": 0, "covered_branches": 0},
    }
    # Deliberately place two bare `__init__.py` classes BEFORE `before/__init__.py`
    # (which previously stole `01-sample/before/__init__.py` under greedy matching).
    xml = (
        b'<coverage lines-valid="0" lines-covered="0" branches-valid="0" branches-covered="0">'
        b"<sources>"
        b"<source>/workspace/target/01-sample</source>"
        b"<source>/workspace/target/01-sample/after</source>"
        b"<source>/workspace/target/01-sample/before</source>"
        b"<source>/workspace/target/03-sample/tests</source>"
        b"</sources>"
        b'<packages><package name="."><classes>'
        b'<class name="__init__.py" filename="__init__.py"><lines/></class>'
        b'<class name="__init__.py" filename="__init__.py"><lines/></class>'
        b'<class name="__init__.py" filename="before/__init__.py"><lines/></class>'
        b"</classes></package></packages></coverage>"
    )
    module._check_xml(
        report,
        xml,
        ["01-sample", "01-sample/after", "01-sample/before", "03-sample/tests"],
    )


def test_check_xml_bipartite_augmenting_path_reassigns_ambiguous_rows() -> None:
    """Exercises augmenting-path reassignment when every XML row has multiple candidates."""
    module = load_module()
    empty_row = {
        "executed_lines": [],
        "missing_lines": [],
        "excluded_lines": [],
        "executed_branches": [],
        "missing_branches": [],
        "summary": {"num_statements": 0, "covered_lines": 0, "num_branches": 0, "covered_branches": 0},
    }
    report = {
        "files": {
            "r/a/sub/mod.py": empty_row,
            "r/b/sub/mod.py": empty_row,
            "r/c/mod.py": empty_row,
        },
        "totals": {"num_statements": 0, "covered_lines": 0, "num_branches": 0, "covered_branches": 0},
    }
    # Pass 1 locks zero rows: row 0 matches all 3 files; rows 1 and 2 each match the first two files.
    # Row 0 initially claims r/a/sub/mod.py, row 1 claims r/b/sub/mod.py, and row 2 forces BFS
    # reassignment of row 0 -> r/c/mod.py so row 2 can take r/a/sub/mod.py.
    xml = (
        b'<coverage lines-valid="0" lines-covered="0" branches-valid="0" branches-covered="0">'
        b"<sources>"
        b"<source>/workspace/target/r/a</source>"
        b"<source>/workspace/target/r/b</source>"
        b"<source>/workspace/target/r/a/sub</source>"
        b"<source>/workspace/target/r/b/sub</source>"
        b"<source>/workspace/target/r/c</source>"
        b"</sources>"
        b'<packages><package name="."><classes>'
        b'<class name="mod.py" filename="mod.py"><lines/></class>'
        b'<class name="mod.py" filename="sub/mod.py"><lines/></class>'
        b'<class name="mod.py" filename="sub/mod.py"><lines/></class>'
        b"</classes></package></packages></coverage>"
    )
    prefixes = ["r/a", "r/b", "r/a/sub", "r/b/sub", "r/c"]
    module._check_xml(report, xml, prefixes)

    unsatisfiable = xml.replace(
        b'<class name="mod.py" filename="mod.py"><lines/></class>',
        b'<class name="mod.py" filename="sub/mod.py"><lines/></class>',
    )
    with pytest.raises(ValueError, match="ambiguous coverage XML filename"):
        module._check_xml(report, unsatisfiable, prefixes)


@pytest.mark.parametrize(
    ("raw", "pattern"),
    [
        (b"coverage:\n  global_floor: 50\n  global_floor: 10\n", "duplicate YAML key"),
        (b"coverage:\n  <<: {global_floor: 10}\n  diff_floor: 95\n", "YAML merge"),
        (b"base: &anchor\n  global_floor: 50\ncoverage: *anchor\n", "YAML anchors or aliases"),
        (b"!!map [1, 2]\n", "explicit YAML tags"),
        (b"!!bool invalid\n", "explicit YAML tags"),
        (b"# comment only\n", "empty"),
        (b"null\n", "empty"),
    ],
)
def test_load_policy_bytes_rejects_ambiguous_or_empty_yaml(raw: bytes, pattern: str) -> None:
    module = load_module()
    with pytest.raises(ValueError, match=pattern):
        module.load_policy_bytes(raw)


def test_load_policy_bytes_enforces_yaml_depth_and_event_limits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    deep_yaml = (b"[" * (module.MAX_YAML_DEPTH + 2)) + (b"]" * (module.MAX_YAML_DEPTH + 2))
    with pytest.raises(ValueError, match="YAML nesting limit"):
        module.load_policy_bytes(deep_yaml)

    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_YAML_EVENTS", 5)
        with pytest.raises(ValueError, match="YAML event limit"):
            module.load_policy_bytes(b"coverage:\n  global_floor: 50\n  diff_floor: 95\n")


def test_load_policy_and_reader_reject_oversized_non_regular_and_swapped_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    assert module.load_policy(tmp_path / "missing.yml") == module.load_policy(None)

    directory = tmp_path / "quality_debt.yml"
    directory.mkdir()
    with pytest.raises(ValueError, match="not a regular file"):
        module.load_policy(directory)

    regular = tmp_path / "valid.yml"
    regular.write_text("coverage:\n  global_floor: 60\n", encoding="utf-8")
    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_POLICY_BYTES", 8)
        with pytest.raises(ValueError, match="oversized"):
            module.load_policy(regular)
        with pytest.raises(ValueError, match="size limit"):
            module.load_policy_bytes(regular.read_bytes())

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("denied")))
        with pytest.raises(ValueError, match="missing or unreadable"):
            module.load_policy(regular)

    with monkeypatch.context() as patch:
        patch.setattr(
            module.pathlib.Path,
            "is_symlink",
            lambda _self: (_ for _ in ()).throw(PermissionError("denied")),
        )
        with pytest.raises(ValueError, match="missing or unreadable"):
            module._read_regular_file(regular, max_bytes=1024, label="quality-debt registry")

    with monkeypatch.context() as patch:
        patch.setattr(module, "_is_reparse_point", lambda _meta: True)
        with pytest.raises(ValueError, match="not a regular file"):
            module.load_policy(regular)

    with monkeypatch.context() as patch:
        patch.setattr(module.os.path, "samestat", lambda _a, _b: False)
        with pytest.raises(ValueError, match="not a regular file"):
            module._read_regular_file(regular, max_bytes=1024, label="quality-debt registry")

    closed: list[int] = []
    real_close = module.os.close

    def track_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "read", lambda _fd, _n: (_ for _ in ()).throw(OSError("io fail")))
        patch.setattr(module.os, "close", track_close)
        with pytest.raises(ValueError, match="missing or unreadable"):
            module._read_regular_file(regular, max_bytes=1024, label="quality-debt registry")
    assert len(closed) == 1

    def failing_close(fd: int) -> None:
        real_close(fd)
        raise OSError("close fail")

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "close", failing_close)
        with pytest.raises(ValueError, match="missing or unreadable"):
            module._read_regular_file(regular, max_bytes=1024, label="quality-debt registry")

    with monkeypatch.context() as patch:
        patch.setattr(module.os.path, "samestat", lambda _a, _b: False)
        patch.setattr(module.os, "close", failing_close)
        with pytest.raises(ValueError, match="not a regular file"):
            module._read_regular_file(regular, max_bytes=1024, label="quality-debt registry")

    read_calls = 0

    def short_read(_fd: int, _n: int) -> bytes:
        nonlocal read_calls
        read_calls += 1
        return b"cov" if read_calls == 1 else b""

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "read", short_read)
        with pytest.raises(ValueError, match="truncated or modified"):
            module._read_regular_file(regular, max_bytes=1024, label="quality-debt registry")

    if not hasattr(os, "O_NOFOLLOW"):
        real_lstat = os.lstat

        def zero_inode(path: Path) -> Any:
            result = real_lstat(path)
            return type(
                "ZeroInoStat",
                (),
                {
                    "st_mode": result.st_mode,
                    "st_ino": 0,
                    "st_dev": result.st_dev,
                    "st_size": result.st_size,
                    "st_file_attributes": getattr(result, "st_file_attributes", 0),
                },
            )()

        with monkeypatch.context() as patch:
            patch.setattr(module.os, "lstat", zero_inode)
            with pytest.raises(ValueError, match="non-symlink regular file"):
                module._read_regular_file(regular, max_bytes=1024, label="quality-debt registry")

    if sys.platform != "win32":
        dangling = tmp_path / "dangling.yml"
        dangling.symlink_to(tmp_path / "does-not-exist.yml")
        with pytest.raises(ValueError, match="not a regular file"):
            module.load_policy(dangling)


def test_load_policy_from_base_hardens_git_lookup_and_rejects_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_module()
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "-c", "core.autocrlf=false", *args],
            cwd=tmp_path,
            env=env,
            text=True,
        ).strip()

    git("init", "-q")
    (tmp_path / "quality_debt.yml").write_text("coverage:\n  global_floor: 65\n", encoding="utf-8")
    git("add", "quality_debt.yml")
    git("commit", "-qm", "base")
    base_sha = git("rev-parse", "HEAD")
    tree_sha = git("rev-parse", "HEAD^{tree}")

    monkeypatch.setenv("GIT_DIR", str(ROOT / ".git"))
    assert module.load_policy_from_base(tmp_path, base_sha).global_floor == 65.0

    with pytest.raises(ValueError, match="not a commit"):
        module.load_policy_from_base(tmp_path, tree_sha)

    with monkeypatch.context() as patch:
        patch.setattr(module, "MAX_POLICY_BYTES", 8)
        with pytest.raises(ValueError, match="size limit"):
            module.load_policy_from_base(tmp_path, base_sha)

    blob_oid = git("rev-parse", "HEAD:quality_debt.yml")
    git("update-index", "--cacheinfo", f"120000,{blob_oid},quality_debt.yml")
    git("commit", "-qm", "symlink policy")
    symlink_sha = git("rev-parse", "HEAD")
    with pytest.raises(ValueError, match="regular tracked file"):
        module.load_policy_from_base(tmp_path, symlink_sha)

    with monkeypatch.context() as patch:
        patch.setattr(
            module.subprocess,
            "check_output",
            lambda *_a, **_kw: (_ for _ in ()).throw(FileNotFoundError("git missing")),
        )
        with pytest.raises(ValueError, match="unavailable"):
            module.load_policy_from_base(tmp_path, base_sha)


def test_main_rejects_nan_and_non_regular_coverage_json(tmp_path: Path) -> None:
    nan_json = tmp_path / "coverage.json"
    nan_json.write_text('{"totals": {"percent_covered": NaN}, "files": {}}', encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SCRIPT),
            "--coverage-json",
            str(nan_json),
            "--base-sha",
            "a" * 40,
            "--head-sha",
            "b" * 40,
            "--profile",
            "baseline",
            "--output",
            str(tmp_path / "out.json"),
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "non-standard constant" in result.stderr

    directory = tmp_path / "dir.json"
    directory.mkdir()
    dir_result = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SCRIPT),
            "--coverage-json",
            str(directory),
            "--base-sha",
            "a" * 40,
            "--head-sha",
            "b" * 40,
            "--profile",
            "baseline",
            "--output",
            str(tmp_path / "out.json"),
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )
    assert dir_result.returncode != 0
    assert "not a regular file" in dir_result.stderr

    deep_json = tmp_path / "deep.json"
    deep_json.write_text("[" * 10_000 + "]" * 10_000, encoding="utf-8")
    deep_result = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SCRIPT),
            "--coverage-json",
            str(deep_json),
            "--base-sha",
            "a" * 40,
            "--head-sha",
            "b" * 40,
            "--profile",
            "baseline",
            "--output",
            str(tmp_path / "out.json"),
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )
    assert deep_result.returncode != 0
    assert "coverage JSON is malformed" in deep_result.stderr
