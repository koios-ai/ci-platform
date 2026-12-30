"""Protected Vitest inventory and evidence parity. Synthetic repositories only."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import run_isolated_runtime as runtime
    import verify_runtime_evidence as verify
finally:
    sys.path.pop(0)


def policy() -> dict[str, Any]:
    return {
        "version": 2,
        "adapter": "vitest",
        "test_files": [],
        "vitest_files": {"tests/a.test.ts": 2, "tests/b.spec.tsx": 1},
        "unexpected_skip_policy": "fail",
    }


def report() -> dict[str, Any]:
    return {
        "success": True,
        "numTotalTestSuites": 3,
        "numPassedTestSuites": 3,
        "numFailedTestSuites": 0,
        "numPendingTestSuites": 0,
        "numTotalTests": 3,
        "numPassedTests": 3,
        "numFailedTests": 0,
        "numPendingTests": 0,
        "numTodoTests": 0,
        "snapshot": {
            "failure": False,
            "didUpdate": False,
            "filesRemovedList": [],
            "uncheckedKeysByFile": [],
            "matched": 1,
            "total": 1,
            "added": 0,
            "filesAdded": 0,
            "filesRemoved": 0,
            "filesUnmatched": 0,
            "filesUpdated": 0,
            "unchecked": 0,
            "unmatched": 0,
            "updated": 0,
        },
        "testResults": [
            {
                "name": "/workspace/target/" + path,
                "status": "passed",
                "message": "",
                "assertionResults": [
                    {"fullName": f"suite case {i}", "status": "passed", "failureMessages": []} for i in range(count)
                ],
            }
            for path, count in policy()["vitest_files"].items()
        ],
    }


@pytest.mark.parametrize(
    "change",
    [
        {"version": 1},
        {"version": True},
        {"adapter": "node-test"},
        {"vitest_files": {}},
        {"vitest_files": {"a.test.ts": False}},
        {"vitest_files": {"a.test.ts": 0}},
        {"vitest_files": {"../a.test.ts": 1}},
        {"vitest_files": {"node_modules/a.test.js": 1}},
        {"vitest_files": {"tests/*.test.ts": 1}},
        {"test_files": ["a.test.js"], "vitest_files": {"A.test.js": 1}},
        {"vitest_files": {f"a{i}.test.ts": 1 for i in range(129)}},
        {"test_files": ["tests/../a.js"]},
        {"command": "custom"},
        {"unexpected_skip_policy": "pass"},
    ],
)
def test_vitest_closed_policy(change: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        verify.node_payload({**policy(), **change})


def test_node_v1_preserves_case_distinct_linux_files() -> None:
    legacy = {
        "version": 1,
        "adapter": "node-test",
        "test_files": ["tests/Tool.mjs", "tests/tool.mjs"],
        "unexpected_skip_policy": "fail",
    }
    assert verify.node_payload(legacy) == set(verify.NODE_EVIDENCE_FILES)
    with pytest.raises(ValueError):
        verify.node_payload({**legacy, "test_files": ["tests/tool.mjs"] * 2})
    with pytest.raises(ValueError):
        verify.node_payload({**policy(), "test_files": legacy["test_files"]})


def test_node_v1_preserves_deep_linux_paths() -> None:
    files = ["nested/" * 80 + "tool.mjs"]
    legacy = {"version": 1, "adapter": "node-test", "test_files": files, "unexpected_skip_policy": "fail"}
    assert verify.node_payload(legacy) == set(verify.NODE_EVIDENCE_FILES)
    with pytest.raises(ValueError):
        verify.node_payload({**policy(), "test_files": files})


def test_vitest_discovery_and_reporting_controls() -> None:
    runner = (ROOT / "scripts" / "run_node_test_policy.mjs").read_text(encoding="utf-8")
    assert '"--dangerouslyIgnoreUnhandledErrors=false"' in runner
    assert "...policy.test_files.map((file) => `--exclude=${file}`)" in runner
    assert '"--reporter=json"' in runner and "`--outputFile=${report}`" in runner
    assert "fs.fstatSync(fd)" in runner and "stat.size > 10_000_000" in runner
    assert "O_NOFOLLOW | O_NONBLOCK" in runner and "fs.readSync(fd," in runner
    assert "fs.readFileSync(report)" not in runner and "fs.existsSync(report)" not in runner
    assert "/node_modules/.pnpm/vitest@4.1.12" in runner
    assert "realEntry !== realBase" in runner and "realPkg !== realBase" in runner


def test_vitest_runner_accepts_pnpm_symlink_and_rejects_escaped_vitest(tmp_path: Path) -> None:
    """Proves run_node_test_policy.mjs accepts pnpm .pnpm/vitest@4.1.12 symlinks and blocks escapes."""
    import os
    import shutil
    import subprocess

    if os.name != "posix" or not shutil.which("node"):
        return
    source = (ROOT / "scripts" / "run_node_test_policy.mjs").read_text(encoding="utf-8")

    def run_case(name: str, link_target: Path) -> subprocess.CompletedProcess[str]:
        case_dir = tmp_path / name
        fixture = case_dir / "target"
        (fixture / "tests").mkdir(parents=True)
        (fixture / "tests" / "a.test.ts").write_text("// test\n", encoding="utf-8")
        (fixture / "node_modules").mkdir(parents=True)
        link_target.mkdir(parents=True, exist_ok=True)
        (link_target / "package.json").write_text(json.dumps({"name": "vitest", "version": "4.1.12"}), encoding="utf-8")
        (link_target / "vitest.mjs").write_text(
            "import fs from 'node:fs';\n"
            "const out = process.argv.find((a) => a.startsWith('--outputFile=')).slice('--outputFile='.length);\n"
            "fs.writeFileSync(out, JSON.stringify({success: true, testResults: []}));\n",
            encoding="utf-8",
        )
        (fixture / "node_modules" / "vitest").symlink_to(link_target)
        runner = case_dir / "runner.mjs"
        runner.write_text(source.replace("/workspace/target", str(fixture.resolve())), encoding="utf-8")
        pol = case_dir / "policy.json"
        pol.write_text(
            json.dumps(
                {
                    "version": 2,
                    "adapter": "vitest",
                    "test_files": [],
                    "vitest_files": {"tests/a.test.ts": 1},
                    "unexpected_skip_policy": "fail",
                }
            ),
            encoding="utf-8",
        )
        out_dir = case_dir / "out"
        return subprocess.run(
            ["node", str(runner), "--policy", str(pol), "--output", str(out_dir)],
            capture_output=True,
            text=True,
            timeout=30,
        )

    ok_store = (
        tmp_path
        / "ok_pnpm"
        / "target"
        / "node_modules"
        / ".pnpm"
        / "vitest@4.1.12_@types+node@22.10.0"
        / "node_modules"
        / "vitest"
    )
    ok_res = run_case("ok_pnpm", ok_store)
    assert ok_res.returncode == 0, ok_res.stderr
    assert (tmp_path / "ok_pnpm" / "out" / "vitest-report.json").is_file()

    bad_ver_store = (
        tmp_path / "bad_ver" / "target" / "node_modules" / ".pnpm" / "vitest@4.1.120" / "node_modules" / "vitest"
    )
    bad_ver_res = run_case("bad_ver", bad_ver_store)
    assert bad_ver_res.returncode != 0 and "unexpected Vitest installation" in bad_ver_res.stderr

    outside_res = run_case("outside", tmp_path / "evil_outside_vitest")
    assert outside_res.returncode != 0 and "unexpected Vitest installation" in outside_res.stderr


def test_vitest_exact_inventory_and_mixed_tooling(tmp_path: Path) -> None:
    protected = policy()
    raw = report()
    raw["testResults"].reverse()
    path = tmp_path / "vitest-report.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    assert verify.node_payload(protected) == {path.name}
    verify.verify_node_evidence(tmp_path, protected)
    protected["test_files"] = ["tests/tools.mjs"]
    assert verify.node_payload(protected) == {path.name, *verify.NODE_EVIDENCE_FILES}
    with pytest.raises(ValueError):
        verify.verify_node_evidence(tmp_path, protected)
    counts = {"tests": 1, "passed": 1, "failed": 0, "skipped": 0, "todo": 0}
    summary = {
        "schema_version": 1,
        "adapter": "node-test",
        "status": "passed",
        "totals": counts,
        "test_files": ["tests/tools.mjs"],
        "per_file": {"tests/tools.mjs": counts},
    }
    (tmp_path / "node-test-summary.json").write_text(json.dumps(summary), encoding="utf-8")
    tap = tmp_path / "node-test.tap"
    tap.write_text("### tests/tools.mjs\n# tests 1\n# pass 1\n# fail 0\n# skipped 0\n# todo 0\n", encoding="utf-8")
    verify.verify_node_evidence(tmp_path, protected)
    tap.write_text("### tests/tools.mjs\n# tests 0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="TAP"):
        verify.verify_node_evidence(tmp_path, protected)


@pytest.mark.parametrize(
    ("keys", "changed"),
    [
        (("success",), 1),
        (("numTotalTestSuites",), 1),
        (("numPassedTestSuites",), 2),
        (("numFailedTests",), 1),
        (("numPendingTests",), False),
        (("numTodoTests",), 1),
        (("numTotalTests",), 4),
        (("numPassedTests",), 2),
        (("testResults",), []),
        (("testResults", 0, "name"), "/workspace/target/tests/b.spec.tsx"),
        (("testResults", 0, "name"), "tests/a.test.ts"),
        (("testResults", 0, "status"), "failed"),
        (("testResults", 0, "message"), "warning"),
        (("testResults", 0, "assertionResults"), []),
        (("testResults", 0, "assertionResults", 1, "status"), "pending"),
        (("testResults", 0, "assertionResults", 1, "status"), "todo"),
        (("testResults", 0, "assertionResults", 1, "status"), "failed"),
        (("testResults", 0, "assertionResults", 1, "failureMessages"), ["error"]),
        (("testResults", 0, "assertionResults", 1, "fullName"), "suite case 0"),
        (("snapshot", "updated"), 1),
        (("snapshot", "matched"), 0),
        (("snapshot", "failure"), True),
    ],
)
def test_vitest_raw_result_cannot_contradict_policy_or_totals(
    tmp_path: Path, keys: tuple[Any, ...], changed: Any
) -> None:
    raw = report()
    target = raw
    for key in keys[:-1]:
        target = target[key]
    target[keys[-1]] = changed
    (tmp_path / "vitest-report.json").write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="Vitest"):
        verify.verify_node_evidence(tmp_path, policy())


def test_vitest_minimum_is_independent_of_green_totals_and_suite_count(tmp_path: Path) -> None:
    (tmp_path / "vitest-report.json").write_text(json.dumps(report()), encoding="utf-8")
    stricter = policy()
    stricter["vitest_files"]["tests/b.spec.tsx"] = 2
    with pytest.raises(ValueError, match="minimum"):
        verify.verify_node_evidence(tmp_path, stricter)


def test_vitest_runner_release_and_integrity_checked_before_planning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "package.json").write_text('{"packageManager":"npm@10.9.2"}', encoding="utf-8")
    stub = type("Verifier", (), {"load_node_policy_from_base": staticmethod(lambda *_: policy())})
    monkeypatch.setattr(runtime, "_verifier_module", lambda: stub)
    monkeypatch.setattr(runtime, "_has_committed_entry", lambda *_args: False)
    for i, (version, integrity) in enumerate(
        [
            ("4.1.11", runtime.VITEST_INTEGRITY),
            ("4.1.12", "sha512-" + "A" * 86 + "=="),
            ("4.1.12", runtime.VITEST_INTEGRITY),
        ]
    ):
        entry = {
            "version": version,
            "integrity": integrity,
            "resolved": f"https://registry.npmjs.org/vitest/-/vitest-{version}.tgz",
        }
        lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/vitest": entry}}
        (target / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
        folder = tmp_path / str(i)
        folder.mkdir()
        args = {
            "storage": folder,
            "platform": ROOT,
            "target": target,
            "evidence": folder / "evidence",
            "base_sha": "a" * 40,
        }
        if i < 2:
            with pytest.raises(ValueError, match="integrity pin"):
                runtime.node_runtime_plan(**args)
        else:
            plan, selected = runtime.node_runtime_plan(**args)
            assert selected == policy()
            assert len(plan) == 5
            assert "--network\0none" in "\0".join(plan[-2]) and "mkdirSync('.vite-temp')" in plan[-2][-1]
            assert all("/.vite-temp:" not in "\0".join(step) for step in plan[:-1])
            assert (
                "/workspace/target/node_modules/.vite-temp:rw,noexec,nosuid,nodev,size=16777216,mode=0700,uid=65532,gid=65532"
                in plan[-1]
            )
            assert any(arg.endswith("dst=/workspace/target/node_modules,readonly") for arg in plan[-1])
            assert "--network\0none" in "\0".join(plan[-1])
            assert "/opt/ci-platform/scripts/run_node_test_policy.mjs" in plan[-1]
