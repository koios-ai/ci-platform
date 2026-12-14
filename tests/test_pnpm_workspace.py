from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import verify_pnpm_workspace as workspace
finally:
    sys.path.pop(0)


def sources() -> dict[str, bytes]:
    return {
        "pnpm-workspace.yaml": b"""packages: [apps/*, packages/*, tools, unused/*]
catalog: {external: '^1', spare: '^2'}
""",
        "pnpm-lock.yaml": b"""lockfileVersion: '9.0'
settings: {excludeLinksFromLockfile: false}
catalogs:
  default:
    external: {specifier: '^1', version: 1.2.3}
importers:
  .:
    devDependencies:
      tools: {specifier: 'workspace:*', version: 'link:tools'}
  tools: {}
  packages/lib: {}
  apps/app:
    dependencies:
      '@sample/lib': {specifier: 'workspace:*', version: 'link:../../packages/lib'}
      external: {specifier: 'catalog:', version: '1.2.3(one@2.0.0(@sample/peer@1.2.0))(two@3.0.0)'}
""",
        "package.json": b'{"name":"root","devDependencies":{"tools":"workspace:*"}}',
        "tools/package.json": b'{"name":"tools"}',
        "packages/lib/package.json": b'{"name":"@sample/lib","peerDependencies":{"peer":"^1"}}',
        "apps/app/package.json": b'{"name":"app","dependencies":{"@sample/lib":"workspace:*","external":"catalog:"}}',
    }


def test_exact_members_links_and_used_catalog_only() -> None:
    assert workspace.compare(sources()) == {"members": 4, "links": 2, "catalog_references": 1, "overrides": 0}


@pytest.mark.parametrize(
    "target",
    [
        "link:../../vendor/lib",
        "link:../../tools",
        "link:../../../packages/lib",
        "link:../../packages/LIB",
        "link:../../packages/lib/.",
        "link:/packages/lib",
        "link:..\\..\\packages\\lib",
        "file:../../packages/lib",
        "1.0.0",
        "link:.",
    ],
)
def test_local_target_must_be_the_canonical_path_for_the_declared_name(target: str) -> None:
    files = sources()
    files["pnpm-lock.yaml"] = files["pnpm-lock.yaml"].replace(b"link:../../packages/lib", target.encode())
    with pytest.raises(ValueError, match="invalid local link"):
        workspace.compare(files)


def test_same_named_decoy_outside_globs_is_not_a_member() -> None:
    files = sources()
    files["vendor/lib/package.json"] = files["packages/lib/package.json"]
    files["pnpm-lock.yaml"] = files["pnpm-lock.yaml"].replace(b"packages/lib", b"vendor/lib")
    with pytest.raises(ValueError, match="undeclared"):
        workspace.compare(files)


@pytest.mark.parametrize(
    ("path", "before", "after"),
    [
        ("package.json", '"root"', '"root","name":"second"'),
        ("package.json", '"root"', '"tools"'),
        ("package.json", "workspace:*", "workspace:^"),
        ("package.json", "workspace:*", "latest"),
        ("packages/lib/package.json", "^1", "workspace:*"),
        ("apps/app/package.json", '"@sample/lib"', '"other"'),
        ("apps/app/package.json", "catalog:", "link:../external"),
        ("pnpm-workspace.yaml", "apps/*", "apps/**"),
        ("pnpm-workspace.yaml", "apps/*", "../apps/*"),
        ("pnpm-workspace.yaml", "apps/*", "apps/*, apps/app"),
        ("pnpm-workspace.yaml", "apps/*", "apps/*, apps/*"),
        ("pnpm-workspace.yaml", "apps/*", "Apps/*"),
        ("pnpm-workspace.yaml", "packages:", "packages: &paths"),
        ("pnpm-workspace.yaml", "packages:", "packages: !!seq"),
        ("pnpm-workspace.yaml", "^1", "^2"),
        ("pnpm-workspace.yaml", "^1", "file:other"),
        ("pnpm-lock.yaml", "'9.0'", "'8.0'"),
        ("pnpm-lock.yaml", "false", "true"),
        ("pnpm-lock.yaml", "tools: {}", ""),
        ("pnpm-lock.yaml", "tools: {}", "tools: {}\n  extra: {}"),
        ("pnpm-lock.yaml", "tools: {}", "tools: {}\n  tools: {}"),
        ("pnpm-lock.yaml", "tools: {}", "tools: {<<: {}}"),
        ("pnpm-lock.yaml", "tools: {}", "tools: {dependencies: {extra: {}}}"),
        ("pnpm-lock.yaml", "tools: {}", "tools: {unknown: {}}"),
        ("pnpm-lock.yaml", "devDependencies", "dependencies"),
        ("pnpm-lock.yaml", "workspace:*", "workspace:^"),
        ("pnpm-lock.yaml", "catalog:", "workspace:*"),
        ("pnpm-lock.yaml", "1.2.3(one", "1.2.4(one"),
        ("pnpm-lock.yaml", "two@3.0.0)", "two@3.0.0"),
        ("pnpm-lock.yaml", "two@3.0.0", "link:../peer"),
        ("pnpm-lock.yaml", "importers:", "snapshots: {other: {dependencies: {lib: 'link:../lib'}}}\nimporters:"),
    ],
)
def test_missing_ambiguous_or_unexpected_graph_data(path: str, before: str, after: str) -> None:
    files = sources()
    assert before.encode() in files[path]
    files[path] = files[path].replace(before.encode(), after.encode(), 1)
    with pytest.raises(ValueError):
        workspace.compare(files)


@pytest.mark.parametrize("source", ["workspace", "root"])
def test_override_inventory_and_direct_specifier_change(source: str) -> None:
    files = sources()
    files["tools/package.json"] = b'{"name":"tools","dependencies":{"other":"^1.0.0"}}'
    changes = {"other@1.0.0": "1.0.2", "nested": "npm:other@^2"}
    block = b"overrides: " + json.dumps(changes).encode() + b"\n"
    if source == "workspace":
        files["pnpm-workspace.yaml"] += block
    else:
        root = json.loads(files["package.json"])
        files["package.json"] = json.dumps({**root, "pnpm": {"overrides": changes}}).encode()
    lock = files["pnpm-lock.yaml"].replace(
        b"tools: {}", b"tools: {dependencies: {other: {specifier: 1.0.2, version: 1.0.2}}}"
    )
    files["pnpm-lock.yaml"] = lock + block
    assert workspace.compare(files)["overrides"] == 2
    for changed in (lock, lock + block.replace(b"1.0.2", b"1.0.3"), lock.replace(b"1.0.2", b"1.0.4") + block):
        files["pnpm-lock.yaml"] = changed
        with pytest.raises(ValueError):
            workspace.compare(files)


def test_unbounded_nesting_and_aliases() -> None:
    for source in [b"[" * 40 + b"]" * 40, b"packages: *other"]:
        with pytest.raises(ValueError):
            workspace._yaml(source)


def test_cli_reads_only_committed_blobs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", *args],
            cwd=tmp_path,
            env=env,
            text=True,
            timeout=30,
        ).strip()

    git("init", "-q")
    git("config", "core.autocrlf", "false")
    files = sources()
    for name, body in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    git("add", ".")
    git("commit", "-qm", "workspace fixture")
    commit = git("rev-parse", "HEAD")
    (tmp_path / "package.json").write_bytes(b"edited")
    monkeypatch.setenv("GIT_DIR", str(ROOT / ".git"))
    assert workspace.snapshot(tmp_path, commit) == files
    command = [sys.executable, "-I", "-B", str(ROOT / "scripts/verify_pnpm_workspace.py"), str(tmp_path)]
    output = json.loads(subprocess.check_output([*command, commit], timeout=30))
    assert output["commit"] == commit and output["members"] == 4 and output["links"] == 2
    for invalid in ("HEAD", "0" * 40, commit[:12], git("rev-parse", "HEAD:package.json")):
        with pytest.raises(ValueError):
            workspace.snapshot(tmp_path, invalid)
    oid = git("rev-parse", "HEAD:package.json")
    git("update-index", "--add", "--cacheinfo", f"120000,{oid},linked")
    git("commit", "-qm", "nonregular entry")
    with pytest.raises(ValueError, match="tree entry"):
        workspace.snapshot(tmp_path, git("rev-parse", "HEAD"))
