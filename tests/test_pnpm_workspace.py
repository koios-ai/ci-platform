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


PATCH_PATH = "patches/widget-1.2.3.patch"
PATCH_CHECKSUM = "3cwl34p72uba35a3xjp7sh7vra"


def patched() -> dict[str, bytes]:
    files = sources()
    root = json.loads(files["package.json"])
    root["packageManager"] = "pnpm@9.12.0"
    root["pnpm"] = {"patchedDependencies": {"widget@1.2.3": PATCH_PATH}}
    files["package.json"] = json.dumps(root).encode()
    files[PATCH_PATH] = b"diagnostic patch\n"
    files["pnpm-lock.yaml"] += f"""
patchedDependencies:
  widget@1.2.3:
    hash: {PATCH_CHECKSUM}
    path: {PATCH_PATH}
packages:
  widget@1.2.3:
    resolution: {{integrity: sha512-{"A" * 86}==}}
snapshots:
  widget@1.2.3(patch_hash={PATCH_CHECKSUM}): {{}}
  external@1.2.3:
    dependencies:
      widget: 1.2.3(patch_hash={PATCH_CHECKSUM})
""".encode()
    return files


def test_patch_inventory_uses_exact_bytes_in_addition_to_legacy_checksum() -> None:
    base = patched()
    assert workspace.compare_patches(base, patched()) == 1
    assert workspace.compare_patches(sources(), sources()) == 0
    crlf = {**base, PATCH_PATH: b"diagnostic patch\r\n"}
    assert workspace.compare_patches(crlf, crlf) == 1
    with pytest.raises(ValueError, match="drift"):
        workspace.compare_patches(base, crlf)
    changed = {**base, PATCH_PATH: b"changed patch\n"}
    assert workspace.compare(changed) == workspace.compare(base)
    with pytest.raises(ValueError, match="checksum"):
        workspace.compare_patches(base, changed)
    changed["pnpm-lock.yaml"] = changed["pnpm-lock.yaml"].replace(
        PATCH_CHECKSUM.encode(), b"qt65bs4x5e2gvi2yf6cersmv7u"
    )
    assert workspace.compare_patches(changed, changed) == 1
    with pytest.raises(ValueError, match="drift"):
        workspace.compare_patches(base, changed)
    for old, new in ((base, sources()), (sources(), base)):
        with pytest.raises(ValueError, match="drift"):
            workspace.compare_patches(old, new)


@pytest.mark.parametrize(
    ("path", "before", "after"),
    [
        ("package.json", "pnpm@9.12.0", "pnpm@10.4.1"),
        ("package.json", '"patchedDependencies"', '"allowNonAppliedPatches": true, "patchedDependencies"'),
        ("pnpm-lock.yaml", "sha512-", "sha256-"),
        ("pnpm-lock.yaml", "sha512-A", "sha512-"),
        ("pnpm-lock.yaml", "integrity: sha512-", "tarball: alternate, integrity: sha512-"),
        ("pnpm-lock.yaml", "      widget:", "      alias: widget@1.2.3\n      widget:"),
        ("pnpm-lock.yaml", "      widget:", "      alias: 1.0.0(patch_hash=abc)\n      widget:"),
        ("pnpm-lock.yaml", "      widget:", "      other:"),
        ("pnpm-lock.yaml", "external@1.2.3:", "widget@1.2.3(peer@1.0.0):"),
        ("package.json", PATCH_PATH, "patches/other.patch"),
        ("package.json", "widget@1.2.3", "widget@*"),
        ("package.json", "patchedDependencies", "other"),
        ("tools/package.json", '"tools"', '"tools", "pnpm":{"patchedDependencies":{}}'),
        ("pnpm-workspace.yaml", "packages:", "patchedDependencies: {}\npackages:"),
        ("pnpm-lock.yaml", PATCH_PATH, "patches/undeclared.patch"),
        ("pnpm-lock.yaml", "    path: ", "    extra: value\n    path: "),
        ("pnpm-lock.yaml", "    hash: ", "    hash: 0"),
        ("pnpm-lock.yaml", "  widget@1.2.3:", "  other@1.2.3:"),
        ("pnpm-lock.yaml", "widget@1.2.3(patch_hash", "widget@1.2.4(patch_hash"),
        ("pnpm-lock.yaml", "widget@1.2.3(patch_hash", "widget@1.2.3: {}\n  widget@1.2.3(patch_hash"),
        ("pnpm-lock.yaml", "widget: 1.2.3(patch_hash", "other: 1.2.3(patch_hash"),
        ("pnpm-lock.yaml", "widget: 1.2.3(patch_hash", "widget: 1.2.3(patch_hash=x"),
        ("pnpm-lock.yaml", "widget: 1.2.3(patch_hash", "widget: 1.2.4(patch_hash"),
        ("pnpm-lock.yaml", "packages:\n  widget", "packages:\n  other"),
        ("pnpm-lock.yaml", "      widget:", "      widget: 1.2.3\n      extra:"),
    ],
)
def test_patch_comparison_rejects_inconsistent_declarations_even_on_base(path: str, before: str, after: str) -> None:
    files = patched()
    assert before.encode() in files[path]
    files[path] = files[path].replace(before.encode(), after.encode(), 1)
    with pytest.raises(ValueError):
        workspace.compare_patches(files, files)


@pytest.mark.parametrize(
    "invalid", ["other.patch", "patches/../other.patch", "Patches/other.patch", "patches/x\\y.patch"]
)
def test_patch_paths_must_be_canonical_even_when_both_declarations_match(invalid: str) -> None:
    files = patched()
    files[invalid] = files.pop(PATCH_PATH)
    for path in ("package.json", "pnpm-lock.yaml"):
        files[path] = files[path].replace(PATCH_PATH.encode(), invalid.encode())
    with pytest.raises(ValueError):
        workspace.compare_patches(files, files)


def test_patches_are_limited_to_committed_regular_files(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI", "-c", "user.email=ci@example.invalid", "-c", "core.autocrlf=false", *args],
            cwd=tmp_path,
            env=env,
            text=True,
            timeout=30,
        ).strip()

    git("init", "--template=", "-q")
    files = patched()
    lock = files["pnpm-lock.yaml"].replace(b"1.2.3(one@2.0.0(@sample/peer@1.2.0))(two@3.0.0)", b"1.2.3")
    files["pnpm-lock.yaml"] = lock.replace(
        b"\npackages:\n",
        b"\npackages:\n  external@1.2.3:\n    resolution: {integrity: sha512-" + b"A" * 86 + b"==}\n",
    )
    for name, body in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    git("add", ".")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    git("commit", "--allow-empty", "-qm", "unchanged")
    head = git("rev-parse", "HEAD")
    patch = tmp_path / PATCH_PATH
    patch.write_bytes(b"edited")
    command = [sys.executable, "-I", "-B", str(ROOT / "scripts/verify_pnpm_workspace.py"), str(tmp_path)]

    def check(revision: str, ancestor: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run([*command, revision, "--patch-base", ancestor], capture_output=True, timeout=30, env=env)

    result = check(head, base)
    assert result.returncode == 0 and json.loads(result.stdout)["unchanged_patches"] == 1
    assert b"widget" not in result.stdout and json.loads(result.stdout)["patch_base"] == base
    graph = [*command, head, "--check-graph"]
    assert subprocess.run(graph, capture_output=True, timeout=30, env=env).returncode != 0
    output = subprocess.check_output([*graph, "--patch-base", base], timeout=30, env=env)
    assert b"widget" not in output and json.loads(output)["registry_graph"]["packages"] == 2
    for new, old in ((head, head), (base, head), (head, "HEAD")):
        assert check(new, old).returncode != 0
    git("commit", "-qam", "changed patch")
    assert check(git("rev-parse", "HEAD"), base).returncode != 0
    patch.unlink()
    git("commit", "-qam", "removed patch")
    assert check(git("rev-parse", "HEAD"), base).returncode != 0


def test_patch_inventory_binds_integrity_and_requires_a_reference() -> None:
    base = patched()
    lock = base["pnpm-lock.yaml"]
    changed = {**base, "pnpm-lock.yaml": lock.replace(b"sha512-A", b"sha512-B")}
    assert workspace.compare_patches(changed, changed) == 1
    with pytest.raises(ValueError, match="drift"):
        workspace.compare_patches(base, changed)
    missing = {**base, "pnpm-lock.yaml": lock.split(b"  external@1.2.3:")[0]}
    with pytest.raises(ValueError, match="reference"):
        workspace.compare_patches(missing, missing)
    extra = {**base, "patches/unused.patch": b"unused"}
    assert workspace.compare_patches(base, extra) == 1


def registry_graph() -> dict[str, bytes]:
    files = sources()
    files["pnpm-workspace.yaml"] += b"overrides: {alias: 'npm:@sample/child@^3'}\n"
    files["pnpm-lock.yaml"] = files["pnpm-lock.yaml"].replace(
        b"1.2.3(one@2.0.0(@sample/peer@1.2.0))(two@3.0.0)", b"1.2.3(peer@2.0.0)"
    )
    integrity = "sha512-" + "A" * 86 + "=="
    files["pnpm-lock.yaml"] += f"""
overrides: {{alias: 'npm:@sample/child@^3'}}
packages:
  external@1.2.3:
    resolution: {{integrity: {integrity}}}
  '@sample/child@3.0.0':
    resolution: {{integrity: {integrity}}}
  peer@2.0.0:
    resolution: {{integrity: {integrity}}}
  peer@1.0.0:
    resolution: {{integrity: {integrity}}}
snapshots:
  external@1.2.3(peer@2.0.0):
    dependencies: {{peer: 2.0.0}}
    optionalDependencies: {{alias: '@sample/child@3.0.0'}}
  external@1.2.3(peer@1.0.0):
    dependencies: {{peer: 1.0.0}}
  '@sample/child@3.0.0':
    optional: true
    dependencies: {{external: 1.2.3(peer@1.0.0)}}
  peer@1.0.0: {{}}
  peer@2.0.0: {{}}
""".encode()
    return files


def test_graph_keeps_both_peer_variants_and_traverses_optional_aliases() -> None:
    files = registry_graph()
    assert workspace.compare(files)["links"] == 2
    assert workspace.dependency_graph(workspace._yaml(files["pnpm-lock.yaml"])) == {
        "packages": 4,
        "snapshots": 5,
        "registry_roots": 1,
        "snapshot_edges": 4,
    }
    files["pnpm-lock.yaml"] = files["pnpm-lock.yaml"].replace(
        b"peer@1.0.0: {}", b"peer@1.0.0: {dependencies: {external: 1.2.3(peer@2.0.0)}}"
    )
    assert workspace.dependency_graph(workspace._yaml(files["pnpm-lock.yaml"]))["snapshot_edges"] == 5


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b"peer@2.0.0: {}", b""),
        (b"peer@2.0.0: {}", b"peer@2.0.0: {}\n  unused@1.0.0: {}"),
        (b"packages:", b"packages:\n  unused@1.0.0:\n    resolution: {integrity: sha512-" + b"A" * 86 + b"==}"),
        (b"  peer@1.0.0:\n", b"  peer@3.0.0:\n"),
        (b"peer@2.0.0):", b"peer@3.0.0):"),
        (b"external: 1.2.3(peer@1.0.0)", b"external: 1.2.3(peer@2.0.0)"),
        (b"alias: '@sample/child@3.0.0'", b"alias: '@other/child@3.0.0'"),
        (b"alias: '@sample/child@3.0.0'", b"other: '@sample/child@3.0.0'"),
        (b"alias: '@sample/child@3.0.0'", b"alias: 'link:tools'"),
        (b"optionalDependencies:", b"devDependencies:"),
        (b"optionalDependencies:", b"extraDependencies:"),
        (b"optionalDependencies: {", b"optionalDependencies: {peer: 2.0.0, "),
        (b"resolution: ", b"dependencies: {extraneous: 1.2.3}\n    resolution: "),
        (b"snapshots:", b"extra: {}\nsnapshots:"),
        (b"sha512-", b"sha1-"),
        (b"A==", b"B=="),
        (b"integrity: ", b"tarball: 'https://example.invalid/x', integrity: "),
        (b"peer@2.0.0: {}", b"peer@2.0.0: {dependencies: {a: []}}"),
    ],
)
def test_graph_rejects_missing_extra_and_ambiguous_records(old: bytes, new: bytes) -> None:
    files = registry_graph()
    assert old in files["pnpm-lock.yaml"]
    files["pnpm-lock.yaml"] = files["pnpm-lock.yaml"].replace(old, new, 1)
    with pytest.raises(ValueError):
        workspace.dependency_graph(workspace._yaml(files["pnpm-lock.yaml"]))


def test_snapshot_empty_commit_and_json_constants_fail_closed(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    subprocess.check_output(["git", "init", "-q"], cwd=tmp_path, env=env)
    subprocess.check_output(
        [
            "git",
            "-c",
            "user.name=CI",
            "-c",
            "user.email=ci@example.invalid",
            "commit",
            "--allow-empty",
            "-qm",
            "empty",
        ],
        cwd=tmp_path,
        env=env,
    )
    empty_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, env=env, text=True).strip()
    with pytest.raises(ValueError, match="missing workspace input"):
        workspace.snapshot(tmp_path, empty_commit)

    files = sources()
    files["tools/package.json"] = b'{"name":"tools","extra":NaN}'
    with pytest.raises(ValueError, match="unsupported JSON constant"):
        workspace.compare(files)

    files_deep = sources()
    files_deep["tools/package.json"] = b"[" * 10_000 + b"]" * 10_000
    with pytest.raises(ValueError, match="JSON nesting limit exceeded"):
        workspace.compare(files_deep)


def test_verify_member_patch_rejects_duplicate_json_keys_and_constants(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    files = registry_graph()
    files["tools/package.json"] = b'{"name":"tools","dependencies":{"peer":"1.0.0","peer":"1.0.0"}}'
    after = dict(files)
    after["tools/package.json"] = b'{"name":"tools","dependencies":{"peer":"1.0.1"}}'
    monkeypatch.setattr(workspace, "snapshot", lambda _repo, rev, **_kw: files if rev == "a" * 40 else after)
    monkeypatch.setattr(workspace, "compare", lambda _files: {})
    monkeypatch.setattr(workspace, "compare_patches", lambda _a, _b: 0)
    monkeypatch.setattr(workspace, "dependency_graph", lambda _lock: {})
    digest = workspace.hashlib.sha256(after["pnpm-lock.yaml"]).hexdigest()
    with pytest.raises(ValueError, match="duplicate or merged mapping key"):
        workspace.verify_member_patch(tmp_path, "a" * 40, "b" * 40, "tools", "peer", "1.0.1", digest)

    files_nan = dict(files)
    files_nan["tools/package.json"] = b'{"name":"tools","dependencies":{"peer":"1.0.0"},"extra":NaN}'
    monkeypatch.setattr(workspace, "snapshot", lambda _repo, rev, **_kw: files_nan if rev == "a" * 40 else after)
    with pytest.raises(ValueError, match="unsupported JSON constant"):
        workspace.verify_member_patch(tmp_path, "a" * 40, "b" * 40, "tools", "peer", "1.0.1", digest)

    # Post-change manifest with duplicate keys or non-standard constants is also rejected.
    clean_before = dict(files)
    clean_before["tools/package.json"] = b'{"name":"tools","dependencies":{"peer":"1.0.0"}}'
    after_dup = dict(clean_before)
    after_dup["tools/package.json"] = b'{"name":"tools","dependencies":{"peer":"1.0.1","peer":"1.0.1"}}'
    monkeypatch.setattr(workspace, "snapshot", lambda _repo, rev, **_kw: clean_before if rev == "a" * 40 else after_dup)
    with pytest.raises(ValueError, match="duplicate or merged mapping key"):
        workspace.verify_member_patch(tmp_path, "a" * 40, "b" * 40, "tools", "peer", "1.0.1", digest)

    after_nan = dict(clean_before)
    after_nan["tools/package.json"] = b'{"name":"tools","dependencies":{"peer":"1.0.1"},"extra":NaN}'
    monkeypatch.setattr(workspace, "snapshot", lambda _repo, rev, **_kw: clean_before if rev == "a" * 40 else after_nan)
    with pytest.raises(ValueError, match="unsupported JSON constant"):
        workspace.verify_member_patch(tmp_path, "a" * 40, "b" * 40, "tools", "peer", "1.0.1", digest)
