"""Synthetic authenticated observations, with independent mutations on readback."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import sys
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "reader", Path(__file__).resolve().parents[1] / "scripts/audit_dependency_run.py"
)
assert spec and spec.loader
reader = importlib.util.module_from_spec(spec)
original = sys.path[:]
try:
    spec.loader.exec_module(reader)
finally:
    sys.path[:] = original

BASE, HEAD, TREE, PREVIEW = (ch * 40 for ch in "abcd")
BOT = dict(login="dependabot[bot]", type="Bot", id=49699333, node_id="MDM6Qm90NDk2OTkzMzM=")
REPO = dict(id=10, full_name="sample/project")
REF = "dependabot/pip/example"
ROOT = "repos/sample/project/"
PR = "pulls/7"
BRANCH = "branches/main"
COMMIT = f"commits/{HEAD}"
MERGE = f"git/commits/{PREVIEW}"
RUN = f"actions/workflows/ci.yml/runs?event=pull_request&head_sha={HEAD}&per_page=100"
JOBS = "actions/runs/8/attempts/1/jobs?per_page=100"


def fixture():
    link = dict(number=7, base=dict(repo=REPO, ref="main", sha=BASE), head=dict(repo=REPO, ref=REF, sha=HEAD))
    status = dict(status="completed", conclusion="success", head_branch=REF, head_sha=HEAD, run_attempt=1)
    run = dict(
        **status,
        id=8,
        name="CI",
        head_repository=REPO,
        repository=REPO,
        head_commit=dict(id=HEAD, tree_id=TREE),
        path=".github/workflows/ci.yml",
        event="pull_request",
        actor=BOT,
        triggering_actor=BOT,
        pull_requests=[link],
    )
    job = dict(**status, id=11, name="Tests", workflow_name="CI", run_id=8)
    return {
        PR: dict(**link, user=BOT, state="open", draft=False, merged=False, commits=1, merge_commit_sha=PREVIEW),
        BRANCH: dict(name="main", protected=True, commit=dict(sha=BASE)),
        COMMIT: dict(
            sha=HEAD,
            author=BOT,
            committer=dict(login="web-flow", id=19864447),
            parents=[dict(sha=BASE)],
            commit=dict(tree=dict(sha=TREE), verification=dict(verified=True, reason="valid")),
        ),
        MERGE: dict(sha=PREVIEW, tree=dict(sha=TREE), parents=[dict(sha=BASE), dict(sha=HEAD)]),
        RUN: dict(total_count=1, workflow_runs=[run]),
        JOBS: dict(total_count=2, jobs=[job, dict(job, id=12, name="Other", conclusion="skipped")]),
    }


def observe(monkeypatch, change=None, paths=("requirements.txt",), **updates):
    seen = []

    def read(endpoint):
        assert endpoint.startswith(ROOT)
        k = endpoint.removeprefix(ROOT)
        seen.append(k)
        value = copy.deepcopy(fixture()[k])
        if change and change[0] == k and change[1] == seen.count(k):
            _, _, path, new = change
            *fields, last = path.split(".")
            dest = value
            for field in fields:
                dest = dest[int(field) if field.isdigit() else field]
            dest[last] = new
        return value

    monkeypatch.setattr(reader, "_changed_files", lambda *_: list(paths))
    args = dict(
        repository=REPO["full_name"],
        repository_id=10,
        base=BASE,
        head=HEAD,
        repo=Path("."),
        pr=7,
        workflow="ci.yml",
        run=8,
        attempt=1,
        jobs=["Tests"],
        read=read,
    )
    result = reader.audit(**(args | updates))
    assert seen == [PR, BRANCH, COMMIT, MERGE, RUN, JOBS, RUN, PR, BRANCH]
    return result


def test_observation_only(monkeypatch):
    assert observe(monkeypatch) == dict(
        observation="signed_update_and_selected_jobs",
        repository_id=10,
        pr=7,
        base=BASE,
        head=HEAD,
        tree=TREE,
        preview=PREVIEW,
        workflow="ci.yml",
        run=8,
        attempt=1,
        job_ids={"Tests": 11},
    )


@pytest.mark.parametrize(
    "change",
    [
        (PR, 1, "user.id", True),
        (PR, 1, "commits", 2),
        (PR, 1, "draft", True),
        (PR, 1, "head.repo.id", 99),
        (BRANCH, 1, "protected", False),
        (BRANCH, 2, "commit.sha", HEAD),
        (PR, 2, "merge_commit_sha", BASE),
        (COMMIT, 1, "author.type", "User"),
        (COMMIT, 1, "committer.id", 42),
        (COMMIT, 1, "parents", []),
        (COMMIT, 1, "commit.verification.verified", 1),
        (COMMIT, 1, "commit.verification.reason", "unknown_key"),
        (MERGE, 1, "tree.sha", HEAD),
        (MERGE, 1, "parents", [dict(sha=HEAD), dict(sha=BASE)]),
        (RUN, 1, "workflow_runs.0.actor.login", "example"),
        (RUN, 1, "workflow_runs.0.triggering_actor.id", 2),
        (RUN, 1, "workflow_runs.0.event", "push"),
        (RUN, 1, "workflow_runs.0.path", "other.yml"),
        (RUN, 1, "workflow_runs.0.pull_requests.0.base.sha", HEAD),
        (RUN, 1, "workflow_runs.0.head_commit.tree_id", HEAD),
        (RUN, 1, "workflow_runs.0.conclusion", "failure"),
        (RUN, 2, "workflow_runs.0.run_attempt", 2),
        (RUN, 2, "workflow_runs.0.id", 9),
        (RUN, 2, "total_count", 2),
        (JOBS, 1, "total_count", 3),
        (JOBS, 1, "jobs.0.run_attempt", True),
        (JOBS, 1, "jobs.0.head_sha", BASE),
        (JOBS, 1, "jobs.0.run_id", 9),
        (JOBS, 1, "jobs.0.name", "Different"),
        (JOBS, 1, "jobs.0.conclusion", "skipped"),
        (JOBS, 1, "jobs.1.name", "Tests"),
        (JOBS, 1, "jobs.1.id", 11),
    ],
)
def test_untrusted_or_changed(monkeypatch, change):
    with pytest.raises(ValueError):
        observe(monkeypatch, change)


@pytest.mark.parametrize(
    "updates",
    [
        dict(repository="example/.."),
        dict(workflow="../ci.yml"),
        dict(repository_id=True),
        dict(base="0" * 40),
        dict(paths=()),
        dict(paths=("requirements.txt", "src/code.py")),
        dict(jobs=[]),
        dict(jobs=["Tests", "Tests"]),
    ],
)
def test_invalid_scope(monkeypatch, updates):
    with pytest.raises(ValueError):
        observe(monkeypatch, **updates)


MANIFEST = "apps/client/package.json"
LOCK = "pnpm-lock.yaml"


def workspace_files(version, marker):
    digest = "sha512-" + marker * 85 + "A=="
    peer = "sha512-" + "C" * 85 + "A=="
    return {
        "pnpm-workspace.yaml": b"packages: [apps/*]\n",
        "package.json": b'{"name":"root","dependencies":{"peer":"1.0.0"}}',
        MANIFEST: b'{"name":"client","private":true,"devDependencies":{"lib":"' + version.encode() + b'"}}',
        LOCK: f"""lockfileVersion: '9.0'
settings: {{excludeLinksFromLockfile: false}}
importers:
  .:
    dependencies:
      peer: {{specifier: 1.0.0, version: 1.0.0(lib@{version})}}
  apps/client:
    devDependencies:
      lib: {{specifier: {version}, version: {version}}}
packages:
  lib@{version}:
    resolution: {{integrity: {digest}}}
  peer@1.0.0:
    resolution: {{integrity: {peer}}}
snapshots:
  lib@{version}: {{}}
  peer@1.0.0(lib@{version}):
    dependencies: {{lib: {version}}}
""".encode(),
    }


def workspace_observation(monkeypatch, *, start="1.2.3", version="1.2.4", mutation=None, digest=None, **options):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    import verify_pnpm_workspace as workspace

    before = workspace_files(start, "A")
    after = workspace_files(version, "B")
    if mutation:
        path, old, new = mutation
        assert old in after[path]
        after[path] = after[path].replace(old, new)
    monkeypatch.setattr(workspace, "snapshot", lambda repo, commit, **kw: {BASE: before, HEAD: after}[commit])
    expected = digest or hashlib.sha256(after[LOCK]).hexdigest()
    request = dict(paths=(MANIFEST, LOCK), pnpm_patch=["apps/client", "lib", version, expected])
    return observe(monkeypatch, **(request | options))


def test_workspace_patch_preserves_identical_peer_versions(monkeypatch):
    args = dict(start="1.0.0", version="1.0.1")
    assert workspace_observation(monkeypatch, **args)["observation"] == "signed_member_patch_and_selected_jobs"
    with pytest.raises(ValueError):
        workspace_observation(monkeypatch, **args, mutation=(LOCK, b"1.0.0", b"1.0.1"))


def test_workspace_patch_is_a_distinct_opt_in_observation(monkeypatch):
    result = workspace_observation(monkeypatch)
    assert result["observation"] == "signed_member_patch_and_selected_jobs"
    assert result["lock_sha256"] == hashlib.sha256(workspace_files("1.2.4", "B")[LOCK]).hexdigest()
    with pytest.raises(ValueError, match="outside_dependency_scope"):
        workspace_observation(monkeypatch, pnpm_patch=None)


@pytest.mark.parametrize(
    "options",
    [
        dict(paths=(MANIFEST,)),
        dict(paths=(MANIFEST, LOCK, "README.md")),
        dict(paths=("apps/other/package.json", LOCK)),
        dict(digest="0" * 64),
        dict(change=(BRANCH, 2, "commit.sha", HEAD)),
        dict(change=(JOBS, 1, "jobs.0.conclusion", "failure")),
        dict(version="1.2.2"),
        dict(version="1.3.0"),
        dict(version="1.2.4-beta"),
        dict(mutation=(MANIFEST, b"true", b"1")),
        dict(mutation=(MANIFEST, b'"private":true', b'"scripts":{"test":"other"}')),
        dict(mutation=("pnpm-workspace.yaml", b"apps/*", b"other/*")),
        dict(mutation=(LOCK, b"false", b"'false'")),
        dict(mutation=(LOCK, b"false", b"false, autoInstallPeers: false")),
        dict(mutation=(LOCK, b"sha512-CCC", b"sha512-DDD")),
        dict(mutation=(LOCK, b"B" * 85, b"A" * 85)),
        dict(mutation=(LOCK, b"lib@1.2.4)", b"lib@1.2.3)")),
        dict(mutation=(LOCK, b"version: 1.2.4", b"version: 1.2.3")),
        dict(mutation=(LOCK, b"specifier: 1.2.4", b"specifier: 1.2.3")),
        dict(mutation=(LOCK, b"packages:", b"packages: [")),
    ],
)
def test_workspace_patch_rejects_drift_even_with_matching_digest(monkeypatch, options):
    with pytest.raises(ValueError):
        workspace_observation(monkeypatch, **options)
