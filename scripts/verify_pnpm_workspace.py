"""Compare pnpm workspace links, patch inputs and registry graphs offline. No install or runtime approval."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import posixpath
import re
import subprocess
from pathlib import Path
from typing import Any

import yaml

GROUPS = ("dependencies", "devDependencies", "optionalDependencies")
PACKAGE = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*")
PART = re.compile(r"[a-z0-9][a-z0-9_-]*")
REGISTRY = re.compile(r"[a-zA-Z0-9*+_.<>=~^| -]{1,200}")
VERSION = re.compile(r"\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?(?:\+[a-zA-Z0-9.-]+)?", re.ASCII)
PATCH_PATH = re.compile(r"patches/[A-Za-z0-9@][A-Za-z0-9_.+@-]{0,160}\.patch")
CONFIG = {"pnpm-lock.yaml", "pnpm-workspace.yaml", "package.json"}


def _git(repo: Path, *args: str) -> bytes:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")

    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo), *args], env=env, timeout=30, stderr=subprocess.PIPE
    )


def snapshot(repo: Path, commit: str, *, include_patches: bool = False) -> dict[str, bytes]:
    """The operator supplies a trusted, complete clone. Read only committed regular blobs."""
    if not re.fullmatch("[a-f0-9]{40}", commit) or commit == "0" * 40:
        raise ValueError("expected a full commit ID")
    patch_names: set[str] = set()
    if _git(repo, "cat-file", "-t", commit) != b"commit\n":
        raise ValueError("expected a commit object")
    listing = _git(repo, "ls-tree", "--full-tree", "-rlz", commit)
    if len(listing) > 16_000_000 or listing.count(b"\0") > 100_000:
        raise ValueError("tree too large")
    if listing and not listing.endswith(b"\0"):
        raise ValueError("truncated tree listing")
    result: dict[str, bytes] = {}
    total = 0
    for row in listing[:-1].split(b"\0") if listing else ():
        meta, name = row.decode("utf-8").split("\t", 1)
        mode, kind, oid, size = meta.split()
        if mode not in ("100644", "100755") or kind != "blob" or "\\" in name:
            raise ValueError("unsupported tree entry")
        base = posixpath.basename(name)
        if base.casefold() in {".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.js"}:
            raise ValueError("unsupported package hook")
        if (
            include_patches
            and name.split("/")[0].rstrip(" .").casefold() == "patches"
            and name.rstrip(" .").casefold().endswith(".patch")
        ):
            if not PATCH_PATH.fullmatch(name) or name.casefold() in patch_names:
                raise ValueError("ambiguous patch path")
            patch_names.add(name.casefold())
        elif base.rstrip(" .").casefold() not in CONFIG:
            continue
        elif base not in CONFIG or (name not in CONFIG and base != "package.json") or name in result:
            raise ValueError("ambiguous or nested workspace configuration")
        limit = 4_000_000 if name == "pnpm-lock.yaml" else 256_000
        total += int(size)
        if not 0 < int(size) <= limit or total > 8_000_000 or len(result) >= 130:
            raise ValueError("workspace input limit exceeded")
        result[name] = _git(repo, "cat-file", "blob", oid)
    if not result.keys() >= CONFIG:
        raise ValueError("missing workspace input")
    return result


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    if len(result) != len(items) or "<<" in result:
        raise ValueError("duplicate or merged mapping key")
    return result


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"unsupported JSON constant: {token}")


def _mapping(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("expected a mapping")
    return value


def _yaml(raw: bytes) -> dict[str, Any]:
    # Preserve version strings. Bound input before composing, and reject tags, anchors and aliases.
    text = raw.decode("utf-8")
    depth = 0
    for count, event in enumerate(yaml.parse(text, Loader=yaml.BaseLoader)):
        if getattr(event, "anchor", None) or getattr(event, "tag", None) or count >= 250_000:
            raise ValueError("unsupported YAML event")
        if isinstance(event, yaml.events.CollectionStartEvent):
            depth += 1
        elif isinstance(event, yaml.events.CollectionEndEvent):
            depth -= 1
        if depth > 32:
            raise ValueError("YAML nesting limit exceeded")

    def read(node: yaml.nodes.Node) -> Any:
        if isinstance(node, yaml.nodes.ScalarNode):
            return node.value
        if isinstance(node, yaml.nodes.SequenceNode):
            return [read(item) for item in node.value]
        if isinstance(node, yaml.nodes.MappingNode):
            if any(not isinstance(key, yaml.nodes.ScalarNode) for key, _ in node.value):
                raise ValueError("invalid YAML key")
            return _unique([(key.value, read(value)) for key, value in node.value])
        raise ValueError("unsupported YAML node")

    return _mapping(read(yaml.compose(text, Loader=yaml.BaseLoader)))


def _members(files: dict[str, bytes], patterns: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(patterns, list) or not 1 <= len(patterns) <= 128:
        raise ValueError("expected workspace patterns")
    for pattern in patterns:
        if not isinstance(pattern, str) or not all(PART.fullmatch(p) for p in pattern.removesuffix("/*").split("/")):
            raise ValueError("unsupported workspace pattern")
    if len(set(patterns)) != len(patterns):
        raise ValueError("duplicate pattern")
    members = {}
    for path, data in files.items():
        if posixpath.basename(path) != "package.json":
            continue
        folder = posixpath.dirname(path) or "."
        if folder != ".":
            matches = [p for p in patterns if p == folder or p == posixpath.dirname(folder) + "/*"]
            if len(matches) != 1 or not all(PART.fullmatch(p) for p in folder.split("/")):
                raise ValueError("ambiguous or undeclared workspace member")
        try:
            manifest_data = json.loads(
                data.decode("utf-8"),
                object_pairs_hook=_unique,
                parse_constant=_reject_json_constant,
            )
        except RecursionError as error:
            raise ValueError("JSON nesting limit exceeded") from error
        members[folder] = _mapping(manifest_data)
    if "." not in members or len(members) < 2:
        raise ValueError("incomplete workspace")
    return members


def _registry(value: Any) -> bool:
    return (
        isinstance(value, str)
        and value == value.strip()
        and bool(REGISTRY.fullmatch(value))
        and not value.startswith(".")
    )


def _release(value: Any) -> str:
    """Read the leading release and check balanced, nested peer/patch suffixes."""
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("unexpected registry resolution")
    release = VERSION.match(value)
    if not release:
        raise ValueError("unsupported release")
    suffix = re.compile(rf"\((?:{PACKAGE.pattern}@{VERSION.pattern}|patch_hash=[a-z0-9]+)(?=[()])", re.ASCII)
    depth = 0
    index = release.end()
    while index < len(value):
        if value[index] == ")" and depth:
            depth -= 1
            index += 1
        else:
            peer = suffix.match(value, index)
            if not peer or depth >= 32:
                raise ValueError("invalid resolution suffix")
            depth += 1
            index = peer.end()
    if depth:
        raise ValueError("unclosed peer suffix")
    return release.group()


def _reject_extra_links(value: Any) -> None:
    """Workspace references belong only in the explicitly checked dependency groups."""
    if isinstance(value, dict):
        for key, child in value.items():
            _reject_extra_links(key)
            _reject_extra_links(child)
    elif isinstance(value, list):
        for item in value:
            _reject_extra_links(item)
    elif isinstance(value, str) and re.search(r"(?:^|[@(])(?:link|workspace|file|portal):", value.strip(), re.I):
        raise ValueError("unexpected local dependency outside importer links")


def _overrides(workspace: dict[str, Any], members: dict[str, dict[str, Any]], lock: dict[str, Any]) -> dict[str, Any]:
    root = _mapping(members["."].get("pnpm", {}))
    if "overrides" in workspace and "overrides" in root:
        raise ValueError("ambiguous override sources")
    declared = _mapping(workspace.get("overrides", root.get("overrides", {})))
    if declared != _mapping(lock.get("overrides", {})):
        raise ValueError("override inventory mismatch")
    for selector, spec in declared.items():
        if not selector or not isinstance(spec, str):
            raise ValueError("invalid override")
        if spec.startswith("npm:"):
            alias, sep, spec = spec[4:].rpartition("@")
            if not sep or not PACKAGE.fullmatch(alias):
                raise ValueError("invalid override alias")
        if not _registry(spec):
            raise ValueError("unsupported override source")
    return declared


def _direct_override(name: str, spec: str, overrides: dict[str, Any]) -> bool:
    # Inventory only. The package manager must still check range applicability with a frozen install.
    return any((key == name or key.startswith(name + "@")) and target == spec for key, target in overrides.items())


def compare(files: dict[str, bytes]) -> dict[str, int]:
    workspace = _yaml(files["pnpm-workspace.yaml"])
    lock = _yaml(files["pnpm-lock.yaml"])
    if (
        lock.get("lockfileVersion") != "9.0"
        or _mapping(lock.get("settings")).get("excludeLinksFromLockfile") != "false"
    ):
        raise ValueError("expected lockfile v9 with local links")
    _reject_extra_links(workspace)
    _reject_extra_links({k: v for k, v in lock.items() if k != "importers"})
    members = _members(files, workspace.get("packages"))
    importers = _mapping(lock.get("importers"))
    if importers.keys() != members.keys():
        raise ValueError("workspace and importer sets differ")
    names: dict[str, str] = {}
    for folder, manifest in members.items():
        name = manifest.get("name")
        if not isinstance(name, str) or not PACKAGE.fullmatch(name) or name in names:
            raise ValueError("invalid or duplicate member name")
        names[name] = folder

    overrides = _overrides(workspace, members, lock)
    catalog = _mapping(workspace.get("catalog", {}))
    catalogs = _mapping(lock.get("catalogs", {}))
    if "catalogs" in workspace or catalogs.keys() - {"default"}:
        raise ValueError("named catalogs are unsupported")
    locked = _mapping(catalogs.get("default", {}))
    used: set[str] = set()
    links = references = 0
    for folder, manifest in members.items():
        if folder != "." and "overrides" in _mapping(manifest.get("pnpm", {})):
            raise ValueError("unexpected nested overrides")
        _reject_extra_links(manifest.get("pnpm"))
        _reject_extra_links(manifest.get("overrides"))
        importer = _mapping(importers[folder])
        if importer.keys() - set(GROUPS):
            raise ValueError("unsupported importer section")
        for name, spec in _mapping(manifest.get("peerDependencies", {})).items():
            if name in names or not _registry(spec):
                raise ValueError("unsupported peer dependency")
        for group in GROUPS:
            declared = _mapping(manifest.get(group, {}))
            actual = _mapping(importer.get(group, {}))
            if declared.keys() != actual.keys():
                raise ValueError("dependency set differs from importer")
            for name, spec in declared.items():
                entry = _mapping(actual[name])
                if not PACKAGE.fullmatch(name) or entry.keys() != {"specifier", "version"}:
                    raise ValueError("invalid dependency entry")
                if name in names:
                    target = names[name]
                    if (
                        target == folder
                        or spec != "workspace:*"
                        or entry["specifier"] != spec
                        or entry["version"] != "link:" + posixpath.relpath(target, folder)
                    ):
                        raise ValueError("invalid local link")
                    links += 1
                    continue
                release = _release(entry["version"])
                if spec == "catalog:":
                    resolved = _mapping(locked.get(name))
                    if (
                        entry["specifier"] != spec
                        or not _registry(catalog.get(name))
                        or resolved.get("specifier") != catalog[name]
                        or resolved.get("version") != release
                    ):
                        raise ValueError("catalog mismatch")
                    used.add(name)
                    references += 1
                elif not _registry(spec) or not _registry(entry["specifier"]):
                    raise ValueError("unsupported external dependency")
                elif entry["specifier"] != spec and not _direct_override(name, entry["specifier"], overrides):
                    raise ValueError("unexpected external specifier change")
    if used != locked.keys():
        raise ValueError("unused locked catalog item")
    return {"members": len(members), "links": links, "catalog_references": references, "overrides": len(overrides)}


def _markers(value: Any) -> int:
    if isinstance(value, dict):
        return sum(_markers(k) + _markers(v) for k, v in value.items())
    if isinstance(value, list):
        return sum(map(_markers, value))
    return value.count("patch_hash=") if isinstance(value, str) else 0


def _check_references(lock: dict[str, Any], checksums: dict[str, str]) -> None:
    """Only direct patch suffixes are supported. Reject unaccounted markers anywhere in the lock."""
    snapshots = _mapping(lock.get("snapshots", {}))
    expected = {key: key + f"(patch_hash={checksum})" for key, checksum in checksums.items()}
    for key, patched in expected.items():
        if key in snapshots:
            raise ValueError("unexpected unpatched snapshot")
        _mapping(snapshots.get(patched))
    referenced = set()
    accounted = len(expected)
    for section in ("snapshots", "importers"):
        for owner, record in _mapping(lock.get(section, {})).items():
            if section == "snapshots" and owner.partition("(")[0] in expected and owner not in expected.values():
                raise ValueError("ambiguous patch snapshot")
            for group in GROUPS:
                for name, entry in _mapping(_mapping(record).get(group, {})).items():
                    version = _mapping(entry).get("version") if section == "importers" else entry
                    if not isinstance(version, str):
                        raise ValueError("unexpected dependency reference")
                    release = version.partition("(")[0]
                    selector = name + "@" + release
                    if release in expected:
                        raise ValueError("unsupported patch alias")
                    if selector in expected:
                        if name + "@" + version != expected[selector] or owner == expected[selector]:
                            raise ValueError("patch reference mismatch")
                        referenced.add(selector)
                        accounted += 1
    if referenced != expected.keys() or accounted != _markers(lock):
        raise ValueError("missing or unsupported patch reference")


def _patch_inventory(files: dict[str, bytes]) -> dict[str, tuple[str, str, str]]:
    workspace = _yaml(files["pnpm-workspace.yaml"])
    members = _members(files, workspace.get("packages"))
    lock = _yaml(files["pnpm-lock.yaml"])
    root = members["."]
    for folder, member in members.items():
        options = _mapping(member.get("pnpm", {}))
        if "patchedDependencies" in member or (folder != "." and "patchedDependencies" in options):
            raise ValueError("unsupported patch source")
        if "allowNonAppliedPatches" in options:
            raise ValueError("unsupported patch policy")
    if {"patchedDependencies", "allowNonAppliedPatches"} & workspace.keys():
        raise ValueError("unsupported workspace patch policy")
    declared = _mapping(_mapping(root.get("pnpm", {})).get("patchedDependencies", {}))
    locked = _mapping(lock.get("patchedDependencies", {}))
    if declared.keys() != locked.keys() or (declared and root.get("packageManager") != "pnpm@9.12.0"):
        raise ValueError("unsupported patch inventory")
    if not declared:
        if _markers(lock):
            raise ValueError("orphaned patch marker")
        return {}

    inventory = {}
    checksums = {}
    paths: set[str] = set()
    packages = _mapping(lock.get("packages"))
    for selector, path in declared.items():
        if not re.fullmatch(rf"{PACKAGE.pattern}@[0-9]+\.[0-9]+\.[0-9]+", selector):
            raise ValueError("expected an exact package selector")
        if not isinstance(path, str) or not PATCH_PATH.fullmatch(path) or path.casefold() in paths or path not in files:
            raise ValueError("invalid or missing patch path")
        paths.add(path.casefold())
        raw = files[path]
        raw.decode("utf-8")
        # Reproduce the legacy lock encoding only. Compare exact bytes separately with SHA-256.
        legacy = hashlib.md5(raw.replace(b"\r\n", b"\n"), usedforsecurity=False).digest()
        checksum = base64.b32encode(legacy).rstrip(b"=").lower().decode("ascii")
        if locked[selector] != {"hash": checksum, "path": path}:
            raise ValueError("patch path or checksum mismatch")
        integrity = _package_integrity(packages.get(selector))
        inventory[selector] = (path, hashlib.sha256(raw).hexdigest(), integrity)
        checksums[selector] = checksum
    _check_references(lock, checksums)
    return inventory


def compare_patches(base: dict[str, bytes], candidate: dict[str, bytes]) -> int:
    """Compare active inputs to a separately reviewed baseline, without applying patches."""
    original = _patch_inventory(base)
    if original != _patch_inventory(candidate):
        raise ValueError("active patch drift")
    return len(original)


def _package_integrity(package: Any) -> str:
    resolution = _mapping(_mapping(package).get("resolution"))
    integrity = resolution.get("integrity")
    if resolution.keys() != {"integrity"} or not isinstance(integrity, str) or not integrity.startswith("sha512-"):
        raise ValueError("unsupported package resolution")
    digest = base64.b64decode(integrity[7:], validate=True)
    if len(digest) != 64 or base64.b64encode(digest).decode("ascii") != integrity[7:]:
        raise ValueError("invalid package integrity")
    return integrity


def _snapshot_target(name: str, value: Any, overrides: dict[str, Any]) -> str:
    if not PACKAGE.fullmatch(name) or not isinstance(value, str):
        raise ValueError("malformed dependency edge")
    # Only an explicit, unqualified registry override can rename an edge.
    override = overrides.get(name)
    if isinstance(override, str) and override.startswith("npm:"):
        name = override[4:].rpartition("@")[0]
        if not PACKAGE.fullmatch(name) or not value.startswith(name + "@"):
            raise ValueError("alias target differs from override")
        value = value[len(name) + 1 :]
    _release(value)
    return name + "@" + value


def dependency_graph(lock: dict[str, Any]) -> dict[str, int]:
    """Check registry records after workspace comparison. Links are already bound to importers."""
    if lock.keys() - {
        "lockfileVersion",
        "settings",
        "catalogs",
        "overrides",
        "patchedDependencies",
        "importers",
        "packages",
        "snapshots",
    }:
        raise ValueError("unsupported graph section")
    packages = _mapping(lock.get("packages"))
    snapshots = _mapping(lock.get("snapshots"))
    overrides = _mapping(lock.get("overrides", {}))
    pending: list[str] = []
    for importer in _mapping(lock.get("importers")).values():
        for group in GROUPS:
            for name, entry in _mapping(_mapping(importer).get(group, {})).items():
                version = _mapping(entry).get("version")
                if isinstance(version, str) and version.startswith("link:"):
                    continue
                pending.append(_snapshot_target(name, version, overrides))
    roots = len(pending)
    seen: set[str] = set()
    releases: set[str] = set()
    edges = 0
    while pending:
        key = pending.pop()
        if key in seen:
            continue
        seen.add(key)
        # Peer and patch suffixes identify distinct graph nodes, even when
        # several nodes share the same package and integrity record.
        selector = key.partition("(")[0]
        if selector not in releases:
            package = _mapping(packages.get(selector))
            if package.keys() - {
                "resolution",
                "engines",
                "cpu",
                "os",
                "libc",
                "hasBin",
                "deprecated",
                "peerDependencies",
                "peerDependenciesMeta",
                "bundledDependencies",
            }:
                raise ValueError("unsupported package section")
            _package_integrity(package)
            releases.add(selector)
        record = _mapping(snapshots.get(key))
        if record.keys() - {"dependencies", "optionalDependencies", "optional", "transitivePeerDependencies"}:
            raise ValueError("unsupported snapshot section")
        required = _mapping(record.get("dependencies", {}))
        optional = _mapping(record.get("optionalDependencies", {}))
        if required.keys() & optional.keys():
            raise ValueError("ambiguous dependency edge")
        for group_edges in (required, optional):
            for name, target in group_edges.items():
                pending.append(_snapshot_target(name, target, overrides))
                edges += 1
    if not roots or seen != snapshots.keys() or releases != packages.keys():
        raise ValueError("empty or unreachable registry inventory")
    return {"packages": len(releases), "snapshots": len(seen), "registry_roots": roots, "snapshot_edges": edges}


def _expected_lock(
    lock: dict[str, Any], updated: dict[str, Any], member: str, group: str, package: str, old: str, new: str
) -> None:
    """Replay only the patch and its peer references on a validated v9 graph."""
    source, target = f"{package}@{old}", f"{package}@{new}"
    packages = lock["packages"]
    if source not in packages or target in packages or target not in updated["packages"]:
        raise ValueError("expected one replacement release")
    record = packages.pop(source)
    if _package_integrity(record) == _package_integrity(updated["packages"][target]):
        raise ValueError("unchanged package integrity")
    record["resolution"] = updated["packages"][target]["resolution"]
    packages[target] = record

    def rewrite(name: str, value: str) -> str:
        if name == package and value.partition("(")[0] == old:
            value = new + value[len(old) :]
        return value.replace(f"({source})", f"({target})").replace(f"({source}(", f"({target}(")

    entry = lock["importers"][member][group][package]
    if entry["specifier"] != old or _release(entry["version"]) != old:
        raise ValueError("unexpected importer pin")
    entry["specifier"] = new
    for folder, importer in lock["importers"].items():
        for section, dependencies in importer.items():
            for name, item in dependencies.items():
                if name == package and (folder, section) != (member, group):
                    raise ValueError("multiple direct consumers")
                item["version"] = rewrite(name, item["version"])
    expected = {}
    for key, snapshot_record in lock["snapshots"].items():
        selector = key.partition("(")[0]
        name, _, version = selector.rpartition("@")
        mapped = name + "@" + rewrite(name, version + key[len(selector) :])
        if mapped in expected:
            raise ValueError("snapshot collision")
        for section in ("dependencies", "optionalDependencies"):
            edges = snapshot_record.get(section, {})
            for dep, value in edges.items():
                edges[dep] = rewrite(dep, value)
        expected[mapped] = snapshot_record
    lock["snapshots"] = expected
    if lock != updated:
        raise ValueError("unrelated lock change")


def verify_member_patch(repo: Path, base: str, head: str, member: str, package: str, version: str, digest: str) -> None:
    """For the signed job reader only. The caller verifies the exact two-file Git diff."""
    manifest = f"{member}/package.json"
    pin = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
    if (
        not PACKAGE.fullmatch(package)
        or not pin.fullmatch(version)
        or not all(PART.fullmatch(p) for p in member.split("/"))
    ):
        raise ValueError("invalid patch request")
    before = snapshot(repo, base, include_patches=True)
    after = snapshot(repo, head, include_patches=True)
    if hashlib.sha256(after["pnpm-lock.yaml"]).hexdigest() != digest:
        raise ValueError("unexpected lock digest")
    if (
        before.keys() != after.keys()
        or manifest not in before
        or any(before[k] != after[k] for k in before.keys() - {manifest, "pnpm-lock.yaml"})
    ):
        raise ValueError("workspace input drift")
    try:
        for files in (before, after):
            compare(files)
        compare_patches(before, after)
        previous, current = (_yaml(f["pnpm-lock.yaml"]) for f in (before, after))
        dependency_graph(previous)
        dependency_graph(current)
    except yaml.YAMLError as exc:
        raise ValueError("invalid workspace YAML") from exc
    try:
        data = _mapping(
            json.loads(
                before[manifest].decode("utf-8"),
                object_pairs_hook=_unique,
                parse_constant=_reject_json_constant,
            )
        )
    except RecursionError as error:
        raise ValueError("JSON nesting limit exceeded") from error
    (group,) = (key for key in GROUPS if package in data.get(key, {}))
    old = data[group][package]
    if (
        not pin.fullmatch(old)
        or old.rsplit(".", 1)[0] != version.rsplit(".", 1)[0]
        or int(old.split(".")[-1]) >= int(version.split(".")[-1])
    ):
        raise ValueError("expected a newer patch")
    pattern = rb'("' + re.escape(package.encode()) + rb'"\s*:\s*")' + re.escape(old.encode()) + b'"'
    expected, count = re.subn(pattern, lambda m: m[1] + version.encode() + b'"', before[manifest])
    try:
        after_data = _mapping(
            json.loads(
                after[manifest].decode("utf-8"),
                object_pairs_hook=_unique,
                parse_constant=_reject_json_constant,
            )
        )
    except RecursionError as error:
        raise ValueError("JSON nesting limit exceeded") from error
    if count != 1 or expected != after[manifest] or after_data[group][package] != version:
        raise ValueError("expected only the selected pin to change")
    old_sri = _package_integrity(previous["packages"].get(f"{package}@{old}"))
    new_sri = _package_integrity(current["packages"].get(f"{package}@{version}"))
    _expected_lock(previous, current, member, group, package, old, version)
    # The graph above binds each change to its package. Check the original bytes
    # separately because BaseLoader treats quoted and plain scalars alike.
    # Two distinct packages can carry the same version on a single peer line.
    versions = re.compile(rb"(?<![0-9.])([0-9]+\.[0-9]+\.[0-9]+)(?![0-9.])")
    bump = (old.encode(), version.encode())
    for left, right in zip(
        before["pnpm-lock.yaml"].splitlines(True), after["pnpm-lock.yaml"].splitlines(True), strict=True
    ):
        if left == right or left.replace(old_sri.encode(), new_sri.encode()) == right:
            continue
        original, _, comment = left.partition(b"#")
        revised, _, updated_comment = right.partition(b"#")
        chunks = zip(versions.split(original), versions.split(revised), strict=True)
        if comment != updated_comment or any(a != b and (a, b) != bump for a, b in chunks):
            raise ValueError("unexpected lock bytes")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("commit")
    parser.add_argument("--patch-base", help="compare active patch inputs against a reviewed ancestor commit")
    parser.add_argument("--check-graph", action="store_true", help="trace registry references from every importer")
    args = parser.parse_args()
    try:
        candidate = snapshot(args.repo, args.commit, include_patches=args.patch_base is not None or args.check_graph)
        report: dict[str, Any] = {
            "commit": args.commit,
            "comparison": "workspace membership and importer links only",
            **compare(candidate),
        }
        if args.patch_base is not None:
            base = snapshot(args.repo, args.patch_base, include_patches=True)
            if args.patch_base == args.commit:
                raise ValueError("expected a distinct ancestor")
            _git(args.repo, "merge-base", "--is-ancestor", args.patch_base, args.commit)
            compare(base)
            report.update(
                comparison="workspace membership, importer links and active patch inputs",
                patch_base=args.patch_base,
                unchanged_patches=compare_patches(base, candidate),
            )
        if args.check_graph:
            if args.patch_base is None and _patch_inventory(candidate):
                raise ValueError("provide a reviewed patch base")
            report["registry_graph"] = dependency_graph(_yaml(candidate["pnpm-lock.yaml"]))
            report["comparison"] = report["comparison"].removesuffix(" only") + " and registry graph"
    except (OSError, ValueError, RecursionError, yaml.YAMLError, subprocess.SubprocessError):
        parser.error("workspace comparison failed")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
