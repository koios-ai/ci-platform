"""Compare pnpm workspace membership and local links at one commit. No install or runtime approval."""

from __future__ import annotations

import argparse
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
CONFIG = {"pnpm-lock.yaml", "pnpm-workspace.yaml", "package.json"}


def snapshot(repo: Path, commit: str) -> dict[str, bytes]:
    """The operator supplies a trusted, complete clone. Read only committed regular blobs."""
    if not re.fullmatch("[a-f0-9]{40}", commit) or commit == "0" * 40:
        raise ValueError("expected a full commit ID")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")

    def git(*args: str) -> bytes:
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *args], env=env, timeout=30)

    if git("cat-file", "-t", commit) != b"commit\n":
        raise ValueError("expected a commit object")
    listing = git("ls-tree", "--full-tree", "-rlz", commit)
    if len(listing) > 16_000_000 or listing.count(b"\0") > 100_000:
        raise ValueError("tree too large")
    result: dict[str, bytes] = {}
    total = 0
    for row in listing.removesuffix(b"\0").split(b"\0"):
        meta, name = row.decode("utf-8").split("\t", 1)
        mode, kind, oid, size = meta.split()
        if mode not in ("100644", "100755") or kind != "blob" or "\\" in name:
            raise ValueError("unsupported tree entry")
        base = posixpath.basename(name)
        if base.casefold() in {".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.js"}:
            raise ValueError("unsupported package hook")
        if base.rstrip(" .").casefold() not in CONFIG:
            continue
        if base not in CONFIG or (name not in CONFIG and base != "package.json") or name in result:
            raise ValueError("ambiguous or nested workspace configuration")
        limit = 4_000_000 if name == "pnpm-lock.yaml" else 256_000
        total += int(size)
        if not 0 < int(size) <= limit or total > 8_000_000 or len(result) >= 130:
            raise ValueError("workspace input limit exceeded")
        result[name] = git("cat-file", "blob", oid)
    if not result.keys() >= CONFIG:
        raise ValueError("missing workspace input")
    return result


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    if len(result) != len(items) or "<<" in result:
        raise ValueError("duplicate or merged mapping key")
    return result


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
        members[folder] = _mapping(json.loads(data.decode("utf-8"), object_pairs_hook=_unique))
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("commit")
    args = parser.parse_args()
    try:
        counts = compare(snapshot(args.repo, args.commit))
    except (OSError, ValueError, RecursionError, yaml.YAMLError, subprocess.SubprocessError):
        parser.error("workspace comparison failed")
    print(json.dumps({"commit": args.commit, "comparison": "workspace membership and importer links only", **counts}))


if __name__ == "__main__":
    main()
