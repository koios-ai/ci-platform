"""Tests for fail-closed supported release manifest validation and pin verification."""

from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = str(REPO_ROOT / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import supported_release_manifest as srm  # noqa: E402

COMMIT_OLD = "a" * 40
COMMIT_NEW = "b" * 40
COMMIT_REVOKED = "c" * 40
COMMIT_UNKNOWN = "d" * 40


def _sample_manifest(
    *,
    status_old: str = "deprecated",
    status_new: str = "active",
    max_releases: int = 3,
) -> dict[str, Any]:
    old_entry = srm.build_release_entry(
        REPO_ROOT,
        release_id="v1.0.0-canary.1",
        commit_sha=COMMIT_OLD,
        status=status_old,
    )
    new_entry = srm.build_release_entry(
        REPO_ROOT,
        release_id="v1.0.0-canary.2",
        commit_sha=COMMIT_NEW,
        status=status_new,
    )
    return {
        "schema": srm.SCHEMA_ID,
        "repository": "koios-ai/ci-platform",
        "maximum_supported_releases": max_releases,
        "releases": [old_entry, new_entry],
    }


def test_build_validate_and_verify_sequential_multi_pin_upgrade(tmp_path: Path) -> None:
    manifest = _sample_manifest(status_old="deprecated", status_new="active", max_releases=3)
    manifest_file = tmp_path / "supported-release-manifest-v1.json"
    manifest_file.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    validated = srm.load_and_validate_manifest(manifest_file)
    assert len(validated["releases"]) == 2

    # Both the older deprecated supported pin and the newer active pin authenticate
    # for sequential upgrades without breaking consumers on the older pin.
    old_matched = srm.verify_checkout_matches_manifest(REPO_ROOT, validated, commit_sha=COMMIT_OLD)
    assert old_matched["release_id"] == "v1.0.0-canary.1"
    new_matched = srm.verify_checkout_matches_manifest(REPO_ROOT, validated, commit_sha=COMMIT_NEW, require_active=True)
    assert new_matched["release_id"] == "v1.0.0-canary.2"

    # Requiring an active pin rejects the deprecated entry while still accepting the active one.
    with pytest.raises(ValueError, match="active release is required"):
        srm.verify_checkout_matches_manifest(REPO_ROOT, validated, commit_sha=COMMIT_OLD, require_active=True)

    # Arbitrary historical or unpinned commit SHAs are always rejected.
    with pytest.raises(ValueError, match="not authenticated"):
        srm.verify_checkout_matches_manifest(REPO_ROOT, validated, commit_sha=COMMIT_UNKNOWN)


def test_revoked_release_is_rejected() -> None:
    manifest = _sample_manifest()
    revoked = srm.build_release_entry(
        REPO_ROOT,
        release_id="v1.0.0-canary.0",
        commit_sha=COMMIT_REVOKED,
        status="revoked",
    )
    manifest["releases"].append(revoked)
    validated = srm.validate_manifest(manifest)

    wf_path = srm.REQUIRED_MERGE_GATE_WORKFLOWS[0]
    wf_digest = revoked["merge_gate_workflow_digests"][wf_path]
    with pytest.raises(ValueError, match="revoked"):
        srm.verify_platform_pin(
            validated,
            commit_sha=COMMIT_REVOKED,
            workflow_path=wf_path,
            workflow_sha256=wf_digest,
        )


def test_rejects_all_revoked_manifest() -> None:
    manifest = _sample_manifest(status_old="revoked", status_new="revoked")
    with pytest.raises(ValueError, match="at least one non-revoked release"):
        srm.validate_manifest(manifest)


def test_rejects_tampered_workflow_and_consumer_digests() -> None:
    manifest = _sample_manifest()
    validated = srm.validate_manifest(manifest)
    entry = validated["releases"][1]
    wf_path = ".github/workflows/merge-gate-python-v1.yml"
    good_wf_digest = entry["merge_gate_workflow_digests"][wf_path]
    bad_digest = "0" * 64 if good_wf_digest != "0" * 64 else "1" * 64

    with pytest.raises(ValueError, match="workflow digest mismatch"):
        srm.verify_platform_pin(
            validated,
            commit_sha=COMMIT_NEW,
            workflow_path=wf_path,
            workflow_sha256=bad_digest,
        )

    tampered_consumer = dict(entry["consumer_file_digests"])
    tampered_consumer["contract/v1.json"] = bad_digest
    with pytest.raises(ValueError, match="consumer file digest mismatch"):
        srm.verify_platform_pin(
            validated,
            commit_sha=COMMIT_NEW,
            workflow_path=wf_path,
            workflow_sha256=good_wf_digest,
            consumer_file_digests=tampered_consumer,
        )

    incomplete_consumer = dict(entry["consumer_file_digests"])
    del incomplete_consumer["contract/v1.json"]
    with pytest.raises(ValueError, match="closed consumer file inventory"):
        srm.verify_platform_pin(
            validated,
            commit_sha=COMMIT_NEW,
            workflow_path=wf_path,
            workflow_sha256=good_wf_digest,
            consumer_file_digests=incomplete_consumer,
        )


def test_rejects_unknown_workflow_path_and_malformed_sha() -> None:
    manifest = srm.validate_manifest(_sample_manifest())
    with pytest.raises(ValueError, match="closed merge-gate workflow"):
        srm.verify_platform_pin(
            manifest,
            commit_sha=COMMIT_NEW,
            workflow_path=".github/workflows/continuous-validation.yml",
            workflow_sha256="a" * 64,
        )
    with pytest.raises(ValueError, match="40-character lowercase hex"):
        srm.verify_platform_pin(
            manifest,
            commit_sha="v1",
            workflow_path=".github/workflows/merge-gate-python-v1.yml",
            workflow_sha256="a" * 64,
        )


def test_rejects_schema_violations_and_prerelease_elevation() -> None:
    base = _sample_manifest(max_releases=1)
    with pytest.raises(ValueError, match="maximum_supported_releases"):
        srm.validate_manifest(base)

    dup_sha = _sample_manifest()
    dup_sha["releases"][1]["commit_sha"] = COMMIT_OLD
    with pytest.raises(ValueError, match="duplicate commit_sha"):
        srm.validate_manifest(dup_sha)

    dup_id = _sample_manifest()
    dup_id["releases"][1]["release_id"] = dup_id["releases"][0]["release_id"]
    with pytest.raises(ValueError, match="duplicate release_id"):
        srm.validate_manifest(dup_id)

    cutover = _sample_manifest()
    cutover["releases"][1]["cutover_permitted"] = True
    with pytest.raises(ValueError, match="cutover_permitted=true before release authorization"):
        srm.validate_manifest(cutover)

    supported = _sample_manifest()
    supported["releases"][1]["support_tier"] = "supported"
    with pytest.raises(ValueError, match="support_tier='supported' before authorization"):
        srm.validate_manifest(supported)

    # Authorized caller flags allow validating promoted manifests explicitly.
    promoted = srm.validate_manifest(supported, allow_supported_tier=True)
    assert promoted["releases"][1]["support_tier"] == "supported"

    extra_key = copy.deepcopy(_sample_manifest())
    extra_key["releases"][0]["merge_gate_workflow_digests"][".github/workflows/extra.yml"] = "f" * 64
    with pytest.raises(ValueError, match="schema violation"):
        srm.validate_manifest(extra_key)


def test_rejects_duplicate_json_keys_nan_and_symlinks(tmp_path: Path) -> None:
    dup_file = tmp_path / "dup.json"
    dup_file.write_text('{"schema": "a", "schema": "b"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        srm.load_and_validate_manifest(dup_file)

    nan_file = tmp_path / "nan.json"
    nan_file.write_text('{"maximum_supported_releases": NaN}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        srm.load_and_validate_manifest(nan_file)

    real_file = tmp_path / "real.json"
    real_file.write_text(json.dumps(_sample_manifest()) + "\n", encoding="utf-8")
    link_file = tmp_path / "link.json"
    try:
        os.symlink(real_file, link_file)
    except OSError:
        pytest.skip("symlinks unavailable on this platform")
    with pytest.raises(ValueError, match="regular non-symlink"):
        srm.load_and_validate_manifest(link_file)


def test_verify_platform_pin_rejects_unvalidated_bypass_manifest() -> None:
    manifest = _sample_manifest()
    wf_path = srm.REQUIRED_MERGE_GATE_WORKFLOWS[0]
    wf_digest = manifest["releases"][1]["merge_gate_workflow_digests"][wf_path]

    # Passing an unvalidated manifest with duplicate commit_sha (active shadowing revoked) must fail closed.
    dup = copy.deepcopy(manifest)
    dup["releases"][0]["commit_sha"] = COMMIT_NEW
    dup["releases"][0]["status"] = "active"
    dup["releases"][1]["status"] = "revoked"
    with pytest.raises(ValueError, match="duplicate commit_sha"):
        srm.verify_platform_pin(dup, commit_sha=COMMIT_NEW, workflow_path=wf_path, workflow_sha256=wf_digest)

    # Passing an unvalidated manifest claiming unauthorized cutover_permitted must fail closed.
    elevated = copy.deepcopy(manifest)
    elevated["releases"][1]["cutover_permitted"] = True
    with pytest.raises(ValueError, match="cutover_permitted=true"):
        srm.verify_platform_pin(elevated, commit_sha=COMMIT_NEW, workflow_path=wf_path, workflow_sha256=wf_digest)


def test_cli_build_validate_and_verify_round_trip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc_build = srm.main(
        [
            "--build-entry",
            "--root",
            str(REPO_ROOT),
            "--release-id",
            "v1.0.0-canary.9",
            "--commit-sha",
            COMMIT_NEW,
        ]
    )
    assert rc_build == 0
    entry = json.loads(capsys.readouterr().out)
    manifest = {
        "schema": srm.SCHEMA_ID,
        "repository": "koios-ai/ci-platform",
        "maximum_supported_releases": 2,
        "releases": [entry],
    }
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    rc_val = srm.main(["--validate", str(manifest_file)])
    assert rc_val == 0
    val_out = json.loads(capsys.readouterr().out)
    assert val_out["valid"] is True
    assert val_out["supported_releases"] == 1

    rc_ver = srm.main(
        [
            "--verify-checkout",
            str(manifest_file),
            "--root",
            str(REPO_ROOT),
            "--commit-sha",
            COMMIT_NEW,
            "--require-active",
        ]
    )
    assert rc_ver == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["verified"] is True
    assert ver_out["commit_sha"] == COMMIT_NEW

    rc_bad = srm.main(
        [
            "--verify-checkout",
            str(manifest_file),
            "--root",
            str(REPO_ROOT),
            "--commit-sha",
            COMMIT_UNKNOWN,
        ]
    )
    assert rc_bad == 1
    assert "not authenticated" in capsys.readouterr().err


def test_cli_verify_checkout_forwards_custom_schema_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    default_schema = json.loads(srm.DEFAULT_SCHEMA_PATH.read_text(encoding="utf-8"))
    custom_schema = copy.deepcopy(default_schema)
    custom_schema["properties"]["x-custom-audit-note"] = {"type": "string", "minLength": 1}
    custom_schema_file = tmp_path / "custom-schema.json"
    custom_schema_file.write_text(json.dumps(custom_schema, indent=2) + "\n", encoding="utf-8")

    manifest = _sample_manifest()
    manifest["x-custom-audit-note"] = "custom-schema-override"
    manifest_file = tmp_path / "manifest-custom.json"
    manifest_file.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # Default schema rejects the custom property.
    rc_default = srm.main(
        [
            "--verify-checkout",
            str(manifest_file),
            "--root",
            str(REPO_ROOT),
            "--commit-sha",
            COMMIT_NEW,
        ]
    )
    assert rc_default == 1
    assert "schema violation" in capsys.readouterr().err

    # Explicit --schema must be forwarded to both initial load and checkout verification.
    seen_schema_paths: list[Path] = []
    real_load_schema = srm._load_schema

    def spy_load_schema(schema_path: Path = srm.DEFAULT_SCHEMA_PATH) -> dict[str, Any]:
        seen_schema_paths.append(schema_path)
        return real_load_schema(schema_path)

    monkeypatch.setattr(srm, "_load_schema", spy_load_schema)
    rc_custom = srm.main(
        [
            "--verify-checkout",
            str(manifest_file),
            "--root",
            str(REPO_ROOT),
            "--commit-sha",
            COMMIT_NEW,
            "--schema",
            str(custom_schema_file),
            "--require-active",
        ]
    )
    assert rc_custom == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["verified"] is True
    assert ver_out["commit_sha"] == COMMIT_NEW
    assert len(seen_schema_paths) == 1 + len(srm.REQUIRED_MERGE_GATE_WORKFLOWS)
    assert all(path == custom_schema_file for path in seen_schema_paths)

    # Even when DEFAULT_SCHEMA_PATH is unavailable, --verify-checkout --schema succeeds.
    monkeypatch.setattr(srm, "DEFAULT_SCHEMA_PATH", tmp_path / "missing-default-schema.json")
    seen_schema_paths.clear()
    rc_no_default = srm.main(
        [
            "--verify-checkout",
            str(manifest_file),
            "--root",
            str(REPO_ROOT),
            "--commit-sha",
            COMMIT_NEW,
            "--schema",
            str(custom_schema_file),
        ]
    )
    assert rc_no_default == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True
    assert seen_schema_paths == [custom_schema_file] * (1 + len(srm.REQUIRED_MERGE_GATE_WORKFLOWS))


def test_cli_verify_checkout_rejects_when_custom_schema_is_stricter_or_missing(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    manifest = _sample_manifest(max_releases=3)
    manifest_file = tmp_path / "manifest-default-valid.json"
    manifest_file.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # Manifest passes under the default schema.
    rc_default = srm.main(
        [
            "--verify-checkout",
            str(manifest_file),
            "--root",
            str(REPO_ROOT),
            "--commit-sha",
            COMMIT_NEW,
        ]
    )
    assert rc_default == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True

    # A stricter custom schema that rejects what the default schema allows must fail closed.
    strict_schema = json.loads(srm.DEFAULT_SCHEMA_PATH.read_text(encoding="utf-8"))
    strict_schema["properties"]["maximum_supported_releases"]["maximum"] = 2
    strict_schema_file = tmp_path / "strict-schema.json"
    strict_schema_file.write_text(json.dumps(strict_schema, indent=2) + "\n", encoding="utf-8")

    rc_strict = srm.main(
        [
            "--verify-checkout",
            str(manifest_file),
            "--root",
            str(REPO_ROOT),
            "--commit-sha",
            COMMIT_NEW,
            "--schema",
            str(strict_schema_file),
        ]
    )
    assert rc_strict == 1
    assert "schema violation" in capsys.readouterr().err

    # Direct checkout verification also fails closed under the stricter custom schema.
    with pytest.raises(ValueError, match="schema violation"):
        srm.verify_checkout_matches_manifest(
            REPO_ROOT,
            manifest,
            commit_sha=COMMIT_NEW,
            schema_path=strict_schema_file,
        )

    # A missing custom schema never falls back to DEFAULT_SCHEMA_PATH.
    rc_missing = srm.main(
        [
            "--verify-checkout",
            str(manifest_file),
            "--root",
            str(REPO_ROOT),
            "--commit-sha",
            COMMIT_NEW,
            "--schema",
            str(tmp_path / "does-not-exist.schema.json"),
        ]
    )
    assert rc_missing == 1
    assert "missing or unreadable" in capsys.readouterr().err
