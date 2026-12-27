from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "scripts" / "validate_ci_platform_v1.py"


def load_validator() -> ModuleType:
    spec = importlib.util.spec_from_file_location("validate_ci_platform_v1_publication", VALIDATOR)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    scripts = str(ROOT / "scripts")
    sys.path.insert(0, scripts)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(scripts)
    return module


def copy_publication_fixture(tmp_path: Path) -> Path:
    fixture = tmp_path / "platform"
    (fixture / "contract").mkdir(parents=True)
    for relative in (
        "README.md",
        "contract/v1.json",
        "contract/secret-scan-v1.json",
        "contract/public-prerelease-v1.json",
    ):
        target = fixture / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target)
    (fixture / "control.py").write_text("print('safe publication canary')\n", encoding="utf-8")
    manifest_path = fixture / "contract/public-prerelease-v1.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifact_count"], manifest["artifact_tree_sha256"] = load_validator()._publication_tree_attestation(
        fixture
    )
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return fixture


def test_public_prerelease_publication_is_authorized_without_authorizing_cutover() -> None:
    contract = json.loads((ROOT / "contract" / "v1.json").read_text(encoding="utf-8"))
    delivery = contract["x-platform-delivery"]
    assert delivery == {
        "current_required_and_final_workflow_dependency": "cross-repository-checkout",
        "distribution": "sanitized-public-prerelease",
        "public_repository_authorized": True,
        "public_prerelease_publication_permitted": True,
        "hosted_canary_use_only": True,
        "consumer_pin_permitted": False,
        "ruleset_activation_permitted": False,
        "source_history_publication_permitted": False,
        "publication_history": "sanitized-root-snapshot-only",
        "prerelease_manifest": "contract/public-prerelease-v1.json",
        "pat_permitted": False,
    }
    blockers = {item["id"] for item in contract["x-rollout-status"]["blocking_requirements"]}
    assert "private-platform-delivery" not in blockers
    assert "supported-release-manifest" in blockers
    assert contract["x-platform-release-policy"] == {
        "current_head_only": True,
        "staged_rollout_supported": False,
        "arbitrary_historical_sha_permitted": False,
        "public_prerelease_manifest": "contract/public-prerelease-v1.json",
        "public_prerelease_support": "hosted-canaries-only",
        "required_resolution": "protected-supported-release-manifest-with-closed-workflow-and-consumer-file-digests",
    }
    assert contract["x-rollout-status"]["cutover_permitted"] is False
    assert contract["x-rollout-status"]["disposition"] == "NOT READY"

    for path in sorted((ROOT / ".github/workflows").glob("merge-gate*.yml")):
        assert "repository: ${{ job.workflow_repository }}" in path.read_text(encoding="utf-8")


def test_public_prerelease_manifest_binds_the_publishable_runtime_tree() -> None:
    """Catches publishing runtime bytes that are absent from or drift from the canary-only attestation."""
    load_validator().validate_publication_boundary(ROOT)


@pytest.mark.parametrize(
    ("change", "blocker", "reason"),
    [
        ("removed", "same-head-latest-attempt-enforcement", "merge-time identity requirement"),
        ("weakened", "same-head-latest-attempt-enforcement", "merge-time identity requirement"),
        ("duplicated", "same-head-latest-attempt-enforcement", "merge-time identity requirement"),
        ("malformed", "same-head-latest-attempt-enforcement", "merge-time identity requirement"),
        ("weakened", "provider-native-evidence-canaries", "provider recovery requirement"),
    ],
)
def test_publication_requires_independent_merge_identity(
    tmp_path: Path, change: str, blocker: str, reason: str
) -> None:
    """A current tree digest cannot replace the independent merge decision."""
    fixture = copy_publication_fixture(tmp_path)
    path = fixture / "contract/v1.json"
    contract = json.loads(path.read_text(encoding="utf-8"))
    status = contract["x-rollout-status"]
    blockers = status["blocking_requirements"]
    (item,) = (b for b in blockers if b["id"] == blocker)
    if change == "removed":
        blockers.remove(item)
    elif change == "weakened":
        previous, marker, _ = item["requirement"].partition(" Before activation,")
        assert marker
        item["requirement"] = previous
    elif change == "duplicated":
        blockers.append(item.copy())
    else:
        status["blocking_requirements"] = item
    path.write_text(json.dumps(contract), encoding="utf-8", newline="\n")
    validator = load_validator()
    manifest_path = fixture / "contract/public-prerelease-v1.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifact_count"], manifest["artifact_tree_sha256"] = validator._publication_tree_attestation(fixture)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match=reason):
        validator.validate_publication_boundary(fixture)


def test_public_prerelease_manifest_rejects_runtime_drift(tmp_path: Path) -> None:
    """Catches a post-attestation executable edit being treated as an authenticated pre-release."""
    fixture = copy_publication_fixture(tmp_path)
    target = fixture / "control.py"
    target.write_text(target.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")

    with pytest.raises(ValueError, match="digest"):
        load_validator().validate_publication_boundary(fixture)


def test_canonical_archive_passes_while_autocrlf_checkout_fails_closed(tmp_path: Path) -> None:
    """Catches publishing checkout-transformed bytes instead of the canonical Git snapshot."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    safe_archive_command = (
        'git -C "$SANITIZED_SOURCE" -c core.autocrlf=false archive '
        '--format=tar --output="$ARCHIVE_PATH" "$SANITIZED_ROOT_SHA"'
    )
    assert safe_archive_command in readme
    assert "outside the sanitized source tree" in readme.lower()
    assert "autocrlf-transformed checkouts must fail closed" in readme.lower()

    source = tmp_path / "platform"
    (source / "contract").mkdir(parents=True)
    for relative in (
        "README.md",
        "contract/v1.json",
        "contract/secret-scan-v1.json",
        "contract/public-prerelease-v1.json",
    ):
        target = source / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target)
    module = load_validator()
    manifest_path = source / "contract/public-prerelease-v1.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifact_count"], manifest["artifact_tree_sha256"] = module._publication_tree_attestation(source)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    commands = (
        ["git", "init", "--quiet", "--initial-branch=main"],
        ["git", "config", "core.autocrlf", "false"],
        ["git", "config", "user.name", "CI"],
        ["git", "config", "user.email", "ci@example.invalid"],
        ["git", "add", "-A"],
        ["git", "commit", "--quiet", "-m", "canonical public snapshot"],
    )
    for command in commands:
        result = subprocess.run(command, cwd=source, check=False, capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr

    archive = tmp_path / "canonical.tar"
    canonical = tmp_path / "canonical-export"
    canonical.mkdir()
    result = subprocess.run(
        [
            "git",
            "-C",
            str(source),
            "-c",
            "core.autocrlf=false",
            "archive",
            "--format=tar",
            f"--output={archive}",
            "HEAD",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    with tarfile.open(archive, mode="r") as bundle:
        bundle.extractall(canonical, filter="data")

    transformed = tmp_path / "autocrlf-checkout"
    result = subprocess.run(
        ["git", "clone", "--quiet", "--no-checkout", "--local", str(source), str(transformed)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    for command in (
        ["git", "config", "core.autocrlf", "true"],
        ["git", "checkout", "--quiet", "--detach", "HEAD"],
    ):
        result = subprocess.run(command, cwd=transformed, check=False, capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr

    assert b"\r\n" not in (canonical / "README.md").read_bytes()
    assert b"\r\n" in (transformed / "README.md").read_bytes()
    expected = module._publication_tree_attestation(canonical)
    assert module._publication_tree_attestation(transformed) != expected
    module.validate_publication_boundary(canonical)
    with pytest.raises(ValueError, match="artifact count or digest"):
        module.validate_publication_boundary(transformed)


@pytest.mark.parametrize(
    ("parts", "diagnostic"),
    [
        (("AK", "IA", "A" * 16), "aws-access-key"),
        (("-----BE", "GIN PRIVATE ", "KEY-----"), "private-key"),
    ],
)
def test_publication_rejects_every_pinned_secret_class(
    tmp_path: Path,
    parts: tuple[str, ...],
    diagnostic: str,
) -> None:
    """Catches publication scanning only a hand-picked subset of the pinned secret policy."""
    fixture = copy_publication_fixture(tmp_path)
    (fixture / "synthetic-secret.txt").write_text("".join(parts), encoding="utf-8")

    with pytest.raises(ValueError, match=diagnostic):
        load_validator().validate_publication_boundary(fixture)


def test_publication_inventory_rejects_tracked_non_regular_git_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches a Git symlink or gitlink being treated as a regular publication artifact."""
    root = tmp_path / "publication"
    root.mkdir()
    (root / "linked-entry").write_text("safe", encoding="utf-8")
    module = load_validator()

    def fake_run(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        output = b"120000 " + b"a" * 40 + b" 0\tlinked-entry\0" if "--stage" in command else b""
        return subprocess.CompletedProcess(command, 0, output, b"")

    monkeypatch.setattr(module.subprocess, "run", fake_run)

    with pytest.raises(ValueError, match="Git mode"):
        module._publication_files(root)


def test_publication_inventory_rejects_filesystem_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches following a filesystem link and hashing its target bytes."""
    root = tmp_path / "publication"
    root.mkdir()
    candidate = root / "linked-entry"
    candidate.write_text("safe", encoding="utf-8")
    original = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda path: path == candidate or original(path))

    with pytest.raises(ValueError, match="non-symlink"):
        load_validator()._publication_files(root)


def test_publication_inventory_rejects_reparse_point(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches a Windows reparse point that does not present as a normal symlink."""
    root = tmp_path / "publication"
    root.mkdir()
    candidate = root / "reparse-entry"
    candidate.write_text("safe", encoding="utf-8")
    original = Path.lstat
    metadata = candidate.lstat()

    def fake_lstat(path: Path) -> object:
        if path == candidate:
            return SimpleNamespace(st_mode=metadata.st_mode, st_file_attributes=0x400)
        return original(path)

    monkeypatch.setattr(Path, "lstat", fake_lstat)

    with pytest.raises(ValueError, match="reparse"):
        load_validator()._publication_files(root)


def test_publication_inventory_rejects_resolved_escape(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches a regular lexical child resolving through a linked parent outside the root."""
    root = tmp_path / "publication"
    root.mkdir()
    candidate = root / "escaped-entry"
    candidate.write_text("safe", encoding="utf-8")
    outside = tmp_path / "outside-entry"
    outside.write_text("private", encoding="utf-8")
    original = Path.resolve

    def fake_resolve(path: Path, *args: object, **kwargs: object) -> Path:
        if path == candidate:
            return outside
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fake_resolve)

    with pytest.raises(ValueError, match="escapes publication root"):
        load_validator()._publication_files(root)


def test_first_release_scope_classifies_every_open_blocker_once() -> None:
    """Catches a blocker disappearing from both releases when the scope is split."""
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))
    scope = contract["x-first-release"]
    deferred = [item for ids in scope["deferred_to_later_releases"].values() for item in ids]
    open_blockers = [item["id"] for item in contract["x-rollout-status"]["blocking_requirements"]]
    open_blockers += contract["x-merge-gate-v1"]["release_blockers"]

    assert sorted([*scope["required_before_release"], *deferred]) == sorted(open_blockers)
    assert (len(scope["required_before_release"]), len(deferred)) == (18, 18)
    assert scope["review_providers"] == ["codex"]
    # Nothing the first release needs may depend on a service that is gone.
    assert not [
        item for item in scope["required_before_release"] for name in scope["withdrawn_services"] if name in item
    ]
    assert scope["disposition"] == "NOT READY"
    assert scope["required_contexts"] == contract["x-required-contexts"]
    load_validator().validate_first_release_scope(contract)


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        ("x-first-release", "cutover_permitted", True),
        ("x-first-release", "disposition", "READY"),
        ("x-first-release", "profiles", ["python", "critical-ml"]),
        ("x-first-release", "required_contexts", []),
        ("x-first-release", "required_contexts", ["Security / required"]),
        ("x-first-release", "review_providers", []),
        ("x-first-release", "review_providers", ["codex", "coderabbit"]),
        ("x-first-release", "withdrawn_services", ["codecov"]),
        ("x-first-release", "excluded", ["critical-consumers", "dependabot"]),
        ("x-first-release", "excluded", ["critical-consumers", "dependabot", "merge-queue"]),
        ("x-approval-delegation", "delegate", "anyone"),
        ("x-approval-delegation", "decisions", ["release"]),
        ("x-approval-delegation", "each_decision", []),
        ("x-approval-delegation", "conditions", ["required-checks-passed"]),
        ("x-approval-delegation", "not_delegated", []),
        ("x-approval-delegation", "ruleset_targets", ["organization"]),
        ("x-approval-delegation", "admission_limits", []),
        ("x-approval-delegation", "no_new_decision_needed", ["activating-a-ruleset"]),
        ("x-approval-delegation", "removal_and_readback", 1),
        ("x-approval-delegation", "withdrawal", "never"),
        ("x-canary-ruleset-exception", "target", "organization"),
        ("x-canary-ruleset-exception", "maximum_rulesets", 2),
        ("x-canary-ruleset-exception", "creation", "automatic"),
        ("x-canary-ruleset-exception", "consumer_repositories_permitted", True),
        ("x-canary-ruleset-exception", "cutover_evidence", True),
        ("x-pilot-ruleset-exception", "target", "organization"),
        ("x-pilot-ruleset-exception", "authorized_commitment", "0" * 64),
        ("x-pilot-ruleset-exception", "maximum_rulesets", 2),
        ("x-pilot-ruleset-exception", "platform_revision", "main"),
        ("x-pilot-ruleset-exception", "enforcement_order", ["active"]),
        ("x-pilot-ruleset-exception", "activation", "automatic"),
        ("x-pilot-ruleset-exception", "native_ci", "removed"),
        ("x-pilot-ruleset-exception", "other_consumer_repositories_permitted", True),
        ("x-pilot-ruleset-exception", "closes_blockers", ["same-head-latest-attempt-enforcement"]),
        ("x-pilot-ruleset-exception", "cutover_evidence", True),
        ("x-pilot-ruleset-exception", "ends_on", "2099-12-31"),
        # JSON's true and 1.0 equal 1 in Python, but they are not the reviewed value.
        ("x-canary-ruleset-exception", "maximum_rulesets", True),
        ("x-pilot-ruleset-exception", "maximum_rulesets", 1.0),
        ("x-pilot-ruleset-exception", "cutover_evidence", 0),
        ("x-admitted-consumers", "target", "organization"),
        ("x-admitted-consumers", "maximum_repositories", 9),
        ("x-admitted-consumers", "maximum_repositories", False),
        ("x-admitted-consumers", "authorized_commitments", ["0" * 64]),
        ("x-admitted-consumers", "profiles", ["python", "critical-ml"]),
        ("x-admitted-consumers", "critical_consumers", "permitted"),
        ("x-admitted-consumers", "accepted_limits", ["in-process-test-completion"]),
        ("x-admitted-consumers", "maximum_rulesets_per_repository", 2),
        ("x-admitted-consumers", "platform_revision", "main"),
        ("x-admitted-consumers", "enforcement_order", ["active"]),
        ("x-admitted-consumers", "creation", "automatic"),
        ("x-admitted-consumers", "activation", "automatic"),
        ("x-admitted-consumers", "native_ci", "removed"),
        ("x-admitted-consumers", "closes_blockers", ["same-head-latest-attempt-enforcement"]),
        ("x-admitted-consumers", "cutover_evidence", True),
        ("x-admitted-consumers", "ends_on", "2099-12-31"),
    ],
)
def test_first_release_scope_and_ruleset_exceptions_cannot_widen(section: str, field: str, value: object) -> None:
    """Catches scope or ruleset authority growing without a matching audited validator change."""
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))
    contract[section][field] = value

    with pytest.raises(
        ValueError, match=r"first release scope|approval delegation|(canary|pilot) ruleset exception|admitted consumers"
    ):
        load_validator().validate_first_release_scope(contract)


@pytest.mark.parametrize(
    ("admitted", "limits", "message"),
    [
        (["1" * 64], ["pilot", "1" * 64], None),
        (["1" * 64], ["pilot"], None),
        ([], ["pilot", "1" * 64], "neither the pilot nor admitted"),
        (["1" * 64], ["pilot", "2" * 64], "neither the pilot nor admitted"),
        (["1" * 64], ["pilot", "pilot"], "neither the pilot nor admitted"),
        (["1" * 64, "1" * 64], ["pilot"], "repeated or malformed"),
        (["pilot"], ["pilot"], "repeated or malformed"),
        (["1" * 63], ["pilot"], "repeated or malformed"),
    ],
)
def test_an_admission_and_an_accepted_limit_stay_separate(
    monkeypatch: pytest.MonkeyPatch, admitted: list[str], limits: list[str], message: str | None
) -> None:
    """Catches a limit accepted for a repository that nobody admitted, and a repository counted twice."""
    scope = sys.modules[load_validator().validate_first_release_scope.__module__]
    pilot = scope.AUTHORIZED_COMMITMENT
    admitted, limits = ([pilot if item == "pilot" else item for item in values] for values in (admitted, limits))
    monkeypatch.setattr(scope, "ADMITTED_COMMITMENTS", tuple(admitted))
    monkeypatch.setattr(scope, "LIMIT_COMMITMENTS", tuple(limits))
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))
    contract["x-admitted-consumers"].update(maximum_repositories=len(admitted), authorized_commitments=admitted)
    contract["x-first-release"]["accepted_limits"][0]["authorized_commitments"] = limits
    if message is None:
        scope.validate_first_release_scope(contract)
    else:
        with pytest.raises(ValueError, match=message):
            scope.validate_first_release_scope(contract)


@pytest.mark.parametrize("mutation", ["defer", "drop", "unclassified", "duplicate"])
def test_first_release_blockers_cannot_be_moved_or_left_unassigned(mutation: str) -> None:
    """Catches a required proof being deferred, or a new blocker that belongs to no release."""
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))
    scope = contract["x-first-release"]
    release_blockers = contract["x-merge-gate-v1"]["release_blockers"]
    if mutation == "defer":
        scope["deferred_to_later_releases"]["merge-queue"].append(scope["required_before_release"].pop(0))
    elif mutation == "drop":
        scope["required_before_release"].pop()
    elif mutation == "unclassified":
        release_blockers.append("new-unassigned-blocker")
    else:
        release_blockers.append(release_blockers[0])

    with pytest.raises(ValueError, match="release"):
        load_validator().validate_first_release_scope(contract)


def test_the_command_enforces_the_first_release_scope(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Catches the scope check existing without the source gate ever running it."""
    validator = load_validator()

    def reject(contract: dict[str, object]) -> None:
        assert "x-first-release" in contract
        raise ValueError("scope rejected")

    monkeypatch.setattr(validator, "validate_first_release_scope", reject)
    monkeypatch.setattr(sys, "argv", ["validator", "--root", str(ROOT)])
    assert validator.main() == 1
    assert "scope rejected" in capsys.readouterr().err
