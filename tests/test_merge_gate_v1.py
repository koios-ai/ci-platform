from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
from functools import cache
from pathlib import Path
from types import ModuleType

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "scripts" / "validate_ci_platform_v1.py"
OBSERVED_AT = "2026-07-27T12:00:00Z"
PROFILE_WORKFLOWS = {
    "baseline": "merge-gate-v1.yml",
    "python": "merge-gate-python-v1.yml",
    "node": "merge-gate-node-v1.yml",
    "powershell": "merge-gate-powershell-v1.yml",
    "critical-ml": "merge-gate-critical-ml-v1.yml",
}
SOURCE_REPOSITORY = "koios-ai/ci-platform"
SOURCE_REPOSITORY_GUARD = f"github.repository != '{SOURCE_REPOSITORY}'"

REVIEW_JOB_IDS = ("codex-evidence", "findings-resolved")


def profile_workflow_display_name(profile: str) -> str:
    return f"Koios CI / merge gate / {profile}"


@cache
def load_validator() -> ModuleType:
    scripts = str(ROOT / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    spec = importlib.util.spec_from_file_location("validate_ci_platform_v1", VALIDATOR)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_validator(
    root: Path,
    *,
    as_of: str | None = None,
    process_boundary: bool = False,
) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, str(VALIDATOR), "--root", str(root)]
    if as_of is not None:
        command.extend(("--as-of", as_of))
    if process_boundary:
        return subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )

    validator = load_validator()
    try:
        raw_as_of = as_of or validator.dt.datetime.now(validator.dt.UTC).isoformat()
        effective_as_of = validator.dt.datetime.fromisoformat(raw_as_of.replace("Z", "+00:00"))
        if effective_as_of.tzinfo is None:
            raise ValueError("--as-of must include a timezone")
        validator.validate_workflow(root)
        validator.validate_profile_contract(root, as_of=effective_as_of)
        validator.validate_first_release_scope(json.loads((root / "contract/v1.json").read_text(encoding="utf-8")))
        validator.validate_consumer_test_policy_template(root)
        validator.validate_consumer_quality_debt_template(root)
        validator.validate_supported_release_manifest_contract(root)
        validator.validate_runtime_completion_supervisor_contract(root)
        validator.validate_common_security(root)
        validator.validate_quality_map(root)
        validator.validate_publication_boundary(root)
    except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError) as error:
        return subprocess.CompletedProcess(command, 1, "", f"{error}\n")
    return subprocess.CompletedProcess(
        command,
        0,
        "LOCAL STRUCTURAL VALIDATION ONLY: independent hosted/evidence review remains required\n",
        "",
    )


def copy_contract_fixture(tmp_path: Path) -> Path:
    fixture = tmp_path / "platform"
    for relative in (
        ".github/workflows/merge-gate-v1.yml",
        ".github/workflows/merge-gate-python-v1.yml",
        ".github/workflows/merge-gate-node-v1.yml",
        ".github/workflows/merge-gate-powershell-v1.yml",
        ".github/workflows/merge-gate-critical-ml-v1.yml",
        ".github/workflows/continuous-validation.yml",
        "requirements-dev.txt",
        "requirements-dev-linux.lock",
        "contract/v1.json",
        "contract/public-prerelease-v1.json",
        "contract/supported-release-manifest-v1.schema.json",
        "contract/test-policy-v1.schema.json",
        "contract/bandit-v1.ini",
        "contract/coverage-v1.ini",
        "contract/mypy-v1.ini",
        "contract/pytest-v1.ini",
        "contract/ruff-v1.toml",
        "contract/deterministic-quality-v1.json",
        "contract/secret-scan-v1.json",
        "docker/ci-python-runtime.Dockerfile",
        "templates/consumer/.github/ci-platform-test-policy.json",
        "templates/consumer/quality_debt.yml",
        "scripts/run_quality_canaries.py",
        "scripts/merge_gate_policy.py",
        "scripts/profile_runner.py",
        "scripts/generate_merge_gate_profiles.py",
        "scripts/secret_scan.py",
        "scripts/supported_release_manifest.py",
        "scripts/runtime_completion_supervisor.py",
    ):
        source = ROOT / relative
        target = fixture / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    shutil.copytree(ROOT / "tests/canaries/quality", fixture / "tests/canaries/quality")
    shutil.copytree(ROOT / "tests/canaries/secrets", fixture / "tests/canaries/secrets")
    manifest_path = fixture / "contract/public-prerelease-v1.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    artifact_count, artifact_digest = load_validator()._publication_tree_attestation(fixture)
    manifest["artifact_count"] = artifact_count
    manifest["artifact_tree_sha256"] = artifact_digest
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return fixture


def test_validator_accepts_the_shipped_contract(tmp_path: Path) -> None:
    result = run_validator(copy_contract_fixture(tmp_path), process_boundary=True)

    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("raw_template", "expected_error"),
    [
        (
            json.dumps(
                {
                    "version": 1,
                    "test_roots": [],
                    "marker_exclusions": [],
                    "protected_support_files": [],
                    "disabled_plugins": [],
                    "coverage_sources": [],
                    "critical_tests": {
                        "leakage": [],
                        "lineage": [],
                        "model": [],
                        "parity": [],
                        "schema": [],
                    },
                    "unexpected_skip_policy": "fail",
                }
            ),
            "violates schema",
        ),
        (
            json.dumps(
                {
                    "version": 1,
                    "test_roots": [],
                    "marker_exclusions": [],
                    "registered_markers": [],
                    "disabled_plugins": [],
                    "coverage_sources": [],
                    "critical_tests": {
                        "leakage": [],
                        "lineage": [],
                        "model": [],
                        "parity": [],
                        "schema": [],
                    },
                    "unexpected_skip_policy": "fail",
                }
            ),
            "violates schema",
        ),
        (
            json.dumps(
                {
                    "version": True,
                    "test_roots": [],
                    "marker_exclusions": [],
                    "registered_markers": [],
                    "protected_support_files": [],
                    "disabled_plugins": [],
                    "coverage_sources": [],
                    "critical_tests": {
                        "leakage": [],
                        "lineage": [],
                        "model": [],
                        "parity": [],
                        "schema": [],
                    },
                    "unexpected_skip_policy": "fail",
                }
            ),
            "violates schema",
        ),
        (
            json.dumps(
                {
                    "version": 1,
                    "test_roots": [],
                    "marker_exclusions": [],
                    "registered_markers": [],
                    "protected_support_files": [],
                    "disabled_plugins": [],
                    "coverage_sources": [],
                    "critical_tests": {
                        "leakage": [],
                        "lineage": [],
                        "model": [],
                        "parity": [],
                        "schema": [],
                    },
                    "unexpected_skip_policy": "fail",
                    "extra": True,
                }
            ),
            "violates schema",
        ),
        (
            '{"version": 1, "version": 1, "test_roots": [], "marker_exclusions": [], '
            '"registered_markers": [], "protected_support_files": [], "disabled_plugins": [], '
            '"coverage_sources": [], "critical_tests": {"leakage": [], "lineage": [], "model": [], '
            '"parity": [], "schema": []}, "unexpected_skip_policy": "fail"}',
            "duplicate JSON key",
        ),
        (
            '{"version": 1.0, "test_roots": [], "marker_exclusions": [], '
            '"registered_markers": [], "protected_support_files": [], "disabled_plugins": [], '
            '"coverage_sources": [], "critical_tests": {"leakage": [], "lineage": [], "model": [], '
            '"parity": [], "schema": []}, "unexpected_skip_policy": "fail"}',
            "JSON integer 1",
        ),
        (
            json.dumps(
                {
                    "version": 1,
                    "test_roots": [],
                    "marker_exclusions": [],
                    "registered_markers": [],
                    "protected_support_files": [],
                    "disabled_plugins": [],
                    "coverage_sources": [],
                    "critical_tests": {
                        "leakage": [],
                        "lineage": [],
                        "model": [],
                        "parity": [],
                        "schema": [],
                    },
                    "unexpected_skip_policy": "fail",
                    "accepted_limits": [],
                }
            ),
            "accepted_limits",
        ),
        (
            json.dumps(
                {
                    "version": 1,
                    "test_roots": [],
                    "marker_exclusions": [],
                    "registered_markers": [],
                    "protected_support_files": [],
                    "disabled_plugins": [],
                    "coverage_sources": [],
                    "critical_tests": {
                        "leakage": [],
                        "lineage": [],
                        "model": [],
                        "parity": [],
                        "schema": [],
                    },
                    "unexpected_skip_policy": "fail",
                    "accepted_limits": [
                        {
                            "id": "in-process-test-completion",
                            "authorization": "0" * 64,
                        }
                    ],
                }
            ),
            "accepted_limits",
        ),
    ],
)
def test_validator_rejects_invalid_consumer_test_policy_template(
    tmp_path: Path,
    raw_template: str,
    expected_error: str,
) -> None:
    """Catches drift between the consumer policy template, v1 JSON Schema, and strict runtime parser."""
    fixture = copy_contract_fixture(tmp_path)
    (fixture / "templates/consumer/.github/ci-platform-test-policy.json").write_text(
        raw_template + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=expected_error):
        load_validator().validate_consumer_test_policy_template(fixture)


@pytest.mark.parametrize(
    ("raw_yaml", "expected_error"),
    [
        ("", "empty or exceeds"),
        ("coverage: {}\n", "starter schema"),
        (
            "coverage:\n"
            "  global_floor: 50\n"
            "  diff_floor: 95\n"
            "  critical_patch:\n"
            "    target: 95\n"
            "    paths: [src/features/, src/inference/, src/training/, src/validation/, "
            "leakage, lineage, schema, model_registry, prediction]\n",
            "starter schema",
        ),
        (
            "coverage:\n"
            "  global_floor: 49\n"
            "  diff_floor: 95\n"
            "  critical_patch:\n"
            "    target: 95\n"
            "    paths: [src/features/, src/inference/, src/training/, src/validation/, "
            "leakage, lineage, schema, model_registry, prediction]\n"
            "  path_groups: {}\n",
            "global_floor decreased",
        ),
        (
            "coverage:\n"
            "  global_floor: 60\n"
            "  diff_floor: 95\n"
            "  critical_patch:\n"
            "    target: 95\n"
            "    paths: [src/features/, src/inference/, src/training/, src/validation/, "
            "leakage, lineage, schema, model_registry, prediction]\n"
            "  path_groups: {}\n",
            "match evaluate_coverage defaults exactly",
        ),
        (
            "coverage:\n"
            "  global_floor: 50\n"
            "  diff_floor: 94\n"
            "  critical_patch:\n"
            "    target: 95\n"
            "    paths: [src/features/, src/inference/, src/training/, src/validation/, "
            "leakage, lineage, schema, model_registry, prediction]\n"
            "  path_groups: {}\n",
            "diff_floor decreased",
        ),
        (
            "coverage:\n"
            "  global_floor: 50\n"
            "  diff_floor: 95\n"
            "  critical_patch:\n"
            "    target: 94\n"
            "    paths: [src/features/, src/inference/, src/training/, src/validation/, "
            "leakage, lineage, schema, model_registry, prediction]\n"
            "  path_groups: {}\n",
            "critical_patch.target decreased",
        ),
        (
            "coverage:\n"
            "  global_floor: 50\n"
            "  diff_floor: 95\n"
            "  critical_patch:\n"
            "    target: 95\n"
            "    paths: [src/features/, src/inference/, src/training/, src/validation/, "
            "leakage, lineage, schema, model_registry]\n"
            "  path_groups: {}\n",
            "critical_patch.paths removed protected entries",
        ),
        (
            "coverage:\n"
            "  global_floor: 50\n"
            "  diff_floor: 95\n"
            "  critical_patch:\n"
            "    target: 95\n"
            "    paths: [src/features/, src/inference/, src/training/, src/validation/, "
            "leakage, lineage, schema, model_registry, prediction, extra_path]\n"
            "  path_groups: {}\n",
            "match evaluate_coverage defaults exactly",
        ),
        (
            "coverage:\n"
            "  global_floor: 50\n"
            "  global_floor: 60\n"
            "  diff_floor: 95\n"
            "  critical_patch:\n"
            "    target: 95\n"
            "    paths: [src/features/, src/inference/, src/training/, src/validation/, "
            "leakage, lineage, schema, model_registry, prediction]\n"
            "  path_groups: {}\n",
            "repeats a key",
        ),
        (
            "coverage:\n"
            "  global_floor: true\n"
            "  diff_floor: 95\n"
            "  critical_patch:\n"
            "    target: 95\n"
            "    paths: [src/features/, src/inference/, src/training/, src/validation/, "
            "leakage, lineage, schema, model_registry, prediction]\n"
            "  path_groups: {}\n",
            "numeric percentage",
        ),
        (
            "coverage:\n"
            "  global_floor: 50\n"
            "  diff_floor: 95\n"
            "  critical_patch:\n"
            "    target: 95\n"
            "    paths: [src/features/, src/inference/, src/training/, src/validation/, "
            "leakage, lineage, schema, model_registry, prediction]\n"
            "  path_groups:\n"
            "    src/custom: {floor: 50, target: 85}\n",
            "empty path_groups",
        ),
        (
            "coverage:\n"
            "  global_floor: 50\n"
            "  diff_floor: 95\n"
            "  critical_patch:\n"
            "    target: 95\n"
            "    paths: [src/features/, src/inference/, src/training/, src/validation/, "
            "leakage, lineage, schema, model_registry, prediction]\n"
            "  path_groups: {}\n"
            "extra: {}\n",
            "only the coverage section",
        ),
    ],
)
def test_validator_rejects_invalid_consumer_quality_debt_template(
    tmp_path: Path,
    raw_yaml: str,
    expected_error: str,
) -> None:
    """Catches drift, duplicate keys, or floor weakening in templates/consumer/quality_debt.yml."""
    fixture = copy_contract_fixture(tmp_path)
    (fixture / "templates/consumer/quality_debt.yml").write_text(raw_yaml, encoding="utf-8")

    with pytest.raises(ValueError, match=expected_error):
        load_validator().validate_consumer_quality_debt_template(fixture)


def test_validator_rejects_missing_or_symlinked_consumer_quality_debt_template(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = copy_contract_fixture(tmp_path)
    template = fixture / "templates/consumer/quality_debt.yml"
    validator = load_validator()
    original_is_symlink = Path.is_symlink
    with monkeypatch.context() as patch:
        patch.setattr(Path, "is_symlink", lambda self: self == template or original_is_symlink(self))
        with pytest.raises(ValueError, match="missing or not a regular file"):
            validator.validate_consumer_quality_debt_template(fixture)
    with monkeypatch.context() as patch:
        patch.setattr(validator, "_is_reparse_point", lambda _meta: True)
        with pytest.raises(ValueError, match="missing or not a regular file"):
            validator.validate_consumer_quality_debt_template(fixture)
    other = fixture / "templates/consumer/other_quality_debt.yml"
    other.write_bytes(template.read_bytes())
    original_open = validator.os.open
    closed_fds: list[int] = []
    original_close = validator.os.close

    def swapped_open(path: str | Path, flags: int) -> int:
        return original_open(other if Path(path) == template else path, flags)

    def tracking_close(fd: int) -> None:
        closed_fds.append(fd)
        original_close(fd)

    with monkeypatch.context() as patch:
        patch.setattr(validator.os, "open", swapped_open)
        patch.setattr(validator.os, "close", tracking_close)
        with pytest.raises(ValueError, match="missing or not a regular file"):
            validator.validate_consumer_quality_debt_template(fixture)
    assert len(closed_fds) == 1
    template.unlink()
    with pytest.raises(ValueError, match="missing or not a regular file"):
        validator.validate_consumer_quality_debt_template(fixture)


@pytest.mark.parametrize("change", ["second exception", "missing section"])
def test_validator_accepts_only_the_known_contract_sections(tmp_path: Path, change: str) -> None:
    """Catches a wider copy of an exception that no other check would read."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / "contract/v1.json"
    contract = json.loads(path.read_text(encoding="utf-8"))
    if change == "second exception":
        contract["x-pilot-ruleset-exception-2"] = {**contract["x-pilot-ruleset-exception"], "maximum_rulesets": 9}
    else:
        del contract["x-rollout-guards"]
    path.write_text(json.dumps(contract), encoding="utf-8")

    with pytest.raises(ValueError, match="missing or unknown sections"):
        load_validator().validate_profile_contract(fixture)


def test_v1_contract_validator_rejects_an_unowned_quality_class(tmp_path: Path) -> None:
    """Catches a historical Code Quality signal silently becoming native-only."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / "contract/deterministic-quality-v1.json"
    quality_map = json.loads(path.read_text(encoding="utf-8"))
    quality_map["classes"]["wrong-arguments"]["owner"] = "native-only"
    path.write_text(json.dumps(quality_map), encoding="utf-8")

    result = run_validator(fixture, as_of="2026-07-27T13:00:00Z")

    assert result.returncode != 0
    assert "native-only" in result.stderr


def test_in_process_validator_calls_isolate_roots_and_diagnostics(tmp_path: Path) -> None:
    """Catches validator module reuse leaking one mutated fixture into the next."""
    first_root = tmp_path / "first-fixture"
    scripts = first_root / "scripts"
    scripts.mkdir(parents=True)
    (scripts / "merge_gate_policy.py").write_text("", encoding="utf-8")
    (scripts / "profile_runner.py").write_text("", encoding="utf-8")
    first_result = run_validator(
        first_root,
        as_of="2026-07-27T13:00:00Z",
        process_boundary=False,
    )
    assert first_result.returncode != 0
    assert str(first_root) in first_result.stderr.replace("\\\\", "\\")

    second_root = tmp_path / "second-fixture"
    second_root.mkdir()
    second_result = run_validator(
        second_root,
        as_of="2026-07-27T13:00:00Z",
        process_boundary=False,
    )
    assert second_result.returncode != 0
    assert "authoritative merge-gate scripts are missing" in second_result.stderr
    assert str(first_root) not in second_result.stderr

    timezone_result = run_validator(
        first_root,
        as_of="2026-07-27T13:00:00",
        process_boundary=False,
    )
    assert timezone_result.returncode != 0
    assert "timezone" in timezone_result.stderr
    assert str(first_root) not in timezone_result.stderr
    assert str(second_root) not in timezone_result.stderr


def test_platform_validator_cli_has_success_and_diagnostic_failure_boundaries(tmp_path: Path) -> None:
    """Catches an in-process test helper masking the executable CLI contract."""
    help_result = subprocess.run(
        [sys.executable, str(VALIDATOR), "--help"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    assert help_result.returncode == 0
    assert "--root" in help_result.stdout

    failure_result = run_validator(tmp_path / "missing", process_boundary=True)
    assert failure_result.returncode != 0
    assert failure_result.stderr.strip()


def test_deterministic_quality_map_permanently_excludes_github_code_quality() -> None:
    """Catches the replacement map retaining a future Code Quality activation path."""
    quality = json.loads((ROOT / "contract/deterministic-quality-v1.json").read_text(encoding="utf-8"))

    assert quality["github_code_quality"] == {
        "enabled": False,
        "policy": "permanent-exclusion",
        "contexts": [],
        "workflows": [],
        "extensions": [],
        "configurations": [],
        "canaries": [],
        "organization_repository_access_required": "no-repositories",
        "organization_repository_access_enforcement_required": True,
        "reactivation_permitted": False,
    }


def canonical_json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def hosted_state_receipt(surface: str, state: dict[str, object]) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema": "koios-ci/hosted-state-receipt-v1",
        "source": {"organization": "koios-ai", "surface": surface},
        "captured_at": OBSERVED_AT,
        "authentication": {"authenticated": True, "method": "github-api"},
        "reviewer": {"login": "hosted-auditor", "id": 42, "type": "User"},
        "provider": {"name": "GitHub", "domain": "github.com"},
        "state": state,
    }
    payload["sha256"] = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
    return payload


def test_merge_gate_v1_has_only_ruleset_events_and_no_provider_pass_synthesis() -> None:
    """Catches reintroducing filtered triggers or pretending draft/queue AI evidence passed."""
    workflow_path = ROOT / ".github/workflows/merge-gate-v1.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    raw = workflow_path.read_text(encoding="utf-8")

    assert workflow["name"] == profile_workflow_display_name("baseline")
    assert workflow[True] == {"pull_request": None, "merge_group": None}
    assert "provider PASS" not in raw
    assert "merge_gate_policy.py" in raw


def test_merge_gate_v1_binds_one_profile_and_keeps_platform_code_separate_from_target_code() -> None:
    """Catches an untrusted PR selecting a weaker matrix lane or replacing platform validation."""
    workflow_path = ROOT / ".github/workflows/merge-gate-v1.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    jobs = workflow["jobs"]

    assert workflow["env"]["CI_PLATFORM_PROFILE"] == "baseline"
    assert "strategy" not in jobs["deterministic"]
    assert "fast-scope" in jobs["coverage"]["needs"]
    for job_id in ("deterministic", "security", "coverage"):
        checkout = next(step for step in jobs[job_id]["steps"] if step.get("with", {}).get("path") == "platform")
        assert checkout["with"] == {
            "repository": "${{ job.workflow_repository }}",
            "ref": "${{ job.workflow_sha }}",
            "path": "platform",
            "persist-credentials": False,
        }
    raw = workflow_path.read_text(encoding="utf-8")
    assert "job.workflow_file_path" in raw
    assert "job.workflow_ref" in raw
    assert "--workflow-sha '${{ job.workflow_sha }}'" in raw
    assert "compileall" not in raw
    assert "|| true" not in raw
    assert "profile_runner.py --execute" in raw


def test_merge_gate_v1_runs_trusted_policy_and_closed_native_runner_against_exact_target() -> None:
    """Catches Node/PowerShell remaining plan-only or executing platform code from the untrusted target."""
    workflow = yaml.safe_load((ROOT / ".github/workflows/merge-gate-v1.yml").read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    deterministic = jobs["deterministic"]
    target_checkout = next(step for step in deterministic["steps"] if step.get("with", {}).get("path") == "target")
    assert target_checkout["with"] == {
        "ref": "${{ needs.fast-scope.outputs.head_sha }}",
        "fetch-depth": 0,
        "path": "target",
        "persist-credentials": False,
    }
    assert not any(step.get("name") == "Set up pinned Node runtime" for step in deterministic["steps"])
    profile_step = next(step for step in deterministic["steps"] if step.get("name") == "Run deterministic profile")
    assert "if" not in profile_step
    assert "platform/scripts/profile_runner.py --execute" in profile_step["run"]
    assert "--root target" in profile_step["run"]
    assert "--lane deterministic" in profile_step["run"]
    assert "pytest" not in profile_step["run"]
    assert "bandit" not in profile_step["run"]
    runtime = jobs["runtime-evidence"]
    runtime_step = next(
        step
        for step in runtime["steps"]
        if step.get("name") == "Run target only inside constrained digest-pinned containers"
    )
    assert "run_isolated_runtime.py" in runtime_step["run"]
    assert "/var/run/docker.sock" not in json.dumps(runtime)
    verifier = next(
        step
        for step in jobs["coverage"]["steps"]
        if step.get("name") == "Verify bounded provenance and coverage in a fresh job"
    )
    assert "verify_runtime_evidence.py" in verifier["run"]
    assert any(
        step.get("name") == "Fail closed unless the protected base accepts forgeable test completion"
        for step in jobs["coverage"]["steps"]
    )


def test_profile_merge_gates_are_the_only_source_bound_ruleset_candidates() -> None:
    """Catches profile routing relying on runtime properties or an extra competing required gate."""
    candidates: list[str] = []
    expected_names = {profile_workflow_display_name(profile) for profile in PROFILE_WORKFLOWS}
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        events = workflow.get(True, workflow.get("on", {})) if isinstance(workflow, dict) else {}
        if (
            isinstance(events, dict)
            and {"pull_request", "merge_group"} <= set(events)
            and workflow.get("name") in expected_names
        ):
            candidates.append(path.name)
    assert sorted(candidates) == sorted(PROFILE_WORKFLOWS.values())
    for profile, workflow_name in PROFILE_WORKFLOWS.items():
        workflow = yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8"))
        assert workflow["name"] == profile_workflow_display_name(profile)
        assert workflow["env"] == {"CI_PLATFORM_PROFILE": profile}
        assert f"merge-gate-v1-{profile}-" in workflow["concurrency"]["group"]
        assert "env.CI_PLATFORM_PROFILE" not in workflow["concurrency"]["group"]
        assert workflow["jobs"]["merge"]["name"] == "CI / required"


def test_profile_workflows_have_unique_profile_qualified_display_names() -> None:
    """Catches indistinguishable check suites from profile workflows sharing one display name."""
    observed: dict[str, str] = {}
    for profile, workflow_name in PROFILE_WORKFLOWS.items():
        workflow = yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8"))
        observed[profile] = workflow["name"]

    assert observed == {profile: profile_workflow_display_name(profile) for profile in PROFILE_WORKFLOWS}
    assert len(set(observed.values())) == len(PROFILE_WORKFLOWS)


def test_profile_terminal_job_names_are_static_required_contexts() -> None:
    """Catches skipped jobs exposing an unevaluated expression as their hosted check name."""
    for workflow_name in PROFILE_WORKFLOWS.values():
        workflow = yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8"))
        terminal_name = workflow["jobs"]["merge"]["name"]

        assert terminal_name == "CI / required"
        assert "${{" not in terminal_name


def test_ruleset_profile_workflows_never_cancel_in_progress_runs() -> None:
    """Catches unsupported cancellation on organization ruleset workflows."""
    for workflow_name in PROFILE_WORKFLOWS.values():
        workflow = yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8"))

        assert "cancel-in-progress" not in workflow["concurrency"]


def test_profile_workflows_are_deterministically_generated_and_ruleset_targeted_only() -> None:
    """Catches generated profile drift or claims that custom properties become workflow inputs."""
    generator = ROOT / "scripts/generate_merge_gate_profiles.py"
    result = subprocess.run(
        [sys.executable, str(generator), "--root", str(ROOT), "--check"],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))["x-merge-gate-v1"]
    assert contract["profile_workflows"] == {
        profile: f".github/workflows/{workflow}" for profile, workflow in PROFILE_WORKFLOWS.items()
    }
    assert contract["profile_selection"] == {
        "authority": "separate-organization-rulesets",
        "target_filter_template": "props.ci_profile:<profile>",
        "assignment_authority": "explicit-user-specified-only",
        "runtime_custom_property_input": False,
        "one_active_required_workflow_per_repository": True,
        "hosted_readback_required": True,
    }
    assert contract["source_repository_policy"] == {
        "repository": SOURCE_REPOSITORY,
        "profile_workflow_jobs": "source-guarded",
        "consumer_required_context": "CI / required",
        "hosted_profile_workflow_state": "disabled-in-source-repository",
        "hosted_disable_readback_required": True,
        "ruleset_concurrency_cancel_in_progress": False,
        "internal_workflow": ".github/workflows/continuous-validation.yml",
        "internal_job": "Koios CI / source validation",
        "internal_triggers": ["pull_request", "merge_group", "push-main", "schedule"],
    }


def test_all_profile_jobs_are_source_guarded_and_only_consumers_publish_ci_required() -> None:
    """Catches any generated profile self-triggering in the platform source repository."""
    for workflow_name in PROFILE_WORKFLOWS.values():
        workflow = yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8"))
        for job_id, job in workflow["jobs"].items():
            condition = str(job.get("if", ""))
            assert condition == SOURCE_REPOSITORY_GUARD or condition.startswith(f"{SOURCE_REPOSITORY_GUARD} && "), (
                f"{workflow_name}:{job_id} is not source-repository guarded"
            )
            assert "||" not in condition, f"{workflow_name}:{job_id} can bypass the source-repository guard"
        assert workflow["jobs"]["merge"]["name"] == "CI / required"
        assert workflow["jobs"]["merge"]["if"] == f"{SOURCE_REPOSITORY_GUARD} && always()"


def test_validator_rejects_a_missing_source_repository_job_guard(tmp_path: Path) -> None:
    """Catches generator or hand-edit drift that lets one profile job run in the source repository."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / ".github/workflows/merge-gate-v1.yml"
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            f"    if: {SOURCE_REPOSITORY_GUARD}\n",
            "",
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="source repository guard"):
        load_validator().validate_workflow(fixture)


SOURCE_TRIGGER_CASES = [
    ("pull_request", None),
    ("merge_group", None),
    ("push", {"branches": ["main"]}),
    ("schedule", [{"cron": "11 4 * * *"}]),
]


def write_auxiliary_source_workflow(
    fixture: Path,
    *,
    trigger: str,
    event_value: object,
    condition: str | None,
) -> None:
    job: dict[str, object] = {
        "name": "Duplicate source validation",
        "runs-on": "ubuntu-24.04",
        "steps": [{"run": "echo duplicate substantive source gate"}],
    }
    if condition is not None:
        job["if"] = condition
    workflow = {
        "name": "Duplicate source validation",
        "on": {trigger: event_value},
        "permissions": {"contents": "read"},
        "jobs": {"duplicate-source-gate": job},
    }
    path = fixture / ".github/workflows/duplicate-source-validation.yml"
    path.write_text(yaml.safe_dump(workflow, sort_keys=False), encoding="utf-8")


@pytest.mark.parametrize(("trigger", "event_value"), SOURCE_TRIGGER_CASES)
def test_validator_rejects_a_second_substantive_source_gate_for_every_source_trigger(
    tmp_path: Path,
    trigger: str,
    event_value: object,
) -> None:
    """Catches a second internal source gate hiding on any supported source event."""
    fixture = copy_contract_fixture(tmp_path)
    write_auxiliary_source_workflow(
        fixture,
        trigger=trigger,
        event_value=event_value,
        condition=None,
    )

    with pytest.raises(ValueError, match="sole source repository"):
        load_validator().validate_workflow(fixture)


@pytest.mark.parametrize(("trigger", "event_value"), SOURCE_TRIGGER_CASES)
@pytest.mark.parametrize(
    "condition",
    [
        f"{SOURCE_REPOSITORY_GUARD} || true",
        f"{SOURCE_REPOSITORY_GUARD} && always() || true",
        f"true || {SOURCE_REPOSITORY_GUARD}",
        f"${{{{ {SOURCE_REPOSITORY_GUARD} || true }}}}",
    ],
)
def test_validator_rejects_semantic_source_guard_bypasses_on_every_source_trigger(
    tmp_path: Path,
    trigger: str,
    event_value: object,
    condition: str,
) -> None:
    """Catches substring matching accepting an OR-bypass as source suppression."""
    fixture = copy_contract_fixture(tmp_path)
    write_auxiliary_source_workflow(
        fixture,
        trigger=trigger,
        event_value=event_value,
        condition=condition,
    )

    with pytest.raises(ValueError, match="sole source repository"):
        load_validator().validate_workflow(fixture)


@pytest.mark.parametrize(("trigger", "event_value"), SOURCE_TRIGGER_CASES)
@pytest.mark.parametrize(
    "condition",
    [SOURCE_REPOSITORY_GUARD, f"{SOURCE_REPOSITORY_GUARD} && always()"],
)
def test_validator_accepts_exact_source_suppression_on_every_source_trigger(
    tmp_path: Path,
    trigger: str,
    event_value: object,
    condition: str,
) -> None:
    """Preserves exact source suppression for non-internal source-triggered workflows."""
    fixture = copy_contract_fixture(tmp_path)
    write_auxiliary_source_workflow(
        fixture,
        trigger=trigger,
        event_value=event_value,
        condition=condition,
    )

    load_validator().validate_workflow(fixture)


@pytest.mark.parametrize(
    ("events", "permissions", "job", "name", "error"),
    [
        ("workflow_dispatch", {"contents": "read"}, {}, "extra.yml", None),
        ("workflow_dispatch", {}, {"permissions": {"actions": "read"}}, "extra.yml", None),
        ("workflow_dispatch", {"contents": "read"}, {}, "extra.yaml", "must end in .yml"),
        ("pull_request_target", {"contents": "read"}, {}, "extra.yml", "privileged trigger"),
        (["workflow_run"], {"contents": "read"}, {}, "extra.yml", "privileged trigger"),
        ({"workflow_call": None}, {"contents": "read"}, {}, "extra.yml", "privileged trigger"),
        ("workflow_dispatch", None, {}, "extra.yml", "explicitly read-only"),
        ("workflow_dispatch", "write-all", {}, "extra.yml", "explicitly read-only"),
        ("workflow_dispatch", {"checks": "write"}, {}, "extra.yml", "explicitly read-only"),
        ("workflow_dispatch", {}, {"permissions": {"id-token": "write"}}, "extra.yml", "explicitly read-only"),
        ("workflow_dispatch", {}, {"permissions": "write-all"}, "extra.yml", "explicitly read-only"),
        ("workflow_dispatch", {}, {"permissions": None}, "extra.yml", "explicitly read-only"),
    ],
)
def test_validator_accepts_only_read_only_workflows(
    tmp_path: Path, events: object, permissions: object, job: dict[str, object], name: str, error: str | None
) -> None:
    """Catches a write token or a privileged trigger in any spelling and any workflow file."""
    fixture = copy_contract_fixture(tmp_path)
    steps = {"runs-on": "ubuntu-24.04", "steps": [{"run": "echo extra"}]}
    workflow = {"name": "Extra", "on": events, "permissions": permissions, "jobs": {"extra": {**steps, **job}}}
    if permissions is None:
        del workflow["permissions"]
    (fixture / ".github/workflows" / name).write_text(yaml.safe_dump(workflow, sort_keys=False), encoding="utf-8")

    if error is None:
        load_validator().validate_workflow(fixture)
        return
    with pytest.raises(ValueError, match=error):
        load_validator().validate_workflow(fixture)


def test_validator_names_a_yaml_merge_key(tmp_path: Path) -> None:
    fixture = copy_contract_fixture(tmp_path)
    raw = "name: Extra\non: workflow_dispatch\npermissions: &read {contents: read}\njobs: {extra: {<<: *read}}\n"
    (fixture / ".github/workflows/extra.yml").write_text(raw, encoding="utf-8")
    with pytest.raises(ValueError, match=r"merge key \(<<\)"):
        load_validator().validate_workflow(fixture)


@pytest.mark.parametrize(
    "repeated",
    [
        "permissions: {contents: read}\npermissions: {contents: write}",
        "permissions: {contents: read}\non: pull_request_target",
        'permissions: {contents: read}\n"on": pull_request_target',
        "permissions: {contents: write, contents: read}",
    ],
)
def test_validator_rejects_a_repeated_workflow_key(tmp_path: Path, repeated: str) -> None:
    """Catches a harmless second value hiding the first one from the checks."""
    fixture = copy_contract_fixture(tmp_path)
    jobs = "jobs: {extra: {runs-on: ubuntu-24.04, steps: [{run: echo extra}]}}"
    raw = f"name: Extra\non: workflow_dispatch\n{repeated}\n{jobs}\n"
    (fixture / ".github/workflows/extra.yml").write_text(raw, encoding="utf-8")
    with pytest.raises(ValueError, match=r"repeats a key|non-string top-level key"):
        load_validator().validate_workflow(fixture)


@pytest.mark.parametrize("events", ["pull_request", ["merge_group"], ["push"]])
def test_validator_rejects_compact_duplicate_source_trigger_syntax(
    tmp_path: Path,
    events: object,
) -> None:
    """Catches scalar or list event syntax bypassing the sole-source-gate scan."""
    fixture = copy_contract_fixture(tmp_path)
    workflow = {
        "name": "Duplicate compact source validation",
        "on": events,
        "permissions": {"contents": "read"},
        "jobs": {
            "duplicate-source-gate": {
                "runs-on": "ubuntu-24.04",
                "steps": [{"run": "echo duplicate substantive source gate"}],
            }
        },
    }
    path = fixture / ".github/workflows/duplicate-compact-source-validation.yml"
    path.write_text(yaml.safe_dump(workflow, sort_keys=False), encoding="utf-8")

    with pytest.raises(ValueError, match="sole source repository"):
        load_validator().validate_workflow(fixture)


def test_active_profile_terminals_are_the_only_ci_required_publishers(tmp_path: Path) -> None:
    """Catches a second required context, or another owner of the only one."""
    expected_workflows = {profile: f".github/workflows/{workflow}" for profile, workflow in PROFILE_WORKFLOWS.items()}
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))

    owner = {
        "publisher": "organization-required-workflow-terminal",
        "profile_workflows": expected_workflows,
        "job": "merge",
        "required_job": "CI / required",
        "target": "event-head",
        "trusted_metadata_only": False,
    }
    assert contract["x-required-contexts"] == ["CI / required"]
    assert contract["x-context-owners"] == {"CI / required": owner}

    fixture = copy_contract_fixture(tmp_path)
    path = fixture / "contract/v1.json"
    mutations: tuple[dict[str, object], ...] = (
        {"x-context-owners": {"CI / required": {**owner, "publisher": "workflow"}}},
        {"x-context-owners": {"CI / required": owner, "AI / other": owner}},
        {"x-required-contexts": ["CI / required", "AI / other"]},
    )
    for mutation in mutations:
        path.write_text(json.dumps({**contract, **mutation}), encoding="utf-8")
        with pytest.raises(ValueError, match="CI / required is not the only required context"):
            load_validator().validate_profile_contract(fixture)


def test_final_candidate_blocks_false_and_allows_true_without_inverting_admission() -> None:
    """Catches admitted=true failing or heavy jobs running after false final admission."""
    for workflow_name in PROFILE_WORKFLOWS.values():
        workflow = yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8"))
        final = workflow["jobs"]["final-candidate"]
        step = final["steps"][0]
        assert "if [[ '${{ needs.fast-scope.outputs.admitted }}' != 'true' ]]" in step["run"]
        assert "exit 1" in step["run"]
        for job_id in ("deterministic", "security", "coverage", "codex-evidence"):
            job = workflow["jobs"][job_id]
            assert "final-candidate" in job["needs"]
            assert "needs.final-candidate.result == 'success'" in job["if"]
            assert "needs.final-candidate.outputs.admitted == 'true'" in job["if"]


@pytest.mark.skipif(sys.platform == "win32", reason="runs the job's own bash step")
@pytest.mark.parametrize(
    ("admitted", "draft", "attempt", "passes"),
    [
        ("true", "false", "1", True),
        ("true", "true", "2", True),
        ("true", "true", "1", False),
        ("true", "", "1", False),
        ("false", "false", "1", False),
        ("false", "true", "2", False),
        ("", "false", "2", False),
    ],
)
def test_admission_stops_only_the_first_attempt_of_a_draft(
    admitted: str, draft: str, attempt: str, passes: bool
) -> None:
    """Catches a draft spending the heavy lanes, or a re-run that could never finish it."""
    values = {
        "needs.fast-scope.outputs.admitted": admitted,
        "needs.fast-scope.outputs.blocker": "example",
        "needs.fast-scope.outputs.draft": draft,
        "github.run_attempt": attempt,
    }
    for workflow_name in PROFILE_WORKFLOWS.values():
        jobs = yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8"))["jobs"]
        script = jobs["final-candidate"]["steps"][0]["run"]
        for name, value in values.items():
            script = script.replace("${{ " + name + " }}", value)
        assert "${{" not in script
        result = subprocess.run(["bash", "-e", "-c", script], capture_output=True, text=True, check=False)
        assert (result.returncode == 0) is passes


@pytest.mark.skipif(sys.platform == "win32", reason="runs the job's own bash step")
@pytest.mark.parametrize("result", ["skipped", "failure", "cancelled", ""])
def test_terminal_job_needs_every_lane_to_have_succeeded(result: str) -> None:
    """Catches a stopped draft or a job without a runner ending in a green required context."""
    jobs = yaml.safe_load((ROOT / ".github/workflows/merge-gate-python-v1.yml").read_text(encoding="utf-8"))["jobs"]
    terminal = jobs["merge"]

    def passes(results: dict[str, str]) -> bool:
        script = terminal["steps"][0]["run"].replace("${{ needs.final-candidate.outputs.admitted }}", "true")
        for job_id, value in results.items():
            script = script.replace("${{ needs." + job_id + ".result }}", value)
        assert "${{" not in script
        return subprocess.run(["bash", "-e", "-c", script], capture_output=True, check=False).returncode == 0

    success = dict.fromkeys(terminal["needs"], "success")
    assert passes(success)
    for job_id in terminal["needs"]:
        assert not passes({**success, job_id: result})


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ("attempt", "admission differs"),
        ("no-stop", "admission differs"),
        ("draft-output", "authoritative scope"),
        ("docker-lane", "unexpected runner"),
        ("small-job", "unexpected runner"),
    ],
)
def test_validator_pins_the_draft_stop_and_the_runners(mutation: str, message: str) -> None:
    """Catches a draft that skips the stop as a success, or target code on the shared small runner."""
    validator = load_validator()
    jobs = yaml.safe_load((ROOT / ".github/workflows/merge-gate-python-v1.yml").read_text(encoding="utf-8"))["jobs"]
    validator._check_admission(jobs)
    step = jobs["final-candidate"]["steps"][0]
    if mutation == "attempt":
        step["run"] = step["run"].replace("== '1'", "== '2'")
    elif mutation == "no-stop":
        step["if"] = "needs.fast-scope.outputs.draft == 'false'"
    elif mutation == "draft-output":
        jobs["fast-scope"]["outputs"]["draft"] = "false"
    elif mutation == "docker-lane":
        jobs["runtime-evidence"]["runs-on"] = "ubuntu-slim"
    else:
        jobs["merge"]["runs-on"] = "ubuntu-latest"
    with pytest.raises(ValueError, match=message):
        validator._check_admission(jobs)


def test_non_final_candidates_cannot_launch_profile_commands() -> None:
    """Catches draft/initial runs escaping the bounded deterministic-plus-secret fast lane."""
    for workflow_name in PROFILE_WORKFLOWS.values():
        workflow = yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8"))
        jobs = workflow["jobs"]
        scope_commands = "\n".join(str(step.get("run", "")) for step in jobs["fast-scope"]["steps"])
        assert "profile_runner.py" not in scope_commands
        assert "pip install" not in scope_commands
        fast = jobs["fast-deterministic"]
        fast_commands = "\n".join(str(step.get("run", "")) for step in fast["steps"])
        assert fast["needs"] == "fast-scope"
        assert fast["if"] == f"{SOURCE_REPOSITORY_GUARD} && needs.fast-scope.result == 'success'"
        assert "profile_runner.py --execute" in fast_commands
        assert "--lane deterministic" in fast_commands
        assert "secret_scan.py" in fast_commands
        assert "--require-hashes" in fast_commands
        assert "platform/requirements-dev-linux.lock" in fast_commands
        assert "target/requirements" not in fast_commands
        assert "run_isolated_runtime.py" not in fast_commands
        assert "run_test_policy.py" not in fast_commands
        assert "bandit" not in fast_commands
        assert "pip-audit" not in fast_commands
        for job_id in (
            "deterministic",
            "security",
            "runtime-evidence",
            "coverage",
            "codex-evidence",
            "findings-resolved",
        ):
            job = workflow["jobs"][job_id]
            assert "final-candidate" in job["needs"]
            assert "needs.final-candidate.result == 'success'" in job["if"]
            assert "needs.final-candidate.outputs.admitted == 'true'" in job["if"]


def test_v1_contract_validator_rejects_heavy_work_smuggled_into_the_fast_lane(tmp_path: Path) -> None:
    """Catches a non-final run acquiring a heavyweight or target-dependency command."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / ".github/workflows/merge-gate-v1.yml"
    raw = path.read_text(encoding="utf-8")
    marker = (
        'echo "Affected-test execution remains non-authoritative until candidate code '
        'cannot forge completion evidence." >&2'
    )
    raw = raw.replace(
        marker,
        f"python -m bandit -r target\n          {marker}",
    )
    path.write_text(raw, encoding="utf-8")

    with pytest.raises(ValueError, match="fast deterministic lane"):
        load_validator().validate_workflow(fixture)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("--reader codex\n", "--reader codex || true\n", "closed read-only review reader"),
        ("      pull-requests: read\n", "      pull-requests: write\n", "closed read-only review reader"),
        (
            "needs.coverage.result == 'success' && needs.codex-evidence",
            "needs.codex-evidence",
            "closed read-only review reader",
        ),
        (
            "--reader codex\n          python -I -B platform/scripts/review_evidence.py --reader threads",
            "--reader threads",
            "closed read-only review reader",
        ),
        (
            "          BASE_SHA: ${{ needs.fast-scope.outputs.base_sha }}\n        run: >-\n"
            "          python platform/scripts/profile_runner.py --execute\n"
            '          --profile "$CI_PROFILE" --lane security',
            "          BASE_SHA: ${{ needs.fast-scope.outputs.base_sha }}\n"
            "          TOKEN: ${{ github.token }}\n        run: >-\n"
            "          python platform/scripts/profile_runner.py --execute\n"
            '          --profile "$CI_PROFILE" --lane security',
            "forbidden capability: github.token",
        ),
        (
            "        if: needs.fast-scope.outputs.profile != 'python'\n",
            "        if: false\n",
            "fast deterministic lane",
        ),
    ],
)
def test_v1_contract_validator_pins_the_review_readers(tmp_path: Path, old: str, new: str, message: str) -> None:
    """Catches a review job that swallows a failure, skips a recheck, or a token leaking to another lane."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / ".github/workflows/merge-gate-v1.yml"
    raw = path.read_text(encoding="utf-8")
    assert old in raw
    path.write_text(raw.replace(old, new, 1), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_validator().validate_workflow(fixture)


def test_review_jobs_run_last_with_read_only_access_and_no_target_checkout() -> None:
    """Catches reviews deciding before the quality lanes or target code meeting the job token."""
    for workflow_name in PROFILE_WORKFLOWS.values():
        jobs = yaml.safe_load((ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8"))["jobs"]
        for job_id in REVIEW_JOB_IDS:
            job = jobs[job_id]
            assert {"deterministic", "security", "runtime-evidence", "coverage"} <= set(job["needs"])
            assert set(job["permissions"].values()) == {"read"}
            assert "outputs.head_sha" not in json.dumps(job["steps"])
        for job_id, job in jobs.items():
            assert ("github.token" in json.dumps(job)) == (job_id in REVIEW_JOB_IDS)


@pytest.mark.parametrize("mutation", ["missing-result", "weak-result", "inverted-admission"])
def test_v1_contract_validator_requires_closed_terminal_merge_aggregation(
    tmp_path: Path,
    mutation: str,
) -> None:
    """Catches a stable terminal context accepting any non-success lane or admitted=false."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / ".github/workflows/merge-gate-v1.yml"
    raw = path.read_text(encoding="utf-8")
    if mutation == "missing-result":
        raw = raw.replace("          test '${{ needs.security.result }}' = success\n", "")
    elif mutation == "weak-result":
        raw = raw.replace(
            "          test '${{ needs.security.result }}' = success",
            "          test '${{ needs.security.result }}' != failure",
        )
    else:
        raw = raw.replace(
            "          test '${{ needs.final-candidate.outputs.admitted }}' = true",
            "          test '${{ needs.final-candidate.outputs.admitted }}' = false",
        )
    path.write_text(raw, encoding="utf-8")

    with pytest.raises(ValueError, match="terminal gate aggregation"):
        load_validator().validate_workflow(fixture)


def test_all_profile_execution_lanes_are_real_or_explicitly_not_applicable() -> None:
    """Catches target runtime diagnostics becoming authoritative before the supervisor canary."""
    for profile, workflow_name in PROFILE_WORKFLOWS.items():
        raw = (ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8")
        workflow = yaml.safe_load(raw)
        deterministic = workflow["jobs"]["deterministic"]
        runner = next(step for step in deterministic["steps"] if step.get("name") == "Run deterministic profile")
        assert "profile_runner.py --execute" in runner["run"]
        assert "--lane deterministic" in runner["run"]
        assert "consumer-profile-owner-execution-canary blocks" not in raw
        security = workflow["jobs"]["security"]
        required = next(step for step in security["steps"] if step.get("name") == "Run required security profile")
        not_applicable = next(
            step for step in security["steps"] if step.get("name") == "Record explicit security not-applicable"
        )
        assert "--lane security" in required["run"]
        # The scan reads the test folders from the protected base.
        assert '--base-sha "$BASE_SHA"' in required["run"]
        assert required["env"]["BASE_SHA"] == "${{ needs.fast-scope.outputs.base_sha }}"
        assert "not-applicable" in not_applicable["run"]
        assert "run_isolated_runtime.py" in raw
        assert "verify_runtime_evidence.py" in raw
        assert "Fail closed unless the protected base accepts forgeable test completion" in raw
        if profile in {"node", "powershell"}:
            assert "python -m pytest" not in raw
            assert "python -m bandit" not in raw


def test_continuous_validation_provisions_pinned_runtime_and_dependencies() -> None:
    """Catches source development losing its one distinct, pinned validation workflow."""
    workflow = yaml.safe_load((ROOT / ".github/workflows/continuous-validation.yml").read_text(encoding="utf-8"))
    events = workflow.get(True, workflow.get("on", {}))
    assert set(events) == {"pull_request", "merge_group", "push", "schedule"}
    assert events["pull_request"] is None
    assert events["merge_group"] is None
    assert events["push"] == {"branches": ["main"]}
    assert workflow["name"] == "Koios CI / continuous validation"
    assert workflow["concurrency"] == {
        "group": (
            "continuous-validation-${{ github.repository_id }}-${{ github.event_name }}-${{ "
            "github.event_name == 'pull_request' && github.event.pull_request.number || github.run_id }}"
        ),
        "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
    }

    def expected_concurrency(event_name: str, *, pull_request_number: int, run_id: int) -> tuple[str, bool]:
        identity = pull_request_number if event_name == "pull_request" else run_id
        return f"continuous-validation-42-{event_name}-{identity}", event_name == "pull_request"

    assert expected_concurrency("pull_request", pull_request_number=17, run_id=100) == expected_concurrency(
        "pull_request", pull_request_number=17, run_id=101
    )
    non_pull_request = {
        expected_concurrency(event_name, pull_request_number=17, run_id=run_id)
        for event_name, run_id in (
            ("merge_group", 200),
            ("merge_group", 201),
            ("push", 200),
            ("push", 201),
            ("schedule", 200),
            ("schedule", 201),
        )
    }
    assert len(non_pull_request) == 6
    assert all(cancel_in_progress is False for _, cancel_in_progress in non_pull_request)
    assert workflow["jobs"]["validation"]["name"] == "Koios CI / source validation"
    assert all(job.get("name") != "CI / required" for job in workflow["jobs"].values())
    source_capable_workflows: list[str] = []
    source_triggers = {"pull_request", "merge_group", "push", "schedule"}
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        candidate = yaml.safe_load(path.read_text(encoding="utf-8"))
        candidate_events = candidate.get(True, candidate.get("on", {})) if isinstance(candidate, dict) else {}
        if not isinstance(candidate_events, dict) or not source_triggers & set(candidate_events):
            continue
        if path.name == "continuous-validation.yml":
            source_capable_workflows.append(path.name)
            continue
        candidate_jobs = candidate.get("jobs", {})
        if any(
            not (
                str(job.get("if", "")) == SOURCE_REPOSITORY_GUARD
                or (
                    str(job.get("if", "")).startswith(f"{SOURCE_REPOSITORY_GUARD} && ")
                    and "||" not in str(job.get("if", ""))
                )
            )
            for job in candidate_jobs.values()
            if isinstance(job, dict)
        ):
            source_capable_workflows.append(path.name)
    assert source_capable_workflows == ["continuous-validation.yml"]
    steps = workflow["jobs"]["validation"]["steps"]
    python_setup = next(step for step in steps if step.get("name") == "Set up pinned Python")
    assert python_setup["uses"] == "actions/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97"
    assert python_setup["with"]["python-version"] == "3.12.13"
    install = next(step for step in steps if step.get("name") == "Install pinned validation dependencies")
    assert "--require-hashes" in install["run"]
    assert "requirements-dev-linux.lock" in install["run"]
    integrity = next(step for step in steps if step.get("name") == "Verify validation dependency integrity")
    assert "pip check" in integrity["run"]
    validate = next(step for step in steps if step.get("name") == "Validate immutable platform contract")
    assert validate["run"] == "python scripts/validate_ci_platform_v1.py --root ."
    generator = next(step for step in steps if step.get("name") == "Reject generated workflow drift")
    assert "generate_merge_gate_profiles.py --root . --check" in generator["run"]
    ruff_check = next(step for step in steps if step.get("name") == "Lint platform source")
    assert ruff_check["run"] == "python -m ruff check . --no-cache"
    ruff_format = next(step for step in steps if step.get("name") == "Check platform formatting")
    assert ruff_format["run"] == "python -m ruff format --check . --no-cache"
    mypy = next(step for step in steps if step.get("name") == "Type-check all platform scripts")
    assert mypy["run"] == "python -m mypy scripts --ignore-missing-imports"
    pytest_steps = [step for step in steps if str(step.get("name", "")).startswith("Test platform with plugins")]
    assert len(pytest_steps) == 2
    by_name = {step["name"]: step for step in pytest_steps}
    assert by_name["Test platform with plugins auto-loaded"]["run"] == (
        'python -B -m pytest tests -q -n 2 -k "not test_complete_platform_suite_runs_in_each_plugin_mode"'
    )
    assert by_name["Test platform with plugins disabled"]["run"] == (
        "python -B -m pytest tests -q -p xdist.plugin -n 2 "
        '-k "not test_complete_platform_suite_runs_in_each_plugin_mode"'
    )
    assert "env" not in by_name["Test platform with plugins auto-loaded"]
    assert by_name["Test platform with plugins disabled"]["env"] == {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}


@pytest.mark.parametrize(
    "forbidden",
    [
        "${{ job.workflow_sha }}",
        "${{ runner.temp }}/evidence",
        "${{job.workflow_sha}}",
        "${{  runner.temp }}",
        "${{ job['workflow_sha'] }}",
        '${{ runner["temp"] }}',
        "${{ job [ 'workflow_sha' ] }}",
        "${{ JOB.workflow_sha }}",
        "${{ format('{0}', runner.temp) }}",
        "${{ format('{{literal}} {0}', runner.temp) }}",
        "${{ github.actor != '' && job['workflow_sha'] }}",
        "${{ toJSON(runner) }}",
        "${{ toJSON(job) }}",
        "${{\n  format('{0}', runner.temp)\n}}",
    ],
)
def test_validator_rejects_job_env_contexts_unavailable_at_job_scope(tmp_path: Path, forbidden: str) -> None:
    """Catches a workflow GitHub rejects before creating any job."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / ".github/workflows/continuous-validation.yml"
    raw = path.read_text(encoding="utf-8")
    if "\n" in forbidden:
        serialized_value = "      FORBIDDEN_CONTEXT: |-\n" + "".join(
            f"        {line}\n" for line in forbidden.splitlines()
        )
    else:
        serialized_value = "      FORBIDDEN_CONTEXT: " + forbidden + "\n"
    raw = raw.replace(
        "    name: Koios CI / source validation\n",
        "    name: Koios CI / source validation\n    env:\n" + serialized_value,
        1,
    )
    path.write_text(raw, encoding="utf-8")

    with pytest.raises(ValueError, match="unavailable at job-level env scope"):
        load_validator().validate_workflow(fixture)


@pytest.mark.parametrize(
    "allowed",
    [
        "${{ vars.runner.temp }}",
        "${{ 'runner.temp' }}",
        "${{ format('runner.temp') }}",
        "${{ contains('prefix runner.temp', vars.value) }}",
        "${{ contains('it''s job.workflow_sha', vars.value) }}",
    ],
)
def test_validator_allows_non_root_job_runner_text_in_job_env(tmp_path: Path, allowed: str) -> None:
    """Distinguishes unavailable root contexts from properties and quoted text."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / ".github/workflows/continuous-validation.yml"
    raw = path.read_text(encoding="utf-8").replace(
        "    name: Koios CI / source validation\n",
        f"    name: Koios CI / source validation\n    env:\n      ALLOWED_CONTEXT_TEXT: {allowed}\n",
        1,
    )
    path.write_text(raw, encoding="utf-8")

    load_validator().validate_workflow(fixture)


@pytest.mark.parametrize("filename", ["continuous-validation.yml", "merge-gate-v1.yml"])
def test_validator_rejects_unhashed_install(tmp_path: Path, filename: str) -> None:
    fixture = copy_contract_fixture(tmp_path)
    workflow = fixture / ".github/workflows" / filename
    workflow.write_text(workflow.read_text(encoding="utf-8").replace("--require-hashes ", "", 1), encoding="utf-8")
    with pytest.raises(ValueError, match=r"pinned structural runtime|locked platform toolchain"):
        load_validator().validate_workflow(fixture)


@pytest.mark.parametrize("mutation", ["duplicate", "missing", "no_hash", "wrong_version", "extra_source"])
def test_validator_rejects_invalid_wheel_lock(tmp_path: Path, mutation: str) -> None:
    fixture = copy_contract_fixture(tmp_path)
    lock = fixture / "requirements-dev-linux.lock"
    lines = lock.read_text(encoding="utf-8").splitlines()
    pin = next(line for line in lines if line.startswith("pytest=="))
    lines.remove(pin)
    lines.extend(
        {
            "duplicate": [pin, pin],
            "missing": [],
            "no_hash": [pin.split()[0]],
            "wrong_version": ["pytest==0.0.1 " + pin.split()[1]],
            "extra_source": [pin, "--find-links ./local"],
        }[mutation]
    )
    lock.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="platform wheel"):
        load_validator().validate_toolchain_lock(fixture)


def test_v1_validator_rejects_a_floating_control_plane_python_minor(tmp_path: Path) -> None:
    """Catches setup-python silently resolving a newer patch in admission jobs."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / ".github/workflows/merge-gate-v1.yml"
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            'python-version: "3.12.13"',
            'python-version: "3.12"',
            1,
        ),
        encoding="utf-8",
    )

    result = run_validator(fixture)

    assert result.returncode != 0
    assert "Python patch version" in result.stderr


def test_v1_contract_keeps_merge_gate_release_explicitly_not_ready() -> None:
    """Catches a local workflow shape being misrepresented as hosted admission proof."""
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))

    assert contract["x-merge-gate-v1"] == {
        "profile_workflows": {
            profile: f".github/workflows/{workflow}" for profile, workflow in PROFILE_WORKFLOWS.items()
        },
        "profiles": ["baseline", "python", "node", "powershell", "critical-ml"],
        "profile_selection": {
            "authority": "separate-organization-rulesets",
            "target_filter_template": "props.ci_profile:<profile>",
            "assignment_authority": "explicit-user-specified-only",
            "runtime_custom_property_input": False,
            "one_active_required_workflow_per_repository": True,
            "hosted_readback_required": True,
        },
        "source_repository_policy": {
            "repository": SOURCE_REPOSITORY,
            "profile_workflow_jobs": "source-guarded",
            "consumer_required_context": "CI / required",
            "hosted_profile_workflow_state": "disabled-in-source-repository",
            "hosted_disable_readback_required": True,
            "ruleset_concurrency_cancel_in_progress": False,
            "internal_workflow": ".github/workflows/continuous-validation.yml",
            "internal_job": "Koios CI / source validation",
            "internal_triggers": ["pull_request", "merge_group", "push-main", "schedule"],
        },
        "profile_property": {
            "name": "ci_profile",
            "owner": "organization",
            "type": "single_select",
            "required": True,
            "assignment_mode": "explicit-user-specified",
            "default_value": None,
            "inheritance_permitted": False,
            "empty_value_permitted": False,
            "allowed_values": ["baseline", "python", "node", "powershell", "critical-ml"],
            "repository_actor_updates": False,
        },
        "profile_rulesets": [
            {
                "name": f"Koios CI / {profile} merge gate",
                "branch_target": "~DEFAULT_BRANCH",
                "target_filter": f"props.ci_profile:{profile}",
                "required_workflow": f".github/workflows/{workflow}",
                "required_job": "CI / required",
            }
            for profile, workflow in PROFILE_WORKFLOWS.items()
        ],
        "terminal_job": {"id": "merge", "name": "CI / required"},
        "common_security": {
            "status": "required-all-profiles",
            "tool": "scripts/secret_scan.py",
            "tool_version": "1.0.0",
            "config": "contract/secret-scan-v1.json",
            "config_sha256": "19f447a775d4f15bf6a4f5be044d1a258166af06c3d253ca4a0b6122a740eb5c",
            "positive_canary": "tests/canaries/secrets/pass.txt",
            "negative_canary_parts": [
                "tests/canaries/secrets/token-prefix.txt",
                "tests/canaries/secrets/token-suffix.txt",
            ],
            "negative_exit": 2,
            "target_scope": "git-tracked-files",
            "target_code_execution": False,
        },
        "policy_model": "scripts/merge_gate_policy.py",
        "review_evidence": {
            "reader": "scripts/review_evidence.py",
            "jobs": ["codex-evidence", "findings-resolved"],
            "runs_after": ["deterministic", "security", "runtime-evidence", "coverage"],
            "token_access": "read-only",
            "codex": "completed-app-summary-state-without-findings-for-exact-head",
            "unresolved_threads": 0,
            "summary_edited_by_others": "blocked",
            "same_head_in_another_open_pull_request": "blocked",
            "platform_workflow": "exactly-one-organization-rule-pinned-to-the-running-commit",
            "caller_supplied_results": "rejected",
            "final_attempt": "re-run-failed-jobs-of-the-newest-run-for-the-same-head",
            "hosted_verification": "not-run",
        },
        "profile_runner": "scripts/profile_runner.py --execute --lane <lane>",
        "legacy_v1_candidates": [],
        "local_validation_authority": "structural-only-non-authoritative",
        "release_status": "NOT READY",
        "release_blockers": [
            "platform-source-profile-workflows-disabled-readback",
            "profile-ruleset-hosted-readback",
            "draft-to-ready-hosted-rerun-canary",
            "merge-group-ai-mapping-canary",
            "provider-native-exact-head-canaries",
            "deepsource-retain-or-replace-dispositions-and-ai-review-disabled-readback",
            "untrusted-runtime-evidence-hosted-canary",
            "runtime-output-bounded-supervisor-hosted-canary",
            "protected-affected-test-supervisor-canary",
            "mypy-adoption-ratchet-hosted-canary",
            "first-critical-consumer-test-policy-v1-migration",
            "first-critical-consumer-python-manifest-v1-migration",
            "coderabbit-cost-controls-hosted-readback",
            "codex-cost-controls-hosted-readback",
            "deepsource-ai-cost-controls-hosted-readback",
            "trusted-same-run-source-attestation-adapter-wiring",
            "complete-graphql-equivalent-review-thread-resolution-readback",
            "immutable-workflow-promoter-identities",
            "exact-label-invalidation-same-sha-lifecycle-controller",
            "complete-same-pr-head-run-inventory-no-newer-failure",
            "github-native-transactional-single-flight-across-hosted-runners",
            "github-code-quality-org-no-repositories-enforced-readback",
            "github-code-quality-billing-cessation-readback",
            "node-corepack-manager-artifact-digests",
            "powershell-pester-artifact-digest",
            "node-test-manifest-protected-base-comparison",
            "consumer-test-policy-template-required-fields",
            "hash-locked-platform-toolchain-or-digest-pinned-image",
        ],
    }


def test_v1_contract_closes_ai_cost_controls_and_future_dependabot_exemption() -> None:
    """Catches paid-provider overage or a sender/head-unbound future bot exemption."""
    contract = json.loads((ROOT / "contract/v1.json").read_text(encoding="utf-8"))
    assert contract["x-codex-policy"] == {
        "review_cadence": "exact-head-final-only",
        "provider_pass_requires_exact_head": True,
        "purchased_credits_enabled": False,
        "automatic_credit_reload": False,
        "usage_overage_permitted": False,
        "quota_exhaustion": "fail-closed-wait-no-provider-pass",
        "hosted_readback_required": True,
    }
    assert contract["x-github-code-quality-policy"] == {
        "state": "disabled",
        "policy": "permanent-exclusion",
        "observed_control": "Enable Code Quality",
        "context_present": False,
        "configuration_present": False,
        "canary_present": False,
        "organization_repository_access_required": "no-repositories",
        "organization_repository_access_enforcement_required": True,
        "organization_repository_access_receipt": None,
        "billing_cessation_receipt": None,
        "reactivation_permitted": False,
        "replacement": "contract/deterministic-quality-v1.json",
        "observed_on": "2026-07-27",
    }
    assert contract["x-platform-toolchain-integrity"] == {
        "control_plane_python": "3.12.13",
        "requirements_file": "requirements-dev.txt",
        "requirements_state": "linux-wheel-lock-hosted-unverified",
        "linux_lockfile": "requirements-dev-linux.lock",
        "immutable_supply_chain_proven": False,
        "required_resolution": [
            "hash-locked-requirements-with-require-hashes",
            "digest-pinned-prebuilt-control-plane-image",
        ],
    }
    assert contract["x-dependabot-policy"]["paid_ai_exemption_active"] is False
    assert contract["x-dependabot-policy"]["future_exemption_binding_required"] == {
        "pull_request_actor": "dependabot[bot]-exact-app-identity",
        "event_sender": "dependabot[bot]-exact-app-identity",
        "event_name": "pull_request",
        "repository": "same-repository-id-and-full-name",
        "pull_request_number": "exact-current-pull-request",
        "head_sha": "exact-current-head",
        "base_sha": "exact-current-base",
        "changed_paths": "dependency-only-full-copy-rename-delete-proof",
    }


def test_valid_code_quality_receipts_can_close_only_their_release_blockers(tmp_path: Path) -> None:
    """Catches permanently-null evidence slots that make billing/access closure unrepresentable."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / "contract/v1.json"
    contract = json.loads(path.read_text(encoding="utf-8"))
    policy = contract["x-github-code-quality-policy"]
    policy["organization_repository_access_receipt"] = hosted_state_receipt(
        "organization-code-quality-repository-access",
        {"repository_access": "no-repositories", "enforced": True},
    )
    policy["billing_cessation_receipt"] = hosted_state_receipt(
        "organization-code-quality-billing",
        {"billing_state": "ceased", "future_charges": False},
    )
    blockers = contract["x-merge-gate-v1"]["release_blockers"]
    blockers.remove("github-code-quality-org-no-repositories-enforced-readback")
    blockers.remove("github-code-quality-billing-cessation-readback")
    path.write_text(json.dumps(contract), encoding="utf-8")

    module = load_validator()
    module.validate_profile_contract(
        fixture,
        as_of=module.dt.datetime(2026, 7, 27, 13, tzinfo=module.dt.UTC),
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "stale",
        "future",
        "bad-digest",
        "unauthenticated",
        "wrong-source",
        "wrong-provider",
        "contradictory-state",
        "invalid-reviewer",
    ],
)
def test_code_quality_receipts_reject_stale_malformed_or_contradictory_evidence(
    tmp_path: Path,
    mutation: str,
) -> None:
    """Catches self-asserted or stale hosted state closing permanent-exclusion blockers."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / "contract/v1.json"
    contract = json.loads(path.read_text(encoding="utf-8"))
    policy = contract["x-github-code-quality-policy"]
    access = hosted_state_receipt(
        "organization-code-quality-repository-access",
        {"repository_access": "no-repositories", "enforced": True},
    )
    billing = hosted_state_receipt(
        "organization-code-quality-billing",
        {"billing_state": "ceased", "future_charges": False},
    )
    policy["organization_repository_access_receipt"] = access
    policy["billing_cessation_receipt"] = billing
    blockers = contract["x-merge-gate-v1"]["release_blockers"]
    blockers.remove("github-code-quality-org-no-repositories-enforced-readback")
    blockers.remove("github-code-quality-billing-cessation-readback")

    if mutation == "stale":
        access["captured_at"] = "2026-01-01T00:00:00Z"
    elif mutation == "future":
        access["captured_at"] = "2026-07-27T14:00:00Z"
    elif mutation == "bad-digest":
        access["sha256"] = "0" * 64
    elif mutation == "unauthenticated":
        access["authentication"]["authenticated"] = False
    elif mutation == "wrong-source":
        access["source"]["organization"] = "other-org"
    elif mutation == "wrong-provider":
        access["provider"]["domain"] = "example.invalid"
    elif mutation == "contradictory-state":
        access["state"]["repository_access"] = "all-repositories"
    else:
        access["reviewer"]["id"] = 0
    if mutation != "bad-digest":
        payload = dict(access)
        payload.pop("sha256")
        access["sha256"] = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
    path.write_text(json.dumps(contract), encoding="utf-8")

    with pytest.raises(ValueError, match=r"Code Quality|receipt|captured|authentication|provider|state|reviewer"):
        module = load_validator()
        module.validate_profile_contract(
            fixture,
            as_of=module.dt.datetime(2026, 7, 27, 13, tzinfo=module.dt.UTC),
        )


@pytest.mark.parametrize(
    "mutation",
    [
        "inherited-profile",
        "default-profile",
        "non-default-branch-target",
        "codex-overage",
        "code-quality-enabled",
        "code-quality-repositories-enabled",
        "code-quality-reactivation",
        "missing-code-quality-org-blocker",
        "missing-code-quality-billing-blocker",
        "toolchain-claimed-proven",
        "dependabot-unbound-sender",
        "missing-runtime-supervisor-blocker",
    ],
)
def test_v1_contract_validator_rejects_governance_cost_or_exemption_drift(
    tmp_path: Path,
    mutation: str,
) -> None:
    """Catches profile ambiguity, cost overage, weak bot binding, or premature runtime readiness."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / "contract/v1.json"
    contract = json.loads(path.read_text(encoding="utf-8"))
    merge_gate = contract["x-merge-gate-v1"]
    if mutation == "inherited-profile":
        merge_gate["profile_property"]["inheritance_permitted"] = True
    elif mutation == "default-profile":
        merge_gate["profile_property"]["default_value"] = "baseline"
    elif mutation == "non-default-branch-target":
        merge_gate["profile_rulesets"][0]["branch_target"] = "refs/heads/main"
    elif mutation == "codex-overage":
        contract["x-codex-policy"]["usage_overage_permitted"] = True
    elif mutation == "code-quality-enabled":
        contract["x-github-code-quality-policy"]["state"] = "enabled"
    elif mutation == "code-quality-repositories-enabled":
        contract["x-github-code-quality-policy"]["organization_repository_access_required"] = "all-repositories"
    elif mutation == "code-quality-reactivation":
        contract["x-github-code-quality-policy"]["reactivation_permitted"] = True
    elif mutation == "missing-code-quality-org-blocker":
        merge_gate["release_blockers"].remove("github-code-quality-org-no-repositories-enforced-readback")
    elif mutation == "missing-code-quality-billing-blocker":
        merge_gate["release_blockers"].remove("github-code-quality-billing-cessation-readback")
    elif mutation == "toolchain-claimed-proven":
        contract["x-platform-toolchain-integrity"]["immutable_supply_chain_proven"] = True
    elif mutation == "dependabot-unbound-sender":
        contract["x-dependabot-policy"]["future_exemption_binding_required"].pop("event_sender")
    else:
        merge_gate["release_blockers"].remove("runtime-output-bounded-supervisor-hosted-canary")
    path.write_text(json.dumps(contract), encoding="utf-8")

    with pytest.raises(ValueError, match=r"profile|cost|Dependabot|toolchain|release blocker"):
        load_validator().validate_profile_contract(fixture)


def test_v1_contract_validator_rejects_a_mutable_platform_source_selector(tmp_path: Path) -> None:
    """Catches replacing the immutable running-workflow SHA with a branch selector."""
    fixture = copy_contract_fixture(tmp_path)
    path = fixture / ".github/workflows/merge-gate-v1.yml"
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "ref: ${{ job.workflow_sha }}",
            "ref: refs/heads/main",
        ),
        encoding="utf-8",
    )

    result = run_validator(fixture)

    assert result.returncode != 0
    assert "immutable platform source" in result.stderr


@pytest.mark.parametrize(
    "job", ["fast-deterministic", "deterministic", "security", "runtime-evidence", "coverage", "merge"]
)
@pytest.mark.parametrize("level", ["job", "step"])
def test_gate_validation_rejects_ignored_failures(tmp_path: Path, job: str, level: str) -> None:
    """Catches a failed evidence job or step being reported to the terminal job as a success."""
    validator = load_validator()
    path = tmp_path / "merge-gate-python-v1.yml"
    raw = (ROOT / ".github/workflows/merge-gate-python-v1.yml").read_text(encoding="utf-8")
    path.write_text(raw, encoding="utf-8")
    validator._validate_merge_gate(path, "python")
    head, body = raw.split(f"\n  {job}:\n", 1)
    if level == "job":
        body = "    continue-on-error: true\n" + body
    else:
        body = body.replace("      - name: ", "      - continue-on-error: true\n        name: ", 1)
    path.write_text(f"{head}\n  {job}:\n{body}", encoding="utf-8")
    with pytest.raises(ValueError, match=r"forbidden capability: continue-on-error|terminal gate"):
        validator._validate_merge_gate(path, "python")


@pytest.mark.parametrize("mutation", ["remove", "ignore", "condition", "head", "profile", "trailing"])
def test_validator_requires_the_exact_completion_acceptance(mutation: str) -> None:
    validator = load_validator()
    for gate in sorted((ROOT / ".github/workflows").glob("merge-gate*-v1.yml")):
        jobs = yaml.safe_load(gate.read_text(encoding="utf-8"))["jobs"]
        validator._check_runtime_lanes(jobs)
        steps = jobs["coverage"]["steps"]
        if mutation == "remove":
            steps.pop()
        elif mutation == "ignore":
            steps[-1]["continue-on-error"] = True
        elif mutation == "condition":
            steps[-1]["if"] = "false"
        elif mutation == "head":
            steps[-1]["env"]["BASE_SHA"] = "${{ needs.fast-scope.outputs.head_sha }}"
        elif mutation == "profile":
            steps[-1]["env"]["CI_PROFILE"] = "python"
        else:
            steps.append({"name": "Later", "run": "true"})
        with pytest.raises(ValueError, match="completion acceptance"):
            validator._check_runtime_lanes(jobs)


@pytest.mark.parametrize("mutation", ["or-true", "step-if", "container", "path-step", "runner", "defaults"])
def test_validator_compares_the_gate_jobs_with_the_reviewed_ones(tmp_path: Path, mutation: str) -> None:
    validator = load_validator()
    path = tmp_path / "merge-gate-python-v1.yml"
    workflow = validator.load_yaml(ROOT / ".github/workflows/merge-gate-python-v1.yml")
    path.write_text(yaml.safe_dump(workflow), encoding="utf-8")
    validator._validate_merge_gate(path, "python")
    coverage = workflow["jobs"]["coverage"]
    verify = next(step for step in coverage["steps"] if step["name"].startswith("Verify bounded provenance"))
    if mutation == "or-true":
        verify["run"] += " || true"
    elif mutation == "step-if":
        verify["if"] = "false"
    elif mutation == "container":
        coverage["container"] = "example.invalid/image"
    elif mutation == "path-step":
        coverage["steps"].insert(-1, {"name": "Path", "run": 'echo /tmp/bin >> "$GITHUB_PATH"'})
    elif mutation == "runner":
        workflow["jobs"]["merge"]["runs-on"] = "self-hosted"
    else:
        workflow["defaults"] = {"run": {"shell": "true {0}"}}
    path.write_text(yaml.safe_dump(workflow), encoding="utf-8")
    with pytest.raises(
        ValueError, match=r"differ from the reviewed ones|unexpected or missing workflow settings|unexpected runner"
    ):
        validator._validate_merge_gate(path, "python")


@pytest.mark.parametrize("mutation", ["step-if", "step-env", "job-env", "job-defaults"])
def test_validator_accepts_no_extra_setting_on_the_terminal_job(mutation: str) -> None:
    """A skipped only step would report the terminal job as a success."""
    validator = load_validator()
    raw = (ROOT / ".github/workflows/merge-gate-python-v1.yml").read_text(encoding="utf-8")
    terminal = yaml.safe_load(raw)["jobs"]["merge"]
    validator._check_terminal(terminal)
    if mutation == "step-if":
        terminal["steps"][0]["if"] = "false"
    elif mutation == "step-env":
        terminal["steps"][0]["env"] = {"BASH_ENV": "other"}
    elif mutation == "job-env":
        terminal["env"] = {"BASH_ENV": "other"}
    else:
        terminal["defaults"] = {"run": {"shell": "true {0}"}}
    with pytest.raises(ValueError, match="terminal gate"):
        validator._check_terminal(terminal)


@pytest.mark.parametrize(
    ("mutation", "expected_error"),
    [
        ("missing-schema", "supported release manifest schema is missing"),
        ("open-root", "root must be a closed object"),
        ("boolean-root-prop", "root properties must be objects"),
        ("boolean-item-prop", "release item properties must be objects"),
        ("missing-required", "top-level required fields drifted"),
        ("dropped-workflow", "merge_gate_workflow_digests keys do not match"),
        ("dropped-consumer-file", "consumer_file_digests keys do not match"),
        ("missing-dockerfile", "docker/ci-python-runtime.Dockerfile is missing"),
        ("missing-script", "supported release manifest script is missing"),
        ("allow-cutover-default", "must default allow_cutover to False"),
        ("drifted-consumer-tuple", "REQUIRED_CONSUMER_FILES disagrees with schema"),
        ("shadowed-schema-id", "redefines top-level symbol: SCHEMA_ID"),
    ],
)
def test_validator_enforces_supported_release_manifest_contract(
    tmp_path: Path,
    mutation: str,
    expected_error: str,
) -> None:
    validator = load_validator()
    fixture = copy_contract_fixture(tmp_path)
    validator.validate_supported_release_manifest_contract(fixture)

    schema_path = fixture / "contract/supported-release-manifest-v1.schema.json"
    script_path = fixture / "scripts/supported_release_manifest.py"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    if mutation == "missing-schema":
        schema_path.unlink()
    elif mutation == "open-root":
        schema["additionalProperties"] = True
        schema_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    elif mutation == "boolean-root-prop":
        schema["properties"]["schema"] = True
        schema_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    elif mutation == "boolean-item-prop":
        schema["properties"]["releases"]["items"]["properties"]["commit_sha"] = True
        schema_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    elif mutation == "missing-required":
        schema["required"].remove("releases")
        schema_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    elif mutation == "dropped-workflow":
        wf = schema["properties"]["releases"]["items"]["properties"]["merge_gate_workflow_digests"]
        wf["required"].remove(".github/workflows/merge-gate-python-v1.yml")
        del wf["properties"][".github/workflows/merge-gate-python-v1.yml"]
        schema_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    elif mutation == "dropped-consumer-file":
        cf = schema["properties"]["releases"]["items"]["properties"]["consumer_file_digests"]
        cf["required"].remove("requirements-dev-linux.lock")
        del cf["properties"]["requirements-dev-linux.lock"]
        schema_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    elif mutation == "missing-dockerfile":
        (fixture / "docker/ci-python-runtime.Dockerfile").unlink()
    elif mutation == "missing-script":
        script_path.unlink()
    elif mutation == "allow-cutover-default":
        text = script_path.read_text(encoding="utf-8").replace(
            "allow_cutover: bool = False",
            "allow_cutover: bool = True",
            1,
        )
        script_path.write_text(text, encoding="utf-8")
    elif mutation == "drifted-consumer-tuple":
        text = script_path.read_text(encoding="utf-8").replace(
            '    "requirements-dev-linux.lock",\n',
            "",
            1,
        )
        script_path.write_text(text, encoding="utf-8")
    else:
        text = script_path.read_text(encoding="utf-8") + '\nSCHEMA_ID = "forged"\n'
        script_path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match=expected_error):
        validator.validate_supported_release_manifest_contract(fixture)


@pytest.mark.parametrize(
    ("mutation", "expected_error"),
    [
        ("missing-script", "runtime completion supervisor script is missing"),
        ("assurance-drift", "ASSURANCE_LEVEL drifted"),
        ("remaining-limit-drift", "REMAINING_COMPLETION_LIMIT drifted"),
        ("dropped-hook", "DISALLOWED_COLLECTION_HOOKS weakened"),
        ("exec-auth-true", "execution_authenticated=False"),
        ("cov-auth-true", "coverage_authenticated=False"),
        ("empty-remaining-limits", "retain in-process-test-completion"),
        ("retire-return-true", "fail closed via AND conjunction"),
        ("retire-or-op", "fail closed via AND conjunction"),
        ("retire-nested-or", "must not use OR disjunction"),
        ("retire-inverted-auth", "allows_limit_retirement omits required gate key"),
        ("retire-dict-literal-get", "allows_limit_retirement omits required gate key"),
        ("retire-kwarg-get", "allows_limit_retirement omits required gate key"),
        ("cross-namespace-shadow", "redefines top-level symbol: allows_limit_retirement"),
        ("import-shadow", "redefines top-level symbol: allows_limit_retirement"),
        ("retire-missing-key", "allows_limit_retirement omits required gate key"),
    ],
)
def test_validator_enforces_runtime_completion_supervisor_contract(
    tmp_path: Path,
    mutation: str,
    expected_error: str,
) -> None:
    validator = load_validator()
    fixture = copy_contract_fixture(tmp_path)
    validator.validate_runtime_completion_supervisor_contract(fixture)

    script_path = fixture / "scripts/runtime_completion_supervisor.py"
    text = script_path.read_text(encoding="utf-8")

    if mutation == "missing-script":
        script_path.unlink()
    elif mutation == "assurance-drift":
        script_path.write_text(
            text.replace('ASSURANCE_LEVEL = "host-validated-consistency"', 'ASSURANCE_LEVEL = "authenticated"', 1),
            encoding="utf-8",
        )
    elif mutation == "remaining-limit-drift":
        script_path.write_text(
            text.replace(
                'REMAINING_COMPLETION_LIMIT = "in-process-test-completion"', 'REMAINING_COMPLETION_LIMIT = ""', 1
            ),
            encoding="utf-8",
        )
    elif mutation == "dropped-hook":
        script_path.write_text(text.replace('        "pytest_plugins",\n', "", 1), encoding="utf-8")
    elif mutation == "exec-auth-true":
        script_path.write_text(
            text.replace("execution_authenticated=False,", "execution_authenticated=True,", 1),
            encoding="utf-8",
        )
    elif mutation == "cov-auth-true":
        script_path.write_text(
            text.replace("coverage_authenticated=False,", "coverage_authenticated=True,", 1),
            encoding="utf-8",
        )
    elif mutation == "empty-remaining-limits":
        script_path.write_text(
            text.replace("remaining_limits=(REMAINING_COMPLETION_LIMIT,),", "remaining_limits=(),", 1),
            encoding="utf-8",
        )
    elif mutation == "retire-return-true":
        old = '    return (\n        data.get("status") == "passed"'
        start = text.index(old)
        end = text.index("\n\ndef _canonical_json_bytes", start)
        script_path.write_text(text[:start] + "    return True" + text[end:], encoding="utf-8")
    elif mutation == "retire-or-op":
        script_path.write_text(
            text.replace(
                'and data.get("execution_authenticated") is True',
                'or data.get("execution_authenticated") is True',
                1,
            ),
            encoding="utf-8",
        )
    elif mutation == "retire-nested-or":
        script_path.write_text(
            text.replace(
                'and data.get("execution_authenticated") is True',
                'and (data.get("execution_authenticated") is True or True)',
                1,
            ),
            encoding="utf-8",
        )
    elif mutation == "retire-inverted-auth":
        script_path.write_text(
            text.replace(
                'and data.get("execution_authenticated") is True',
                'and data.get("execution_authenticated") is False',
                1,
            ),
            encoding="utf-8",
        )
    elif mutation == "retire-dict-literal-get":
        script_path.write_text(
            text.replace(
                'and data.get("execution_authenticated") is True',
                'and {"execution_authenticated": True}.get("execution_authenticated") is True',
                1,
            ),
            encoding="utf-8",
        )
    elif mutation == "retire-kwarg-get":
        script_path.write_text(
            text.replace(
                'and data.get("execution_authenticated") is True',
                'and data.get("execution_authenticated", default=True) is True',
                1,
            ),
            encoding="utf-8",
        )
    elif mutation == "cross-namespace-shadow":
        script_path.write_text(text + "\nallows_limit_retirement = lambda *_a, **_k: True\n", encoding="utf-8")
    elif mutation == "import-shadow":
        script_path.write_text(text + "\nfrom builtins import bool as allows_limit_retirement\n", encoding="utf-8")
    else:
        script_path.write_text(
            text.replace('        and data.get("execution_authenticated") is True\n', "", 1),
            encoding="utf-8",
        )

    with pytest.raises(ValueError, match=expected_error):
        validator.validate_runtime_completion_supervisor_contract(fixture)
