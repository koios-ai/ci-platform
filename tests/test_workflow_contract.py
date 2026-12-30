from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any, ClassVar

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
CONTRACT_PATH = ROOT / "contract" / "v1.json"

PROFILES = ["baseline", "python", "node", "powershell", "critical-ml"]
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")


class ActionsLoader(yaml.SafeLoader):
    """YAML 1.2-like loader that does not coerce the key ``on`` to bool."""

    yaml_implicit_resolvers: ClassVar = {
        key: list(value) for key, value in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }


for first_char, resolvers in list(ActionsLoader.yaml_implicit_resolvers.items()):
    ActionsLoader.yaml_implicit_resolvers[first_char] = [
        resolver for resolver in resolvers if resolver[0] != "tag:yaml.org,2002:bool"
    ]
ActionsLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    re.compile(r"^(?:true|false)$", re.IGNORECASE),
    list("tTfF"),
)


def parse_actions_yaml(raw: str) -> Any:
    """Parse Actions YAML through the restricted SafeLoader subclass."""
    loader = ActionsLoader(raw)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def load_workflow(name: str) -> dict[str, Any]:
    path = WORKFLOWS / name
    assert path.is_file(), f"missing workflow: {path.relative_to(ROOT)}"
    loaded = parse_actions_yaml(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def load_contract() -> dict[str, Any]:
    assert CONTRACT_PATH.is_file(), "contract/v1.json must exist"
    return json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))


def iter_jobs() -> list[tuple[str, str, dict[str, Any], dict[str, Any]]]:
    jobs: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        workflow = load_workflow(path.name)
        for job_id, job in workflow.get("jobs", {}).items():
            jobs.append((path.name, job_id, job, workflow))
    return jobs


def iter_steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    steps = job.get("steps", [])
    assert isinstance(steps, list)
    return [step for step in steps if isinstance(step, dict)]


def effective_permissions(workflow: dict[str, Any], job: dict[str, Any]) -> dict[str, str]:
    permissions = job.get("permissions", workflow.get("permissions", {}))
    assert isinstance(permissions, dict)
    return {str(key): str(value) for key, value in permissions.items()}


def test_contract_has_one_required_context_and_a_closed_test_policy() -> None:
    """Catches a second context or a test policy that could carry commands."""
    contract = load_contract()

    assert contract["x-required-contexts"] == ["CI / required"]
    assert contract["x-required-context-spoofing-policy"]["checks_api_writers"] == "forbidden"
    assert contract["x-consumer-test-policy"] == {
        "path": ".github/ci-platform-test-policy.json",
        "schema": "contract/test-policy-v1.schema.json",
        "source": "exact-protected-base-commit",
        "commands_permitted": False,
        "unexpected_skip_policy": "fail",
        "critical_categories": [
            "leakage",
            "lineage",
            "model",
            "parity",
            "schema",
        ],
        "coverage_floor_source": "quality_debt.yml",
    }


def test_initial_rollout_fails_closed_without_merge_queue() -> None:
    """Catches enabling a queue before the required context binds its synthetic SHA."""
    guard = load_contract()["x-rollout-guards"]["merge_queue"]
    assert guard == {
        "initially_enabled": False,
        "required_context_count": 1,
        "synthetic_sha_binding_required": True,
        "pr_head_success_relabeling_permitted": False,
        "activation_gate": "hosted-fail-closed-mapping-canary",
    }
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Do **not** enable a merge-queue rule during the initial rollout" in readme
    assert "PR-head AI success must never be copied or relabeled" in readme
    assert load_contract()["x-rollout-guards"]["branch_freshness"] == {
        "strict_up_to_date_required": True,
        "reason": "Context-only rules cannot see the base SHA bound inside old PR-head evidence.",
        "until": "all-required-contexts-bind-merge-group-sha",
    }
    assert "strict “branch must be up to date”" in readme


def test_cutover_remains_blocked_for_unresolved_architectural_requirements() -> None:
    status = load_contract()["x-rollout-status"]
    assert status["cutover_permitted"] is False
    assert status["disposition"] == "NOT READY"
    assert {item["id"] for item in status["blocking_requirements"]} == {
        "same-head-latest-attempt-enforcement",
        "untrusted-execution-isolation",
        "dependabot-admission",
        "protected-main-and-scheduled-validation",
        "same-repository-branch-actions-boundary",
        "provider-native-evidence-canaries",
        "supported-release-manifest",
        "github-token-ai-cadence-dispatch",
    }
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "NOT READY — CUTOVER IS FORBIDDEN" in readme
    assert "older successful manual contexts" in readme
    assert "before any job starts" in readme


def test_only_the_profile_terminals_are_named_ci_required() -> None:
    """Catches a terminal expression or another job using the required name."""
    named = [workflow for workflow, _, job, _ in iter_jobs() if job.get("name") == "CI / required"]
    assert len(named) == len(set(named)) == len(PROFILES)

    profile_workflows = load_contract()["x-merge-gate-v1"]["profile_workflows"]
    assert set(profile_workflows) == set(PROFILES)
    for relative_path in profile_workflows.values():
        workflow = load_workflow(Path(relative_path).name)
        terminal = workflow["jobs"]["merge"]
        assert terminal["name"] == "CI / required"
        assert "${{" not in terminal["name"]
        assert terminal["if"] == "github.repository != 'koios-ai/ci-platform' && always()"


def test_pr_head_execution_is_read_only_secret_free_and_without_oidc() -> None:
    """Catches privilege escalation in any job that checks out target code."""
    saw_checkout = False
    for workflow_name, job_id, job, workflow in iter_jobs():
        steps = iter_steps(job)
        checkout_steps = [step for step in steps if str(step.get("uses", "")).startswith("actions/checkout@")]
        if not checkout_steps:
            continue
        saw_checkout = True
        permissions = effective_permissions(workflow, job)
        if job_id in {"codex-evidence", "findings-resolved"}:
            # These jobs read review evidence and check out nothing but the immutable platform.
            assert workflow_name.startswith("merge-gate-")
            assert [step["with"] for step in checkout_steps] == [
                {
                    "repository": "${{ job.workflow_repository }}",
                    "ref": "${{ job.workflow_sha }}",
                    "path": "platform",
                    "persist-credentials": False,
                }
            ]
            assert set(permissions.values()) == {"read"} and "id-token" not in permissions
            continue
        assert permissions == {"contents": "read"}, (workflow_name, job_id, permissions)
        assert "id-token" not in permissions
        serialized = json.dumps(job)
        assert "secrets." not in serialized
        for step in checkout_steps:
            assert step["with"]["persist-credentials"] is False
            assert step["with"]["ref"]
    assert saw_checkout


def test_no_workflow_can_write_or_request_an_identity_token() -> None:
    """Catches a write token, OIDC access or a privileged trigger in any workflow."""
    non_workflow_templates = {ROOT / "templates/consumer/quality_debt.yml"}
    for path in non_workflow_templates:
        document = parse_actions_yaml(path.read_text(encoding="utf-8"))
        assert set(document) == {"coverage"}, path.name
    files = [
        path
        for path in sorted((ROOT / ".github").rglob("*.*ml")) + sorted((ROOT / "templates").rglob("*.*ml"))
        if path not in non_workflow_templates
    ]
    assert files
    assert {path.suffix for path in files} == {".yml"}
    for path in files:
        document = parse_actions_yaml(path.read_text(encoding="utf-8"))
        assert isinstance(document["on"], dict), path.name
        assert not {"pull_request_target", "workflow_run", "workflow_call"} & set(document["on"]), path.name
        for job_id, job in (document.get("jobs") or {}).items():
            granted = effective_permissions(document, job)
            assert "permissions" in job or "permissions" in document, (path.name, job_id)
            assert set(granted.values()) <= {"read"}, (path.name, job_id, granted)


def test_every_external_action_is_pinned_to_a_full_commit_sha() -> None:
    """Catches mutable tags and branches in the executable supply chain."""
    seen: list[str] = []
    for _, _, job, _ in iter_jobs():
        if "uses" in job:
            seen.append(str(job["uses"]))
        seen.extend(str(step["uses"]) for step in iter_steps(job) if "uses" in step)

    assert seen
    for reference in seen:
        if reference.startswith("./"):
            continue
        assert "@" in reference, reference
        pin = reference.rsplit("@", 1)[1]
        assert FULL_SHA.fullmatch(pin), reference


def test_reviewed_third_party_action_pins_are_exact() -> None:
    """Catches an unreviewed or mistyped SHA that is still syntactically full."""
    expected = {
        "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
        "actions/download-artifact": "3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c",
        "actions/setup-python": "5fda3b95a4ea91299a34e894583c3862153e4b97",
        "actions/upload-artifact": "043fb46d1a93c77aae656e7c1c64a875d1fc6a0a",
    }
    observed: dict[str, set[str]] = {}
    roots = (ROOT / ".github", ROOT / "templates")
    for root in roots:
        for path in sorted(root.rglob("*.yml")):
            raw = path.read_text(encoding="utf-8")
            for locator, pin in re.findall(r"\buses:\s*([^\s@]+)@([^\s]+)", raw):
                if locator.startswith("koios-ai/ci-platform/"):
                    continue
                observed.setdefault(locator, set()).add(pin)

    assert observed == {locator: {pin} for locator, pin in expected.items()}


def test_no_secret_inheritance_or_input_interpolation_in_shell() -> None:
    """Catches an arbitrary shell input or broad secret forwarding primitive."""
    for path in sorted(WORKFLOWS.glob("*.yml")):
        raw = path.read_text(encoding="utf-8")
        assert "secrets: inherit" not in raw
        assert "secrets." not in raw

        workflow = load_workflow(path.name)
        for _, job in workflow.get("jobs", {}).items():
            for step in iter_steps(job):
                run = str(step.get("run", ""))
                assert "${{ inputs." not in run, (path.name, step.get("name"))


def test_job_level_env_never_uses_contexts_unavailable_at_job_scope() -> None:
    """Catches zero-job workflow parse failures from job/runner contexts in a job env map."""
    scripts = str(ROOT / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    validator_path = ROOT / "scripts" / "validate_ci_platform_v1.py"
    spec = importlib.util.spec_from_file_location("ci_platform_job_env_validator", validator_path)
    assert spec is not None and spec.loader is not None
    validator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validator)
    for path in sorted(WORKFLOWS.glob("*.yml")):
        workflow = load_workflow(path.name)
        for job_id, job in workflow.get("jobs", {}).items():
            for name, value in job.get("env", {}).items():
                raw = str(value)
                assert not validator.job_env_uses_unavailable_context(raw), (
                    path.name,
                    job_id,
                    name,
                )
