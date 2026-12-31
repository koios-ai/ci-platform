"""Keep the first release scope, the ruleset exceptions and the admitted repositories closed."""

from __future__ import annotations

import json
import re
from typing import Any

FIRST_RELEASE_BLOCKERS = (
    "same-head-latest-attempt-enforcement",
    "untrusted-execution-isolation",
    "same-repository-branch-actions-boundary",
    "provider-native-evidence-canaries",
    "supported-release-manifest",
    "platform-source-profile-workflows-disabled-readback",
    "profile-ruleset-hosted-readback",
    "draft-to-ready-hosted-rerun-canary",
    "provider-native-exact-head-canaries",
    "untrusted-runtime-evidence-hosted-canary",
    "runtime-output-bounded-supervisor-hosted-canary",
    "codex-cost-controls-hosted-readback",
    "complete-graphql-equivalent-review-thread-resolution-readback",
    "complete-same-pr-head-run-inventory-no-newer-failure",
    "github-code-quality-org-no-repositories-enforced-readback",
    "github-code-quality-billing-cessation-readback",
    "hash-locked-platform-toolchain-or-digest-pinned-image",
    "consumer-test-policy-template-required-fields",
)
LATER_RELEASE_BLOCKERS = {
    "dependabot-main-and-schedules": ("dependabot-admission", "protected-main-and-scheduled-validation"),
    "dispatch-topology": (
        "github-token-ai-cadence-dispatch",
        "trusted-same-run-source-attestation-adapter-wiring",
        "immutable-workflow-promoter-identities",
        "exact-label-invalidation-same-sha-lifecycle-controller",
        "github-native-transactional-single-flight-across-hosted-runners",
    ),
    "merge-queue": ("merge-group-ai-mapping-canary",),
    # These close only with a readback that the withdrawn service is gone, or if it returns.
    "withdrawn-services": (
        "deepsource-retain-or-replace-dispositions-and-ai-review-disabled-readback",
        "coderabbit-cost-controls-hosted-readback",
        "deepsource-ai-cost-controls-hosted-readback",
    ),
    "critical-consumers": (
        "protected-affected-test-supervisor-canary",
        "mypy-adoption-ratchet-hosted-canary",
        "first-critical-consumer-test-policy-v1-migration",
        "first-critical-consumer-python-manifest-v1-migration",
    ),
    "node-and-powershell": (
        "node-corepack-manager-artifact-digests",
        "powershell-pester-artifact-digest",
        "node-test-manifest-protected-base-comparison",
    ),
}
# One consumer. The commitment hides which repository it is. See completion_acceptance.py.
AUTHORIZED_COMMITMENT = "b83bd10ebe647480d9c6cfc972f29e4f695d7cdcc684df31541ce07575db2b5e"
# Repositories admitted besides the pilot, one reviewed change each. An admission accepts no limit.
ADMITTED_COMMITMENTS: tuple[str, ...] = (
    "2de186946b5f19f365a192ba1d37286cf8d6eadf930515784bf8d193be8b7ae5",
    "476280f7f68f9de2efcb57966e8ced91741f9d270b422c4628f9838f75f7fa6d",
    "b32ab5558d3a8c84ed567b4084f5e116c8881e74a92e4d0aed52a7dd95a25721",
)
# Repositories for which the maintainer accepted in-process test completion.
LIMIT_COMMITMENTS: tuple[str, ...] = (AUTHORIZED_COMMITMENT,)


def _same(actual: object, expected: object) -> bool:
    """Compare JSON values without treating 1, 1.0 and true as equal."""
    return json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def _require_closed_commitments() -> None:
    """Every repository appears once, and a limit is accepted only for the pilot or an admitted one."""
    known = (AUTHORIZED_COMMITMENT, *ADMITTED_COMMITMENTS)
    if len(set(known)) != len(known) or not all(re.fullmatch(r"[0-9a-f]{64}", item) for item in known):
        raise ValueError("admitted consumers are repeated or malformed")
    if len(set(LIMIT_COMMITMENTS)) != len(LIMIT_COMMITMENTS) or not set(LIMIT_COMMITMENTS) <= set(known):
        raise ValueError("a limit is accepted for a repository that is neither the pilot nor admitted")


def validate_first_release_scope(contract: dict[str, Any]) -> None:
    """Keep the narrower first release, the ruleset exceptions and the admissions closed.

    Splitting the blockers decides which release needs each one. It never
    closes a blocker, so every open blocker must still belong to exactly one.
    """
    _require_closed_commitments()
    expected_scope = {
        "disposition": "NOT READY",
        "cutover_permitted": False,
        "profiles": ["python"],
        "required_contexts": ["CI / required"],
        "review_providers": ["codex"],
        "withdrawn_services": ["codecov", "coderabbit", "deepsource"],
        "excluded": [
            "affected-test-selection",
            "critical-consumers",
            "dependabot",
            "dispatch-finalization",
            "merge-queue",
        ],
        "accepted_limits": [
            {
                "id": "in-process-test-completion",
                "meaning": "target-code-can-forge-its-own-test-pass-and-coverage",
                "opt_in": "protected-base-test-policy",
                "profiles": ["python"],
                "maximum_consumers": 1,
                "authorization": "sha256-commitment-to-repository-id-and-private-nonce",
                "authorized_commitments": list(LIMIT_COMMITMENTS),
                "closes_blockers": [],
            }
        ],
        "protected_main_validation": "retained-consumer-native-ci",
        "required_before_release": list(FIRST_RELEASE_BLOCKERS),
        "deferred_to_later_releases": {group: list(ids) for group, ids in LATER_RELEASE_BLOCKERS.items()},
    }
    if not _same(contract.get("x-first-release"), expected_scope):
        raise ValueError("first release scope changed without an audited release blocker decision")
    expected_delegation = {
        "approval": "counts-as-the-explicit-maintainer-approval",
        "delegate": "coordinator-of-the-project-that-owns-this-platform",
        "decisions": [
            "creating-an-excepted-ruleset-or-changing-its-platform-commit",
            "activation-after-evaluate-results",
            "admission-of-one-consumer-repository-through-its-own-reviewed-change",
            "private-canary-round",
        ],
        "ruleset_targets": [
            "private-diagnostic-canary-repository",
            "pilot-repository",
            "repository-admitted-under-this-delegation",
        ],
        "admission_limits": [
            "raises-only-the-number-of-repositories-by-exactly-one",
            "sets-no-permitted-flag",
            "leaves-every-accepted-limit-and-its-maximum-consumers-unchanged",
            "no-critical-consumer",
        ],
        "each_decision": [
            "in-writing",
            "by-the-coordinator-itself",
            "names-the-action-the-repository-and-the-exact-commit",
            "covers-one-action-once",
            "reported-to-the-maintainer-afterwards",
        ],
        "conditions": [
            "independent-review-of-the-exact-commit",
            "required-checks-passed",
            "repository-owner-agreement",
            "known-way-back",
            "evaluate-and-activation-decided-separately",
            "not-decided-by-the-author-of-the-change",
        ],
        "no_new_decision_needed": [
            "returning-a-ruleset-to-evaluate-mode",
            "removing-a-ruleset",
        ],
        "removal_and_readback": "owned-by-the-delegate",
        "withdrawal": "by-a-message-from-the-maintainer-at-any-time",
        "not_delegated": [
            "changing-this-delegation",
            "additional-cost",
            "credentials-and-sign-in-prompts",
            "changes-to-live-operation-of-a-consumer",
            "admission-of-a-critical-consumer",
            "release-cutover-or-ending-the-merge-freeze",
            "setting-a-permitted-flag",
            "accepted-limits-in-the-contract-or-in-a-repository-policy",
            "any-other-widening-of-an-exception",
            "closing-blockers-without-hosted-proof",
        ],
    }
    if not _same(contract.get("x-approval-delegation"), expected_delegation):
        raise ValueError("approval delegation differs from the four delegated decisions and their limits")
    expected_exception = {
        "target": "private-diagnostic-canary-repository-only",
        "maximum_rulesets": 1,
        "enforcement": ["evaluate", "active"],
        "creation": "explicit-maintainer-approval",
        "purposes": ["same-head-latest-attempt-enforcement", "profile-ruleset-hosted-readback"],
        "consumer_repositories_permitted": False,
        "cutover_evidence": False,
        "removal": "after-the-canary-round",
    }
    if not _same(contract.get("x-canary-ruleset-exception"), expected_exception):
        raise ValueError("canary ruleset exception is wider than the approved private canary")
    expected_pilot = {
        "target": "the-one-repository-of-the-authorized-commitment",
        "authorized_commitment": AUTHORIZED_COMMITMENT,
        "maximum_rulesets": 1,
        "platform_revision": "one-exact-audited-commit",
        "enforcement_order": ["evaluate", "active"],
        "creation": "explicit-maintainer-approval",
        "activation": "second-explicit-maintainer-approval-after-evaluate-results",
        "native_ci": "retained",
        "other_consumer_repositories_permitted": False,
        "closes_blockers": [],
        "cutover_evidence": False,
        "ends_on": "2027-03-31",
        "removal": "at-the-end-date-or-when-the-pilot-stops-whichever-is-first",
    }
    if not _same(contract.get("x-pilot-ruleset-exception"), expected_pilot):
        raise ValueError("pilot ruleset exception is wider than the approved pilot")
    expected_admissions = {
        "target": "the-repositories-of-the-authorized-commitments",
        "admission": "one-repository-per-reviewed-change-under-x-approval-delegation",
        "maximum_repositories": len(ADMITTED_COMMITMENTS),
        "authorization": "sha256-commitment-to-repository-id-and-private-nonce",
        "authorized_commitments": list(ADMITTED_COMMITMENTS),
        "profiles": ["python"],
        "critical_consumers": "excluded",
        "accepted_limits": "decided-separately-by-the-maintainer",
        "maximum_rulesets_per_repository": 1,
        "platform_revision": "one-exact-audited-commit",
        "enforcement_order": ["evaluate", "active"],
        "creation": "explicit-maintainer-approval-per-repository",
        "activation": "second-explicit-maintainer-approval-after-evaluate-results",
        "native_ci": "retained",
        "closes_blockers": [],
        "cutover_evidence": False,
        "ends_on": "2027-03-31",
        "removal": "at-the-end-date-or-when-the-use-stops-whichever-is-first",
    }
    if not _same(contract.get("x-admitted-consumers"), expected_admissions):
        raise ValueError("admitted consumers differ from the admissions reviewed one by one")
    rollout = contract.get("x-rollout-status")
    merge_gate = contract.get("x-merge-gate-v1")
    requirements = rollout.get("blocking_requirements") if isinstance(rollout, dict) else None
    release_blockers = merge_gate.get("release_blockers") if isinstance(merge_gate, dict) else None
    if not isinstance(requirements, list) or not isinstance(release_blockers, list):
        raise ValueError("release blocker inventory is unavailable")
    open_blockers: list[Any] = [item.get("id") if isinstance(item, dict) else None for item in requirements]
    open_blockers += release_blockers
    classified = [*FIRST_RELEASE_BLOCKERS, *(item for ids in LATER_RELEASE_BLOCKERS.values() for item in ids)]
    if any(open_blockers.count(item) != 1 or classified.count(item) != 1 for item in open_blockers):
        raise ValueError("every open release blocker must be unique and assigned to exactly one release")
