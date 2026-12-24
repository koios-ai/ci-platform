"""Keep the first release scope and the two ruleset exceptions closed."""

from __future__ import annotations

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


def validate_first_release_scope(contract: dict[str, Any]) -> None:
    """Keep the narrower first release and the two ruleset exceptions closed.

    Splitting the blockers decides which release needs each one. It never
    closes a blocker, so every open blocker must still belong to exactly one.
    """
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
                "authorized_commitments": [AUTHORIZED_COMMITMENT],
                "closes_blockers": [],
            }
        ],
        "protected_main_validation": "retained-consumer-native-ci",
        "required_before_release": list(FIRST_RELEASE_BLOCKERS),
        "deferred_to_later_releases": {group: list(ids) for group, ids in LATER_RELEASE_BLOCKERS.items()},
    }
    if contract.get("x-first-release") != expected_scope:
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
        "each_decision": [
            "in-writing",
            "by-the-coordinator-itself",
            "names-the-action-the-repository-and-the-exact-commit",
            "covers-one-action-once",
        ],
        "conditions": [
            "independent-review-of-the-exact-commit",
            "required-checks-passed",
            "repository-owner-agreement",
            "known-way-back",
            "evaluate-and-activation-decided-separately",
            "not-decided-by-the-author-of-the-change",
        ],
        "delegate_owns_the_removal": True,
        "not_delegated": [
            "additional-cost",
            "credentials-and-sign-in-prompts",
            "release-cutover-or-ending-the-merge-freeze",
            "any-other-widening-of-an-exception-or-accepted-limit",
            "closing-blockers-without-hosted-proof",
        ],
    }
    if contract.get("x-approval-delegation") != expected_delegation:
        raise ValueError("approval delegation is wider than the four delegated decisions")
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
    if contract.get("x-canary-ruleset-exception") != expected_exception:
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
    if contract.get("x-pilot-ruleset-exception") != expected_pilot:
        raise ValueError("pilot ruleset exception is wider than the approved pilot")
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
