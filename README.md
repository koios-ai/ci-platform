# Koios CI Platform

Centrally owned GitHub Actions building blocks for `koios-ai`. A sanitized
public pre-release is authorized solely for non-authoritative hosted canaries.
The platform separates an organization ruleset workflow from label-driven
consumer controllers because GitHub ruleset workflows cannot implement the
final-review cadence by themselves.

> **NOT READY — CUTOVER IS FORBIDDEN.** Publication is permitted only as the
> sanitized root snapshot attested by `contract/public-prerelease-v1.json`.
> Publication does not authorize a consumer pin, required context, ruleset,
> merge, deployment, or release of the merge freeze. The only exceptions are the
> canary ruleset and the pilot ruleset described under the first release. All
> hosted canary results remain non-authoritative. In addition to hosted
> canaries, `contract/v1.json` records the unresolved architectural blockers:
> same-head zero-job attempt enforcement, fresh-job isolation after
> PR-controlled execution, closed Dependabot admission, and protected-main /
> scheduled heavy validation, plus an organization-level same-repository
> feature-branch Actions secret/token boundary.
> The final blocker is a hosted-proven, exact-head provider-native PASS
> attestation for Codex, plus a bounded supported-release
> manifest for staged fleet upgrades. The no-PAT dispatch topology is locally
> implemented but remains hosted-unverified.
> Hosted canary generation 2 exposed a least-privilege mismatch: a same-repo
> trusted-base controller received `issues: write` but GitHub rejected both PR
> label deletions with HTTP 403. The repair requests only
> `pull-requests: write`; it remains unverified until that exact workflow is on
> the protected default branch and a new labeled lifecycle canary proves both
> deletions and absence readback. This does not change release or cutover
> authority.

## Closed reusable contract

`contract/v1.json` permits only:

- profiles `baseline`, `python`, `node`, `powershell`, and `critical-ml`;
- full lowercase 40-character head and base commit SHAs;
- a SHA-256 digest of the canonical changed-file list;
- Python 3.11, 3.12, or 3.13 (default 3.12);
- evidence retention from one through seven days (default three).

There is no command input and no secret input. A consumer must pin every
platform workflow and action to one literal full commit SHA recorded in
`.github/ci-platform.lock.json`. `secrets: inherit` is forbidden.

## First release scope

`x-first-release` in `contract/v1.json` limits the first supported release to
the `python` profile. Merge queues, Dependabot admission and critical
consumers are excluded. Consumers keep their own CI for protected `main`
until a later release provides that evidence.

The first release finalizes only through the source-bound merge gate. The
consumer finalization templates and their dispatch chain are excluded too.
Their controller still requires the hosted single-flight and label
invalidation proofs, which stay open for the release that adds it.

`CI / required` is therefore the only required context of the first release.
Its terminal job already needs the security, coverage, review and findings
jobs of the same run. The other five contexts come from the excluded
consumer publishers and become required with the release that adds them.

Codex is the only required review provider. CodeRabbit, DeepSource and Codecov
are withdrawn, so no part of the first release may require, wait for or upload
to them. Codex is therefore a single point of failure on purpose: a missing,
pending, stale, rate-limited or ambiguous Codex review blocks the merge, and
nothing else can stand in for it. The sections below that describe the
withdrawn services document the excluded consumer templates. A later release
must remove those parts before it adds the templates back.

Affected-test selection is excluded as well. The Python profile depends on
the full isolated suite instead, so only the other profiles still stop at
that step.

Python code under test shares a process with the test runner, so malicious
code could forge its own pass and its own coverage report. The coverage job
therefore still fails by default. It opens only when the test policy on the
protected base accepts `in-process-test-completion` in `accepted_limits` and
the platform contract authorizes that repository:

- only the `python` profile may accept the limit;
- only one consumer may accept it, with explicit maintainer approval. The
  contract holds one SHA-256 commitment to that repository's ID and a random
  nonce, and the nonce stays in the consumer's own policy. The gate takes the
  ID from the runner, so another repository cannot use the entry. A second
  consumer needs a reviewed platform change;
- a pull request cannot add the entry for itself. The gate reads the protected
  base, and the non-regression check rejects a head that adds it;
- the entry therefore reaches the protected base before the gate is required
  there: in a normal, separately reviewed pull request that the maintainer
  approves by name. Afterwards, adding or changing the entry means that the
  maintainer first lifts the requirement. A normal pull request can remove the
  entry, and then every later pull request is blocked;
- the code still runs without network, secrets or write access, protected
  tests stay byte-bound to the base, and the Codex review still applies.

Accepting the limit proves nothing about isolation and closes no blocker.

The split decides which release needs a blocker. It closes none of them:

- all 18 items in `required_before_release` must be proven, audited and
  removed before the first release;
- each deferred item stays open and still blocks the release that adds its
  feature;
- each `withdrawn-services` item stays open until an authenticated readback
  shows that the service is gone, and applies in full if the service returns;
- the validator requires every open blocker to belong to exactly one release.

`x-canary-ruleset-exception` permits one organization ruleset, created with
explicit maintainer approval, that targets only the private diagnostic canary
repository. Evaluate mode can read back the profile assignment, but it blocks
nothing. Proving that GitHub refuses a merge therefore needs an active ruleset
there. The exception never covers a consumer, its results are not cutover
evidence, and the ruleset is removed after the canary round. The maintainer
who approves it also owns its removal, including after an interrupted round,
and reads back that it is gone.

`x-pilot-ruleset-exception` permits one more organization ruleset, for a pilot
in one consumer repository. It is the repository whose commitment also stands in
`accepted_limits`, so its identity stays private. The ruleset names one exact
audited platform commit. Pilot results close no blocker by themselves, and no
other consumer is covered. The repository keeps its own CI and its required
checks.

The pilot needs two explicit maintainer approvals. Merging this exception is
neither of them:

1. Creating the ruleset, even in evaluate mode, where it blocks nothing.
2. Making it active, after looking at the evaluate results.

Changing the platform commit during the pilot returns the ruleset to evaluate
mode and needs both approvals again.

The gate cannot turn green in evaluate mode. GitHub returns only active rules
to the review readers, and they stop when no active rule requires the platform
workflow. `Koios CI / Codex evidence` therefore fails,
`Koios CI / findings resolved` is skipped, and `CI / required` fails. That red
result is expected and is not a finding about the pull request. The second
approval looks at these results instead:

- the seven jobs before the review: fast scope, fast deterministic, final
  candidate admission, deterministic, security, isolated runtime evidence and
  coverage;
- that the Codex evidence job stops for exactly this reason;
- Codex's own review of the same head on the pull request;
- the repository's own CI on the same head.

This follows from GitHub's documentation and the readers' code. The complete
gate has not run in evaluate mode yet. In the canary, a small test workflow
started from a ruleset in evaluate mode, and the complete gate passed only under
an active rule. The first pull request after activation must therefore show a
complete pass, or the ruleset returns to evaluate mode.

The ruleset is removed on 31 March 2027, or earlier when the pilot stops. A
longer pilot needs a new audited change. The maintainer who approves the
ruleset also owns its removal, including after an interrupted pilot, and reads
back that it is gone. No code enforces the end date or the removal: the
validator checks only this contract and cannot see the live ruleset.

`ruleset_activation_permitted` stays false. Neither exception is a cutover.

## Source-bound merge gate v1 (blocked release)

Five immutable source workflows expose one stable terminal job/check context
named `CI / required` with no expression-based job naming. Their workflow
display names are profile-qualified so hosted suites remain distinguishable:

- `baseline` — `.github/workflows/merge-gate-v1.yml`;
- `python` — `.github/workflows/merge-gate-python-v1.yml`;
- `node` — `.github/workflows/merge-gate-node-v1.yml`;
- `powershell` — `.github/workflows/merge-gate-powershell-v1.yml`;
- `critical-ml` — `.github/workflows/merge-gate-critical-ml-v1.yml`.

The baseline file is canonical and
`scripts/generate_merge_gate_profiles.py --check` rejects drift in the other
four. The validator also compares all gate jobs with a reviewed digest. This
makes a change to a step, runner or condition visible, but it does not prevent
one: a pull request can update the digest too, `main` requires no approval, and
the digest does not cover the scripts that the jobs call. Reviewers must
therefore read every change to it. Every file has only unfiltered `pull_request` and `merge_group` events,
read-only permissions, an immutable profile constant, and a literal
profile-scoped, non-cancelling concurrency key. Ruleset workflows omit
`cancel-in-progress` because cancellation is unsupported for this rule type.
Every profile job remains source-guarded when
`github.repository == 'koios-ai/ci-platform'`, while the terminal name stays
the static consumer contract `CI / required`. Conditional skipped-job names are
forbidden because GitHub can expose the unevaluated expression as the hosted
check name. After the bootstrap change lands, disable all five merge-gate
workflows in the platform source repository and capture an authenticated
readback proving each is disabled; leave `continuous-validation.yml` enabled.
Until that readback exists, source-side duplicate suites remain a release
blocker and the workflows must not be used as consumer authority.
The source repository instead has one distinct `continuous-validation.yml`
gate for pull requests, merge groups, `main`, and schedules. After a pinned
Python 3.12.13 install and `pip check`, it enforces generator drift, structural
contract validation, Ruff lint/format, repository-wide script mypy, and the
ordinary pytest suite in both plugin modes.
Both the source workflow and the local dual-plugin watchdog use exactly two
pinned xdist workers; isolated mode loads only `xdist.plugin` explicitly, and
the local complete-suite subprocess deadline remains fixed at 120 seconds.
Its repository-and-event concurrency cancels only superseded pull-request
runs; merge-group, `main` push, and scheduled runs retain independent keys and
are never cancelled by that policy. The platform's privileged
`pull_request_target` label invalidator also admits only same-repository heads,
so an external fork cannot allocate its write-capable runner.
Source validation and the five candidate profile workflows install the same
Linux x86-64 wheel lock with `--require-hashes` and binary distributions only.
The lock covers direct tools and their dependencies. Hosted consumer evidence
and an independent audit are still required before release.

The organization must own a required, non-repository-editable, single-select
`ci_profile` property. It has no default, empty, or inherited value: a user
must explicitly assign every repository. Five non-overlapping organization
rulesets target `props.ci_profile:<profile>` on `~DEFAULT_BRANCH` and each
requires only its matching workflow path.
The property is routing authority only: workflow code never fetches or reads
custom properties. Hosted readback must prove exactly one expected workflow
and zero unexpected profile workflows before release.

`scripts/merge_gate_policy.py` validates the closed profile/path pair, the
platform repository and commit, exact base/head SHA, profile-scoped multipush
cancellation, merge-group behavior, and explicit required/not-applicable
lanes. It admits only the `python` profile in the first release and rejects
any caller-supplied review result. If the author, sender or run
identity indicates Dependabot, the policy blocks admission. A diagnostic digest requires the exact bot author and
sender, matching original and triggering actors, repository and PR ref,
and a checkout at the PR head. A maintainer rerun gets no digest.
The digest binds the event action, pinned workflow, run ID and attempt,
actors, repository ID and name on both sides, PR number, base and head
SHAs, and the complete dependency-only path set. Changes to Dependabot
configuration or workflows are outside that set.
For this diagnostic, the CLI requires a single commit whose sole parent is
the event base. It reads the commit object and checks the raw Git inventory.
Every present side must be a regular, non-executable file. Additions and
deletions must have exactly one absent side. Mode or type changes and
incomplete histories cannot establish dependency scope. The digest does
not verify a commit signature, establish current branch freshness or grant
an exemption from review.
The NUL-delimited Git diff
includes deletions and both sides of renames/copies, so moving or deleting
non-dependency code cannot disappear from that scope proof.
`--find-copies-harder` also exposes an unchanged source file copied onto an
allowed dependency path. Fork pull requests are explicitly unsupported by v1
and fail before admission.

To check a live update from a trusted platform checkout, supply the expected
repository, protected main tip, PR head, workflow filename, original run,
attempt and every required job name from independent operator policy.
Use a trusted local Git store containing both commits and their diff inputs.

```bash
python -I -B scripts/audit_dependency_run.py --repo "$store" \
  --repository "$owner/$repo" --repository-id "$id" --pr "$pr" \
  --base "$base" --head "$head" --workflow ci.yml --run "$run" \
  --attempt "$attempt" --job "Build" --job "Tests"
```

The reader uses authenticated GitHub GETs and local Git objects. It checks
the signed single update, current merge preview, original and triggering
bot identities, unique PR run and selected completed jobs. It rechecks
the run, PR and base before reporting. A rejected or incomplete observation
exits nonzero. Keep the output private. Job records do not prove which
tree each step executed, isolation, event sender or deterministic results.
This diagnostic never publishes a check or authorizes a merge.

For a pnpm v9 workspace, the default reader still rejects nested manifests.
To examine a single pinned patch separately, start from the reviewed base in
an isolated directory. Change just the selected member's exact version and
regenerate the lockfile with the reviewed pnpm version and scripts disabled.
Inspect the diff and registry integrity. Compute SHA-256 over this independent
lockfile, never over the submitted copy. With the platform dependencies
installed, append these arguments to the command above.

```bash
--pnpm-patch apps/client example-lib 1.2.4 "$expected_lock_sha256"
```

The observation requires one existing member, one direct consumer, a higher
patch in the same minor series and only the corresponding lock changes.
The reader checks both dependency graphs and active patches. Unrelated edits,
changes to transitive package releases and lockfile reformatting require
separate review. Run a frozen install and tests independently. This mode
does not extend the merge policy's list of dependency paths.

### Live review evidence

One workflow run carries both the quality lanes and the review evidence. The
first attempt for a draft runs only the scope and the fast checks. Then
`final-candidate` fails on purpose, and every later lane is skipped. "Re-run
failed jobs" repeats that job and everything after it, so the full work runs once.
This stop only saves runner time: any later attempt runs every lane, and the
review jobs reject a pull request that is still a draft. They start only after
deterministic checks, security, isolated runtime and coverage succeed. They run
`scripts/review_evidence.py` from the immutable platform checkout with the
job's read-only token and never check out target code. Nothing waits, polls,
labels, dispatches or writes a check.

Every reader first confirms that the pull request is open, is not a draft,
comes from the same repository, targets `main` and still has the event's exact
head and base. It also confirms that its own run is the newest run of this gate
for that head, so re-running an older run cannot hide a newer failure. GitHub
binds a required workflow's result to the commit, not to the pull request, so
every reader also blocks while another open pull request has the same head.
Require resolved conversations in the repository's own branch rules as well,
because GitHub checks those separately for each pull request.

For a ruleset workflow GitHub reports the branch it was selected from as
`workflow_ref`, even when the rule pins a commit. So the reference cannot show
whether the rule is pinned. Every reader therefore reads the live rules of
`main` and requires exactly one organization rule entry for this platform,
pinned to the path and commit that are running. An unpinned rule or a second
platform entry at any level blocks. After moving the pin, start a new run;
re-running an older one stays blocked. The readers start only after the
coverage lane succeeds. In a repository that has not accepted the limit above,
that lane blocks first and this check never runs.

The rule readback has limits. The first two stay covered by open release
blockers for the supported release and the ruleset readback:

- It proves which commit is pinned, not that the commit is an approved
  release. The maintainer who sets the pin decides that.
- GitHub returns only active rules and does not tell the job who may bypass
  them. A platform rule in evaluate mode is invisible: alone it counts as
  missing and blocks, next to a pinned active rule it goes unnoticed. Check
  the mode and the bypass list in the ruleset itself.
- A required workflow from another repository only adds a condition, so it
  does not block.
- It shows the rules at the time of the read. A rule, a review thread or
  another pull request can change between the last read and the merge. Require
  resolved conversations and up-to-date branches in the repository's own rules.
  They narrow that window but do not close it.
- The gate does not run `scripts/validate_consumer.py`. That check belongs to
  the excluded consumer templates.

The boundary is read again after the evidence. The accepted signals are:

| Reader | Accepted on the exact head | Blocks, among others |
|---|---|---|
| Codex | The state in its one summary comment names the full head, is completed and has no findings, and it left no review there | A summary for another commit, a running or failed review |
| Threads | No unresolved review thread | Incomplete pagination |

People with write access can edit Codex's comment. The reader compares the
REST and GraphQL copies and blocks when anyone else ever edited it. Codex
keeps one summary per pull request, so continue in a new pull request after
such an edit.

To finish a draft, mark it ready and wait for the Codex review. Then use
GitHub's "Re-run failed jobs" on the newest gate run. GitHub keeps the results
that already passed, so `findings-resolved` reads the Codex evidence again. If
a new review is needed, repeat the re-run afterwards. To see the tests of a
draft earlier, re-run its failed jobs; the review jobs then still block. A pull
request opened as ready runs everything at once and needs a re-run only if the
Codex review was not finished in time. Closing and reopening the pull request
starts a new run.

The scope, admission, review and final jobs use the one-CPU runner
`ubuntu-slim`, because they never build, test or scan target code. Its label
follows GitHub's current Ubuntu image. Python stays pinned by `setup-python`.

The Codex signal follows recorded output, not a documented contract. A changed
format blocks. The GraphQL reads, the partial re-run and GitHub's use of its
result still need hosted verification.

### Scope and quality lanes

Target dependencies, tests, scans, and coverage all require a successful
`admitted=true` final-candidate result. The terminal job is always present and
fails closed when any required result is failed, skipped, missing, or
inconclusive.

The trusted fast/static lanes never install or execute target dependencies.
Every actual workflow run rejects tracked Git symlinks, gitlinks, and unmerged
entries before host-side target reads. Profile-specific target dependency,
audit, type, and test work is staged into constrained OCI containers:

- baseline parses repository JSON, TOML, and YAML;
- Python runs pinned Ruff 0.14.14 and formatting on the trusted static lane.
  The profile checks the complete exact-pin dependency graph before running
  tools. A root requirements.txt is required. Up to eight distinct root-level
  files of at most 256,000 bytes each may share includes. Missing files,
  cycles and unresolved ranges block the run. The isolated runner reads and
  validates the graph again before staging only those files for the networked
  dependency container. Networkless containers then run strict mypy 1.19.1
  and the protected-base pytest policy against separately installed dependencies.
  A directory named `src` without `__init__.py` is an additional import root.
  The pinned mypy search-path probe reports installed wheels as third-party
  packages under PEP 561. It never runs code from the target environment.
  Pytest loads its trusted tools first, then appends the checkout, optional
  source directory and installed dependencies without processing startup hooks.
- critical-ML additionally requires protected leakage, lineage, model, parity,
  and schema hooks;
- Node requires one lockfile, an exact `packageManager`, a protected-base
  explicit per-file test manifest, and the digest-pinned Node 22.14.0 image.
  The active npm path verifies its image-owned npm 10.9.2 before network use,
  audits production and development dependencies at the lowest blocking
  severity, and rejects non-registry manifest, override, and lockfile sources.
  pnpm and Yarn remain blocked until their Corepack artifacts are digest-bound;
- PowerShell requires a preloaded image and an explicit, locally supplied
  Pester 5.7.1 archive. Hosted workflows supply neither and stay blocked.

These target-runtime results remain diagnostic. For Python, critical-ML,
npm and PowerShell, the Linux runner needs non-interactive sudo for two
temporary tmpfs mounts in a private host-generated directory. Dependency installation gets
2 GiB and 131,072 inodes. Runtime output gets 128 MiB and 4,096 inodes with
execution disabled. Both require nodev and nosuid. The supervisor checks
the actual mount types, flags, byte limits and inode limits before running
containers. A missing limit or mount failure stops the job.

After a successful exit, the host copies only the expected regular files
into a new directory outside the mounts. The existing 10,000,000-byte file
and 25,000,000-byte bundle limits include the serialized attestation.
The supervisor verifies the complete staged bundle before moving the payload
into place and publishes the attestation last. The separate verification
job still checks the downloaded bundle independently. The critical JUnit
report stays on the evidence filesystem even when coverage goes elsewhere.
Verification and promotion follow successful unmounts. On a Docker client
timeout the supervisor uses only the container ID recorded outside the
mounts for cleanup. Timeout always fails the job.

The first runtime step records a monotonic timestamp before checkout.
Checkout, tool setup, Docker builds and container runs share an 80-minute
window. Each Docker command in the plan gets at most 60 minutes and no more
than the remaining whole seconds. A missing, invalid or expired clock stops
execution. A late return fails the step and prevents artifact upload.
The 90-minute job limit leaves a nominal ten minutes for teardown, upload
and runner overhead. Time before the first step, runner cancellation and
daemon-side build cleanup still need independent hosted verification.

Candidate code can still forge internally consistent output. The coverage job
therefore stops unless the protected base of the one authorized repository
accepts that limit, as described above. Release requires
independent observation of test completion, fresh reconstruction and hosted
proof of mount enforcement, cleanup and bounded extraction.

Security always includes the platform-owned `secret_scan.py` floor. Its
tool/canonical-config digest and positive/negative canaries are contract-bound, it reads
only Git-tracked target files, redacts values, and fails closed on oversized
files. Python/critical add target-manifest `pip-audit` and Bandit; Node adds its
manager audit. Baseline and PowerShell may mark the profile-specific security
extension not applicable, but never skip the common scan. Coverage is
explicitly not applicable for baseline, Node, and PowerShell rather than being
represented as a synthetic PASS.

`.github/workflows/required.yml` and `reusable-final.yml` are explicitly named
legacy/inactive; the former is manual-dispatch-only and its terminal job is
named `LEGACY / inactive fast diagnostics`, so it cannot publish the stable
`CI / required` context. Therefore
the five mapped profile workflows are the complete source-bound
`pull_request` plus `merge_group` candidate set for v1.
Legacy workflows must still parse before hosted evidence can run: `job.*` and
`runner.*` contexts are forbidden in job-level environment maps. Immutable
workflow provenance is bound in step-level environment maps, while runner temp
paths are exported by the first shell step through `GITHUB_ENV`. The
PowerShell test wrapper derives every owned artifact path with `Join-Path`, so
cleanup remains contained on Windows and Linux runners.

The 2026-07-27 organization readback shows GitHub Code Quality disabled (the UI
offers `Enable Code Quality`), with no context, threshold, configuration, or
canary. It is permanently excluded from this architecture. Release remains
blocked until authenticated receipts prove organization repository access is
`No repositories` with enforcement and that Code Quality billing has ceased.
Both receipts must be present together and bind the exact organization/surface,
fresh capture time, authenticated method, identified reviewer, GitHub provider,
semantic state, and canonical SHA-256 digest. Null, partial, stale, malformed,
or contradictory receipts preserve both release blockers. The separate AI
findings page may be disabled, but the product's in-PR AI fixes are not a
documented optional mode; this is why no deterministic-only Code Quality canary
exists.
The deterministic replacement map in
`contract/deterministic-quality-v1.json` binds every severe historical class
to the production Ruff or strict-mypy configuration, its exact diagnostic ID,
and a failing canary; CodeQL and other repository-owned security checks remain
distinct.

DeepSource disposition is also blocked. JSON Schema validates both the blocked
template (including null evidence) and the stronger complete-map shape. A
complete map must then pass semantic receipt validation: source config receipts
bind repository/source SHA/config digest/analyzers; hosted inventories bind
repository, provider signal IDs, reviewer/source metadata, and fresh
timestamps; positive and negative canaries bind allowlisted owners, exact
versions/config digests, fixture digests, output digests, and execution time.
The live-ruleset and App/subscription preconditions are hashed evidence-file
receipts with authenticated DeepSource/provider, source, reviewer, freshness,
and semantic-state validation; bare booleans cannot authorize a transition.
Expected exits and diagnostic hashes come from the immutable platform schema,
not the execution receipt; actual values must match them exactly. Boolean
exits, exit 126/127, coordinated receipt mutations, and unrelated failures
therefore cannot prove a vulnerability. SCA graphs bind
manifest/profile/package sets to CycloneDX-shaped SBOMs.

The 2026-07-27 DeepSource readback records the fixed Team subscription,
fail-on-no-data enabled, checked-in `.deepsource.toml` enabled, automatic AI
credit recharge disabled, and the master AI Agents switch disabled. AI Review,
AI Autofix, enhanced-secrets AI, and PR-report-card AI must remain disabled,
but their individual hosted child-state receipts (including PR report card)
and the hard overage stop remain blockers. A `DeepSource: AI Review` context is
forbidden drift that fails closed.
Deterministic analysis and SCA remain active. For each non-AI signal, a complete
evidence set may support either `retain-unique-defense-in-depth` under the
fixed-price/unlimited-PR policy or `replace-proven-duplicate`; the validator
does not impose one estate-wide answer. Reachability, Dynamic Risk, EPSS, CVSS,
and license-compliance are never silently retired. A replacement disposition
requires an exhaustive, unique typed mapping for every hosted static rule and
each of those five SCA capabilities to one deterministic central owner and an
executed negative canary bound to the parent proof. The complete per-item
semantic record—provider item, owner/tool/version/config, command, fixture,
captured output, diagnostic digest, nonzero exit, and execution time—is covered
by the RSA-signed execution payload. Its signed key set must exactly equal the
hosted static-rule plus SCA-capability inventories, and each replacement receipt
must exactly match its signed record; recomputing ordinary file hashes is not
authorization. Missing, extra, duplicated, mismatched, or misowned entries
retain/block the provider signal instead of claiming parity.
Usage-priced AI Review has
only one permitted outcome: `disable-usage-based-ai`. Hash-valid but
semantically empty receipts are not proof.

## Required-context ownership

| Required context | Sole publisher |
| --- | --- |
| `CI / required` | the selected profile workflow's `merge` terminal job (exactly one of five immutable paths) |
| `Security / required` | `.github/workflows/final-required.yml:publish-security` |
| `Coverage / required` | `.github/workflows/final-required.yml:publish-coverage` |
| `AI / CodeRabbit final` | `.github/workflows/coderabbit-final.yml:publish-coderabbit` |
| `AI / Codex final` | `.github/workflows/codex-final-gate.yml:publish-codex` |
| `AI / findings resolved` | `.github/workflows/ai-findings-resolved.yml:publish-findings` |

Only those five consumer jobs have `checks:write`. They are metadata-only,
never check out pull-request code, never receive provider credentials, and
cannot write commit statuses. Security and coverage are published separately;
one successful gate cannot mint the other context.

`Security / required` also folds in native DeepSource evidence when the exact
protected-base commit contains `.deepsource.toml`. The immutable platform
publisher polls commit statuses and check runs for the exact PR head, pins the
native DeepSource App/status identities, and requires a distinct status for
each enabled analyzer (Python, JavaScript, Docker, Secrets or Test coverage) and each
configured Python dependency file. Declare `dependency_file_paths` directly
on the [Python analyzer](https://docs.deepsource.com/docs/platform/reference/core-analyzers).
The parser also accepts the existing nested metadata form. Declaring both
or setting paths on another enabled analyzer blocks evaluation. In particular,
JavaScript directory hints do not establish which npm target is monitored.

An enabled JavaScript analyzer also requires an explicit npm scope in
`.github/ci-platform-deepsource-npm.toml` at the same protected base commit.
The following synthetic example requires separate JavaScript and root npm
results. The target ID is the stable segment following `sca/` in the
authenticated dependency report. Check it across multiple runs before use.

```toml
version = 1
[targets]
"package.json" = "demo1"
```

For static analysis alone, leave the targets table empty. Keep the table and
version. An unexpected npm result blocks that profile. A missing scope file,
unknown target, different report ID or missing JavaScript verdict cannot pass.
The scope records existing provider configuration and never provisions a scan.
Its blob SHA is part of the evidence digest. Adding, removing or changing this
file requires the same audited migration as other protected policies. Do not
install this example during the release freeze.

Unknown enabled analyzers, duplicate
names, ambiguous dependency basenames and empty active policies fail closed.
A latest status from another author blocks. Only authenticated provider
updates count toward run history. Each such update must link to the exact repository and commit in GitHub
and to a distinct analyzer or dependency report in one DeepSource run.
Repeated updates to the same report use the newest status ID. Multiple
run IDs in the active history block evaluation, even on a retry of the
same commit. Status order alone cannot establish which run superseded
another. Verify provider run ownership and retry behavior before adoption.
The publisher also requires the unique newest App-owned `DeepSource analysis` check
and includes a digest of that evidence in the published check. Missing,
pending, duplicated, malformed, failed, timed-out, or unavailable analysis
evidence fails closed. Separate Python and Docker commit statuses do not
substitute for the App-owned analysis check. Verify the delivery format before
any consumer adoption. An authenticated `DeepSource: AI Review` status or check
signals configuration drift. Name collisions fail separately as untrusted
evidence. Neither can authorize a pass. The refusal digest includes the
observed record IDs and outcomes when their IDs are valid.
`DeepSource: Test coverage` is ignored only while the trusted base config keeps
that analyzer disabled. A
pull request cannot delete or weaken its own config to bypass this gate because
activation and policy come from the protected base.

The central AI publisher does not decide whether CodeRabbit or Codex passed.
Consumer-local, default-branch source at
`.github/ci/evaluate_ai_provider.py` evaluates provider-native reviews,
App-backed deliveries, failure/usage messages, and unresolved threads. The
platform action validates and binds that evidence before publishing it.

No synthetic text envelope is a success signal. CodeRabbit requires the newest
unambiguous exact-head native review, the newest exact App-owned delivery after
that review, its successful exact-head `CodeRabbit` check from the same App,
complete review-thread pagination, zero unresolved provider threads, and no
failure, quota, or outage marker. Duplicate IDs, malformed timestamps, stale
heads, wrong Apps, skipped reviews, and incomplete pagination fail closed.
The latest CodeRabbit review must contain text. Both readers also check
every CodeRabbit review of that commit for architecture findings and comments
outside the diff, including quoted sections and collapsed badges. These findings
have no inline thread to resolve. A later comment on the
same commit cannot clear them. Review the fix on a new commit, with fresh
provider evidence. Unresolved inline threads still block across commits.

Both readers first validate all same-name checks on the commit. Every
entry needs a unique ID and a valid time interval. A completion time can
sort correctly even when it precedes the start of its own check. The
readers reject that history even if the invalid entry currently identifies
another pull request. A pull request association at read time cannot prove
who owned a check throughout its lifetime. This rule can delay a valid
review, but keeps the history validation independent of that association.

Both readers then bind each check to one pull request, repository and head.
A valid failure on another pull request cannot replace the current result.
If only other pull requests have checks, the current one stays pending
until its own check arrives or polling expires. Unknown ownership or
overlapping attempts for the current pull request block that revision.
Correct the source of the ambiguity and review a new revision. A retry
cannot repair malformed history.

**Recovering a review with ambiguous ownership**

A new success on the same commit cannot repair an earlier check whose
owner is unknown. A pull request link can follow the branch to its new
head while the check still describes the earlier commit.

1. Pause promotion. Record the check IDs, App identities, check revisions
   and pull request associations from the complete history before merging.
   Keep the evidence private. A missing association after the pull request
   closes cannot reconstruct what was verified earlier.
2. Identify and correct the cause, such as a second writer using the same
   check name. If the cause is unresolved, keep the hold. Do not retry
   the same commit, reassign old results or remove review threads.
3. On the next reviewed change, require a new provider review, delivery and
   check for the new head. Verify their order, repository identities and
   pull request. Confirm the full thread history remains resolved.

Before activation, demonstrate both the refusal and the recovery on a
hosted pull request. Preserve the two revisions and their separate evidence.
An offline fixture can check reader behavior but cannot prove provider delivery.

The AI and final context publishers check for other open pull requests
using the same head on `main`. Each check reads one complete response including
drafts. At 100 or more open pull requests targeting that branch, or if the
response indicates pagination or a partial result, publication of success
stops. Both publishers repeat the check after writing and after readback.
A later change can invalidate this observation. A trusted
merge decision must still bind the pull request, its current lifecycle and
the revision being admitted. A named commit check alone cannot do this.

Codex has no assumed native check and remains disabled unless a protected
hosted-canary flag proves the exact native review/App-delivery shapes. Even
with that flag, only a current-head native Codex review whose complete trimmed
body is exactly `PASS`, followed by its App-owned delivery, can pass. Generic
prose alone never flips that flag.

Provider identities are closed:

- CodeRabbit review actor `coderabbitai[bot]`; delivery App ID `347564`,
  slug `coderabbitai`. Its native `CodeRabbit` check is mandatory and must be
  completed successfully on the exact head by that App; “Review skipped” never
  passes.
- Codex review actor `chatgpt-codex-connector[bot]`; delivery App ID `1144995`,
  slug `chatgpt-codex-connector`. No Codex-native check is assumed or invented,
  and the local evaluator defaults its hosted-canary gate to false.

## Trust boundary

Each profile-specific required workflow, when evaluated for a consumer
repository:

- runs on every `pull_request` and `merge_group`;
- has read-only repository permissions and no secret, OIDC, environment,
  artifact-download, cache-sharing, or write-token capability;
- cancels only obsolete runs for the same profile and pull request;
- checks out the exact target head under `target`;
- checks out `job.workflow_repository` at `job.workflow_sha` under `platform`;
- keeps bounded fast policy evaluation separate from all final-candidate
  dependency, test, security, and coverage execution.

Final preflight keeps the repository read credential in the HTTPS broker.
The Git worker runs as an unprivileged user in private Linux PID and network
namespaces with a quota-limited temporary filesystem. After the worker exits,
a fresh offline verifier reads a sealed object store. The fast lane and final
evidence derive their paths using the same exact-commit Git diff. The preflight
runner must provide non-interactive sudo and the Ubuntu native namespace tools.
An unavailable launcher or incomplete transfer blocks final admission.

The fast lane runs platform-owned structured-file validation or bounded Ruff
format/lint against the target bytes plus the platform secret scan. It installs
only the pinned platform toolchain; it does not install target dependencies,
import target modules, run target tests, or start the target runtime. After
Task 3 supplies a successful exact-head final admission, heavier untrusted
profile execution occurs only in read-only, repository-unprivileged OCI
containers.

The Python supervisor stages a base-SHA-bound manifest containing the protected
test policy and protected-file digests and mounts it read-only; the target
runtime does not require Git. Node Corepack manager downloads remain blocked
until pnpm 10.4.1 and Yarn 4.7.0 artifacts are digest-bound.

For an offline PowerShell rehearsal, supply `--pester-package` to the isolated
runner with a local copy of the [Pester 5.7.1 package](https://www.powershellgallery.com/packages/Pester/5.7.1).
The runner checks all 325,233 bytes against the SHA-256 pin before opening
the archive. It stages six fixed module files in bounded storage and mounts
them read-only. The command cannot pull an image or download a module.
Both Git revisions must contain a nonempty `tests/**/*.Tests.ps1` inventory.
The candidate must retain every base file. The verifier checks the complete
candidate file list against JUnit suites and requires a distinct passing
result for each reported case, with at least one per file. File coverage
does not establish that every historical case ran. The policy digest binds
the file inventory and the archive digest. The image digest is checked
separately. No hosted acquisition, activation or release change is included.

The immutable platform runner owns command construction: repository strings
are not passed to a shell, Node tests come from a protected-base per-file
manifest, mutable Pester acquisition is disabled, and Python target
dependencies are separate from the platform interpreter. The coverage lane
loads the complete test policy and protected test/support bytes from the exact
protected base, applies those selectors to the candidate head, and runs the
full suite once. Critical-ML additionally validates every mandatory
safety-hook category. The fresh verifier checks the platform revision and
clean tree, reloads the policy and protected file hashes from the base commit,
and compares the reported selectors and digest with those independently
derived values. For critical suites it reconciles the recorded collection,
per-file totals and individual JUnit cases. Coverage evaluation runs under
isolated Python. Runtime containers have daemon logging disabled and their
standard streams are discarded by the host. These checks detect inconsistent
records, but the candidate still controls the scratch files. These runs remain
diagnostic until the trusted supervisor and bounded-output blockers are closed.

The capture and verification jobs independently read the repository ID,
event name, workflow run ID and attempt from the runner. Runtime attestation
schema 2 binds those fields for every profile. Discard earlier bundles and
capture fresh evidence in the same run and attempt as verification. The
verifier checks the exact pinned image digest for Node and PowerShell and
the no-image marker for baseline. Python and critical ML build an image
locally, so its reported image ID is checked for format only. Those builds
still need independent provenance. A matching record alone cannot prove
which image executed or authorize a merge.

The active npm runtime admits only the supported package-lock v3 subset: every
non-root package must use an official registry tarball and one canonical
SHA-512 SRI, and unknown/source-bearing lock fields fail closed. The supported
metadata subset includes a single glibc or musl selector and up to eight
HTTPS funding strings or descriptors with a URL and optional type. The
registry tarball URL must match the installed name, case and locked version
exactly. Reject conflicting name spellings across package paths and dependency
declarations. Only transitive records can carry a single literal workspace
directory, a legacy single Node minimum engine list, or a simple numeric
dependency range with one trailing space. Root workspaces stay unsupported.
A scoped optional peer can refer to an unscoped registry package by a
bounded npm version range only when the target is present and the alias
itself is absent from the installed inventory. This does not enable installing
aliases.

The npm reader accepts a limited form of [direct dependency overrides](https://docs.npmjs.com/cli/v10/configuring-npm/package-json/#overrides).
A top-level entry such as `"widget": "$widget"` must refer to the same
unscoped package, declared once in either `dependencies` or `devDependencies`.
The lockfile root must repeat that group and spec exactly. The only supported
reference targets are stable numeric triples or caret ranges over those
triples, with up to nine digits per component and no leading zeros. The one
installed copy must sit at the root and match the range, registry URL and
integrity requirements. Cross-package, nested and version-qualified references
are unsupported. The reader resolves the reference only in memory.

Validate the staged manifest and lock again before constructing
install and audit commands. Preserve the committed bytes. The
runtime never fetches funding links and keeps npm funding disabled. pnpm and Yarn
locks receive bounded structural YAML screening but cannot run until their
manager artifacts are digest-bound. Python Bandit receives the immutable
`contract/bandit-v1.ini` through `--ini`, preventing a candidate `.bandit`
file from changing the security selection. The Python runtime image build
context is an allowlist of its Dockerfile, Linux wheel lock, three
runtime configs, and five runtime scripts; unrelated checkout bytes never
enter the Docker daemon context.

Bandit scans every `.py` and `.pyw` file outside the Git directory, tests
included, with no rule switched off. A plain `assert` in a test therefore stops
the gate. An inline `# nosec` comment still silences a finding, Bandit skips a
file that it cannot parse, and Python under any other name is not scanned.

The validator compares all managed consumer controllers and the provider evaluator
against the templates shipped by the exact platform commit. It rejects mutable
actions, secret inheritance, pull-request-head execution in privileged jobs,
context spoofing, status writers, and any sixth `checks:write` job.
It also forbids every job-level reusable-workflow call in untrusted workflows:
GitHub composes the caller and called job names into a check name, so an
arbitrary pinned external workflow could otherwise synthesize a stable
required context while still appearing as the GitHub Actions App.
All unmanaged `push`, `pull_request`, `merge_group`, `workflow_dispatch`, and
`workflow_call` jobs are treated as untrusted and therefore cannot receive
secrets, a token reference, write/OIDC permission, environments, shared caches,
or downloaded artifacts. The three exact managed final-subject, resume, and
finalizer `workflow_dispatch` templates are the only exceptions: they execute
metadata-only default-branch code, bind their caller/subject identities, and
match the immutable platform templates byte-for-byte. Every other privileged
event is rejected unless it is one of the exact managed templates. The
organization required workflow itself is accepted only from `refs/heads/main`.

That static validation runs after a feature-branch push. It cannot retract a
secret already exposed by a malicious same-repository `push` workflow added in
that push. Consumer rollout therefore additionally requires repository and
organization policy that makes branch workflows secretless and unable to
obtain OIDC, environments, or write-capable tokens before default-branch
validation. This is a hard no-cutover blocker, not a claim made by the
validator.

For privileged controllers, the live pull-request API and an exact structured
run name bind the PR head/base; the run path, default-branch head/ref, actor,
triggering actor, workflow ID, run ID, and attempt independently bind the
controller source. Publishers validate both halves, repository and head
repository, GitHub Actions App ID `15368`, and the current PR. The deterministic
publisher also treats `referenced_workflows[].path` (authored selector),
`.ref` (canonical branch/tag ref), and `.sha` (resolved source) as separate
fields: it requires the reusable workflow's authored selector to be the
literal locked `@<SHA>`, the resolved SHA to match, and no branch/tag ref.
It never constructs a workflow path from `refs/heads/*`. Publishers paginate
complete histories and refuse to write if a newer same-workflow/PR/head
run—including a startup failure with no check—exists. They repeat that
freshness check before and after the write.

All five managed `pull_request_target` controller templates are filtered to base branch
`main`. Their preflight, provider evaluator, promoter, and publishers also
require the live pull request base ref to be exactly `main`, the base and head
repository identities to match the target repository, and the workflow source
to be exactly `refs/heads/main`. A PR targeting a release or feature branch
cannot invoke a privileged controller from that branch's altered workflow.

The check publishers and AI review promoter also read the exact
[main branch reference](https://docs.github.com/en/rest/git/refs#get-a-reference)
with their existing read access. The PR base and the live commit must both
match the protected workflow SHA. Publishers repeat the read after listing
prior checks, immediately before writing. If a later freshness check fails,
they attempt cancellation and verify the result. The promoter rechecks the
run and branch after adding the label and checks ownership before rollback. These reads
cannot make publication atomic or guarantee that the branch stays current
until merge. Keep the merge-time checks and rollout blockers in place.

The label invalidator is now implemented as a consumer template and an
installed platform canary workflow. The canary checks out the immutable
workflow revision and compares the checkout commit with the trusted event
SHA. A reopened PR can still name an older base in its payload. The PR head
is used only to identify the labels to invalidate. On every new commit,
reopen, or conversion to draft the controller removes both
`ci-final` and `ai-review-ready`; retries only labels still present on an
exact-head/lifecycle readback; and fails if absence cannot be proved.
The first two hosted delete canaries failed closed with HTTP 403 while the job
received `issues: write` and `pull-requests: read`. GitHub documents the PR-label
endpoint as accepting Pull requests write, so all label-mutating controller
roles now request `pull-requests: write` and no Issues permission. Repository
Issues remains disabled; broader workflow-token and PR-approval settings remain
disabled. `invalidation_controller_verified` still defaults to false until the
repaired workflow is on the protected default branch and a hosted labeled
lifecycle canary proves event delivery, both deletions, and final absence
readback.
`ready_for_review` must never re-finalize automatically. Existing checks remain
attached to an old SHA after a new commit and cannot satisfy the new head, but
same-SHA lifecycle reuse still requires external enforcement.

The REST adapter now enumerates every matching workflow run ID and every
attempt, including zero-job `startup_failure` rows, and rechecks the complete
inventory before and after label writes. Page counts must agree, attempts
must be contiguous, and the selected success must agree with the run detail.
The first attempt must corroborate the original dispatch creation time in
the workflow list. Intermediate attempt details may retain that time or
report a separate retry creation time strictly after the prior completion
and no later than their own update. Every attempt must match the dispatch
workflow path, branch and controller commit. Order dispatches by original
creation time and retries within each dispatch by attempt number. Every
other matching dispatch must have finished strictly before the selected
dispatch began.
Overlaps and timestamp ties require a fresh dispatch after outstanding work
finishes. A newer attempt of the selected run blocks even if it created no
jobs. This remains a hard no-cutover blocker until hosted API fixtures prove
the inventory is complete.

For a read-only diagnostic, use `status --repo OWNER/REPO --pr NUMBER
--head FULL_HEAD_SHA --json` with the same trusted run identities in the
controller environment. After source and job checks, status inspects the
inventory without acquiring the mutation lease. Missing, inconsistent and
superseded evidence returns a specific blocker. A matching inventory still
returns `latest-run-inventory-unverified` while the trust gate is disabled.
Use `finalize` for a new attempt. A repeated live finalize refuses to overwrite
saved state. Use `resume` with the exact head for an existing attempt. When
inventory trust is withdrawn, resume goes directly to refusal and rollback
of applied labels without waiting for a diagnostic read.

The new `final-subject-v1.yml` calls the reusable final workflow by immutable
platform SHA for all five supported profiles and then terminates. The narrowly
scoped `resume-finalizer-v1.yml` receives only the completed successful subject
workflow, revalidates its exact run ID, attempt, bot identity, immutable platform
SHA, current PR head, and protected base, and dispatches `finalize-python-v1.yml`.
Duplicate completion delivery reuses one rigorously validated existing controller;
manual resume reruns are rejected before dispatch.
Final gate discovery uses the three reusable workflow display names
and accepts only GitHub's optional caller-name prefix. Both subject and
controller run source SHAs must equal the captured PR base SHA; a default-branch
advance therefore blocks instead of changing trusted code mid-identity. The
controller uses GitHub Actions concurrency keyed by repository, PR, and head
with `cancel-in-progress: false`; a missing hosted-coordinator proof still
blocks locally. The post-completion handoff creates a new immutable dispatch
only after revalidating the same successful subject attempt. The dispatcher
compares that attempt with the current run and reads the PR again before
dispatch or reuse and after finding a new controller. The controller list
is scoped to the protected base commit. Admit new dispatches only below
100 runs on that base. To reconcile concurrent admissions, follow additional
pages for existing controllers. Missing rows, duplicate IDs, changing counts
and totals of 1,000 or more block the handoff.
A retry or PR change detected
after dispatch blocks the handoff but does not cancel the controller.
Revalidate independently before publishing. The broad GitHub rerun
endpoint remains forbidden because it cannot target an exact attempt safely.
Only the source-bound merge gate may re-run the failed jobs of its newest run.
Its quality lanes stay bound to the exact head and base. Its review jobs
reject a superseded attempt and read all evidence again.

`ci-final` starts deterministic final evidence; it does not directly start AI
review. After the exact-head Security and Coverage publishers both write and
read back successful, same-run, platform-owned checks, the metadata-only
`promote-ai-review` job revalidates the PR, current protected workflow source,
immutable platform source, current Actions run, complete workflow history, and
both checks. It then adds `ai-review-ready`, reads the label back, repeats the
current-head/run validation and checks the [issue event history](https://docs.github.com/en/rest/issues/events#list-issue-events).
Before writing the label and again during readback, the promoter checks
the newest attempt and repeats the publishers' complete open PR inventory.
A shared head or an incomplete inventory stops promotion. If the label
was written, the promoter checks ownership before attempting rollback.
These observations do not cover a later change in PR membership. Recheck
the PR, revision and lifecycle independently at merge.
Success and rollback both require exactly one new ready-label transition by
the GitHub Actions bot compared with the pre-write history. Interrupted
verification enters rollback. If the event is missing or another writer has
replaced the label, promotion fails and cleanup stops for reconciliation.
Inspect the label and events before retrying. Events identify the bot. Multiple
workflows can share that identity. GitHub removes a label by name and a concurrent edit
after the last read can still race deletion. Require a single coordinated
writer before relying on this path.
The label can notify provider Apps, but GitHub suppresses ordinary
workflow-triggering events created with `GITHUB_TOKEN`. Consequently the three
current `pull_request_target:labeled` evaluator workflows do **not** start from
this promoter and the AI contexts cannot publish. This is a hard cutover
blocker. Conversely, a label added by a maintainer or another bot does start
those workflows but carries no proof that the promoter or deterministic gates
succeeded, so it can spend reviews prematurely. `ai-review-ready` is provider
notification only, never orchestration authority. The no-PAT repair must either
run exact-head evaluator/publisher jobs downstream in the same trusted final
workflow, or use a supported `workflow_dispatch`/`repository_dispatch` path
with promoter-bound run identity and fresh exact-head Security/Coverage
readback. No synthetic provider pass is permitted.

## Protected branch and scheduled diagnostics

The inactive preview at `templates/pre-release/protected-validation-v1.yml`
is outside the managed consumer set. Do not install it or use its results for
admission. It has no scheduled effect in this repository. The provisional
weekly schedule limits repeat compute while the costs of individual profiles
remain unmeasured.

The preview uses a fixed profile and a full platform commit. A protected
`main` push uses the previous tip as policy and diff base, including for a
multi-commit push. The scheduled job checks the protected tip against its own
policy, including the full test suite and global coverage where applicable.
It makes no claim about changed lines. The binding step checks both checkouts,
the precise caller bytes and the platform lock. It rejects branch creation,
deletion, forced updates and non-ancestor bases. This checks consistency only.
An independent authority must verify the assigned profile and supported pin.

Deterministic and security jobs run independently after binding. The isolated
runtime requires both and uploads one short-lived artifact. A fresh job
checks the repository, event, run and attempt before evaluating coverage. No step reads
PR labels, contacts a review provider or publishes a required check. The
summary reports the individual job outcomes and deliberately fails until
supervisor integrity, hosted delivery, failure notification and recovery
have been independently verified. Existing deployment controls are unchanged.

For Python and critical ML, the verifier checks every file in the branch
coverage JSON, including files outside the patch. It recomputes global
coverage from statements and branches. Path groups and patches retain their
line-based floors. A second analysis uses the protected test policy and
tracked Python blobs at the tested commit. It parses the source under
generated filenames with no target imports or target configuration. The
report must account for the same files, statements, exclusions, branch
counts and expected branch destinations. Source roots must each include
tracked Python. Limit the inventory to 10,000 files, 2 MB per file and
25 MB of source in total. Check compatibility locally before any trial,
especially for unimported modules and namespace packages. If the producer
omits a file in a directory without an `__init__.py`, verification stops.
Keep the native workflow until a separate producer review proves parity.
A directory selector takes precedence over a sibling module of the same
name. A second static pass checks possible branch destinations even when
a partial-branch annotation suppresses reporting of missing exits.

The accompanying `coverage.xml` must match the JSON file inventory,
line hits and overall line and branch counts. An XML name that could mean
several files is matched by its line and branch data. If none of them has
the same data, verification stops. Files with equal data are
interchangeable. These consistency checks cannot establish that a
reported hit actually occurred or that an external service received
the file. Keep independent execution and publication verification in place.

### Check schedule delivery from outside the workflow

A scheduled workflow cannot report its own silence. From a trusted local
checkout with a signed-in GitHub CLI and read access to the repository and
Actions, check each expected job separately. For example, to look for one
daily job within the previous 28 hours:

```bash
python -I -B scripts/audit_schedule.py --repo "$owner/$repo" \
  --workflow scheduled.yml --job 'Daily validation' --max-age-minutes 1680
```

For weekly GitHub CodeQL default setup, this mode also requires read access
to the setup. Check each expected language separately.

```bash
python -I -B scripts/audit_schedule.py --repo "$owner/$repo" \
  --managed-codeql --verify-upload --job 'Analyze (python)' --max-age-minutes 11520
```

This mode checks the weekly setting and looks for the managed workflow
among at most 100 workflows. GitHub also uses the dynamic event for pushes.
Only runs whose name and display title both say `Scheduled` count. The
100-run limit includes other dynamic events in the window. Omit
`--verify-upload` to check execution alone.

With `--verify-upload`, grant the CLI read access to code scanning alerts.
This option requires a configured language and a successful analysis step
in the latest scheduled attempt. It looks for one managed CodeQL analysis
on the same branch, commit and language during that step. It checks up to
1,000 analyses in [newest-first order](https://docs.github.com/en/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository).
A second match or an overlapping run on the same commit in the inspected
history makes the result inconclusive. The analysis list has no attempt ID.
This correlation cannot prove which attempt uploaded the report. Check
findings separately. A result count can include resolved or dismissed alerts.

Both commands send only GET requests to GitHub.com and schedule nothing.
Use the exact repository spelling, workflow filename and displayed job name.
Allow for runner delays. The window uses the original run creation time,
so retrying an old run cannot reset the clock. The diagnostic reads the
current default branch and workflow state, then checks the scheduled runs
in that window, newest first. It reads jobs from the indicated attempt.
Skipped instances of the named job in a successful workflow do not count.
This matters when several schedules share one file.

- Exit 0 reports a successful execution in the window, including the run ID,
  attempt and creation time. It does not prove that every tick fired, the
  current commit passed, the workflow still declares the schedule or an
  external report arrived. With upload verification it also reports the
  analysis ID, creation time, commit, category and result count.
- Exit 1 reports an inactive workflow, no execution, work still in progress
  or a non-successful result. An unfinished or failed newer run stops the
  search, even if a different job caused it. Upload verification also stops
  on a skipped job, missing analysis or upload error or warning. Inspect the
  run before acting.
- Exit 2 means invalid input or inconclusive evidence. Use a window of
  1 to 44,640 minutes. More than 100 runs in a window or 100 jobs in an
  inspected attempt, incomplete data and ambiguous job names stop the check.

This is a point-in-time observation. Repeat it after a change or an unfinished
run. Never use it to authorize a merge, deployment or platform rollout.

## Heavy final evidence

`reusable-final.yml` runs from an immutable full platform SHA with read-only
target permissions. It includes:

- Semgrep, Bandit medium/high findings, `pip-audit`, Ruff, formatting, mypy,
  warning-as-error pytest, and hashed evidence;
- repository-native `tools/sync_ci_environment.py --ci` when available;
- coverage defaults 50% global, 95% diff, and 95% critical patch;
- `coverage.critical_patch.target` and path-group floors from
  `quality_debt.yml`;
- fail-closed handling when a changed existing Python file is absent from
  coverage JSON;
- rejection of every changed line reported in coverage JSON as excluded, so
  inline `# pragma: no cover` cannot turn executable patch lines into a zero
  denominator; genuine comments and docstrings remain non-statements;
- critical-ML docstring ratchet, mandatory data-quality fixture, column
  signature audit, rebuild smoke test, path-group coverage, diff-cover, and the
  repository-native coverage ratchet.

The inactive reusable workflow stages pytest separately from application
dependencies. Keep the nine pins in `requirements-pytest-linux.lock` aligned
with the development lock, including the Linux x86-64 coverage wheels for
Python 3.11 through 3.13. Rechecking the staged digest after hooks detects
file changes, but a shared runner account cannot guarantee isolation during
execution. Do not rely on this diagnostic for admission.

Only the consumer coverage uploader has `id-token: write`. It checks out no
code, downloads same-run evidence, verifies every component and digest, and
then submits only `coverage.xml` through Codecov OIDC. A `pull_request_target`
run has a base-branch ref. The upload therefore supplies the event PR number
and the same preflight head SHA used for artifact selection and verification.
The pinned action runs CLI v11.2.8 with search, file fixes, plugins and
telemetry disabled. Before adoption or any uploader upgrade, confirm the
processed report on the exact PR head and check the comparison base separately.

### Offline template comparison

In a trusted platform clone with both commits already present, run
`python scripts/template_upgrade.py PREVIOUS CANDIDATE --propose` with two
distinct full commit IDs. Capture stdout as bytes without shell transcoding.
The proposal records SHA-256 digests before and after placeholder substitution
for every file in both template trees. The tool reads the committed blobs
without switching checkouts or executing either version.

For an independent comparison, supply those exact bytes on stdin to
`python scripts/template_upgrade.py PREVIOUS CANDIDATE --check SHA256`.
Use a digest from an independently reviewed copy outside candidate control.
A digest supplied alongside an untrusted proposal establishes no authority.
Both sets must match. Reverse the two IDs to rehearse returning to the earlier
template set. No files are installed and no release is authorized. This
comparison does not validate project-specific policies or change the
single-revision lock enforced by the consumer validator. The protected
release manifest and its approval process are still outstanding.

To check a proposed one-commit consumer update, append
`--consumer CLONE BASE HEAD` to the comparison command. Use a trusted local
clone with complete objects. Obtain the full consumer base commit independently
from the protected branch and the head commit from the proposed change. Read
both again before acting on the result. For example, in the trusted platform
checkout, with the reviewed manifest available outside the consumer tree, run

```sh
python scripts/template_upgrade.py "$PREVIOUS" "$CANDIDATE" --check "$DIGEST" \
  --consumer "$CLONE" "$BASE" "$HEAD" < "$MANIFEST"
```

The check reads committed Git objects without checking out or running consumer
code. The head must have exactly the supplied base as its sole parent. Each
lock must select its corresponding revision. Managed workflows, the provider
evaluator and CodeRabbit configuration must match the rendered bytes at both
ends. The two project policy files and every unrelated path must stay unchanged.
Check the policies separately against both readers. For rollback, reverse the
platform IDs and supply a new forward commit on the current consumer base.
An offline match proves consistency only with the supplied inputs. It cannot
establish that a base is current, grant release authority or replace CI.

### Check the protected policy before upgrading

The Python reader requires the JSON integer `1` for `version` in
`.github/ci-platform-test-policy.json`. JSON Schema
compares numeric values, so schema validation alone can accept `1.0` or
`1e0`. The reader rejects both, as well as strings and booleans.

Before changing the platform revision, use a clean consumer checkout at the
current protected branch tip. Verify its full commit ID against the live
branch. Run the proposed reader from a separate, trusted platform checkout
with the consumer as the working directory. Substitute the absolute script
path and full protected commit ID. Use the actual profile from the proposed
workflow (`baseline`, `python`, `critical-ml`, `node` or `powershell`). Only the
two Python profiles require Python roots and coverage sources.

```sh
python -E -s -B /path/to/platform/scripts/validate_test_policy_manifest.py --base-sha FULL_BASE_SHA --profile python
```

Stop on failure. If the encoding differs, land a separately reviewed
encoding-only correction under the existing checks **before** upgrading.
Preserve every selector and floor. A corrected PR head cannot change the
policy read from its base. Repeat the check on the new protected commit and
whenever the branch advances. If the current checks block the correction,
stop for an audited migration. Never bypass a gate. This read-only check
does not authorize installation or release.

## Consumer installation

Copy `templates/consumer/.github` into a target repository. Replace every
`__CI_PLATFORM_FULL_SHA__` token with the published platform commit SHA and
create:

```json
{
  "sha": "<same-full-platform-sha>",
  "contract_version": 1
}
```

at `.github/ci-platform.lock.json`. Both PR validation and the protected-branch
preview require a UTF-8 JSON object of at most 4,096 bytes with exactly two
unique keys, integer `contract_version` equal to 1 and a full lowercase
commit `sha` string. Do not substitute a branch or tag.

Every consumer also carries
`.github/ci-platform-test-policy.json`, validated against the closed
`contract/test-policy-v1.schema.json`. It contains only bounded test roots,
allowlisted marker exclusions and registrations, protected support files, the
optional `benchmark` plugin disablement, coverage module/path selectors, the
optional `accepted_limits` entry described above, and explicit leakage,
lineage, model, parity, and schema test manifests. It cannot
contain a command or arbitrary pytest arguments, and
`unexpected_skip_policy` is fixed to `fail`.

The final runner loads that policy from the exact protected base commit and
applies it to the PR head, so a PR cannot weaken its own selectors. Python
profiles require test roots and coverage sources; `critical-ml` additionally
requires every critical manifest category. Its critical rerun ignores ordinary
marker exclusions, clears inherited pytest selectors, proves every declared
file collects at least one unique node, and requires the JUnit execution count
to match collection with zero skips. Global, diff, critical-patch, path-group,
native-hook, and test-manifest authority comes from the exact protected-base
`quality_debt.yml` and test policy. An independent non-regression evaluator
rejects lower floors, removed roots/sources/critical tests, new exclusions, or
disabled hooks; protected lint/test/security configuration changes require a
separately audited platform migration. The merge gate runs it in the
deterministic lane, before any other step uses that checkout. It reads both
sides from their exact commits. A first `quality_debt.yml` must keep the
default floors and critical paths. A repository without a test policy on its
protected base stays blocked.

The same step compares the checkout with the commit, so that attributes cannot
make the tested code differ from the reviewed code. It covers the content of
every tracked file, apart from CRLF line endings, and the target of every
symbolic link. It does not compare file modes, submodules or untracked files.

Patch coverage reads the changed Python files and lines from exact Git objects.
Target attributes and unusual file names cannot take a file out, and lines that
do not reconcile with both versions of a file stop the verification. So does a
source encoding in which Python and Git could count lines differently. A pull
request needs exactly one merge base, and its changed Python files may hold at
most 20,000 distinct versions and 50 MB.

Patch coverage measures every changed Python file in the protected
`coverage_sources` and `test_roots`. The tests must reach the same floor as the
product, but count separately. Code in a test folder is held only to the test
floor, even when the product imports it, so well-covered tests can hide untested
product code there. Review must keep product code out of the test folders. Tests
do not count towards the global and path-group floors. In a test, a line that
only raises `AssertionError`, bare or with a plain text message, is left out,
because it normally runs only when a check fails. A test that the policy excludes
by marker does not run. Its lines that run on import, such as `def`, count as
covered, and its other changed lines count as missed.

Coverage counts a statement on its first line, so a change on any later line of
the statement counts there too. A changed Python file anywhere else, such as a
script or a migration, stops the verification until the protected base lists its
folder. So does a changed `.pyw` file, and a changed file whose name has no
ending and whose first line names a `python` interpreter. Python under any other
ending, such as `run.cgi` or `tool-1.0`, is not recognized. A file that moves
into the sources, the tests or a critical path from elsewhere counts as new in
full. An unchanged file that moves within one of them keeps its state: no line
counts as changed, even if it was never tested. Such a move can also make
untested code active, for example when a renamed folder replaces a tested module
of the same name. Review must check renames. A test file that pytest should
collect, `test_*.py` or `*_test.py`, must appear in the report. A file with such
a name that pytest never collects therefore stops every pull request.

Sources and test roots must not overlap. A source name must not match both a
folder and a module, because the folder would replace the protected module.

The consumer policy template lacks `registered_markers` and
`protected_support_files` too, and the reader rejects it for every profile, not
only for critical consumers. Until it is corrected, each consumer needs its own
complete policy.

The generic frozen pre-v1 consumer fixture intentionally lacks
`registered_markers` and `protected_support_files`, so cutover remains blocked
until the first critical consumer policy is migrated and proven. Its dependency
fixture also contains a non-exact registry bound, demonstrating that a legacy
requirements-plus-constraints graph must be normalized into the closed
platform manifest contract rather than admitted as arbitrary network input.

The Python profile also accepts a flat, fully hashed `requirements.txt`
within the same byte limit. Use normalized lowercase names, exact versions
and one or more SHA-256 digests per package. A digest can follow the pin on
the same line or use four-space continuation lines as produced by a lock
export without annotations or a header. Keep the complete dependency set
in this one file. Mixed unhashed pins, duplicate names, includes, markers,
comments and source overrides are rejected in this mode.

The isolated installer requires hashes and binary wheels for the entire
dependency resolution, ignoring preinstalled packages. The strict audit
reads the same complete pins without starting another installer. A missing
dependency or an incompatible wheel must fail installation even if the audit
succeeds. The older exact-pin format retains its existing checks. Neither
format establishes hosted isolation or authorizes rollout.

Set the numeric repository variable `CI_REQUIRED_WORKFLOW_ID` to the workflow
ID of the organization ruleset `CI / required` workflow. The final preflight
uses that immutable ID—not a name search—to verify the newest successful fast
run and exact GitHub Actions job/check binding.

CodeRabbit organization settings and `.coderabbit.yaml` must both disable
automatic and incremental review, use the `ai-review-ready` label, disable
draft review, and keep Autofix off. No `CODERABBIT_AUTOFIX_TOKEN` is permitted.
CodeRabbit reviews are final-only; the $0.25/file usage add-on, recurring
credit purchases, and automatic top-up are disabled, and rate-limit exhaustion
waits fail closed without a provider PASS. Codex remains exact-head/final-only with purchased credits,
automatic reload, and overage disabled; quota exhaustion likewise waits fail
closed. DeepSource automatic AI recharge and every pooled-credit AI feature
remain disabled. All three policies require hosted resolved-settings readback
before their contexts can be required.

The consumer template ships one exact root `.coderabbit.yaml`: assertive,
label-only review; no draft or incremental review; closed bot exclusions; and
Autofix plus every other write-capable finishing touch disabled. The
[review policy](https://www.coderabbit.ai/integrations/schema.v2.json) disables
automatic approvals, approvals on skipped reviews and author approval commands.
Do not restore the legacy `request_changes_workflow: true` alias. Verify
blocking findings through the required checks and unresolved review threads.
A provider comment cannot substitute for independent approval. The integrity
validator requires byte-equivalence to that template, preflight classifies any
change as `critical-ml`, and protected-policy comparison prevents a PR from
weakening it. CodeRabbit organization/global overrides have higher precedence,
so hosted resolved-configuration readback remains mandatory before cutover.

## Required GitHub configuration and rollout

The following separates the approved public pre-release publication from the
still-deferred production cutover. While
`x-rollout-status.cutover_permitted` is false, only steps explicitly marked as
pre-release canary work are authorized. The one addition is the pilot ruleset
of `x-pilot-ruleset-exception`, with its own approvals. For that pilot:

- step 3 applies: the five source workflows stay disabled, with a readback
  before the ruleset leaves evaluate mode;
- step 6 does not apply. The exception allows the one rule before the blockers
  are closed, targets the repository directly instead of through `ci_profile`,
  starts in evaluate mode and names no bypass actor;
- step 7 applies in full before activation, except that `CI / required` comes
  from the required workflow and is not added as a separate context. The second
  approval names the evidence for each condition;
- steps 8, 9 and 10 apply: strict up-to-date branches, no merge queue, and no
  paid overage;
- steps 4, 5 and 11 stay open. The pilot neither performs nor replaces them.

The steps:

1. **Pre-release canary work:** publish only a sanitized root snapshot to the
   approved public repository. Never push this staging repository's reachable
   history. Verify the public tree against `contract/public-prerelease-v1.json`
   before and after publication. Do not introduce a PAT.

   Export the exact Git blob bytes with conversion disabled; this is the only
   supported public-snapshot boundary. Set the source and archive variables to
   absolute paths, and keep `ARCHIVE_PATH` outside the sanitized source tree so
   the archive cannot contaminate the attested publication inventory:

   ```bash
   SANITIZED_SOURCE="/absolute/path/to/canonical-sanitized-source"
   ARCHIVE_PATH="/absolute/path/outside/canonical-sanitized-source/ci-platform-public.tar"
   SANITIZED_ROOT_SHA="$(git -C "$SANITIZED_SOURCE" rev-parse --verify HEAD^{commit})"
   git -C "$SANITIZED_SOURCE" -c core.autocrlf=false archive --format=tar --output="$ARCHIVE_PATH" "$SANITIZED_ROOT_SHA"
   ```

   Extract that archive into a gitless directory and run the structural
   validator there before publication. Plain archives or working-tree copies
   whose bytes have been transformed by checkout settings are not canonical:
   autocrlf-transformed checkouts must fail closed on the publication
   attestation. Do not normalize transformed bytes or replace the attested
   mode, path, and content digest with a checkout-specific value.
2. **Pre-release canary work:** protect its default branch with pull requests, CODEOWNERS, resolved
   conversations, stale-approval dismissal, and no force push or deletion.
3. After the bootstrap merge, disable `merge-gate-v1.yml`,
   `merge-gate-python-v1.yml`, `merge-gate-node-v1.yml`,
   `merge-gate-powershell-v1.yml`, and `merge-gate-critical-ml-v1.yml` in the
   `koios-ai/ci-platform` Actions UI. Read back all five disabled states and
   verify `continuous-validation.yml` remains enabled before any consumer
   ruleset leaves Evaluate mode. Disabling the source workflows does not
   replace the five organization ruleset mappings.
4. Promote the canary-only attestation into a protected supported-release
   manifest before the first consumer pin. Each allowed full SHA must carry
   closed digests for its exact controller templates, evaluator, and
   CodeRabbit policy. Keep old releases supported during the canaries in
   step 11, then retire them deliberately; never accept arbitrary historical
   SHAs.
5. Require GitHub-authored actions only for the first release, and enforce
   full-length action SHAs.
6. After every blocker in `x-first-release.required_before_release` is removed
   and re-audited, create only the `python` organization required-workflow
   rule from `x-merge-gate-v1.profile_rulesets`. Create each of the other
   four after the blockers of the release that adds its profile are also
   removed and re-audited. The five rules must not overlap. Each
   `props.ci_profile:<profile>` target must require only its matching immutable
   merge-gate workflow on `~DEFAULT_BRANCH`. Assign `ci_profile` explicitly;
   do not rely on a default, inheritance, or an empty value. Start each rule in
   Evaluate mode and use a named, audited break-glass actor only.
7. **Before activation, prove independent enforcement at merge.** The
   decision must bind the repository, pull request, current lifecycle, base
   and head revisions and latest attempt. Verify that a different pull
   request with the same head cannot reuse a result, and that reopening or
   superseding a run invalidates the previous decision. Missing or stale
   evidence must prevent merging. Keep activation blocked until the merge
   authority enforces these conditions. Then require the contexts in
   `x-first-release.required_contexts`, bound to their observed publishers
   where supported. Require all six contexts in `contract/v1.json` only with
   the release that adds the consumer finalization chain.
   A named commit context alone cannot authorize a merge.
8. Require the strict “branch must be up to date” ruleset setting. Until every
   required context is produced for a synthetic merge-group SHA, this is the
   only hosted rule preventing an unchanged PR head from reusing evidence that
   was bound internally to an older base SHA.
9. Do **not** enable a merge-queue rule during the initial rollout. Only
   `CI / required` currently binds the synthetic merge-group SHA; the five
   final Security, Coverage, and AI contexts are intentionally bound to the PR
   head. Requiring all six on a merge queue now would deadlock it.
10. Keep paid Actions overage disabled. Budget exhaustion must stop merges.
11. Canary one Python repository that is not a critical consumer for the first
    release. Canary one critical repository, one hobby repository, and one
    professional repository before organization-wide rollout.

The hosted canary must prove a real job starts and completes. The first
release omits the cases that belong to its excluded features. Across all
releases, the canary must cover
docs-only, Python, critical-ML, dependency, draft-to-ready, rapid multi-push,
workflow tampering, provider timeout, budget exhaustion, protected `main`, and
scheduled validation. A
zero-job `startup_failure` run is not recovery. The platform-source checkout
and the observed `job.workflow_*` values must also be captured because private
cross-repository access is not proven by local tests.
The canary must also include an application-Python change with no changed test
file and a changed-test case: the first must not fall back to an unprovisioned
full suite, while the second must prove protected selection, repository
dependency synchronization, `pip check`, real test collection, and zero
skips.

For a repository already using DeepSource, retain its existing local
DeepSource wrapper as a required rollback gate until the central
`Security / required` check has passed a hosted exact-head canary that includes
all configured SCA contexts and provider identity readback. Only then remove
the duplicate wrapper in the same ruleset cutover. A local test cannot prove
hosted DeepSource delivery.

Before a rollback, verify the earlier reader against the unchanged protected
configuration. Compare the full set of dependency contexts and withhold each
result in turn. Missing or failing results must block the earlier gate.
If that reader cannot enforce the same checks, keep the current gate or
restore and verify the required local wrapper before any version change.
Do not move a dependency declaration just to accommodate an older reader.

All five mapped merge-gate workflows retain the unfiltered `merge_group`
trigger. Their pure policy binds the synthetic SHA and immutable profile/path
pair but fails AI admission closed behind
`merge-group-ai-mapping-canary`. Production merge queue remains blocked until a
hosted mapping proves the associated queued PR evidence. PR-head AI success must never be copied or relabeled
onto a merge group.

### Offline queue history audit

For an existing queue that uses two-parent merge commits, compare the
recorded revisions after integration. Work from a trusted complete local
clone and independent records from the same repository and target branch.
Keep those records private. Run this from the platform checkout:

```bash
python scripts/audit_merge_group.py --repo "$clone" --main "$main_tip" \
  --base "$queue_base" --group "$tested_group" \
  --member "1:${tested_a}:${observed_a}:${merge_a}" \
  --member "2:${tested_b}:${observed_b}:${merge_b}"
```

Supply full commit IDs. Use the base immediately before the first queue
member, the successful merge-group run's head and the destination tip read
after merge. Repeat `--member` in recorded queue order, replacing the example
PR numbers. Each entry contains the PR number, independently recorded
successful PR run head, observed final PR head and recorded merge commit.
Use the run's PR head, not the temporary checkout of a merge preview.
Do not derive missing tested heads from the parents being audited.

The command compares up to 100 members against the last 4,096 first-parent
commits. A later PR may bring in a follow-up that the intended merge missed.
Simple ancestry or equal trees cannot identify the original revision.
On a mismatch preserve both revisions, review the actual diff with the owner
and retest outstanding changes in a new PR. Never assume a later edit was lost
or restore it automatically. Treat missing evidence and unsupported histories
(including squash, rebase or a shared merge ID) as unconfirmed.

This comparison cannot authenticate inputs, link a PR number to a commit,
prove workflow results, establish live membership or authorize a merge.
Verify those separately. No workflow runs this diagnostic.

## Updating the validation toolchain

Keep direct tool versions in `requirements-dev.txt` for local development.
On Ubuntu 24.04 x86-64 with the workflow Python version, resolve in a fresh
environment using `python -I -m pip --isolated install --ignore-installed
--dry-run --only-binary=:all: --report ../resolution.json -r requirements-dev.txt`.
For each entry in `install`, normalize the package name to lowercase with
runs of dots, underscores or hyphens replaced by one hyphen. Record one
`name==version --hash=sha256:digest` line in `requirements-dev-linux.lock`
using the wheel's `download_info.archive_info.hashes.sha256`. Sort the lines.
Review the changes and wheel origins, then run the workflow install and
`python -I -m pip check` in a disposable environment. Keep the report
outside the publication tree. Test a deliberately wrong digest there too.

### Offline Node manager verification

Use Python 3.12 and a trusted Node installation on PATH from the reviewed
platform checkout. `scripts/verify_node_manager.py` checks local files without
fetching, installing, executing or enabling a package manager. Supply only
files obtained from the exact declared HTTPS URLs in a separate trusted
acquisition step. The URL comparison checks the declaration. An offline
file alone cannot attest its download history.

```bash
python -I -B scripts/verify_node_manager.py pnpm@10.4.1 \
  https://registry.npmjs.org/pnpm/-/pnpm-10.4.1.tgz pnpm-10.4.1.tgz
python -I -B scripts/verify_node_manager.py pnpm@11.25.0 \
  https://registry.npmjs.org/pnpm/-/pnpm-11.25.0.tgz pnpm-11.25.0.tgz
python -I -B scripts/verify_node_manager.py yarn@4.7.0 \
  https://registry.npmjs.org/@yarnpkg/cli-dist/-/cli-dist-4.7.0.tgz cli-dist-4.7.0.tgz \
  --script-source https://repo.yarnpkg.com/4.7.0/packages/yarnpkg-cli/bin/yarn.js \
  --script yarn.js
```

The pinned [npm registry key](https://registry.npmjs.org/-/npm/v1/keys)
verifies the package name, version and integrity signature. The digest check
precedes any archive parsing. The verifier then checks the signed manifest
and executable entry. Following the [Corepack distribution formats](https://github.com/nodejs/corepack/blob/main/config.json),
the output is the SHA-512 of the pnpm tarball or the Yarn script. The latter
must equal the exact script inside the signed archive. No candidate metadata,
tags or ranges select a key or digest.

For updates, independently compare the registry key and expiry with the
reviewed Corepack key set. Review the exact release, signature, archive hash
and entry point before updating the pins and replaying positive and negative
checks. Treat a key change or expiry as a stop for revalidation. The verifier
uses its pinned key snapshot and does not check live revocation. Verification
does not provision the runtime. Keep both managers blocked until exact offline
consumption, workspace validation and hosted evidence are independently proven.

### Protected Node tests

The protected base supplies `.github/ci-platform-node-test-policy.json`.
Version 1 keeps the existing `node-test` adapter. Version 2 supports npm
projects using Vitest 4.1.12 with optional Node tooling tests. Example:

```json
{
  "version": 2,
  "adapter": "vitest",
  "test_files": ["tests/tools.mjs"],
  "vitest_files": {"tests/component.test.tsx": 2, "tests/unit.test.ts": 1},
  "unexpected_skip_policy": "fail"
}
```

List every Vitest file and its minimum number of passing assertions. List
the separate Node files in sorted order or use an empty array for Vitest
alone. The combined maximum is 128 files. Review inventory and count changes
against the protected base. The runner checks the locked Vitest release and
archive integrity before installation. It runs discovery once without
network access, with two workers at most. The bundle loader uses a 16 MiB
temporary filesystem at `node_modules/.vite-temp`. A separate offline step
creates the empty mount point and rejects pre-existing entries. The test
keeps installed dependencies and project files read-only. The runner sends
the JSON report to a dedicated temporary file, rejects unhandled errors and
reserves the listed Node tooling files for the separate TAP run. The verifier
compares the raw JSON file set and per-file results against the manifest. Extra or missing
files, duplicate full test names within a file, skips, incomplete tests,
snapshot drift and inconsistent totals block acceptance. Node tooling
still requires its own summary and TAP checks. The attestation covers all
required reports and the protected policy.

A matching report cannot prove independent execution. Keep supervisor and
hosted verification requirements in force. This adapter does not replace
coverage, type checking, application builds or bespoke grading commands.

### Offline pnpm workspace comparison

Run from the trusted platform checkout with its Python dependencies and a
trusted, complete local Git clone. Supply an independently selected full
commit ID. The command reads Git objects, ignores checkout edits and never
runs a package manager or project code.

```bash
python -I -B scripts/verify_pnpm_workspace.py "$LOCAL_REPOSITORY" "$COMMIT_SHA"
```

This comparison covers lockfile v9, a root package and named members in
literal directories or single-level trailing `/*` patterns. Empty patterns
are allowed. Each tracked package must belong to exactly one pattern outside
the root. Each local dependency must declare `workspace:*` and lock to the
canonical relative path of that name's member in the same dependency group.
The comparison also checks the used default catalog, override inventory and
direct importer keys. Output contains the commit and counts only.

To check active patches as well, choose an independently reviewed, distinct
ancestor. Never derive the trusted baseline from the candidate's declarations.

```bash
python -I -B scripts/verify_pnpm_workspace.py "$LOCAL_REPOSITORY" "$COMMIT_SHA" --patch-base "$BASE_SHA"
```

Both commits must pass the workspace comparison. For pnpm 9.12.0, this mode
checks exact root `pnpm.patchedDependencies` selectors, regular blobs in
`patches/*.patch`, lock checksums, snapshot keys and direct dependency
references. It compares paths, exact SHA-256 content digests and recorded
SHA-512 target integrity against the baseline. The legacy checksum only
checks lock compatibility. Even line-ending changes count as drift. Unused
patch files do not count as active patches. Other managers are supported
only with no patches. Neither mode applies patches or runs an install.

Add `--check-graph` to trace the candidate's registry dependencies from all
workspace importers. For a patched workspace also supply `--patch-base` as
above. The graph check applies to the candidate only.

```bash
python -I -B scripts/verify_pnpm_workspace.py "$LOCAL_REPOSITORY" "$COMMIT_SHA" --check-graph
```

This mode counts direct registry references and follows both required and
optional edges, including cycles. It keeps the full peer and patch suffixes
when identifying snapshots. Multiple snapshots may share one package
record. Each reached package must have a single canonical SHA-512 integrity
value. Missing and unreachable records fail the check. Only explicit
package-name overrides can redirect a transitive edge to an npm alias.
Workspace links resolve through the checked importers. Peer declarations
and bundled dependency metadata do not add graph edges.

These checks describe committed inputs only. They do not download or
authenticate tarballs, verify version ranges or peer compatibility, inspect
bundled files or prove that package installation is safe. Run an isolated
frozen install and verify the resulting inventory separately. Keep manager
provisioning, runtime and rollout blocked until their own requirements are met.

## Local verification

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = "1"
.\scripts\run-tests.ps1 tests -q
ruff check . --no-cache
ruff format --check . --no-cache
```

On Linux, run the same hermetic test harness with
`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHON=python3 bash scripts/run-tests.sh tests -q`.

## Deliberate limitations

- A sanitized public pre-release may exist for hosted canaries. Its checks are
  non-authoritative and it is not a supported consumer release.
- Cutover is explicitly blocked. The current same-repository Actions design
  cannot invalidate older successful manual contexts when a newer same-SHA
  attempt dies before any job starts. Label deletion also cannot erase old
  same-SHA required checks after close-to-reopen or draft-to-ready transitions.
- Isolated target containers still own their scratch evidence. Prove storage
  enforcement and cleanup on a hosted runner and independently observe test
  completion before relying on any runtime result for admission.
- Outside the Python profile, the fast affected-test lane is also blocked until a protected supervisor
  proves the selected tests, and strict mypy needs a hosted adoption ratchet
  for existing consumers.
- The first critical consumer still needs both the closed v1 test-policy
  migration and a canonical requirements-plus-constraints manifest contract.
- Dependabot has no closed non-paid-AI admission controller yet; dependency PRs
  remain blocked instead of receiving synthetic AI passes. Any future
  exemption must bind exact actor, event sender, repository, PR number,
  base/head SHAs, and the full copy/rename/delete-aware dependency diff.
- Fork pull requests are excluded from v1 rather than ambiguously checked out.
- Protected-main push and scheduled structural validation are separate in
  `continuous-validation.yml`; hosted heavy-validation proof remains blocked.
- A newly added same-repository feature-branch `push` workflow can execute
  before this default-branch validator sees it. Organization/repository Actions
  policy and secret placement must make that first execution harmless; this
  has not been hosted-proven.
- Hosted provider delivery, Codecov OIDC, ruleset source binding, merge queue,
  public platform source identity, DeepSource exact-head delivery, and App
  ownership require live canaries.
- CodeRabbit native review/App/check evidence and Codex native review/App
  evidence still need hosted canaries. Codex remains disabled, and no generic
  bot comment, completion state, or synthetic envelope is a substitute for the
  exact current native review result `PASS`.
- Finalization now has local production-shaped source attestation, complete
  GraphQL review-thread/nested-comment pagination, complete same-head attempt
  inventory, exact-attempt dispatch/resume, an installed invalidation canary,
  and non-cancelling GitHub-native concurrency. None is cutover authority until
  live API/event/concurrency readbacks prove those semantics and all
  hosted-verification flags are enabled from protected configuration.
- GitHub Code Quality still needs authenticated organization `No repositories`
  enforcement and billing-cessation receipts; the disabled UI alone is not
  completion evidence.
- The offline Node verifier has digest pins. The runtime still needs to
  consume the exact verified bytes in isolation. PowerShell now has an
  offline package pin. Hosted acquisition, execution and independent
  verification remain open.
- The Python 3.12.13 Linux wheel lock only covers the platform tools. Target
  dependency isolation and hosted supply-chain verification remain open.
- The active source-bound merge gate checks out the platform source separately.
  The old required/reusable-final workflows are inactive legacy evidence, not
  v1 candidates. Public publication is authorized only for a sanitized root
  snapshot and non-authoritative hosted source-identity canaries; PAT fallback
  is forbidden.
- The validator currently authenticates only a consumer pin equal to the active
  platform workflow SHA. That cannot support sequential fleet rollout: any
  platform commit would break every older consumer. A protected bounded release
  manifest with exact template digests is required before any consumer pin or
  production rollout.
- The promoter's `GITHUB_TOKEN` label mutation cannot trigger the three current
  label-event evaluator workflows. Their CodeRabbit, Codex, and aggregate
  contexts remain unreachable until the cadence is co-located in the trusted
  final workflow or moved to a supported exact-head-revalidated dispatch
  event. Labels written by other actors are not trusted promoter provenance and
  must not become orchestration authority. A PAT is not an acceptable repair.
- Initial rollout explicitly excludes merge queue; enabling it before all six
  contexts bind the synthetic SHA is a fail-closed cutover blocker.
- GitHub billing and Actions availability must be repaired before any
  externally green result is treated as deterministic CI.
