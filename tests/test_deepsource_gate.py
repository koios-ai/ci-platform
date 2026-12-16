from __future__ import annotations

import base64
import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
PUBLISHER = ROOT / ".github" / "actions" / "publish-final-contexts" / "publish_final_contexts.py"
HEAD_SHA = "a" * 40
CONFIG_BLOB_SHA = "b" * 40
REPOSITORY = "koios-ai/example"
BOT = {"id": 42547082, "login": "deepsource-io[bot]", "type": "Bot"}

CONFIG = b"""\
version = 1

[[analyzers]]
name = "python"
enabled = true

  [analyzers.meta]
  dependency_file_paths = [
    "requirements-core-next.txt",
    "requirements-compat-ag.txt",
  ]

[[analyzers]]
name = "test-coverage"
enabled = false

[[analyzers]]
name = "secrets"
enabled = true

[[analyzers]]
name = "docker"
"""


def load_publisher(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, PUBLISHER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def status(
    context: str,
    state: str,
    identifier: int,
    *,
    creator: dict[str, Any] | None = None,
    target_url: str | None = None,
) -> dict[str, Any]:
    suffix = {
        "DeepSource: Python": "python/",
        "DeepSource: JavaScript": "javascript/",
        "DeepSource: package.json": "sca/demo1/",
        "DeepSource: Docker": "docker/",
        "DeepSource: Secrets": "secrets/",
        "DeepSource: requirements-core-next.txt": "sca/core/",
        "DeepSource: requirements-compat-ag.txt": "sca/compat/",
        "DeepSource: Test coverage": "coverage/",
        "DeepSource: AI Review": "",
    }.get(context, "analyzer/")
    return {
        "id": identifier,
        "context": context,
        "url": f"https://api.github.com/repos/{REPOSITORY}/statuses/{HEAD_SHA}",
        "state": state,
        "creator": BOT if creator is None else creator,
        "target_url": (
            f"https://app.deepsource.com/gh/{REPOSITORY}/run/00000000-0000-4000-8000-000000000001/{suffix}"
            if target_url is None
            else target_url
        ),
    }


def passing_statuses() -> list[dict[str, Any]]:
    return [
        status("DeepSource: Secrets", "success", 103),
        status("DeepSource: Python", "success", 104),
        status("DeepSource: Docker", "success", 105),
        status("DeepSource: requirements-core-next.txt", "success", 102),
        status("DeepSource: requirements-compat-ag.txt", "success", 101),
        status("DeepSource: Test coverage", "pending", 99),
        # Older state for the same context must not override the newest record.
        status("DeepSource: requirements-core-next.txt", "pending", 98),
    ]


def analysis_check(
    identifier: int = 202,
    *,
    status_value: str = "completed",
    conclusion: str | None = "success",
) -> dict[str, Any]:
    return {
        "id": identifier,
        "name": "DeepSource analysis",
        "head_sha": HEAD_SHA,
        "status": status_value,
        "conclusion": conclusion,
        "app": {"id": 16372, "slug": "deepsource-io"},
    }


JS = b'version = 1\n[[analyzers]]\nname = "javascript"\n'
STATIC = b"version = 1\n[targets]\n"
WITH_NPM = STATIC + b'"package.json" = "demo1"\n'


def test_javascript_scope_is_read_only_from_the_exact_base(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_publisher("publisher_js_base")
    base = "d" * 40
    files = {".deepsource.toml": JS, ".github/ci-platform-deepsource-npm.toml": WITH_NPM}
    calls = []

    def request(method: str, path: str, *, token: str) -> dict[str, Any]:
        assert method == "GET" and token == "fixture"
        prefix = f"/repos/{REPOSITORY}/contents/"
        assert path.startswith(prefix) and path.endswith(f"?ref={base}")
        name = path.removeprefix(prefix).split("?")[0]
        calls.append(name)
        if name not in files:
            raise module.ApiNotFoundError("missing")
        raw = files[name]
        return {
            "type": "file",
            "path": name,
            "encoding": "base64",
            "size": len(raw),
            "content": base64.b64encode(raw).decode(),
            "sha": CONFIG_BLOB_SHA if name == ".deepsource.toml" else "c" * 40,
        }

    monkeypatch.setattr(module, "api_request", request)
    policy = module.fetch_base_deepsource_policy(REPOSITORY, base, token="fixture")
    assert calls == list(files)
    assert policy.npm_scope_blob_sha == "c" * 40
    assert policy.dependency_contexts == {"DeepSource: package.json"}
    del files[".github/ci-platform-deepsource-npm.toml"]
    with pytest.raises(ValueError, match="missing npm scope"):
        module.fetch_base_deepsource_policy(REPOSITORY, base, token="fixture")
    result = module.poll_deepsource(REPOSITORY, HEAD_SHA, base, token="fixture", timeout_seconds=0)
    assert result.state == "failed"
    files[".deepsource.toml"] = CONFIG
    calls.clear()
    assert module.fetch_base_deepsource_policy(REPOSITORY, base, token="fixture").npm_scope_blob_sha is None
    assert calls == [".deepsource.toml"]


@pytest.mark.parametrize(
    "scope",
    [
        b"",
        b"version = 1",
        STATIC.replace(b"1", b"true"),
        STATIC.replace(b"1", b"1.0"),
        WITH_NPM + b'"package.json" = "other"\n',
        WITH_NPM.replace(b"demo1", b"../other"),
        WITH_NPM.replace(b"package.json", b"sub/package.json"),
        STATIC + b"other = 1",
        b"extra = true\n" + STATIC,
        WITH_NPM.replace(b'"demo1"', b"123"),
    ],
)
def test_javascript_rejects_ambiguous_npm_scope(scope: bytes) -> None:
    module = load_publisher("publisher_js_invalid")
    with pytest.raises(ValueError):
        module.parse_deepsource_policy(JS, CONFIG_BLOB_SHA, load_npm_scope=lambda: (scope, "c" * 40))


def test_javascript_cannot_infer_targets_or_share_a_dependency_name() -> None:
    module = load_publisher("publisher_js_scope")
    with pytest.raises(ValueError):
        module.parse_deepsource_policy(JS, CONFIG_BLOB_SHA)
    for config in (
        CONFIG.replace(b"requirements-core-next.txt", b"dir/Package.json"),
        CONFIG.replace(b"requirements-core-next.txt", b"JavaScript"),
    ):
        with pytest.raises(ValueError):
            module.parse_deepsource_policy(
                config + JS.split(b"\n", 1)[1], CONFIG_BLOB_SHA, load_npm_scope=lambda: (WITH_NPM, "c" * 40)
            )


@pytest.mark.parametrize("extra", [b"", b'\n[[analyzers]]\nname = "javascript"\nenabled = false\n'])
def test_unconfigured_javascript_cannot_supply_a_status(extra: bytes) -> None:
    module = load_publisher("publisher_no_js")
    policy = module.parse_deepsource_policy(CONFIG + extra, CONFIG_BLOB_SHA)
    rows = [*passing_statuses(), status("DeepSource: JavaScript", "success", 111)]
    result = module.evaluate_deepsource_signals(
        policy, rows, [analysis_check()], repository=REPOSITORY, head_sha=HEAD_SHA
    )
    assert result.state == "failed"


def test_javascript_and_npm_require_distinct_native_evidence() -> None:
    module = load_publisher("publisher_js")
    js = status("DeepSource: JavaScript", "success", 101)
    npm = status("DeepSource: package.json", "success", 102)

    def evaluate(scope: bytes, rows: list[dict[str, Any]], *, app: bool = True, blob: str = "c" * 40) -> Any:
        policy = module.parse_deepsource_policy(JS, CONFIG_BLOB_SHA, load_npm_scope=lambda: (scope, blob))
        return module.evaluate_deepsource_signals(
            policy, rows, [analysis_check()] if app else [], repository=REPOSITORY, head_sha=HEAD_SHA
        )

    assert evaluate(STATIC, [js]).state == "passed"
    assert evaluate(STATIC, [js, npm]).state == "failed"
    good = evaluate(WITH_NPM, [js, npm])
    assert good.state == "passed"
    assert good.evidence_digest != evaluate(WITH_NPM, [js, npm], blob="e" * 40).evidence_digest
    assert evaluate(WITH_NPM, [js, npm], app=False).state == "pending"
    assert evaluate(WITH_NPM, [js]).state == "pending"
    assert evaluate(WITH_NPM, [npm]).state == "pending"
    for row in (js, npm):
        other = npm if row is js else js
        assert evaluate(WITH_NPM, [other, {**row, "state": "failure"}]).state == "failed"
        assert evaluate(WITH_NPM, [other, {**row, "target_url": other["target_url"]}]).state == "failed"
    for wrong in ("sca/other/", "javascript/", "sca/demo1/extra"):
        assert (
            evaluate(WITH_NPM, [js, {**npm, "target_url": npm["target_url"].replace("sca/demo1/", wrong)}]).state
            == "failed"
        )
    previous = {**js, "id": 90, "target_url": js["target_url"].replace("000000000001", "000000000002")}
    assert evaluate(WITH_NPM, [previous, js, npm]).state == "failed"


def test_deepsource_policy_requires_configured_dependencies_and_ignores_disabled_noise() -> None:
    module = load_publisher("publisher_deepsource_pass")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)

    assert policy.config_blob_sha == CONFIG_BLOB_SHA
    assert policy.test_coverage_enabled is False
    assert policy.dependency_contexts == frozenset(
        {
            "DeepSource: requirements-core-next.txt",
            "DeepSource: requirements-compat-ag.txt",
        }
    )

    result = module.evaluate_deepsource_signals(
        policy,
        passing_statuses(),
        [analysis_check()],
        repository=REPOSITORY,
        head_sha=HEAD_SHA,
    )
    assert result.state == "passed"
    assert result.passing is True
    assert len(result.evidence_digest) == 64


@pytest.mark.parametrize(
    ("mutate", "expected_state"),
    [
        (
            lambda values: [item for item in values if item["context"] != "DeepSource: requirements-compat-ag.txt"],
            "pending",
        ),
        (
            lambda values: [
                (
                    {**item, "state": "pending", "id": 1000}
                    if item["context"] == "DeepSource: requirements-core-next.txt" and item["id"] == 102
                    else item
                )
                for item in values
            ],
            "pending",
        ),
        (
            lambda values: [*values, status("DeepSource: AI Review", "failure", 1000)],
            "failed",
        ),
        (
            lambda values: [
                (
                    {
                        **item,
                        "creator": {
                            "id": 1,
                            "login": "attacker[bot]",
                            "type": "Bot",
                        },
                    }
                    if item["context"] == "DeepSource: Secrets"
                    else item
                )
                for item in values
            ],
            "failed",
        ),
        (
            lambda values: [
                (
                    {**item, "target_url": "https://attacker.invalid/result"}
                    if item["context"] == "DeepSource: Secrets"
                    else item
                )
                for item in values
            ],
            "failed",
        ),
    ],
)
def test_deepsource_status_evidence_fails_closed(
    mutate: Any,
    expected_state: str,
) -> None:
    module = load_publisher(f"publisher_deepsource_{expected_state}")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)
    result = module.evaluate_deepsource_signals(
        policy,
        mutate(passing_statuses()),
        [analysis_check()],
        repository=REPOSITORY,
        head_sha=HEAD_SHA,
    )
    assert result.state == expected_state
    assert result.passing is False


@pytest.mark.parametrize("state", ["pending", "success", "failure", "error", "unknown"])
@pytest.mark.parametrize("as_check", [False, True])
def test_unexpected_ai_review_is_drift_even_with_passing_analysis(state: str, as_check: bool) -> None:
    module = load_publisher("publisher_deepsource_drift")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)
    statuses = passing_statuses()
    checks = [analysis_check()]
    if as_check:
        checks.append({**analysis_check(205, conclusion=state), "name": "DeepSource: AI Review"})
    else:
        statuses.append(status("DeepSource: AI Review", state, 100))
    result = module.evaluate_deepsource_signals(policy, statuses, checks, repository=REPOSITORY, head_sha=HEAD_SHA)
    assert result.state == "failed"
    assert "unexpected DeepSource AI Review" in result.details


@pytest.mark.parametrize("as_check", [False, True])
def test_review_drift_binds_observation_and_identifies_untrusted_sources(as_check: bool) -> None:
    module = load_publisher("publisher_deepsource_drift_identity")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)

    def evaluate(identifier: int, trusted: bool = True, outcome: str = "success") -> Any:
        statuses, checks = passing_statuses(), [analysis_check()]
        if as_check:
            row = {**analysis_check(identifier, conclusion=outcome), "name": "DeepSource: AI Review"}
            if not trusted:
                row["app"] = {"id": 15368, "slug": "github-actions"}
            checks.append(row)
        else:
            row = status("DeepSource: AI Review", outcome, identifier)
            if not trusted:
                row["creator"] = {**BOT, "id": 123}
            statuses.append(row)
        return module.evaluate_deepsource_signals(policy, statuses, checks, repository=REPOSITORY, head_sha=HEAD_SHA)

    initial = evaluate(500)
    assert initial.state == "failed"
    assert initial.evidence_digest == evaluate(500).evidence_digest
    assert initial.evidence_digest != evaluate(501).evidence_digest
    assert initial.evidence_digest != evaluate(500, outcome="failure").evidence_digest
    untrusted = evaluate(500, trusted=False)
    assert untrusted.state == "failed"
    assert "untrusted AI Review evidence" in untrusted.details
    assert "unexpected DeepSource AI Review" not in untrusted.details
    assert untrusted.evidence_digest != initial.evidence_digest


@pytest.mark.parametrize("context", ["deepsource: ai review", "DeepSource:  AI Review ", "DeepSource:AI Review"])
def test_ai_status_cannot_be_ignored_by_formatting(context: str) -> None:
    module = load_publisher("publisher_deepsource_drift_format")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)
    result = module.evaluate_deepsource_signals(
        policy,
        [*passing_statuses(), status(context, "success", 100)],
        [analysis_check()],
        repository=REPOSITORY,
        head_sha=HEAD_SHA,
    )
    assert result.state == "failed"


@pytest.mark.parametrize("case", ["creator", "app", "duplicate", "conflict"])
def test_deepsource_identity_is_unambiguous(case: str) -> None:
    module = load_publisher("publisher_deepsource_identity")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)
    statuses = passing_statuses()
    check = analysis_check()
    if case == "creator":
        statuses[0]["creator"] = {**BOT, "id": float(BOT["id"])}
    elif case == "app":
        check["app"]["id"] = float(check["app"]["id"])
    else:
        statuses.append({**statuses[0], "state": "failure" if case == "conflict" else "success"})
    result = module.evaluate_deepsource_signals(policy, statuses, [check], repository=REPOSITORY, head_sha=HEAD_SHA)
    assert result.state == "failed"


@pytest.mark.parametrize("name", ["Python", "Docker", "Secrets", "Test coverage"])
def test_deepsource_requires_each_enabled_analyzer(name: str) -> None:
    module = load_publisher("publisher_deepsource_each")
    policy = module.parse_deepsource_policy(CONFIG.replace(b"enabled = false", b"enabled = true"), CONFIG_BLOB_SHA)
    context = f"DeepSource: {name}"
    rows = [item for item in passing_statuses() if item["context"] != "DeepSource: Test coverage"]
    rows.append(status("DeepSource: Test coverage", "success", 106))
    rows = [item for item in rows if item["context"] != context]

    def evaluate() -> Any:
        return module.evaluate_deepsource_signals(
            policy, rows, [analysis_check()], repository=REPOSITORY, head_sha=HEAD_SHA
        )

    missing = evaluate()
    assert missing.state == "pending"
    assert missing.details == (f"missing {context}",)
    rows.append(status(context, "failure", 107))
    assert evaluate().state == "failed"
    rows.append(status(context, "success", 108))
    assert evaluate().passing


@pytest.mark.parametrize(
    "raw",
    [
        CONFIG.replace(b'"docker"', b'"future"'),
        CONFIG.replace(b'"docker"', b'"secrets"'),
        CONFIG.replace(b"requirements-core-next.txt", b"other/requirements-compat-ag.txt"),
        CONFIG.replace(b"requirements-core-next.txt", b"dir/Secrets"),
        CONFIG.replace(b"requirements-core-next.txt", b"dir/SECRETS"),
        CONFIG.replace(b"requirements-core-next.txt", b"other/Requirements-compat-ag.txt"),
        CONFIG.replace(b"requirements-core-next.txt", b"AI Review"),
        CONFIG.replace(b"requirements-core-next.txt", b"Test coverage"),
        b'version = 1\n[[analyzers]]\nname = "python"\nenabled = false\n',
    ],
)
def test_deepsource_rejects_ambiguous_or_unmapped_analyzers(raw: bytes) -> None:
    module = load_publisher("publisher_deepsource_mapping")
    with pytest.raises(ValueError):
        module.parse_deepsource_policy(raw, CONFIG_BLOB_SHA)


def test_deepsource_disabled_analyzer_needs_no_mapping_or_result() -> None:
    module = load_publisher("publisher_deepsource_disabled")
    policy = module.parse_deepsource_policy(CONFIG.replace(b"test-coverage", b"future"), CONFIG_BLOB_SHA)
    assert policy.analyzer_contexts == frozenset({"DeepSource: Python", "DeepSource: Docker", "DeepSource: Secrets"})


def test_analyzer_statuses_do_not_substitute_for_the_required_native_check() -> None:
    module = load_publisher("publisher_deepsource_statuses_only")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)
    statuses = passing_statuses()
    result = module.evaluate_deepsource_signals(policy, statuses, [], repository=REPOSITORY, head_sha=HEAD_SHA)
    assert result.state == "pending"
    assert any("missing DeepSource analysis" in reason for reason in result.details)


def test_native_deepsource_analysis_is_mandatory_and_github_wrapper_is_ignored() -> None:
    module = load_publisher("publisher_deepsource_check")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)
    wrapper = {
        "id": 201,
        "name": "Quality / deepsource",
        "head_sha": HEAD_SHA,
        "status": "completed",
        "conclusion": "failure",
        "app": {"id": 15368, "slug": "github-actions"},
    }
    missing = module.evaluate_deepsource_signals(
        policy,
        passing_statuses(),
        [wrapper],
        repository=REPOSITORY,
        head_sha=HEAD_SHA,
    )
    assert missing.state == "pending"

    passed = module.evaluate_deepsource_signals(
        policy,
        passing_statuses(),
        [wrapper, analysis_check()],
        repository=REPOSITORY,
        head_sha=HEAD_SHA,
    )
    assert passed.state == "passed"

    failed = module.evaluate_deepsource_signals(
        policy,
        passing_statuses(),
        [wrapper, analysis_check(conclusion="failure")],
        repository=REPOSITORY,
        head_sha=HEAD_SHA,
    )
    assert failed.state == "failed"


def test_deepsource_analysis_uses_unique_newest_exact_head_signal() -> None:
    module = load_publisher("publisher_deepsource_newest")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)

    passed = module.evaluate_deepsource_signals(
        policy,
        passing_statuses(),
        [
            analysis_check(201, conclusion="failure"),
            analysis_check(202, conclusion="success"),
        ],
        repository=REPOSITORY,
        head_sha=HEAD_SHA,
    )
    assert passed.state == "passed"

    duplicate = module.evaluate_deepsource_signals(
        policy,
        passing_statuses(),
        [
            analysis_check(202, conclusion="failure"),
            analysis_check(202, conclusion="success"),
        ],
        repository=REPOSITORY,
        head_sha=HEAD_SHA,
    )
    assert duplicate.state == "failed"

    wrong_head = analysis_check()
    wrong_head["head_sha"] = "c" * 40
    malformed = module.evaluate_deepsource_signals(
        policy,
        passing_statuses(),
        [wrong_head],
        repository=REPOSITORY,
        head_sha=HEAD_SHA,
    )
    assert malformed.state == "failed"


def test_deepsource_config_parser_is_closed_and_fail_closed() -> None:
    module = load_publisher("publisher_deepsource_config")
    with pytest.raises(ValueError):
        module.parse_deepsource_policy(b"version = [broken", CONFIG_BLOB_SHA)
    with pytest.raises(ValueError):
        module.parse_deepsource_policy(b"version = 2\n", CONFIG_BLOB_SHA)
    for replacement in (b"version = true", b"version = 1.0"):
        with pytest.raises(ValueError):
            module.parse_deepsource_policy(CONFIG.replace(b"version = 1", replacement), CONFIG_BLOB_SHA)
    with pytest.raises(ValueError):
        module.parse_deepsource_policy(CONFIG, "not-a-sha")


@pytest.mark.parametrize(
    "change",
    [
        "changed-target",
        "old-state",
        "missing-url",
        "head",
        "repo",
        "split",
        "old-run",
        "invalid-run",
        "route",
        "duplicate-sca",
        "query",
        "suffix",
    ],
)
def test_deepsource_statuses_require_one_run_on_the_exact_commit(change: str) -> None:
    module = load_publisher("publisher_deepsource_run")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)
    rows = passing_statuses()
    row = rows[0]
    if change == "changed-target":
        rows[-1]["target_url"] = rows[-1]["target_url"].replace("sca/core/", "sca/other/")
    elif change == "old-state":
        rows[-1]["state"] = "unknown"
    elif change == "missing-url":
        row.pop("url")
    elif change == "head":
        row["url"] = row["url"].replace(HEAD_SHA, "c" * 40)
    elif change == "repo":
        row["url"] = row["url"].replace(REPOSITORY, "other/example")
    elif change in {"split", "old-run"}:
        row = rows[-1] if change == "old-run" else row
        row["target_url"] = row["target_url"].replace("000001/", "000002/")
    elif change == "invalid-run":
        for item in rows:
            item["target_url"] = item["target_url"].replace("000001/", "bad/")
    elif change == "route":
        row["target_url"] = rows[1]["target_url"]
    elif change == "duplicate-sca":
        rows[4]["target_url"] = rows[3]["target_url"]
    elif change == "query":
        row["target_url"] += "?"
    else:
        row["target_url"] += "extra/"
    result = module.evaluate_deepsource_signals(
        policy, rows, [analysis_check()], repository=REPOSITORY, head_sha=HEAD_SHA
    )
    assert result.state == "failed"


def test_repeated_delivery_in_one_run_is_order_independent() -> None:
    module = load_publisher("publisher_deepsource_redelivery")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)
    rows = passing_statuses()
    rows.append(status("DeepSource: Secrets", "success", 301))

    def evaluate() -> Any:
        return module.evaluate_deepsource_signals(
            policy, rows, [analysis_check()], repository=REPOSITORY, head_sha=HEAD_SHA
        )

    initial = evaluate()
    assert initial.passing
    rows.reverse()
    assert evaluate().evidence_digest == initial.evidence_digest
    rows.append(status("DeepSource: Secrets", "pending", 302))
    assert evaluate().state == "pending"


def test_analyzer_level_dependency_paths_require_each_native_result() -> None:
    module = load_publisher("publisher_deepsource_paths")
    direct = CONFIG.replace(b"  [analyzers.meta]\n", b"").replace(
        b'[[analyzers]]\nname = "test-coverage"',
        b'[analyzers.meta]\nruntime_version = "3.x.x"\n[[analyzers]]\nname = "test-coverage"',
    )
    policy = module.parse_deepsource_policy(direct, CONFIG_BLOB_SHA)
    assert policy.dependency_contexts == module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA).dependency_contexts
    for context in policy.dependency_contexts:
        rows = [item for item in passing_statuses() if item["context"] != context]
        for state, expected in [(None, "pending"), ("failure", "failed"), ("success", "passed")]:
            if state is not None:
                rows.append(status(context, state, len(rows) + 300))
            result = module.evaluate_deepsource_signals(
                policy, rows, [analysis_check()], repository=REPOSITORY, head_sha=HEAD_SHA
            )
            assert result.state == expected


@pytest.mark.parametrize(
    ("declaration", "contexts"),
    [(b"[]", set()), (b'["other.txt"]', {"DeepSource: other.txt"})],
)
def test_single_dependency_declaration(declaration: bytes, contexts: set[str]) -> None:
    module = load_publisher("publisher_deepsource_single_path")
    raw = b'version = 1\n[[analyzers]]\nname = "python"\ndependency_file_paths = ' + declaration
    assert module.parse_deepsource_policy(raw, CONFIG_BLOB_SHA).dependency_contexts == contexts


@pytest.mark.parametrize(
    ("invalid", "reason"),
    [
        (
            CONFIG.replace(b"[analyzers.meta]", b'dependency_file_paths = ["other.txt"]\n[analyzers.meta]'),
            "multiple declarations",
        ),
        (b'version = 1\n[[analyzers]]\nname = "python"\ndependency_file_paths = "other.txt"\n', "must be a list"),
        (
            CONFIG.replace(b"  [analyzers.meta]\n", b"").replace(b"requirements-core-next.txt", b"../other.txt"),
            "escapes",
        ),
        (CONFIG + b'\ndependency_file_paths = ["other.txt"]\n', "supported analyzer"),
    ],
)
def test_dependency_declarations_cannot_be_ignored(invalid: bytes, reason: str) -> None:
    module = load_publisher("publisher_deepsource_invalid_paths")
    with pytest.raises(ValueError, match=reason):
        module.parse_deepsource_policy(invalid, CONFIG_BLOB_SHA)


def test_only_provider_updates_establish_run_history() -> None:
    module = load_publisher("publisher_deepsource_status_history")
    policy = module.parse_deepsource_policy(CONFIG, CONFIG_BLOB_SHA)
    rows = passing_statuses()
    other = status("DeepSource: Python", "success", 401, creator={**BOT, "id": 1})
    other["target_url"] = other["target_url"].replace("000001/", "000002/")
    rows.append(other)

    def evaluate() -> Any:
        return module.evaluate_deepsource_signals(
            policy, rows, [analysis_check()], repository=REPOSITORY, head_sha=HEAD_SHA
        )

    assert evaluate().state == "failed"
    rows.insert(0, status("DeepSource: Python", "pending", 402))
    assert evaluate().state == "pending"
    rows.append(status("DeepSource: Python", "success", 403))
    assert evaluate().passing
    other["creator"] = BOT
    assert evaluate().state == "failed"
