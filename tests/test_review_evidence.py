"""Review evidence must come from the provider, for the exact head, right now."""

from __future__ import annotations

import copy
import importlib.util
import io
import json
import sys
import urllib.error
import urllib.request
import urllib.response
from collections.abc import Callable
from email.message import Message
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPO = "example/repository"
HEAD = "a" * 40
BASE = "b" * 40
OLD = "c" * 40
RUN = 500
WORKFLOW = {"workflow_id": 9, "path": ".github/workflows/merge-gate-python-v1.yml"}
PLATFORM_SHA = "d" * 40
CODEX = 199175422
BOT = {"__typename": "Bot", "databaseId": CODEX}


def load_reader() -> ModuleType:
    path = ROOT / "scripts/review_evidence.py"
    spec = importlib.util.spec_from_file_location("review_evidence", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


reader = load_reader()


def codex_body(head: str = HEAD, security: dict[str, Any] | None = None, **review: Any) -> str:
    empty = dict.fromkeys(("commit_sha", "has_any_findings", "has_unresolved_findings", "status"))
    code = {
        "commit_sha": head,
        "has_any_findings": False,
        "has_unresolved_findings": False,
        "status": "completed",
        **review,
    }
    state = {"code_review": code, "security_review": {**empty, **(security or {})}}
    return f"{reader.CODEX_SUMMARY}\n<!-- codex-review-state:v1 {json.dumps(state, separators=(',', ':'))} -->\n"


CLEAN_SECURITY: dict[str, Any] = {
    "commit_sha": HEAD,
    "has_any_findings": False,
    "has_unresolved_findings": False,
    "status": "completed",
}


def comment(body: str) -> dict[str, Any]:
    return {
        "id": 71,
        "node_id": "IC_71",
        "body": body,
        "user": {"id": CODEX, "login": "chatgpt-codex-connector[bot]", "type": "Bot"},
        "performed_via_github_app": {"id": 1144995, "slug": "chatgpt-codex-connector"},
        "created_at": "2026-12-01T10:00:00Z",
    }


class GitHub:
    """Serve one mutable, fully clean pull request."""

    def __init__(self) -> None:
        side = {"ref": "main", "sha": BASE, "repo": {"id": 42}}
        self.pull: dict[str, Any] = {
            "number": 7,
            "state": "open",
            "draft": False,
            "base": side,
            "head": {**side, "ref": "topic", "sha": HEAD},
        }
        self.run_row: dict[str, Any] = {
            "id": RUN,
            "run_attempt": 2,
            "run_number": 5,
            "event": "pull_request",
            "head_sha": HEAD,
            **WORKFLOW,
        }
        self.runs = [self.run_row]
        self.other_pulls: list[dict[str, Any]] = [{"number": 6, "head": {"sha": OLD}}]
        self.required: dict[str, Any] = {
            "repository_id": 1319429979,
            "path": WORKFLOW["path"],
            "ref": "refs/heads/main",
            "sha": PLATFORM_SHA,
        }
        self.rule: dict[str, Any] = {
            "type": "workflows",
            "ruleset_source_type": "Organization",
            "parameters": {"workflows": [self.required]},
        }
        self.rules = [{"type": "pull_request"}, self.rule]
        self.reviews: list[dict[str, Any]] = []
        self.comments = [comment(codex_body())]
        self.events: list[dict[str, Any]] = [{"event": "ready_for_review", "created_at": "2026-12-01T09:59:50Z"}]
        self.threads: list[dict[str, Any]] = [{"id": "T1", "isResolved": True}]
        self.edits: dict[int, dict[str, Any]] = {}
        self.on_pull: Callable[[int], None] = lambda count: None
        self.pull_reads = 0
        self.page_size = 0

    def node(self, identifier: int) -> dict[str, Any]:
        row = next(item for item in self.comments if item["id"] == identifier)
        return {
            "databaseId": identifier,
            "body": row["body"],
            "lastEditedAt": "2026-12-01T10:05:00Z",
            "author": BOT,
            "editor": BOT,
            "userContentEdits": {
                "nodes": [{"editedAt": "2026-12-01T10:05:00Z", "editor": BOT}],
                "pageInfo": {"hasNextPage": False, "endCursor": None},
            },
            **self.edits.get(identifier, {}),
        }

    def __call__(self, method: str, path: str, payload: dict[str, Any] | None) -> Any:
        if method == "POST":
            assert path == "/graphql" and payload is not None
            assert payload["query"].lstrip().startswith("query ")
            if "node(id" in payload["query"]:
                return {"data": {"node": self.node(int(payload["variables"]["id"].removeprefix("IC_")))}}
            page = {"hasNextPage": False, "endCursor": None}
            threads = {"nodes": self.threads, "pageInfo": page}
            return {"data": {"repository": {"pullRequest": {"reviewThreads": threads}}}}
        assert method == "GET"
        path = path.removeprefix(f"/repos/{REPO}")
        if "&page=" in path or "?page=" in path:
            rows = self.listed(path)
            size = self.page_size or max(len(rows), 1)
            start = (int(path.rsplit("page=", 1)[1]) - 1) * size
            if path.startswith("/actions/runs?"):
                return {"total_count": len(rows), "workflow_runs": rows[start : start + size]}
            return rows[start : start + size]
        if path == "/pulls/7":
            self.pull_reads += 1
            self.on_pull(self.pull_reads)
            return copy.deepcopy(self.pull)
        if path == f"/actions/runs/{RUN}":
            return self.run_row
        raise AssertionError(f"unexpected request {path}")

    def listed(self, path: str) -> list[dict[str, Any]]:
        if path.startswith("/rules/branches/main?"):
            return self.rules
        if path.startswith("/pulls?state=open&"):
            return [*self.other_pulls, self.pull]
        if path.startswith("/actions/runs?"):
            return self.runs
        if path.startswith("/pulls/7/reviews?"):
            return self.reviews
        if path.startswith("/issues/7/comments?"):
            return self.comments
        if path.startswith("/issues/7/events?"):
            return self.events
        raise AssertionError(f"unexpected request {path}")


@pytest.fixture
def github(monkeypatch: pytest.MonkeyPatch) -> GitHub:
    api = GitHub()

    def request(method: str, path: str, *, token: str, payload: Any = None, **_: Any) -> Any:
        assert token == "ghs_example"
        return api(method, path, payload)

    monkeypatch.setattr(reader, "api_request", request)
    return api


SUBJECT = reader.Subject(REPO, 42, 7, HEAD, BASE, RUN, 2, PLATFORM_SHA, WORKFLOW["path"])


def evaluate(name: str) -> None:
    reader.Reader("ghs_example").run(SUBJECT, name)


@pytest.mark.parametrize("name", reader.READERS)
def test_clean_live_evidence_passes(github: GitHub, name: str) -> None:
    evaluate(name)
    assert github.pull_reads == 2


@pytest.mark.parametrize("name", reader.READERS)
@pytest.mark.parametrize(
    ("side", "field", "value", "message"),
    [
        (None, "draft", True, "draft"),
        (None, "draft", None, "draft"),
        (None, "state", "closed", "not open"),
        ("head", "sha", OLD, "moved"),
        ("base", "sha", OLD, "moved"),
        ("base", "ref", "release", "protected base"),
        ("head", "repo", {"id": 43}, "not from this repository"),
    ],
)
def test_pull_request_boundary_blocks(
    github: GitHub, name: str, side: str | None, field: str, value: Any, message: str
) -> None:
    target = github.pull[side] if side else github.pull
    target[field] = value
    with pytest.raises(reader.EvidenceError, match=message):
        evaluate(name)


@pytest.mark.parametrize("name", reader.READERS)
def test_pull_request_moving_during_collection_blocks(github: GitHub, name: str) -> None:
    def move(count: int) -> None:
        if count == 2:
            github.pull["head"]["sha"] = OLD

    github.on_pull = move
    with pytest.raises(reader.EvidenceError, match="moved"):
        evaluate(name)


@pytest.mark.parametrize("arrives", [1, 2])
@pytest.mark.parametrize("kind", ["thread", "review", "summary", "target"])
def test_evidence_that_arrives_during_collection_blocks(github: GitHub, kind: str, arrives: int) -> None:
    """The evidence is read again after the last boundary check."""

    def arrive(count: int) -> None:
        if count != arrives:
            return
        if kind == "thread":
            github.threads.append({"id": "T2", "isResolved": False})
        elif kind == "review":
            github.reviews.append({"user": {"id": CODEX}, "commit_id": HEAD})
        elif kind == "summary":
            github.comments[0]["body"] = codex_body(status="in_progress")
        else:
            github.events.append({"event": "base_ref_changed", "created_at": "2026-12-01T10:06:00Z"})

    github.on_pull = arrive
    with pytest.raises(reader.EvidenceError):
        evaluate("threads" if kind == "thread" else "codex")


@pytest.mark.parametrize(
    ("name", "time", "accepted"),
    [
        ("base_ref_changed", "2026-11-30T10:00:00Z", True),
        ("base_ref_changed", "2026-12-01T09:58:00Z", True),
        ("base_ref_changed", "2026-12-01T09:58:01Z", False),
        ("base_ref_changed", "2026-12-01T10:00:00Z", False),
        ("base_ref_changed", "2026-12-02T10:00:00Z", False),
        ("automatic_base_change_succeeded", "2026-12-02T10:00:00Z", False),
        ("head_ref_force_pushed", "2026-12-02T10:00:00Z", True),
        ("base_ref_changed", None, False),
        ("base_ref_changed", "2026-12-01", False),
        ("base_ref_changed", "2026-13-01T10:00:00Z", False),
        ("base_ref_changed", "2026-12-01T10:00:00+14:00", False),
        (None, "2026-11-30T10:00:00Z", False),
    ],
)
def test_a_review_counts_only_for_the_branch_it_was_made_for(
    github: GitHub, name: Any, time: Any, accepted: bool
) -> None:
    """The summary must be first written after the last change of the target branch."""
    github.events.insert(0, {"event": name, "created_at": time})
    if accepted:
        evaluate("codex")
        return
    with pytest.raises(reader.EvidenceError):
        evaluate("codex")


@pytest.mark.parametrize("created", [None, "", "yesterday", "2026-12-01T25:00:00Z"])
def test_a_summary_without_a_valid_time_blocks(github: GitHub, created: Any) -> None:
    github.comments[0]["created_at"] = created
    with pytest.raises(reader.EvidenceError, match="malformed time"):
        evaluate("codex")


@pytest.mark.parametrize("name", reader.READERS)
@pytest.mark.parametrize("conclusion", ["success", "failure", "startup_failure", None])
def test_rerunning_an_older_run_cannot_hide_a_newer_one(github: GitHub, name: str, conclusion: str | None) -> None:
    github.runs.append({**github.run_row, "id": RUN + 1, "run_number": 6, "conclusion": conclusion})
    with pytest.raises(reader.EvidenceError, match="newer run"):
        evaluate(name)


@pytest.mark.parametrize("name", reader.READERS)
@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"sha": OLD}, "do not pin"),
        ({"sha": None}, "do not pin"),
        ({"path": ".github/workflows/merge-gate-v1.yml"}, "do not pin"),
        ({"repository_id": 42}, "exactly one"),
        ({"repository_id": "1319429979"}, "malformed"),
        ({"path": None}, "malformed"),
        ({"sha": 1}, "malformed"),
    ],
)
def test_branch_rules_must_pin_the_running_platform_commit(
    github: GitHub, name: str, change: dict[str, Any], message: str
) -> None:
    """Catches a rule that follows a branch: the job itself cannot tell it from a pinned one."""
    github.required.update(change)
    with pytest.raises(reader.EvidenceError, match=message):
        evaluate(name)


def test_branch_rules_must_hold_exactly_one_organization_entry(github: GitHub) -> None:
    del github.required["sha"]
    with pytest.raises(reader.EvidenceError, match="do not pin"):
        evaluate("codex")
    github.required["sha"] = PLATFORM_SHA
    second = {**github.required, "path": ".github/workflows/merge-gate-node-v1.yml"}
    foreign = {**second, "repository_id": 42}
    github.rule["parameters"] = {"workflows": [github.required, foreign]}
    evaluate("codex")
    for rules, message in (
        ([], "exactly one"),
        ([github.rule, github.rule], "exactly one"),
        ([{**github.rule, "parameters": {"workflows": [github.required, second]}}], "exactly one"),
        ([{**github.rule, "ruleset_source_type": "Repository"}], "exactly one"),
        ([github.rule, {**github.rule, "ruleset_source_type": "Repository"}], "exactly one"),
        ([github.rule, {**github.rule, "ruleset_source_type": "Enterprise"}], "exactly one"),
        ([{**github.rule, "ruleset_source_type": "organization"}], "malformed"),
        ([{**github.rule, "type": None}], "malformed"),
        ([{**github.rule, "parameters": None}], "malformed"),
        ([{**github.rule, "parameters": {"workflows": None}}], "malformed"),
        ([{**github.rule, "parameters": {"workflows": ["x"]}}], "malformed"),
    ):
        github.rules = rules
        with pytest.raises(reader.EvidenceError, match=message):
            evaluate("codex")


@pytest.mark.parametrize("name", reader.READERS)
def test_a_short_page_is_not_the_end_of_a_list(github: GitHub, name: str) -> None:
    """GitHub can return fewer rows than asked for although more pages follow."""
    github.page_size = 1
    evaluate(name)
    github.rules.append(github.rule)
    with pytest.raises(reader.EvidenceError, match="exactly one"):
        evaluate(name)


@pytest.mark.parametrize(("rules", "accepted"), [(reader.MAX_PAGES, True), (reader.MAX_PAGES + 1, False)])
def test_every_allowed_page_counts(github: GitHub, rules: int, accepted: bool) -> None:
    github.page_size = 1
    github.rules = [*[{"type": "deletion"}] * (rules - 1), github.rule]
    if accepted:
        evaluate("codex")
    else:
        with pytest.raises(reader.EvidenceError, match="page limit"):
            evaluate("codex")


@pytest.mark.parametrize("name", reader.READERS)
def test_another_open_pull_request_on_the_same_head_blocks(github: GitHub, name: str) -> None:
    """The canary merged a pull request on the success of another one with the same commit."""
    github.other_pulls.append({"number": 8, "head": {"sha": HEAD}, "base": {"ref": "release"}})
    with pytest.raises(reader.EvidenceError, match="same head"):
        evaluate(name)


@pytest.mark.parametrize(
    "rows",
    [
        [],
        [{"number": 7, "head": {"sha": HEAD}}] * 2,
        [{"number": 7, "head": None}],
        [{"number": 7, "head": {"sha": "main"}}],
        [{"number": True, "head": {"sha": OLD}}],
    ],
)
def test_open_pull_request_inventory_must_be_complete(rows: list[dict[str, Any]]) -> None:
    with pytest.raises(reader.EvidenceError, match="open pull request"):
        reader.check_shared_head(SUBJECT, rows)


def test_older_and_unrelated_runs_do_not_block(github: GitHub) -> None:
    other = {"workflow_id": 10, "path": ".github/workflows/other.yml"}
    github.runs += [{**github.run_row, "id": RUN - 1}, {**github.run_row, "id": RUN + 1, **other}]
    evaluate("codex")


@pytest.mark.parametrize(
    "change", [{"run_attempt": 3}, {"event": "workflow_dispatch"}, {"head_sha": OLD}, {"id": RUN + 7}, {"path": ""}]
)
def test_superseded_or_foreign_run_blocks(github: GitHub, change: dict[str, Any]) -> None:
    github.run_row.update(change)
    with pytest.raises(reader.EvidenceError, match="run"):
        evaluate("codex")


def test_missing_own_run_blocks(github: GitHub) -> None:
    github.runs = []
    with pytest.raises(reader.EvidenceError, match="omits this run"):
        evaluate("codex")


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (codex_body(OLD), "cover this head"),
        (codex_body(HEAD[:7]), "cover this head"),
        (codex_body(status="in_progress"), "not completed"),
        (codex_body(has_any_findings=True), "findings"),
        (codex_body(has_any_findings=None), "findings"),
        (codex_body(has_unresolved_findings=True), "findings"),
        (codex_body(extra=True), "unknown shape"),
        (codex_body() + codex_body(), "ambiguous"),
        (codex_body(security={"status": "in_progress"}), "security review does not cover"),
        (codex_body(security=CLEAN_SECURITY | {"commit_sha": None}), "security review does not cover"),
        (codex_body(security=CLEAN_SECURITY | {"commit_sha": "e" * 40}), "security review does not cover"),
        (codex_body(security=CLEAN_SECURITY | {"status": "in_progress"}), "security review is not completed"),
        (codex_body(security=CLEAN_SECURITY | {"has_any_findings": True}), "security review has findings"),
        (codex_body(security=CLEAN_SECURITY | {"has_any_findings": None}), "security review has findings"),
        (codex_body(security=CLEAN_SECURITY | {"has_unresolved_findings": True}), "security review has findings"),
        (codex_body().replace('"status":"completed"', '"status":"failed","status":"completed"'), "repeats"),
        (f"{reader.CODEX_SUMMARY}\nPASS", "missing"),
    ],
)
def test_codex_state_must_be_exact_and_clean(github: GitHub, body: str, message: str) -> None:
    github.comments[0]["body"] = body
    with pytest.raises(reader.EvidenceError, match=message):
        evaluate("codex")


def test_a_clean_security_review_of_this_head_is_accepted(github: GitHub) -> None:
    github.comments[0]["body"] = codex_body(security=CLEAN_SECURITY)
    evaluate("codex")


def test_a_native_review_on_this_head_blocks_but_older_reviews_do_not(github: GitHub) -> None:
    github.reviews = [{"user": {"id": CODEX}, "commit_id": OLD}, {"user": {"id": 5}, "commit_id": HEAD}]
    evaluate("codex")
    github.reviews.append({"user": {"id": CODEX}, "commit_id": HEAD})
    with pytest.raises(reader.EvidenceError, match="reported findings"):
        evaluate("codex")


@pytest.mark.parametrize("user", [136622811, 5])
def test_no_other_reviewer_can_stand_in_for_codex(github: GitHub, user: int) -> None:
    """Codex is a single point of failure on purpose. Without its own summary the gate stays closed."""
    github.comments[0]["user"] = {"id": user, "login": "other[bot]", "type": "Bot"}
    with pytest.raises(reader.EvidenceError, match="codex summary is missing"):
        evaluate("codex")


@pytest.mark.parametrize(
    "change", ["missing", "duplicate", "human", "no-app", "other-app", "app-id-text", "app-slug", "copied"]
)
def test_summary_identity_cannot_be_borrowed(github: GitHub, change: str) -> None:
    row = github.comments[0]
    if change == "missing":
        github.comments = []
    elif change == "duplicate":
        github.comments.append({**row, "id": 99, "node_id": "IC_99"})
    elif change == "human":
        row["user"] = {"id": 5, "login": "someone", "type": "User"}
    elif change == "no-app":
        row["performed_via_github_app"] = None
    elif change == "other-app":
        row["performed_via_github_app"] = {"id": 15368, "slug": "github-actions"}
    elif change == "app-id-text":
        row["performed_via_github_app"] = {"id": "1144995", "slug": "chatgpt-codex-connector"}
    elif change == "app-slug":
        row["performed_via_github_app"] = {"id": 1144995, "slug": "github-actions"}
    else:
        row["user"] = {**row["user"], "login": "someone[bot]"}
    with pytest.raises(reader.EvidenceError, match=r"missing|ambiguous|untrusted"):
        evaluate("codex")


HUMAN = {"__typename": "User"}


@pytest.mark.parametrize(
    "change",
    [
        {"editor": HUMAN},
        {"editor": {"__typename": "Bot", "databaseId": 1}},
        {"editor": None},
        {"author": HUMAN},
        {"body": "changed meanwhile"},
        {"databaseId": 1},
        {"lastEditedAt": None},
    ],
)
def test_a_summary_last_edited_by_anyone_else_blocks(github: GitHub, change: dict[str, Any]) -> None:
    github.edits[71] = change
    with pytest.raises(reader.EvidenceError, match="edited by someone else"):
        evaluate("codex")


@pytest.mark.parametrize("editor", [HUMAN, None])
def test_a_later_codex_edit_cannot_launder_another_edit(github: GitHub, editor: Any) -> None:
    """Codex can keep earlier text when it edits its own comment again."""
    rows = [
        {"editedAt": "2026-12-01T10:05:00Z", "editor": BOT},
        {"editedAt": "2026-11-30T10:00:00Z", "editor": editor},
    ]
    github.edits[71] = {"userContentEdits": {"nodes": rows, "pageInfo": {"hasNextPage": False, "endCursor": None}}}
    with pytest.raises(reader.EvidenceError, match="edited by someone else"):
        evaluate("codex")


def test_an_unedited_summary_is_accepted(github: GitHub) -> None:
    empty = {"nodes": [], "pageInfo": {"hasNextPage": False, "endCursor": None}}
    github.edits[71] = {"lastEditedAt": None, "editor": None, "userContentEdits": empty}
    evaluate("codex")
    github.edits[71] = {"userContentEdits": empty}
    with pytest.raises(reader.EvidenceError, match="history is missing"):
        evaluate("codex")


def test_unresolved_or_malformed_threads_block(github: GitHub) -> None:
    for node in ({"id": "T2", "isResolved": False}, {"id": "T2", "isResolved": None}, {"id": "T2"}):
        github.threads = [{"id": "T1", "isResolved": True}, node]
        with pytest.raises(reader.EvidenceError, match="thread"):
            evaluate("threads")


EVENT = {
    "pull_request": {"number": 7, "head": {"sha": HEAD}, "base": {"sha": BASE}},
    "repository": {"id": 42, "full_name": REPO},
}
ENVIRONMENT = {
    "GITHUB_EVENT_NAME": "pull_request",
    "GITHUB_REPOSITORY": REPO,
    "GITHUB_REPOSITORY_ID": "42",
    "GITHUB_RUN_ID": str(RUN),
    "GITHUB_RUN_ATTEMPT": "2",
    "PLATFORM_WORKFLOW_SHA": PLATFORM_SHA,
    "PLATFORM_WORKFLOW_PATH": WORKFLOW["path"],
}


def test_subject_comes_from_the_event_and_run() -> None:
    assert reader.read_subject(EVENT, ENVIRONMENT) == SUBJECT
    for name, value in (
        ("GITHUB_EVENT_NAME", "merge_group"),
        ("GITHUB_EVENT_NAME", "pull_request_target"),
        ("GITHUB_REPOSITORY", "example/other"),
        ("GITHUB_REPOSITORY_ID", "43"),
        ("GITHUB_RUN_ID", "0"),
        ("GITHUB_RUN_ATTEMPT", ""),
    ):
        with pytest.raises(reader.EvidenceError, match="event identity"):
            reader.read_subject(EVENT, {**ENVIRONMENT, name: value})
    for name, value in (
        ("PLATFORM_WORKFLOW_SHA", ""),
        ("PLATFORM_WORKFLOW_SHA", "main"),
        ("PLATFORM_WORKFLOW_PATH", ""),
        ("PLATFORM_WORKFLOW_PATH", ".github/workflows/required.yml"),
    ):
        with pytest.raises(reader.EvidenceError, match="platform workflow identity"):
            reader.read_subject(EVENT, {**ENVIRONMENT, name: value})


def test_only_the_job_token_is_accepted() -> None:
    for token in ("", "ghp_example", "github_pat_example"):
        with pytest.raises(reader.EvidenceError, match="own GitHub Actions token"):
            reader.Reader(token)


def test_command_blocks_without_echoing_api_data(
    github: GitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    event = tmp_path / "event.json"
    event.write_text(json.dumps(EVENT), encoding="utf-8")
    for name, value in {**ENVIRONMENT, "GITHUB_EVENT_PATH": str(event), "GITHUB_TOKEN": "ghs_example"}.items():
        monkeypatch.setenv(name, value)
    assert reader.main(["--reader", "codex"]) == 0

    def fail(*_: Any, **__: Any) -> Any:
        raise RuntimeError("::error::provider text")

    monkeypatch.setattr(reader, "api_request", fail)
    assert reader.main(["--reader", "codex"]) == 1
    output = capsys.readouterr()
    assert "provider text" not in output.out + output.err
    assert "RuntimeError" in output.err


class Transport(urllib.request.HTTPSHandler):
    """Answer requests without a network and record every host that was contacted."""

    handler_order = 100

    def __init__(self, *replies: tuple[int, dict[str, str], bytes]) -> None:
        super().__init__()
        self.replies = list(replies)
        self.requests: list[urllib.request.Request] = []

    def https_open(self, req: urllib.request.Request) -> Any:
        self.requests.append(req)
        status, headers, body = self.replies.pop(0)
        message = Message()
        for name, value in headers.items():
            message[name] = value
        response = urllib.response.addinfourl(io.BytesIO(body), message, req.full_url, status)
        response.msg = "reply"  # type: ignore[attr-defined]
        return response


def transport(monkeypatch: pytest.MonkeyPatch, *replies: tuple[int, dict[str, str], bytes]) -> Transport:
    handler = Transport(*replies)
    opener = reader._opener()
    opener.add_handler(handler)
    monkeypatch.setattr(reader, "_opener", lambda: opener)
    return handler


def test_api_request_sends_the_token_only_to_the_github_api(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = transport(monkeypatch, (200, {}, b'{"ok": true}'), (200, {}, b"[]"))
    assert reader.api_request("GET", "/repos/example/repository", token="ghs_example") == {"ok": True}
    assert reader.api_request("POST", "/graphql", token="ghs_example", payload={"query": "q"}) == []
    assert [(item.get_method(), item.full_url, item.data) for item in calls.requests] == [
        ("GET", "https://api.github.com/repos/example/repository", None),
        ("POST", "https://api.github.com/graphql", b'{"query": "q"}'),
    ]
    assert {item.get_header("Authorization") for item in calls.requests} == {"Bearer ghs_example"}


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_api_request_never_opens_a_redirect_target(monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    location = {"Location": "https://attacker.invalid/collect"}
    calls = transport(monkeypatch, (status, location, b""), (200, {}, b"{}"))
    with pytest.raises(RuntimeError, match="redirect refused"):
        reader.api_request("GET", "/repos/example/repository", token="ghs_example")
    assert [item.full_url for item in calls.requests] == ["https://api.github.com/repos/example/repository"]


@pytest.mark.parametrize(
    ("url", "status", "message"),
    [
        ("https://attacker.invalid/collect", 200, "redirect refused"),
        ("https://api.github.com/user", None, "malformed HTTP status"),
        ("https://api.github.com/user", True, "malformed HTTP status"),
        ("https://api.github.com/user", 304, "malformed HTTP status"),
    ],
)
def test_api_request_rejects_an_unexpected_response(
    monkeypatch: pytest.MonkeyPatch, url: str, status: Any, message: str
) -> None:
    class Response(io.BytesIO):
        def geturl(self) -> str:
            return url

    class Opener:
        def open(self, request: urllib.request.Request, timeout: int) -> Response:
            response = Response(b"{}")
            response.status = status  # type: ignore[attr-defined]
            return response

    monkeypatch.setattr(reader, "_opener", Opener)
    with pytest.raises(RuntimeError, match=message):
        reader.api_request("GET", "/user", token="ghs_example")


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500, 502])
def test_api_request_fails_on_every_http_error(monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    transport(monkeypatch, (status, {}, b'{"message": "provider text"}'))
    with pytest.raises(RuntimeError, match=f"HTTP {status}") as caught:
        reader.api_request("GET", "/user", token="ghs_example")
    assert "provider text" not in str(caught.value)


def test_api_request_fails_when_the_connection_does(monkeypatch: pytest.MonkeyPatch) -> None:
    class Opener:
        def open(self, request: urllib.request.Request, timeout: int) -> Any:
            raise urllib.error.URLError("no route")

    monkeypatch.setattr(reader, "_opener", Opener)
    with pytest.raises(RuntimeError, match="request failed"):
        reader.api_request("GET", "/user", token="ghs_example")


@pytest.mark.parametrize(
    "path", ["user", "//attacker.invalid/x", "/x?next=https://attacker.invalid", "/x\\y", "/x\r\nHost: y"]
)
def test_api_request_accepts_only_a_path_on_the_api_host(monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    calls = transport(monkeypatch)
    with pytest.raises(ValueError, match="not repository-relative"):
        reader.api_request("GET", path, token="ghs_example")
    assert calls.requests == []
