"""Read the live review evidence for one exact pull-request head, fail closed.

The merge gate runs this from the immutable platform checkout with a read-only
token. It never waits, writes or accepts a caller-supplied result. A missing,
stale, pending, rate-limited, edited or ambiguous signal blocks the gate.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import ssl
import stat
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

API_URL = "https://api.github.com"
SHA = re.compile(r"[0-9a-f]{40}")
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
BASE_BRANCH = "main"
PLATFORM_REPOSITORY = 1319429979
WORKFLOW_PATHS = frozenset(
    {
        ".github/workflows/merge-gate-v1.yml",
        ".github/workflows/merge-gate-python-v1.yml",
        ".github/workflows/merge-gate-node-v1.yml",
        ".github/workflows/merge-gate-powershell-v1.yml",
        ".github/workflows/merge-gate-critical-ml-v1.yml",
    }
)
MAX_BODY = 262_144
MAX_PAGES = 10
MAX_API_BYTES = 10 * 1024 * 1024
MAX_EVENT_BYTES = 4 * 1024 * 1024
MAX_JSON_INT_DIGITS = 100
MAX_TRAILER_LINE = 65_536
MAX_TRAILER_BYTES = 65_536
MAX_CHUNK_FRAMING_BYTES = 262_144
CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,16}")
# Codex is the only review provider. See x-first-release in contract/v1.json.
READERS = ("codex", "threads")
CODEX_USER = 199175422
CODEX_LOGIN = "chatgpt-codex-connector[bot]"
CODEX_APP_ID = 1144995
CODEX_APP_SLUG = "chatgpt-codex-connector"

CODEX_SUMMARY = "<!-- codex-pull-request-review-summary -->"
CODEX_STATE = re.compile(r"<!-- codex-review-state:v1 (\{[^\r\n]*\}) -->")
# GitHub names every change of a target branch this way, by hand or automatic.
TARGET_CHANGE = re.compile(r"base_ref|base_change")
CODEX_FIELDS = {"commit_sha", "has_any_findings", "has_unresolved_findings", "status"}

COMMENT_QUERY = """
query ReviewSummary($id: ID!, $cursor: String) {
  node(id: $id) {
    ... on IssueComment {
      databaseId
      body
      lastEditedAt
      author { __typename ... on Bot { databaseId } }
      editor { __typename ... on Bot { databaseId } }
      userContentEdits(first: 100, after: $cursor) {
        nodes { editedAt editor { __typename ... on Bot { databaseId } } }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}
"""
THREAD_QUERY = """
query ReviewThreads($owner: String!, $name: String!, $number: Int!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      reviewThreads(first: 100, after: $cursor) {
        nodes { id isResolved }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}
"""


class EvidenceError(RuntimeError):
    """Evidence is absent or unusable. The message never repeats provider text."""


@dataclass(frozen=True)
class Subject:
    repository: str
    repository_id: int
    number: int
    head_sha: str
    base_sha: str
    run_id: int
    run_attempt: int
    workflow_sha: str
    workflow_path: str


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        request: urllib.request.Request,
        file_pointer: Any,
        code: int,
        message: str,
        headers: Any,
        new_url: str,
    ) -> None:
        del request, file_pointer, code, message, headers, new_url


class _StrictHTTPResponse(http.client.HTTPResponse):
    """Enforce CRLF chunk delimiters, strict hex chunk sizes, and bounded framing/trailers."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._chunk_framing_bytes = 0

    def _consume_framing(self, size: int) -> None:
        self._chunk_framing_bytes += size
        if self._chunk_framing_bytes > MAX_CHUNK_FRAMING_BYTES:
            self.close()
            raise http.client.LineTooLong("chunk framing")

    def _read_status(self) -> tuple[str, int, str]:
        fp = self.fp
        if fp is None:
            raise http.client.RemoteDisconnected("Remote end closed connection without response")
        raw = fp.readline(MAX_TRAILER_LINE + 1)
        if len(raw) > MAX_TRAILER_LINE:
            self.close()
            raise http.client.LineTooLong("status line")
        if not raw:
            raise http.client.RemoteDisconnected("Remote end closed connection without response")
        if not raw.endswith(b"\r\n"):
            self.close()
            raise http.client.BadStatusLine("malformed status line")
        line = raw[:-2].decode("iso-8859-1")
        parts = line.split(" ", 2)
        if len(parts) < 2 or not parts[0].startswith("HTTP/") or not re.fullmatch(r"[0-9]{3}", parts[1]):
            self.close()
            raise http.client.BadStatusLine("malformed status line")
        version, status, reason = parts[0], int(parts[1]), parts[2] if len(parts) == 3 else ""
        if 100 <= status < 200:
            self.close()
            raise http.client.HTTPException("unsolicited informational HTTP status")
        return version, status, reason

    def _read_exact(self, count: int) -> bytes:
        fp = self.fp
        if fp is None:
            raise http.client.IncompleteRead(b"")
        chunks: list[bytes] = []
        remaining = count
        while remaining > 0:
            part = fp.read(remaining)
            if not part:
                self.close()
                raise http.client.IncompleteRead(b"".join(chunks), remaining)
            chunks.append(part)
            remaining -= len(part)
        return b"".join(chunks)

    def _read_next_chunk_size(self) -> int:
        fp = self.fp
        if fp is None:
            raise http.client.IncompleteRead(b"")
        budget = min(MAX_TRAILER_LINE, MAX_CHUNK_FRAMING_BYTES - self._chunk_framing_bytes)
        line = fp.readline(max(budget, 0) + 1)
        if len(line) > MAX_TRAILER_LINE:
            self.close()
            raise http.client.LineTooLong("chunk size")
        self._consume_framing(len(line))
        if not line.endswith(b"\r\n"):
            self.close()
            raise http.client.IncompleteRead(b"")
        header = line[:-2].split(b";", 1)[0]
        if not CHUNK_SIZE.fullmatch(header):
            self.close()
            raise ValueError("malformed chunk size")
        return int(header, 16)

    def _get_chunk_left(self) -> int | None:
        chunk_left = self.chunk_left
        if not chunk_left:
            if chunk_left is not None:
                delimiter = self._read_exact(2)
                self._consume_framing(len(delimiter))
                if delimiter != b"\r\n":
                    self.close()
                    raise http.client.HTTPException("malformed chunk delimiter")
            try:
                chunk_left = self._read_next_chunk_size()
            except ValueError as error:
                raise http.client.IncompleteRead(b"") from error
            if chunk_left == 0:
                self._read_and_discard_trailer()
                self.close()
                chunk_left = None
            self.chunk_left = chunk_left
        return chunk_left

    def _read_and_discard_trailer(self) -> None:
        fp = self.fp
        if fp is None:
            raise http.client.IncompleteRead(b"")
        total = 0
        while True:
            trailer_remaining = MAX_TRAILER_BYTES - total
            framing_remaining = MAX_CHUNK_FRAMING_BYTES - self._chunk_framing_bytes
            budget = min(trailer_remaining, framing_remaining)
            line = fp.readline(max(budget, 0) + 1)
            total += len(line)
            if total > MAX_TRAILER_BYTES:
                self.close()
                raise http.client.LineTooLong("trailer section")
            self._consume_framing(len(line))
            if not line or not line.endswith(b"\r\n"):
                self.close()
                raise http.client.IncompleteRead(b"")
            if line == b"\r\n":
                break


class _StrictHTTPSConnection(http.client.HTTPSConnection):
    response_class = _StrictHTTPResponse


class _StrictHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self) -> None:
        self._tls_context = ssl.create_default_context()
        super().__init__(context=self._tls_context)

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(_StrictHTTPSConnection, req, context=self._tls_context)


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_StrictHTTPSHandler, _NoRedirect)


def _bounded_int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(text)


def _declared_content_length(response: Any) -> int | None:
    """Validate HTTP framing headers and refuse ambiguous or unsupported transfer encodings."""
    headers = getattr(response, "headers", None)
    is_chunked = bool(getattr(response, "chunked", False))
    if headers is None:
        if is_chunked:
            raise EvidenceError("GitHub API response is malformed")
        return None
    if getattr(headers, "defects", ()):
        raise EvidenceError("GitHub API response is malformed")
    cl_values = headers.get_all("Content-Length") if hasattr(headers, "get_all") else None
    if cl_values is None:
        single_cl = headers.get("Content-Length") if hasattr(headers, "get") else None
        cl_values = [single_cl] if single_cl is not None else []
    te_values = headers.get_all("Transfer-Encoding") if hasattr(headers, "get_all") else None
    if te_values is None:
        single_te = headers.get("Transfer-Encoding") if hasattr(headers, "get") else None
        te_values = [single_te] if single_te is not None else []
    if cl_values and (te_values or is_chunked):
        raise EvidenceError("GitHub API response is malformed")
    if te_values or is_chunked:
        if not te_values or not is_chunked:
            raise EvidenceError("GitHub API response is malformed")
        te_tokens: list[str] = []
        for entry in te_values:
            if not isinstance(entry, str):
                raise EvidenceError("GitHub API response is malformed")
            te_tokens.extend(token.strip().lower() for token in entry.split(","))
        if te_tokens != ["chunked"]:
            raise EvidenceError("GitHub API response is malformed")
        return None
    if not cl_values:
        return None
    max_digits = len(str(MAX_API_BYTES))
    parsed: set[int] = set()
    for entry in cl_values:
        if not isinstance(entry, str):
            raise EvidenceError("GitHub API response is malformed")
        for token in entry.split(","):
            text = token.strip()
            if not re.fullmatch(r"[0-9]+", text):
                raise EvidenceError("GitHub API response is malformed")
            significant = text.lstrip("0") or "0"
            if len(significant) > max_digits:
                raise EvidenceError("GitHub API response is oversized")
            parsed.add(int(significant))
    if len(parsed) != 1:
        raise EvidenceError("GitHub API response is malformed")
    declared = next(iter(parsed))
    if declared > MAX_API_BYTES:
        raise EvidenceError("GitHub API response is oversized")
    return declared


def api_request(method: str, path: str, *, token: str, payload: Mapping[str, Any] | None = None) -> Any:
    """Send one GitHub API request. Refuse every redirect, so the token stays on this host."""
    if (
        not path.startswith("/")
        or path.startswith("//")
        or "://" in path
        or "\\" in path
        or any(character in path for character in "\r\n")
    ):
        raise ValueError("GitHub API path is not repository-relative")
    request = urllib.request.Request(
        f"{API_URL}{path}",
        data=None if payload is None else json.dumps(payload).encode("utf-8"),
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "koios-ci-platform",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with _opener().open(request, timeout=30) as response:
            if response.geturl() != request.full_url:
                raise RuntimeError("GitHub API redirect refused")
            status = getattr(response, "status", None)
            if type(status) is not int or not 200 <= status < 300:
                raise RuntimeError("GitHub API returned a malformed HTTP status")
            declared_length = _declared_content_length(response)
            chunks: list[bytes] = []
            total = 0
            while total <= MAX_API_BYTES:
                chunk = response.read(min(65_536, MAX_API_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > MAX_API_BYTES:
                raise EvidenceError("GitHub API response is oversized")
            remaining = getattr(response, "length", None)
            if (
                (type(remaining) is int and remaining > 0)
                or (declared_length is not None and total != declared_length)
                or (getattr(response, "chunked", False) and hasattr(response, "isclosed") and not response.isclosed())
            ):
                raise EvidenceError("GitHub API response is incomplete")
            raw = b"".join(chunks)
            try:
                return json.loads(
                    raw.decode("utf-8"),
                    object_pairs_hook=_unique_object("GitHub API response"),
                    parse_int=_bounded_int,
                )
            except EvidenceError:
                raise
            except (UnicodeDecodeError, ValueError, RecursionError) as error:
                raise EvidenceError("GitHub API response is malformed") from error
    except urllib.error.HTTPError as error:
        if 300 <= error.code < 400:
            raise RuntimeError("GitHub API redirect refused") from error
        raise RuntimeError(f"GitHub API {method} {path} failed with HTTP {error.code}") from error
    except (OSError, http.client.HTTPException) as error:
        raise RuntimeError(f"GitHub API {method} request failed") from error


Request = Callable[[str, str, dict[str, Any] | None], Any]


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise EvidenceError(f"{name} is malformed")
    return value


def _positive(value: Any) -> bool:
    return type(value) is int and value > 0


def _unique_object(name: str) -> Callable[[list[tuple[str, Any]]], dict[str, Any]]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise EvidenceError(f"{name} repeats a field")
        return result

    return unique


def _json(raw: str, name: str) -> Mapping[str, Any]:
    try:
        return _mapping(json.loads(raw, object_pairs_hook=_unique_object(name), parse_int=_bounded_int), name)
    except EvidenceError:
        raise
    except (ValueError, RecursionError) as error:
        raise EvidenceError(f"{name} is malformed") from error


def _read_event_json(path: Path) -> Any:
    """Read one bounded regular event payload without following links or blocking on FIFOs."""
    if not hasattr(os, "O_NOFOLLOW"):
        try:
            pre = path.lstat()
        except OSError as error:
            raise EvidenceError("event payload is unavailable") from error
        if path.is_symlink() or not stat.S_ISREG(pre.st_mode):
            raise EvidenceError("event payload is not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise EvidenceError("event payload is unavailable") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise EvidenceError("event payload is not a regular file")
        if metadata.st_size > MAX_EVENT_BYTES:
            raise EvidenceError("event payload is oversized")
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_EVENT_BYTES:
            chunk = os.read(descriptor, min(65_536, MAX_EVENT_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_EVENT_BYTES:
            raise EvidenceError("event payload is oversized")
        if total != metadata.st_size:
            raise EvidenceError("event payload changed during read")
        raw = b"".join(chunks)
    finally:
        os.close(descriptor)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object("event"), parse_int=_bounded_int)
    except EvidenceError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise EvidenceError("event payload is malformed") from error


def read_subject(event: Any, environment: Mapping[str, str]) -> Subject:
    """Take identity only from the runner's event and its immutable run variables."""
    payload = _mapping(event, "event")
    pull = _mapping(payload.get("pull_request"), "event pull request")
    repository = _mapping(payload.get("repository"), "event repository")
    head = _mapping(pull.get("head"), "event head")
    base = _mapping(pull.get("base"), "event base")
    name = environment.get("GITHUB_REPOSITORY", "")
    run = environment.get("GITHUB_RUN_ID", "")
    attempt = environment.get("GITHUB_RUN_ATTEMPT", "")
    workflow_sha = environment.get("PLATFORM_WORKFLOW_SHA", "")
    workflow_path = environment.get("PLATFORM_WORKFLOW_PATH", "")
    if (
        environment.get("GITHUB_EVENT_NAME") != "pull_request"
        or not REPOSITORY.fullmatch(name)
        or repository.get("full_name") != name
        or not _positive(repository.get("id"))
        or environment.get("GITHUB_REPOSITORY_ID") != str(repository["id"])
        or not _positive(pull.get("number"))
        or not all(isinstance(side.get("sha"), str) and SHA.fullmatch(side["sha"]) for side in (head, base))
        or not all(re.fullmatch(r"[1-9][0-9]{0,19}", value) for value in (run, attempt))
    ):
        raise EvidenceError("event identity is malformed")
    if not SHA.fullmatch(workflow_sha) or workflow_path not in WORKFLOW_PATHS:
        raise EvidenceError("platform workflow identity is malformed")
    return Subject(
        name,
        repository["id"],
        pull["number"],
        head["sha"],
        base["sha"],
        int(run),
        int(attempt),
        workflow_sha,
        workflow_path,
    )


def check_pull(subject: Subject, pull: Any) -> None:
    pull = _mapping(pull, "live pull request")
    sides = {name: _mapping(pull.get(name), f"live {name}") for name in ("head", "base")}
    if any(_mapping(side.get("repo"), "live repository").get("id") != subject.repository_id for side in sides.values()):
        raise EvidenceError("pull request is not from this repository")
    if pull.get("number") != subject.number or pull.get("state") != "open":
        raise EvidenceError("pull request is not open")
    if pull.get("draft") is not False:
        raise EvidenceError("pull request is a draft")
    if sides["base"].get("ref") != BASE_BRANCH:
        raise EvidenceError("pull request does not target the protected base")
    if sides["head"].get("sha") != subject.head_sha or sides["base"].get("sha") != subject.base_sha:
        raise EvidenceError("pull request moved after this run started")


def _workflow_entry(item: Any) -> bool:
    return (
        isinstance(item, Mapping)
        and _positive(item.get("repository_id"))
        and isinstance(item.get("path"), str)
        and all(item.get(key) is None or isinstance(item[key], str) for key in ("ref", "sha"))
    )


def check_pinned_workflow(subject: Subject, rules: list[Mapping[str, Any]]) -> None:
    """Require the live branch rules to pin exactly the platform commit that is running.

    The runner reports only the branch a ruleset workflow was selected from, so
    a rule without a pin would look the same from inside the job. A second
    platform entry blocks at every level. Another repository's required workflow
    only adds a condition to the merge, so it may stay.
    """
    required: list[Mapping[str, Any]] = []
    organization = 0
    for rule in rules:
        if not isinstance(rule.get("type"), str):
            raise EvidenceError("branch rule is malformed")
        if rule["type"] != "workflows":
            continue
        workflows = _mapping(rule.get("parameters"), "workflow rule").get("workflows")
        source = rule.get("ruleset_source_type")
        if (
            not isinstance(workflows, list)
            or not all(_workflow_entry(item) for item in workflows)
            or source not in ("Organization", "Repository", "Enterprise")
        ):
            raise EvidenceError("workflow rule is malformed")
        found = [item for item in workflows if item["repository_id"] == PLATFORM_REPOSITORY]
        required.extend(found)
        organization += len(found) if source == "Organization" else 0
    if len(required) != 1 or organization != 1:
        raise EvidenceError("the branch rules do not require exactly one platform workflow")
    if required[0].get("path") != subject.workflow_path or required[0].get("sha") != subject.workflow_sha:
        raise EvidenceError("the branch rules do not pin the platform commit of this run")


def check_shared_head(subject: Subject, pulls: list[Mapping[str, Any]]) -> None:
    """GitHub binds a required workflow's result to the commit, not to the pull request.

    One pull request's success would therefore also admit another one with the
    same head, whatever that one's own reviews and threads say.
    """
    own = 0
    for pull in pulls:
        sha = _mapping(pull.get("head"), "open pull request head").get("sha")
        if not isinstance(sha, str) or not SHA.fullmatch(sha) or not _positive(pull.get("number")):
            raise EvidenceError("open pull request inventory is malformed")
        if pull["number"] == subject.number:
            own += 1
        elif sha == subject.head_sha:
            raise EvidenceError("another open pull request has the same head")
    if own != 1:
        raise EvidenceError("open pull request inventory omits this pull request")


def _own_run(subject: Subject, value: Any) -> Mapping[str, Any]:
    run = _mapping(value, "workflow run")
    if (
        run.get("id") != subject.run_id
        or run.get("run_attempt") != subject.run_attempt
        or run.get("event") != "pull_request"
        or run.get("head_sha") != subject.head_sha
        or not _positive(run.get("workflow_id"))
        or not _positive(run.get("run_number"))
        or not isinstance(run.get("path"), str)
        or not run["path"]
    ):
        raise EvidenceError("workflow run identity is malformed or superseded")
    return run


def check_run(subject: Subject, run: Any, siblings: list[Mapping[str, Any]]) -> None:
    """An older run must not become green after a newer run of the same gate."""
    run = _own_run(subject, run)
    own = 0
    for row in siblings:
        if row.get("head_sha") != subject.head_sha or not _positive(row.get("id")):
            raise EvidenceError("workflow run inventory is malformed")
        if row["id"] == subject.run_id:
            own += 1
        elif row["id"] > subject.run_id and any(row.get(key) == run[key] for key in ("workflow_id", "path")):
            raise EvidenceError("a newer run of this gate exists for the same head")
    if own != 1:
        raise EvidenceError("workflow run inventory omits this run")


def _codex(actor: Any) -> bool:
    return (
        isinstance(actor, Mapping)
        and actor.get("__typename") == "Bot"
        and type(actor.get("databaseId")) is int
        and actor["databaseId"] == CODEX_USER
    )


def _written_by_app(comment: Mapping[str, Any], user: Mapping[str, Any]) -> bool:
    app = comment.get("performed_via_github_app")
    return (
        user.get("login") == CODEX_LOGIN
        and user.get("type") == "Bot"
        and isinstance(app, Mapping)
        and type(app.get("id")) is int
        and app["id"] == CODEX_APP_ID
        and app.get("slug") == CODEX_APP_SLUG
        and isinstance(comment.get("node_id"), str)
        and _positive(comment.get("id"))
    )


def select_summary(comments: list[Mapping[str, Any]]) -> Mapping[str, Any]:
    """Return the single summary written by the Codex App."""
    matches = []
    for comment in comments:
        user = comment.get("user")
        body = comment.get("body")
        if not isinstance(user, Mapping) or user.get("id") != CODEX_USER:
            continue
        if not isinstance(body, str) or len(body) > MAX_BODY:
            raise EvidenceError("codex comment is malformed or oversized")
        if CODEX_SUMMARY not in body:
            continue
        if not _written_by_app(comment, user):
            raise EvidenceError("codex summary has an untrusted identity")
        matches.append(comment)
    if not matches:
        raise EvidenceError("codex summary is missing")
    if len(matches) != 1:
        raise EvidenceError("codex summary is ambiguous")
    return matches[0]


def check_target(events: list[Mapping[str, Any]]) -> None:
    """Require one target branch for the whole life of the pull request."""
    for event in events:
        name = event.get("event")
        if not isinstance(name, str) or not name:
            raise EvidenceError("pull request history is malformed")
        if name in {"base_ref_changed", "automatic_base_change_succeeded"}:
            raise EvidenceError("the target branch of this pull request was changed, open a new pull request")
        if name in {"automatic_base_change_failed", "base_ref_force_pushed"}:
            raise EvidenceError(f"cannot verify the target branch history ({name}), open a new pull request")
        if TARGET_CHANGE.search(name):
            raise EvidenceError("cannot verify the target branch history, open a new pull request")


def check_authorship(comment: Mapping[str, Any], pages: list[Mapping[str, Any]]) -> None:
    """Writers can edit a bot comment, and a later bot edit can keep their text. Trust only Codex's own."""
    for node in pages:
        edited = node.get("lastEditedAt") is not None
        if (
            node.get("databaseId") != comment["id"]
            or node.get("body") != comment["body"]
            or not _codex(node.get("author"))
            or (edited and not _codex(node.get("editor")))
            or (not edited and node.get("editor") is not None)
        ):
            raise EvidenceError("codex summary changed or was last edited by someone else")
        rows = _mapping(node.get("userContentEdits"), "codex edit history").get("nodes")
        if not isinstance(rows, list) or not all(isinstance(row, Mapping) for row in rows):
            raise EvidenceError("codex edit history is malformed")
        if edited and not rows:
            raise EvidenceError("codex edit history is missing")
        if not all(_codex(row.get("editor")) for row in rows):
            raise EvidenceError("codex summary was edited by someone else")


def check_reviews(reviews: list[Mapping[str, Any]], head_sha: str) -> None:
    """Codex posts a review only when it has something to report."""
    for review in reviews:
        user = review.get("user")
        if not isinstance(user, Mapping) or user.get("id") != CODEX_USER:
            continue
        commit = review.get("commit_id")
        if not isinstance(commit, str) or not SHA.fullmatch(commit):
            raise EvidenceError("codex review is malformed")
        if commit == head_sha:
            raise EvidenceError("codex reported findings on this head")


def check_codex_summary(body: str, head_sha: str) -> None:
    states = CODEX_STATE.findall(body)
    if len(states) != 1:
        raise EvidenceError("codex state is missing or ambiguous")
    state = _json(states[0], "codex state")
    if set(state) != {"code_review", "security_review"}:
        raise EvidenceError("codex state has an unknown shape")
    code = _mapping(state["code_review"], "codex code review")
    security = _mapping(state["security_review"], "codex security review")
    if set(code) != CODEX_FIELDS or set(security) != CODEX_FIELDS:
        raise EvidenceError("codex state has an unknown shape")
    _check_clean_state(code, head_sha, "codex review")
    # The security review is optional. Once any field is set, the same rules apply.
    if any(value is not None for value in security.values()):
        _check_clean_state(security, head_sha, "codex security review")


def _check_clean_state(state: Mapping[str, Any], head_sha: str, label: str) -> None:
    if state["commit_sha"] != head_sha:
        raise EvidenceError(f"{label} does not cover this head")
    if state["status"] != "completed":
        raise EvidenceError(f"{label} is not completed")
    if state["has_any_findings"] is not False or state["has_unresolved_findings"] is not False:
        raise EvidenceError(f"{label} has findings on this head")


class Reader:
    """Collect evidence through one read-only installation token."""

    def __init__(self, token: str, request: Request | None = None) -> None:
        if not token.startswith("ghs_"):
            raise EvidenceError("only the job's own GitHub Actions token is accepted")
        self._token = token
        self._request = request or self._http

    def _http(self, method: str, path: str, payload: dict[str, Any] | None) -> Any:
        return api_request(method, path, token=self._token, payload=payload)

    def get(self, path: str) -> Any:
        return self._request("GET", path, None)

    def pages(self, path: str, key: str | None = None) -> list[Mapping[str, Any]]:
        rows: list[Mapping[str, Any]] = []
        expected_total: int | None = None
        separator = "&" if "?" in path else "?"
        for page in range(1, MAX_PAGES + 2):
            payload = self.get(f"{path}{separator}per_page=100&page={page}")
            if key:
                page_map = _mapping(payload, "API page")
                count = page_map.get("total_count")
                if type(count) is not int or count < 0:
                    raise EvidenceError("API pages are incomplete")
                if expected_total is None:
                    expected_total = count
                elif count != expected_total:
                    raise EvidenceError("API pages are incomplete")
                items = page_map.get(key)
            else:
                items = payload
            if not isinstance(items, list) or not all(isinstance(item, Mapping) for item in items):
                raise EvidenceError("API page is malformed")
            rows.extend(items)
            # A short page does not prove the end of the list. Only an empty one does.
            if not items:
                if key and expected_total != len(rows):
                    raise EvidenceError("API pages are incomplete")
                return rows
        raise EvidenceError("API result exceeds the page limit")

    def graphql(self, query: str, variables: dict[str, Any]) -> Mapping[str, Any]:
        payload = _mapping(
            self._request("POST", "/graphql", {"query": query, "variables": variables}), "GraphQL response"
        )
        if payload.get("errors"):
            raise EvidenceError("GraphQL returned errors")
        return _mapping(payload.get("data"), "GraphQL data")

    def _next(self, connection: Mapping[str, Any]) -> str | None:
        page = _mapping(connection.get("pageInfo"), "GraphQL page")
        if page.get("hasNextPage") is False:
            return None
        cursor = page.get("endCursor")
        if page.get("hasNextPage") is not True or not isinstance(cursor, str) or not cursor:
            raise EvidenceError("GraphQL page is malformed")
        return cursor

    def comment_history(self, node_id: str) -> list[Mapping[str, Any]]:
        pages: list[Mapping[str, Any]] = []
        cursor: str | None = None
        for _ in range(MAX_PAGES):
            node = _mapping(self.graphql(COMMENT_QUERY, {"id": node_id, "cursor": cursor}).get("node"), "comment")
            pages.append(node)
            cursor = self._next(_mapping(node.get("userContentEdits"), "edit history"))
            if cursor is None:
                return pages
        raise EvidenceError("comment edit history exceeds the page limit")

    def check_threads(self, subject: Subject) -> None:
        owner, name = subject.repository.split("/")
        cursor: str | None = None
        for _ in range(MAX_PAGES):
            data = self.graphql(
                THREAD_QUERY, {"owner": owner, "name": name, "number": subject.number, "cursor": cursor}
            )
            pull = _mapping(_mapping(data.get("repository"), "repository").get("pullRequest"), "pull request")
            threads = _mapping(pull.get("reviewThreads"), "review threads")
            nodes = threads.get("nodes")
            if not isinstance(nodes, list) or not all(
                isinstance(node, Mapping) and type(node.get("isResolved")) is bool for node in nodes
            ):
                raise EvidenceError("review threads are malformed")
            if not all(node["isResolved"] for node in nodes):
                raise EvidenceError("a review thread is unresolved")
            cursor = self._next(threads)
            if cursor is None:
                return
        raise EvidenceError("review threads exceed the page limit")

    def check_boundary(self, subject: Subject) -> None:
        root = f"/repos/{subject.repository}"
        check_pull(subject, self.get(f"{root}/pulls/{subject.number}"))
        check_pinned_workflow(subject, self.pages(f"{root}/rules/branches/{BASE_BRANCH}"))
        runs = self.pages(f"{root}/actions/runs?event=pull_request&head_sha={subject.head_sha}", "workflow_runs")
        check_run(subject, self.get(f"{root}/actions/runs/{subject.run_id}"), runs)
        check_shared_head(subject, self.pages(f"{root}/pulls?state=open&sort=created&direction=asc"))

    def check_codex(self, subject: Subject) -> None:
        root = f"/repos/{subject.repository}"
        check_reviews(self.pages(f"{root}/pulls/{subject.number}/reviews"), subject.head_sha)
        comment = select_summary(self.pages(f"{root}/issues/{subject.number}/comments"))
        check_codex_summary(comment["body"], subject.head_sha)
        check_authorship(comment, self.comment_history(comment["node_id"]))
        check_target(self.pages(f"{root}/issues/{subject.number}/events"))

    def run(self, subject: Subject, reader: str) -> None:
        # The pull request can move while evidence is collected, and new findings can
        # arrive while the boundary is read. So both run twice, with the evidence last.
        for _ in range(2):
            self.check_boundary(subject)
            if reader == "threads":
                self.check_threads(subject)
            else:
                self.check_codex(subject)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", choices=READERS, required=True)
    args = parser.parse_args(argv)
    try:
        event_path = Path(os.environ["GITHUB_EVENT_PATH"])
        subject = read_subject(_read_event_json(event_path), os.environ)
        Reader(os.environ.get("GITHUB_TOKEN", "")).run(subject, args.reader)
    except EvidenceError as error:
        print(f"{args.reader} evidence blocked: {error}", file=sys.stderr)
        return 1
    except Exception as error:  # Any unexpected failure must block without echoing API data.
        print(f"{args.reader} evidence blocked: {type(error).__name__}", file=sys.stderr)
        return 1
    print(f"{args.reader} evidence is clean for {subject.head_sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
