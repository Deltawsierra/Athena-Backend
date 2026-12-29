"""A connector's or a posture service's answer is read up to one limit, and a larger one is
unreadable: never a pass, never an empty list, never "no such issue".

The limit is ``safety.outbound``'s (``ANSWER_LIMIT``), asked for by the three calls that read
a customer's service and by no other. Every other call is sent as it was: no stop's call asks
for it. Proved against a service on loopback. SYNTHETIC.
"""

from __future__ import annotations

import ast
import gzip
import json
import threading
import types
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import requests

from assurance.connectors.base import OutcomeUnknown, RequestsTransport, classify_transport_error
from assurance.connectors.github_issues import GitHubIssuesConfig, GitHubIssuesConnector
from assurance.posture.base import STATUS_GAP, STATUS_PASS, STATUS_UNKNOWN, RequestsFetcher
from safety import outbound
from tests.test_a_posture_answer_that_is_part_of_the_whole_never_passes import WHOLE
from tests.test_posture import _by_check, _configured_cloud

REPO = Path(__file__).resolve().parent.parent
LIMIT = outbound.ANSWER_LIMIT


class Service:
    """A service on loopback. ``answer(path)`` gives ``(body, headers)``, sent as it is."""

    def __init__(self, answer):
        class Handler(BaseHTTPRequestHandler):
            def _any(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body, headers = answer(self.path)
                self.send_response(200)
                for name, value in {"Content-Length": str(len(body)), **headers}.items():
                    if value is not None:
                        self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _any

            def log_message(self, *_args):
                return None

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *_args: None
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()


def _filled(document: dict, size: int) -> bytes:
    """``document`` as JSON of exactly ``size`` bytes."""
    raw = json.dumps(document).encode()
    return raw + b" " * (size - len(raw))


#: One answer over the limit, by each way a service may send one.
OVER = {
    "with its length declared": lambda document: (_filled(document, LIMIT + 1), {}),
    "with no length": lambda document: (_filled(document, LIMIT + 1), {"Content-Length": None}),
    "compressed under it": lambda document: (
        lambda packed: (packed, {"Content-Encoding": "gzip"}))(gzip.compress(_filled(document, LIMIT + 1))),
}


@pytest.mark.parametrize("way", OVER)
def test_an_answer_over_the_limit_is_refused_and_one_at_it_is_read_whole(way):
    with Service(lambda path: OVER[way]({"issues": []})) as service:
        for call in (
            lambda: RequestsTransport().get(f"{service.base}/x", headers={}),
            lambda: RequestsTransport().post(f"{service.base}/x", headers={}, json={}),
            lambda: RequestsFetcher(service.base).fetch("x"),
        ):
            with pytest.raises(outbound.AnswerTooLarge) as refused:
                call()
            assert str(refused.value) == f"the answer is larger than {LIMIT:,} bytes, so it was not read"
            assert service.base not in repr(refused.value.args)
    with Service(lambda path: (_filled({"issues": [1]}, LIMIT), {})) as service:
        for response in (
            RequestsTransport().get(f"{service.base}/x", headers={}),
            RequestsTransport().post(f"{service.base}/x", headers={}, json={}),
            RequestsFetcher(service.base).fetch("x"),
        ):
            assert response.json() == {"issues": [1]} and len(response.content) == LIMIT


def test_a_push_whose_answer_is_too_large_may_have_been_carried_out():
    """The ticket may exist: neither a failure, which would license a second, nor a success."""
    assert classify_transport_error(outbound.AnswerTooLarge("x")) is OutcomeUnknown


@pytest.mark.django_db
def test_a_look_whose_answer_is_too_large_is_unknown_and_never_absent():
    """Absent would license a second ticket. The answer read whole says there is no issue."""
    def look(service):
        connector = GitHubIssuesConnector(GitHubIssuesConfig(base_url=service.base, owner="o", repo="r", token="t"))
        finding = types.SimpleNamespace(uuid=uuid.UUID(int=7), pk=7, title="t")
        return connector.find_existing(finding, transport=RequestsTransport())

    def none(path):
        return {"total_count": 0, "items": []} if path.startswith("/search/") else []

    with Service(lambda path: (json.dumps(none(path)).encode(), {})) as service:
        assert look(service).state == "absent"
    with Service(lambda path: OVER["with no length"](none(path))) as service:
        found = look(service)
    assert found.state == "unknown" and "so it was not read" in found.detail


@pytest.mark.parametrize("way", OVER)
def test_a_posture_answer_over_the_limit_is_unknown_and_says_why(way):
    """The answer holds an empty list of public endpoints, on which the check passes."""
    def answer(path):
        resource = path.strip("/")
        if resource == "public_exposure":
            return OVER[way](WHOLE["cloud"][resource])
        return json.dumps({**WHOLE["cloud"][resource], "complete": True}).encode(), {}

    with Service(answer) as service:
        findings = _by_check(_configured_cloud().assess(fetcher=RequestsFetcher(service.base)))
    held = findings.pop("cloud_public_exposure")
    assert held["status"] == STATUS_UNKNOWN
    assert held["detail"] == (
        f"the answer is larger than {LIMIT:,} bytes, so it was not read; no public-exposure data was read for this "
        "account"
    )
    assert {f["status"] for f in findings.values()} == {STATUS_PASS}


def test_a_later_page_over_the_limit_keeps_the_gap_that_was_seen():
    def answer(path):
        resource = path.split("?")[0].strip("/")
        if resource != "storage":
            return json.dumps({**WHOLE["cloud"][resource], "complete": True}).encode(), {}
        if "NextToken" in path:
            return OVER["with no length"](WHOLE["cloud"]["storage"])
        page = {"buckets": [{"name": "b", "public": True, "encrypted": True}], "NextToken": "2"}
        return json.dumps(page).encode(), {}

    with Service(answer) as service:
        findings = _by_check(_configured_cloud().assess(fetcher=RequestsFetcher(service.base)))
    why = f"only the first page was read: the answer says there is more, and the answer is larger than {LIMIT:,} bytes"
    assert findings["cloud_storage_public"]["status"] == STATUS_GAP and why in findings["cloud_storage_public"]["detail"]
    assert findings["cloud_storage_encryption"]["status"] == STATUS_UNKNOWN


# ------------------------------------------------- who asks for the limit, and who does not


def _calls():
    """``(path::function, whether it passes a limit)`` of every call to ``outbound.get`` or
    ``outbound.post`` in the service, made at once or handed to another function."""
    found = []
    for package in ("ai_engine", "assurance", "audit", "pentest", "accounts", "failsafe", "safety"):
        for path in sorted((REPO / package).rglob("*.py")):
            if "settings" in path.name.lower() or "migrations" in path.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for function in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
                for call in [n for n in ast.walk(function) if isinstance(n, ast.Call)]:
                    named = [call.func, *call.args]
                    if any(isinstance(n, ast.Attribute) and n.attr in ("get", "post") and isinstance(n.value, ast.Name)
                           and n.value.id == "outbound" for n in named):
                        found.append((f"{path.relative_to(REPO)}::{function.name}",
                                      any(k.arg == "limit" for k in call.keywords)))
    return found


def test_only_the_reads_of_a_customers_service_ask_for_the_limit():
    """A stop is sent to the engine by its client, and the gateway asks the engine before a
    request is served: neither passes a limit, so neither is sent or read otherwise."""
    calls = _calls()
    assert {where for where, limited in calls if limited} == {
        "assurance/connectors/base.py::get", "assurance/connectors/base.py::post", "assurance/posture/base.py::fetch",
        # What the operator's identity provider publishes, read when somebody signs in by its statement.
        "safety/provider_sign_in.py::_read",
        # What the other side of a pair hands over, fetched by a command of the operator's timer.
        "assurance/handovers/fetch.py::_asked",
        # This service's own health page, asked by a command of the operator's timer.
        "assurance/watching/heard.py::_answers"}
    unlimited = {where.split("::")[0] for where, limited in calls if not limited}
    assert {"ai_engine/services/cyberengine_client.py", "audit/middleware.py"} <= unlimited


@pytest.mark.parametrize("engine", [True, False])
def test_a_call_that_asks_for_no_limit_is_sent_exactly_as_before(monkeypatch, engine):
    """No streaming is asked for and nothing reads the body a piece at a time."""
    sent = {}

    def request(self, method, url, **kwargs):
        sent.update(kwargs)
        response = requests.Response()
        response.status_code, response._content, response._content_consumed = 200, b"{}", True
        return response

    monkeypatch.setattr(requests.Session, "request", request)
    monkeypatch.setattr(outbound, "_read_within", lambda *a, **k: pytest.fail("a body was read by the limit"))
    assert outbound.post("http://engine.invalid/x", engine=engine, json={}, timeout=(1, 1)).json() == {}
    assert "stream" not in sent and "limit" not in sent


@pytest.mark.parametrize("limit", [0, -1, True, 1.5, "4"])
def test_a_limit_that_is_no_number_of_bytes_is_refused_before_anything_is_sent(limit):
    with pytest.raises(ValueError):
        outbound.get("http://127.0.0.1:1/x", limit=limit)
