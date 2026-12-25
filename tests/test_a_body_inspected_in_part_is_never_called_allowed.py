"""A body the engine was sent only a part of is said to be that, with both lengths.

The gateway sends the engine the first part of a long body. The engine was not told, so its
"allow" was about the part, and nothing said so. Now it is told, and the record says
"inspected in part" with how much was sent of how much there was. With blocking on, such a
request is let through and that is logged each time, loudly.

And an answer is read for what it says, not only for its status: a decision that comes with
another status than 200 is a decision. One without a decision lets the request through, as
every failure of this gateway does, and is recorded as that.
"""

from __future__ import annotations

import io
import json
import logging

import pytest
import requests
import urllib3
from django.http import HttpResponse
from django.test import RequestFactory

from audit import middleware as gateway_module
from audit.middleware import DefenderMiddleware
from tests.test_a_held_address_can_still_reach_a_stop import HELD, _until
from tests.test_no_control_holds_back_a_stop import U, configure  # noqa: F401 - one is a fixture

ORDINARY = "/api/thing"
ALLOW = {"allow": True, "action": "allow", "reason": "ok"}


@pytest.fixture()
def engine(monkeypatch):
    """The engine, answering ``status`` with ``said``."""
    class Engine:
        asked, said, status = [], ALLOW, 200

    def post(_url, json=None, **_kwargs):  # noqa: A002 - requests' own name for it
        Engine.asked.append(json)
        response = requests.Response()
        response.status_code = Engine.status
        raw = Engine.said if isinstance(Engine.said, bytes) else dumped(Engine.said)
        response.raw = urllib3.HTTPResponse(body=io.BytesIO(raw), status=Engine.status, preload_content=False)
        return response

    Engine.asked = []
    monkeypatch.setattr("audit.middleware.outbound.post", post)
    return Engine


def dumped(value) -> bytes:
    return json.dumps(value).encode()


def _app(configure, blocking=True, limit=1000):  # noqa: F811 - the fixture, handed on
    configure(DEFENDER_MONITOR_ONLY=not blocking, DEFENDER_MAX_BODY_BYTES=limit, CYBERENGINE_OPERATOR_KEY="k",
              DEFENDER_TIMEOUT_SECONDS=5.0)
    return DefenderMiddleware(lambda request: HttpResponse("the view ran"))


def _post(body, path=ORDINARY, content_type="application/json", **extra):
    return RequestFactory().generic("POST", path, data=body, content_type=content_type, REMOTE_ADDR=HELD, **extra)


LONG = dumped({"note": "é" * 3000})


# --- What the engine is told ------------------------------------------------------


def test_the_engine_is_told_that_a_body_was_cut_and_both_lengths(configure, engine):  # noqa: F811
    app = _app(configure)
    app(_post(LONG))
    [asked] = engine.asked
    assert (asked["body_cut"], asked["body_bytes"]) == (True, len(LONG))
    assert asked["body_bytes_sent"] == len(asked["body"].encode()) < len(LONG)


def test_a_body_sent_whole_says_so_and_one_of_no_known_length_says_that(configure, engine):  # noqa: F811
    app, short = _app(configure), dumped({"note": "x"})
    app(_post(short))
    app(RequestFactory().get(ORDINARY, REMOTE_ADDR=HELD))
    app(RequestFactory().post(ORDINARY, {"note": "x"}, REMOTE_ADDR=HELD))  # a multipart form
    app(RequestFactory().post(ORDINARY, {"note": "x" * 3000}, REMOTE_ADDR=HELD))
    told = [(asked["body_cut"], asked["body_bytes"]) for asked in engine.asked]
    assert told == [(False, len(short)), (False, 0), (False, None), (True, None)]


def test_a_body_that_could_not_be_read_at_all_was_sent_as_none_of_it(configure, engine):  # noqa: F811
    configure(DATA_UPLOAD_MAX_MEMORY_SIZE=100)
    app = _app(configure)
    app(_post(LONG))
    [asked] = engine.asked
    assert (asked["body"], asked["body_cut"], asked["body_bytes"], asked["body_bytes_sent"]) == ("", True, len(LONG), 0)


# --- What the record says ---------------------------------------------------------


def _logged(caplog):
    return [(row.levelno, row.getMessage()) for row in caplog.records if row.name == "audit.middleware"]


@pytest.mark.parametrize("blocking", [True, False])
def test_the_record_says_inspected_in_part_with_both_lengths(configure, engine, caplog, blocking):  # noqa: F811
    app = _app(configure, blocking)
    with caplog.at_level(logging.INFO, logger="audit.middleware"):
        assert app(_post(LONG)).status_code == 200
    sent = engine.asked[0]["body_bytes_sent"]
    rows = [said for _level, said in _logged(caplog) if "inspected in part" in said]
    assert rows and all(f"{sent} of {len(LONG)} bytes" in said for said in rows)


def test_with_blocking_on_each_one_let_through_is_said_loudly(configure, engine, caplog):  # noqa: F811
    """Also between two alerts, when the count of failures is what is reported."""
    configure(DEFENDER_FAILURE_ALERT_AFTER=2)
    app = _app(configure)
    with caplog.at_level(logging.WARNING, logger="audit.middleware"):
        for _ in range(5):
            assert app(_post(LONG)).status_code == 200
        app(_post(dumped({"note": "x"})))
    loud = [said for level, said in _logged(caplog) if level >= logging.WARNING and "let through" in said]
    assert len(loud) == 5
    assert all(f"POST {ORDINARY}" in said and HELD in said and "inspected in part" in said for said in loud)


def test_a_part_that_is_refused_is_refused_and_a_long_body_of_a_route_s_own_is_no_alarm(configure, engine, caplog):  # noqa: F811
    app = _app(configure)
    engine.said = {"allow": False, "action": "block", "reason": "sqli"}
    assert app(_post(LONG)).status_code == 403
    engine.said = ALLOW
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="audit.middleware"):
        assert app(_post(LONG, path=f"/api/assurance/deployments/{U}/achilles-scan-results/")).status_code == 200
    rows = _logged(caplog)
    assert rows and all(level == logging.INFO for level, _said in rows), rows
    assert any(f"of {len(LONG)} bytes" in said for _level, said in rows)


def test_none_of_it_stands_before_a_stop_or_the_way_to_one(configure, engine, caplog):  # noqa: F811
    app = _app(configure)
    assert app(_post(LONG, path=f"/api/pentest/scans/{U}/stop/")).status_code == 200
    assert engine.asked == []
    with caplog.at_level(logging.WARNING, logger="audit.middleware"):
        assert app(_post(LONG, path="/api/token/")).status_code == 200
        assert _until(lambda: engine.asked)
    assert not [said for _level, said in _logged(caplog) if "let through" in said]


# --- An answer is read for what it says -------------------------------------------


@pytest.mark.parametrize("status", [200, 202, 413, 422, 500, 503])
def test_a_decision_is_a_decision_whatever_status_it_comes_with(configure, engine, status):  # noqa: F811
    engine.status, engine.said = status, {"allow": False, "action": "block", "reason": "body_too_large"}
    assert _app(configure)(_post(dumped({"a": 1}))).status_code == 403
    engine.said = ALLOW
    assert _app(configure)(_post(dumped({"a": 1}))).status_code == 200


@pytest.mark.parametrize("said", [
    {"detail": "too large"}, {"allow": "false", "action": "block"}, {"action": "block"}, [], b"<html>", b"",
], ids=["words only", "allow as text", "no allow", "a list", "a page", "nothing"])
def test_an_answer_with_no_decision_lets_the_request_through_and_is_recorded(configure, engine, caplog, said):  # noqa: F811
    engine.status, engine.said = 413, said
    with caplog.at_level(logging.WARNING, logger="audit.middleware"):
        assert _app(configure)(_post(dumped({"a": 1}))).status_code == 200
    [row] = [text for _level, text in _logged(caplog)]
    assert "HTTP 413" in row and "too long for the engine" in row and "nothing of it was inspected" in row


@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_key_is_never_read_as_a_decision(configure, engine, status, caplog):  # noqa: F811
    engine.status, engine.said = status, {"allow": False, "action": "block"}
    with caplog.at_level(logging.WARNING, logger="audit.middleware"):
        assert _app(configure)(_post(dumped({"a": 1}))).status_code == 200
    assert any("refused the operator key" in said for _level, said in _logged(caplog))


#: The engine's answer for a request it did not read, as its next version gives it.
UNREAD = {"allow": False, "action": "block", "reason": "too_large_to_inspect", "matched": [], "block_seconds": None,
          "inspected": False, "detail": "It is over 1 MiB.", "mode": None, "would_block": True, "prevents_dispatch": None}


@pytest.mark.parametrize("blocking", [True, False])
@pytest.mark.parametrize("path", [ORDINARY, "/api/token/"], ids=["any request", "the sign-in"])
def test_a_request_the_engine_did_not_read_is_let_through_and_said_to_be_that(configure, engine, caplog, blocking, path):  # noqa: F811
    """``allow: false`` beside ``inspected: false`` is no judgement of the request. Whether one
    nobody could inspect is held belongs to the people who turn blocking on, and no record of
    theirs says so yet."""
    engine.said = UNREAD
    with caplog.at_level(logging.WARNING, logger="audit.middleware"):
        assert _app(configure, blocking)(_post(dumped({"a": 1}), path=path)).status_code == 200
        assert _until(lambda: _logged(caplog))
    [(_level, said)] = _logged(caplog)
    assert "inspected nothing of the request" in said and "too_large_to_inspect" in said


@pytest.mark.parametrize("inspected", [True, None, "no", 0])
def test_only_a_plain_false_says_that_a_request_was_not_read(configure, engine, inspected):  # noqa: F811
    engine.said = {**UNREAD, "inspected": inspected}
    assert _app(configure)(_post(dumped({"a": 1}))).status_code == 403


# --- No limit makes the engine refuse the whole of it -------------------------------


def test_a_limit_past_what_the_engine_reads_is_lowered_to_it_and_said(configure, engine, caplog):  # noqa: F811
    """The engine reads a request of at most 1 MiB. A character can take twelve bytes there,
    so a body past about 85 Ki characters could be written to be refused whole."""
    with caplog.at_level(logging.ERROR, logger="audit.middleware"):
        app = _app(configure, limit=1024 * 1024)
    [(_level, said)] = _logged(caplog)
    assert "DEFENDER_MAX_BODY_BYTES" in said and str(gateway_module.MAX_BODY_SENT) in said
    app(_post(json.dumps({"note": "\U0001f600" * 300_000}, ensure_ascii=False).encode()))
    [asked] = engine.asked
    assert len(json.dumps(asked).encode()) < 1024 * 1024 and asked["body_cut"] is True
    caplog.clear()
    _app(configure, limit=64 * 1024)
    assert not _logged(caplog)
