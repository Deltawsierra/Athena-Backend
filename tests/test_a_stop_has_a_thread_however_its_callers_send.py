"""A stop has a thread, however many callers there are and however slowly they send.

``serve.sh`` starts this backend on Mythos-Core's worker, which gives a thread a whole request,
keeps two threads of each process for stops and hands a stop its thread first.
``safety/serving.py`` tells it which request is one.

    the order       every stop the gateway exempts goes first, and nothing beside it does; it is
                    told from memory, and a key nobody knows puts nothing in front
    the server      really started, as ``serve.sh`` starts it, and held to the core's table: a
                    pause and a sign-out beside each kind of slow caller, and each kind of
                    honest caller served
    the pins        one gunicorn, named the same everywhere

gunicorn does not run on Windows. The order is held there too.
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from mythos_core import request_lanes, slow_callers
from mythos_core.slow_callers import answer, head, to
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken

from safety import service_token, serving, stops
from tests.test_no_control_holds_back_a_stop import (
    NOT_STOP_REQUESTS,
    POLL_TOKEN,
    RECOMPUTE,
    STOP_REQUESTS,
)

ROOT = Path(__file__).resolve().parent.parent
SERVE = ROOT / "serve.sh"
#: The longest a stop may take beside slow callers. It takes some tenths of a second, and some
#: seconds on a machine with other work. Where a caller could hold it, it would have no answer in
#: `slow_callers.ANSWERED_WITHIN`: they stay for as long as the test asks.
WITHIN_S = 8.0
PASSWORD = "a-pass-of-this-test-alone-0123456789"  # pragma: allowlist secret

#: Every test here: the store the server is started over is copied from the tests' own, and that is
#: made only for tests that say they use it.
pytestmark = pytest.mark.django_db

needs_gunicorn = pytest.mark.skipif(
    importlib.util.find_spec("gunicorn") is None, reason="gunicorn does not run on Windows"
)


# ------------------------------------------------------------------- the order
def _person():
    return get_user_model().objects.create_user(
        username="who-stops-here", password=PASSWORD, role="admin", is_staff=True
    )


def _bearer(person) -> dict[str, str]:
    return {"Authorization": f"Bearer {AccessToken.for_user(person)}"}


def _as_sent(method, path, body, content_type="application/json", headers=None, extra=None):
    """The head of a request, and the whole of it. ``extra`` is headers as Django's client has
    them (``HTTP_X_...``)."""
    named = {k.removeprefix("HTTP_").replace("_", "-"): v for k, v in (extra or {}).items()}
    raw = b"" if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
    if body is not None:
        named |= {"Content-Type": content_type, "Content-Length": str(len(raw))}
    first = head(method, path, {**(headers or {}), **named})
    return first, first + raw


def _made(value):
    return value() if callable(value) else value


@pytest.mark.parametrize("request_", STOP_REQUESTS, ids=lambda r: f"{r[0]} {r[1]}")
def test_every_stop_goes_first_and_is_told_from_memory(request_, settings, django_assert_num_queries):
    settings.FAILSAFE_POLL_TOKEN = POLL_TOKEN
    _name, method, path, body, extra = request_
    path, body, bearer = _made(path), _made(body), _bearer(_person())
    first, whole = _as_sent(method, path, body, headers=bearer, extra=extra)
    with django_assert_num_queries(0):
        by_its_head, lane = serving.lane_of(first), serving.lane_of(whole)
    assert lane == request_lanes.STOP
    # Its head alone puts it there too, but where its key is in its body.
    keyless = _name in serving.KEY_IN_THE_BODY
    assert by_its_head == (request_lanes.SIGN_IN if keyless else request_lanes.STOP)


@pytest.mark.parametrize("request_", NOT_STOP_REQUESTS, ids=lambda r: r[0])
def test_what_is_no_stop_does_not_go_first(request_, settings, django_assert_num_queries):
    settings.FAILSAFE_POLL_TOKEN = POLL_TOKEN
    label, method, path, body, content_type, extra = request_
    _first, whole = _as_sent(
        method, _made(path), _made(body), content_type, _bearer(_person()), extra
    )
    with django_assert_num_queries(0):
        lane = serving.lane_of(whole)
    # Judged by a row, which is not read here: a promotion by its route, a scope by being named.
    if label in ("promotion to admin", "engagement paused and widened"):
        assert lane == request_lanes.STOP
    else:
        assert lane in (request_lanes.KNOWN, request_lanes.SIGN_IN)


@pytest.mark.parametrize("key", [{}, {"Authorization": "Bearer header.payload.signature"}])
def test_nobody_goes_first_without_a_key_that_verifies(key, settings):
    settings.FAILSAFE_POLL_TOKEN = POLL_TOKEN
    for name, method, path, body, _extra in STOP_REQUESTS:
        if name not in serving.KEY_IN_THE_BODY:
            for sent in _as_sent(method, _made(path), _made(body), headers=key):
                assert serving.lane_of(sent) == request_lanes.STRANGER, name
    for name in ("token_revoke", "token_refresh"):
        path = {"token_revoke": "/api/token/revoke/", "token_refresh": "/api/token/refresh/"}[name]
        _first, whole = _as_sent("POST", path, {"refresh": "x.y.z"}, headers=key)
        assert serving.lane_of(whole) == request_lanes.SIGN_IN


def test_an_access_token_is_no_refresh_token_and_the_other_way_round():
    person = _person()
    access, refresh = str(AccessToken.for_user(person)), str(RefreshToken.for_user(person))
    _first, whole = _as_sent("POST", "/api/token/revoke/", {"refresh": access})
    assert serving.lane_of(whole) == request_lanes.SIGN_IN
    _first, whole = _as_sent("POST", RECOMPUTE, {"paused": True},
                             headers={"Authorization": f"Bearer {refresh}"})  # fmt: skip
    assert serving.lane_of(whole) == request_lanes.STRANGER


def test_a_stop_client_s_token_goes_first_with_a_stop_and_with_nothing_else(settings):
    settings.FAILSAFE_SERVICE_TOKEN = "a-service-token-of-this-test-0123456789"
    key = {service_token.HEADER: settings.FAILSAFE_SERVICE_TOKEN}
    for body, lane in (({"paused": True}, request_lanes.STOP), ({"paused": False}, request_lanes.KNOWN)):
        assert serving.lane_of(_as_sent("POST", RECOMPUTE, body, headers=key)[1]) == lane
    settings.FAILSAFE_SERVICE_TOKEN = "another-token-of-this-test-0123456789"
    whole = _as_sent("POST", RECOMPUTE, {"paused": True}, headers=key)[1]
    assert serving.lane_of(whole) == request_lanes.STRANGER


def test_a_health_check_and_a_sign_in_go_before_a_stranger():
    for method, path, lane in (
        ("GET", "/api/health/", request_lanes.PROBE),
        ("GET", "/api/health/ready/", request_lanes.PROBE),
        ("POST", "/api/token/", request_lanes.SIGN_IN),
        ("GET", "/api/assurance/deployments/", request_lanes.STRANGER),
        ("GET", "/no/such/route/", request_lanes.STRANGER),
        ("GET", "/%00%ff/", request_lanes.STRANGER),
    ):
        assert serving.lane_of(_as_sent(method, path, None)[0]) == lane, path
    assert serving.lane_of(b"\xff\x00\r\n\r\n") == request_lanes.STRANGER


def test_the_stops_that_are_told_by_their_route_are_stops_of_the_gateway():
    """A name that is misspelled here, or no longer a route, would put a stop last."""
    assert set(stops.EXEMPT_ROUTES) >= serving.JUDGED_BY_THE_STORE | serving.KEY_IN_THE_BODY
    assert serving.PROBES | serving.SIGN_INS <= set(stops.NOT_STOPS) | set(stops.EXEMPT_ROUTES)


def test_the_server_is_told_by_this_module():
    assert request_lanes.told(serving.application) is serving.lane_of


# ------------------------------------------------------------------ the server
def _options() -> list[str]:
    return SERVE.read_text(encoding="utf-8").split("exec gunicorn", 1)[1].replace("\\\n", " ").split()


@pytest.fixture(scope="module")
def started(django_db_setup, django_db_blocker, tmp_path_factory):
    """This backend as ``serve.sh`` starts it, over a copy of the test store with one person and
    one deployment in it: what the table may ask, and the keys and paths of its stops."""
    if connection.vendor != "sqlite":
        pytest.skip("the server's store is a copy of an SQLite one")
    from assurance.models import Deployment

    where = tmp_path_factory.mktemp("served")
    with django_db_blocker.unblock():
        person = _person()
        deployment = Deployment.objects.create(name="served", owner=person)
        try:
            bearer = _bearer(person)
            outs = [str(RefreshToken.for_user(person)) for _ in range(60)]
            connection.ensure_connection()
            with contextlib.closing(sqlite3.connect(where / "store.sqlite3")) as copy:
                connection.connection.backup(copy)
        finally:
            deployment.delete()
            person.delete()
    with contextlib.closing(socket.create_server(("127.0.0.1", 0))) as free:
        port = free.getsockname()[1]
    env = {
        **os.environ,
        "DJANGO_SETTINGS_MODULE": "tests.served_site",
        "SERVED_STORE": str(where / "store.sqlite3"),
        "ATHENA_BIND": f"127.0.0.1:{port}",
        "PATH": os.pathsep.join([str(Path(sys.executable).parent), os.environ.get("PATH", "")]),
        "PYTHONPATH": str(ROOT),
        # Its workers are ended outright below, and what they last reported would read
        # "unknown" in every health answer of this run from then on.
        "ATHENA_WORKER_REPORT_DIR": str(where / "worker-reports"),
    }
    env.pop("WEB_CONCURRENCY", None)
    gone = "11111111-2222-4333-8444-555555555555"
    served = slow_callers.Served(
        port=port,
        health="/api/health/",
        read="/api/assurance/deployments/",
        takes="/api/pentest/engagements/",
        takes_answers=400,
        stop=f"/api/pentest/scans/{gone}/stop/",
        key=bearer,
        junk={"Authorization": "Bearer header.payload.signature"},
    )
    with open(where / "said", "wb") as said:
        server = subprocess.Popen(
            ["sh", str(SERVE)], cwd=where, env=env, stdout=said, stderr=said, start_new_session=True
        )
        try:
            ends = time.monotonic() + 120
            while True:
                with contextlib.suppress(OSError), to(served) as sock:
                    sock.sendall(head("GET", served.health))
                    if answer(sock)[0] == 200:
                        break
                assert server.poll() is None and time.monotonic() < ends, (where / "said").read_text()
                time.sleep(0.2)
            pause = f"/api/assurance/deployments/{deployment.uuid}/recompute/"
            yield served, pause, outs
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(server.pid, signal.SIGKILL)
            server.wait(30)


def _asked(served, method, path, body, key) -> tuple[int, float]:
    began = time.monotonic()
    with to(served) as sock:
        sock.sendall(_as_sent(method, path, body, headers={**key, "Connection": "close"})[1])
        return answer(sock)[0], time.monotonic() - began


@needs_gunicorn
@pytest.mark.parametrize("name", slow_callers.HONEST)
def test_an_honest_caller_is_served(name, started):
    slow_callers.HONEST[name](started[0])


@needs_gunicorn
@pytest.mark.parametrize("name", slow_callers.SLOW)
def test_a_pause_and_a_sign_out_beside_slow_callers_are_answered_at_once(name, started):
    served, pause, outs = started
    with slow_callers.beside(slow_callers.SLOW[name], served):
        for _ in range(3):
            paused, took = _asked(served, "POST", pause, {"paused": True}, served.key)
            assert paused == 200 and took < WITHIN_S
            out, took = _asked(served, "POST", "/api/token/revoke/", {"refresh": outs.pop()}, {})
            assert out == 200 and took < WITHIN_S


@needs_gunicorn
def test_a_person_can_sign_in_beside_callers_with_no_key(started):
    served = started[0]
    who = {"username": "who-stops-here", "password": PASSWORD}
    for name in ("half a head", "nothing", "a small body that never comes, no key"):
        with slow_callers.beside(slow_callers.SLOW[name], served):
            status, took = _asked(served, "POST", "/api/token/", who, {})
        assert status == 200 and took < WITHIN_S + 3, (name, took)


# -------------------------------------------------------------------- the pins
def test_one_gunicorn_is_named_everywhere_and_is_the_one_the_worker_is_written_for():
    pinned = 'gunicorn==([0-9.]+) ; sys_platform != "win32"'
    named = {
        name: re.findall(f"^{pinned}$", (ROOT / name).read_text(encoding="utf-8"), re.MULTILINE)
        for name in ("requirements.txt", "requirements-dev.txt")
    }
    # Read and not imported: the module imports gunicorn, which Windows does not have.
    source = Path(importlib.util.find_spec("mythos_core.served_connections").origin)
    written_for = re.search(r'^WRITTEN_FOR = "([0-9.]+)"$', source.read_text(encoding="utf-8"), re.MULTILINE)
    assert named == dict.fromkeys(named, [written_for[1]]), (
        "the core's worker replaces methods of one gunicorn by name. Move the version there first "
        "(its test says what to read again), then here in both files"
    )


def test_serve_sh_starts_the_core_s_worker_over_this_application():
    options = _options()
    assert options[-1] == "safety.serving:application"
    said = dict(zip(options, options[1:], strict=False))
    assert said["--worker-class"] == "mythos_core.served_connections.WholeRequestWorker"
    assert int(said["--threads"]) == 8
    # A proxy keeps its own idle for a minute as a rule, and must be the one that closes.
    assert int(said["--keep-alive"]) > 60
    # A line for each request is a write its thread stands in once nobody reads it.
    assert "--access-logfile" not in options and "--timeout" not in options
