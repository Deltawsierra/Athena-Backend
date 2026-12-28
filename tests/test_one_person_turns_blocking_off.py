"""One person's press ends the gateway's blocking at once, in every process, and it lasts.

``POST /api/audit/gateway/watch/`` is a stop: a gateway that wrongly holds an office must not be
able to refuse the request that ends it. It is in force in the process that takes it before
anything is written, and what could not be written is kept and said (``safety.gateway``).
"""

from __future__ import annotations

import io
import logging
import sqlite3

import pytest
from django.contrib.auth import get_user_model
from django.core.management import CommandError, call_command
from django.db import OperationalError
from django.http import HttpResponse
from rest_framework.test import APIClient

from audit.middleware import DefenderMiddleware
from safety import gateway, stops
from safety.management.commands import gateway_block
from safety.models import GatewayModeChange, GatewayModeRewriteRefused
from tests.test_a_held_address_can_still_reach_a_stop import HELD, engine  # noqa: F401 - a fixture
from tests.test_no_control_holds_back_a_stop import SERVICE_TOKEN, _request, configure  # noqa: F401 - a fixture

pytestmark = pytest.mark.django_db
WATCH, MODE = "/api/audit/gateway/watch/", "/api/audit/gateway/"


@pytest.fixture(autouse=True)
def as_it_was():
    """The process's own memory, put back after each test."""
    yield
    gateway._OFF[0], gateway._READ[0], gateway._PRESSES[0] = False, True, 0
    gateway._OWED.clear()


@pytest.fixture
def blocking(configure, engine):  # noqa: F811
    """A gateway that blocks, before an engine that refuses the address asked from."""
    configure(DEFENDER_MONITOR_ONLY=False, CYBERENGINE_OPERATOR_KEY="k", DEFENDER_TIMEOUT_SECONDS=2.0)
    app = DefenderMiddleware(lambda request: HttpResponse("the view ran"))
    return lambda: app(_request("GET", "/api/failsafe/audit/", None, {"REMOTE_ADDR": HELD})).status_code


def _person(role="analyst", name="presser"):
    return get_user_model().objects.create_user(username=name, password="pw", role=role)  # pragma: allowlist secret


def _client(user=None, **extra):
    client = APIClient(REMOTE_ADDR=HELD, **extra)
    if user is not None:
        client.force_authenticate(user)
    return client


def _refused(*_args, **_kwargs):
    raise OperationalError("database is locked") from sqlite3.OperationalError("database is locked")


# --- The press --------------------------------------------------------------------------


@pytest.mark.parametrize("role", ["admin", "analyst"])
def test_one_press_from_a_held_address_ends_blocking(blocking, role):
    assert blocking() == 403
    answer = _client(_person(role)).post(WATCH)
    assert answer.status_code == 200, answer.content
    assert (answer.json()["mode"], answer.json()["in_force"], answer.json()["turned_off_by"]) == ("SHADOW", True, "presser")
    assert blocking() == 200
    [row] = GatewayModeChange.objects.all()
    assert (row.before, row.mode, row.why, row.by_username) == ("ENFORCING", "SHADOW", "turned_off", "presser")


def test_it_is_made_with_an_engine_that_never_answers(blocking, engine):  # noqa: F811
    """The press is never put to the engine."""
    asked = len(engine.asked)
    engine.wait = lambda: pytest.fail("the press waited for the engine")
    assert _client(_person()).post(WATCH).status_code == 200
    assert len(engine.asked) == asked


@pytest.mark.parametrize("body", [b"", b"{", b"[1, 2]", b"\xff" * 70_000], ids=["none", "no json", "a list", "too long"])
def test_no_body_is_refused(blocking, body):
    answer = _client(_person()).generic("POST", WATCH, body, content_type="application/octet-stream")
    assert answer.status_code == 200 and blocking() == 200


def test_it_is_recorded_when_nothing_was_blocked(configure):  # noqa: F811
    """It is not asked first whether blocking was on."""
    configure(DEFENDER_MONITOR_ONLY=True)
    assert _client(_person()).post(WATCH).status_code == 200
    assert GatewayModeChange.objects.get().before == "SHADOW"


def test_the_service_token_may_send_it_and_nobody_without_the_right_does(blocking, configure):  # noqa: F811
    service = _person("analyst", "stop-service")
    configure(FAILSAFE_SERVICE_TOKEN=SERVICE_TOKEN, FAILSAFE_SERVICE_USER=service.username)
    assert _client().post(WATCH).status_code == 401
    assert _client(_person("viewer", "looks-on")).post(WATCH).status_code == 403
    assert blocking() == 403 and not GatewayModeChange.objects.exists()
    assert _client(HTTP_X_FAILSAFE_SERVICE_TOKEN=SERVICE_TOKEN).post(WATCH).status_code == 200
    assert blocking() == 200


def test_it_is_a_stop_and_nothing_that_turns_blocking_on_is():
    assert stops.STOP_ROUTES["gateway-watch"] == {"POST": stops.always}
    assert not stops.is_stop(_request("GET", MODE, None, {}))


# --- What the database does not let in ---------------------------------------------------


def test_a_press_the_database_does_not_let_in_is_in_force_here_and_says_what_is_not(blocking, monkeypatch, caplog):
    monkeypatch.setattr(GatewayModeChange, "save", _refused)
    with caplog.at_level(logging.ERROR, logger="audit.gateway_views"):
        answer = _client(_person()).post(WATCH)
    said = answer.json()
    assert answer.status_code == 503 and answer["Retry-After"]
    assert (said["code"], said["in_force"], said["in_force_here"], said["owed"]) == ("stop_owed", False, True, True)
    assert "NOT YET in the others" in said["detail"]
    assert blocking() == 200, "the process that took it goes on blocking"
    # Read again while it still cannot be written: what the record says does not undo the press.
    with pytest.raises(OperationalError):
        gateway.look()
    assert blocking() == 200
    monkeypatch.undo()
    gateway.look()
    gateway.look()
    assert GatewayModeChange.objects.get().by_username == "presser" and not gateway._OWED


def test_a_press_written_twice_is_one_row(blocking):
    change = gateway.watch_now(_person())
    gateway.record(change)
    gateway.record(change)
    assert GatewayModeChange.objects.count() == 1


# --- The other processes, and a restart --------------------------------------------------


def _in_another_process(why, mode="SHADOW"):
    GatewayModeChange(before="ENFORCING", mode=mode, why=why, by_pk=1, by_username="elsewhere").save()


def test_another_process_follows_the_record(blocking):
    _in_another_process("turned_off")
    assert blocking() == 403
    gateway.look()
    assert blocking() == 200
    _in_another_process("turned_on", "ENFORCING")
    gateway.look()
    assert blocking() == 403


def test_a_restart_watches_until_it_has_read_and_a_press_outlasts_it(blocking):
    _client(_person()).post(WATCH)
    gateway._OFF[0], gateway._READ[0] = False, False  # a process that serves, as it starts
    assert blocking() == 200
    gateway.look()
    assert gateway._READ[0] and blocking() == 200
    gateway.say_how_it_starts()
    assert GatewayModeChange.objects.count() == 1, "nothing changed at the start, and a row says it did"


def test_an_installation_that_blocks_by_its_setting_goes_on_and_says_nobody_approved_it(blocking, caplog):
    gateway._READ[0] = False
    with caplog.at_level(logging.ERROR, logger="safety.gateway"):
        gateway.look()
        gateway.say_how_it_starts()
        gateway.say_how_it_starts()
    assert blocking() == 403
    [row] = GatewayModeChange.objects.all()
    assert (row.before, row.mode, row.why, row.by_username, row.by_pk) == ("", "ENFORCING", "setting", "", None)
    assert "No named person approved it" in caplog.text


def test_several_processes_that_start_together_write_one_row(blocking):
    GatewayModeChange(before="", mode="SHADOW", why="setting", started_after=0).save()
    before = GatewayModeChange.objects.get()
    gateway.say_how_it_starts()
    second = GatewayModeChange(before="SHADOW", mode="ENFORCING", why="setting", started_after=before.pk)
    with pytest.raises(Exception, match="(?i)unique"):
        second.save()


# --- Turning it on again is no route's ----------------------------------------------------


def _run(monkeypatch, user, password="pw"):  # pragma: allowlist secret
    from claimsfile.management.commands import record_claims_file

    monkeypatch.setattr(record_claims_file, "_typed_password", lambda username: password)
    out = io.StringIO()
    call_command(gateway_block.Command(), "--as", user.username, stdout=out)
    return out.getvalue()


def test_only_an_admin_at_a_terminal_lets_it_block_again(blocking, monkeypatch):
    analyst, admin = _person("analyst"), _person("admin", "the-admin")
    _client(analyst).post(WATCH)
    for user, password in ((analyst, "pw"), (admin, "wrong")):
        with pytest.raises(CommandError, match="nothing was recorded"):
            _run(monkeypatch, user, password)
    gateway.look()
    assert blocking() == 200
    assert "no record says that a second one approved it" in _run(monkeypatch, admin)
    gateway.look()
    assert blocking() == 403
    row = GatewayModeChange.objects.last()
    assert (row.mode, row.why, row.by_username) == ("ENFORCING", "turned_on", "the-admin")


def test_the_command_says_so_where_the_setting_watches(configure, monkeypatch):  # noqa: F811
    configure(DEFENDER_MONITOR_ONLY=True)
    assert "goes on watching" in _run(monkeypatch, _person("admin"))
    assert GatewayModeChange.objects.get().mode == "SHADOW"


# --- The history --------------------------------------------------------------------------


def test_the_mode_is_served_with_who_changed_it_and_with_no_approval(blocking):
    person = _person()
    gateway.say_how_it_starts()
    said = _client(person).get(MODE).json()
    assert (said["mode"], said["blocks"], said["approved_by"]) == ("ENFORCING", True, [])
    assert "No named person approved it" in said["detail"] and said["last_change"]["by"] is None
    _client(person).post(WATCH)
    person.delete()  # the name on the row outlives the account
    said = _client(_person("admin", "reads-it")).get(MODE).json()
    assert (said["mode"], said["changes_recorded"], said["last_change"]["by"]) == ("SHADOW", 2, "presser")
    assert _client(_person("viewer", "looks-on")).get(MODE).status_code in (403, 429)


def test_a_change_is_never_rewritten_or_deleted(blocking):
    _client(_person()).post(WATCH)
    row = GatewayModeChange.objects.get()
    row.by_username = "somebody else"
    for act in (row.save, row.delete, GatewayModeChange.objects.all().delete,
                lambda: GatewayModeChange.objects.update(by_username="x")):
        with pytest.raises(GatewayModeRewriteRefused):
            act()
    assert GatewayModeChange.objects.get().by_username == "presser"
