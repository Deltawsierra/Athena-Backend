"""A promised fix is watched to its day, and how it stands is read and never typed.

Held here: each line of the reading, over the days on either side of it; a moved date keeps
the first one; a fix that is out reads installed only where a list sent since shows every copy
past the flaw; a person who may not write, or not see, changes and learns nothing; the command
exits non-zero while any promise is overdue, and sends nothing; and no stop reads a promise.

Every product, person and advisory here is invented.
"""

from __future__ import annotations

import io
from datetime import UTC, date, datetime, timedelta
from types import SimpleNamespace

import pytest
from django.contrib.auth import get_user_model
from django.core import mail
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.advisories import ai_stack, holdings, readings, watch
from assurance.advisories.models import FixPromise, OwnedList, PromiseLook
from assurance.advisories.watch import Here, stands
from assurance.models import Deployment, Finding
from safety import stops
from tests import (
    test_a_component_list_and_an_advisory_copy_are_kept_as_they_came as kept,
)
from tests import test_no_stop_waits_on_a_claims_file as fence
from tests.test_an_advisory_copy_is_read_within_its_bounds_or_refused import (
    _affected,
    _record,
)

User = get_user_model()
folder = kept.folder

DAY = date(2026, 11, 1)
#: Planted in an address, and never to be read back.
LOGIN = "PLANTED"


def _said(promised_for: date | None = DAY, look_again_on=date(2026, 10, 15)):
    return SimpleNamespace(promised_for=promised_for, look_again_on=look_again_on)


def _look(at, on, found, *, new_date=None, again=None):
    return SimpleNamespace(id=at, looked_on=on, found=found, new_date=new_date, look_again_on=again)


def _state(promise, looks, day, here=Here()):  # noqa: B008 - frozen
    return stands(promise, looks, here, day)["state"]


# ------------------------------------------------------------------ how it stands


@pytest.mark.parametrize("day, state", [
    (date(2026, 10, 14), "waiting"),
    (date(2026, 10, 15), "look_now"),
    (DAY, "look_now"),
    (DAY + timedelta(days=1), "overdue"),
])
def test_a_promise_waits_is_due_a_look_and_is_overdue_on_its_days(day, state):
    assert _state(_said(), [], day) == state


def test_a_promised_day_that_passed_reads_overdue_when_nobody_looked():
    reading = stands(_said(), [], Here(), DAY + timedelta(days=9))
    assert (reading["days_overdue"], reading["nobody_looked_since"]) == (9, True)
    looked = _look(1, DAY + timedelta(days=2), "not_out", again=DAY + timedelta(days=30))
    reading = stands(_said(), [looked], Here(), DAY + timedelta(days=9))
    assert (reading["state"], reading["nobody_looked_since"]) == ("overdue", False)
    tried = _look(1, DAY + timedelta(days=2), "could_not_look", again=DAY + timedelta(days=30))
    assert stands(_said(), [tried], Here(), DAY + timedelta(days=9))["nobody_looked_since"] is True


def test_with_no_date_a_promise_is_never_overdue():
    reading = stands(_said(None), [], Here(), date(2026, 10, 1))
    assert (reading["state"], reading["first_date"], reading["days_overdue"]) == ("no_date_promised", None, None)
    assert _state(_said(None), [], date(2099, 1, 1)) == "look_now"


def test_a_moved_date_keeps_the_first_one_and_is_counted():
    looks = [
        _look(1, date(2026, 10, 15), "moved", new_date=date(2026, 12, 1), again=date(2026, 11, 20)),
        _look(2, date(2026, 11, 20), "moved", new_date=date(2027, 1, 31), again=date(2027, 1, 15)),
        _look(3, date(2026, 11, 25), "not_out", again=date(2027, 1, 20)),
    ]
    reading = stands(_said(), looks, Here(), date(2026, 12, 24))
    assert (reading["state"], reading["first_date"], reading["present_date"], reading["moved"]) == (
        "waiting", DAY, date(2027, 1, 31), 2)
    assert reading["look_again_on"] == date(2027, 1, 20)
    assert _state(_said(), looks[::-1], date(2027, 2, 1)) == "overdue", "whatever order the looks came in"


@pytest.mark.parametrize("here, state", [
    (Here(True, date(2026, 11, 5)), "installed"),
    (Here(True, date(2026, 11, 3)), "out_not_known_here"),
    (Here(False, date(2026, 11, 3)), "out_not_installed"),
    (Here(None, date(2026, 11, 9)), "out_not_known_here"),
    (Here(), "out_not_known_here"),
])
def test_a_fix_that_is_out_reads_installed_only_from_a_list_sent_since(here, state):
    out = _look(1, date(2026, 11, 4), "out")
    reading = stands(_said(), [out], here, date(2027, 6, 1))
    assert reading["state"] == state and reading["look_again_on"] is None and reading["days_overdue"] is None


def test_what_was_seen_last_settles_it():
    out, withdrawn = _look(1, date(2026, 10, 20), "out"), _look(2, date(2026, 10, 25), "withdrawn")
    assert _state(_said(), [out, withdrawn], date(2027, 1, 1)) == "withdrawn"
    mistaken = _look(3, date(2026, 10, 26), "not_out", again=date(2026, 12, 1))
    assert _state(_said(), [out, withdrawn, mistaken], date(2026, 10, 27)) == "waiting"
    tried = _look(4, date(2026, 10, 27), "could_not_look", again=date(2026, 12, 1))
    assert _state(_said(), [out, withdrawn, tried], date(2027, 1, 1)) == "withdrawn", "a look that saw nothing"


# ------------------------------------------------------------------ over the API


@pytest.fixture
def deployment(db):
    return Deployment.objects.create(name="lighthouse", owner=User.objects.create_user("ada", role="admin"))


def _client(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def _days(count):
    return (timezone.now().astimezone(UTC).date() + timedelta(days=count)).isoformat()


def _body(**over):
    body = {
        "product_id": "pkg:pypi/orrery-core", "advisory_id": "MADEUP-1", "said_by": "The orrery project",
        "said_by_role": "a maintainer", "said_where": "https://tracker.example/7", "said_on": _days(-30),
        "words": "We expect to release it next month.", "promised_for": _days(10), "look_again_on": _days(5), **over,
    }
    return {name: value for name, value in body.items() if value is not ...}


def _promise(deployment, **over):
    answered = _client(deployment.owner).post(_at(deployment), _body(**over), format="json")
    assert answered.status_code == 201, answered.content
    return answered.json()["promise"]


def _at(deployment, promise=None):
    base = f"/api/assurance/deployments/{deployment.uuid}/fix-promises/"
    return base if promise is None else f"{base}{promise['uuid']}/looks/"


def _seen(**over):
    body = {"looked_on": _days(0), "found": "not_out", "saw": "Still open.", "where": "https://tracker.example/7",
            "look_again_on": _days(7), **over}
    return {name: value for name, value in body.items() if value is not ...}


@pytest.mark.django_db
def test_a_promise_is_recorded_in_its_own_words_and_served_with_how_it_stands(deployment):
    made = _promise(deployment)
    assert made["stands"]["state"] == "waiting" and made["words"] == "We expect to release it next month."
    late = _promise(deployment, promised_for=_days(-3), look_again_on=_days(-9), product_id="other:harbour/tide-api",
                    advisory_id=...)
    page = _client(deployment.owner).get(_at(deployment)).json()
    assert [one["uuid"] for one in page["promises"]] == [late["uuid"], made["uuid"]], "the one to act on first"
    assert page["counts"]["overdue"] == page["counts"]["waiting"] == 1 and sum(page["counts"].values()) == 2
    looked = _client(deployment.owner).post(_at(deployment, made), _seen(), format="json").json()["promise"]
    assert looked["look_count"] == 1 and looked["looks"][0]["saw"] == "Still open."
    assert looked["stands"]["look_again_on"] == _days(7) and looked["stands"]["last_looked_on"] == _days(0)


def _listed(deployment, version, place="agent host", at=None):
    held = kept._list(deployment, [("orrery_core", version)], place=place)
    if at is not None:
        OwnedList._base_manager.filter(id=held.id).update(recorded_at=at)
    return held


@pytest.mark.django_db
def test_a_fix_reads_installed_when_every_copy_is_past_it_and_not_before(folder, deployment):
    changed = (timezone.now() - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    kept._keep([_record(id="MADEUP-1", aliases=[], modified=changed, affected=[_affected()])], fetched_at=timezone.now())
    _listed(deployment, "1.4.2")
    _listed(deployment, "1.4.2", place="gateway image")
    list(readings.read_lists(as_of=timezone.now()))
    promise = _promise(deployment)
    client = _client(deployment.owner)
    out = _seen(found="out", saw="Version 1.5.0 is there.", look_again_on=...)
    stood = client.post(_at(deployment, promise), out, format="json").json()["promise"]["stands"]
    assert stood["state"] == "out_not_installed" and stood["list_day"] == _days(0)

    def state():
        return client.get(_at(deployment)).json()["promises"][0]["stands"]["state"]

    _listed(deployment, "1.5.0")
    assert state() == "out_not_installed", "the gateway still has the old one"
    _listed(deployment, "1.5.0", place="gateway image")
    assert state() == "out_not_known_here", "nobody has read the new lists yet"
    list(readings.read_lists(as_of=timezone.now()))
    assert state() == "installed"
    _promise(deployment, advisory_id="MADEUP-9")
    another = client.get(_at(deployment)).json()["promises"]
    assert {one["advisory_id"]: one["stands"]["state"] for one in another} == {
        "MADEUP-1": "installed", "MADEUP-9": "waiting"}


@pytest.mark.django_db
def test_an_old_reading_or_a_place_that_is_not_read_never_says_installed(folder, deployment, monkeypatch):
    changed = (timezone.now() - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    kept._keep([_record(id="MADEUP-1", aliases=[], modified=changed, affected=[_affected()])], fetched_at=timezone.now())
    _listed(deployment, "1.5.0")
    list(readings.read_lists(as_of=timezone.now()))
    row = FixPromise.objects.get(uuid=_promise(deployment)["uuid"])
    now = timezone.now()
    watch.look(deployment, row, _seen(found="out", look_again_on=...), by=deployment.owner, now=now)

    def state(at):
        [(_row, _looks, reading)] = watch.read(deployment, [row], now=at)
        return reading["state"]

    assert state(now) == "installed" and state(now + timedelta(days=8)) == "out_not_known_here"
    _listed(deployment, "1.5.0", place="gateway image", at=now - timedelta(days=3))
    monkeypatch.setattr(ai_stack, "MAX_PLACES", 1)
    assert state(now) == "out_not_known_here", "a place that is not read could hold the old one"


@pytest.mark.django_db
def test_a_promise_that_corrects_another_takes_its_place_once(deployment):
    first = _promise(deployment, words="next monht")
    second = _promise(deployment, words="next month", supersedes=first["uuid"])
    client = _client(deployment.owner)
    page = client.get(_at(deployment)).json()
    assert [one["uuid"] for one in page["promises"]] == [second["uuid"]]
    assert client.get(_at(deployment, first)).json()["in_force"] is False, "and the first stays on record"
    for url, body in ((_at(deployment), _body(supersedes=first["uuid"])), (_at(deployment, first), _seen())):
        refused = client.post(url, body, format="json")
        assert (refused.status_code, refused.json()["code"]) == (409, "promise_not_current")
    assert FixPromise.objects.count() == 2 and not PromiseLook.objects.exists()


@pytest.mark.django_db
@pytest.mark.parametrize("over, code", [
    ({"product_id": ...}, "about_one_thing"),
    ({"finding": "00000000-0000-4000-8000-000000000000"}, "about_one_thing"),
    ({"product_id": ..., "advisory_id": ..., "finding": "00000000-0000-4000-8000-000000000000"}, "finding_unknown"),
    ({"product_id": "orrery"}, "product_malformed"),
    ({"product_id": "pkg:pypi/orrery@1.0"}, "product_malformed"),
    ({"product_id": "pkg:pypi/orrery?vcs_url=x"}, "product_malformed"),
    ({"product_id": "other:tide"}, "product_malformed"),
    ({"advisory_id": "a b"}, "advisory_malformed"),
    ({"words": ""}, "text_malformed"),
    ({"words": "x" * 301}, "text_malformed"),
    ({"words": "one\ntwo"}, "text_malformed"),
    ({"said_by": 7}, "text_malformed"),
    ({"said_where": f"https://ada:{LOGIN}@tracker.example/7"}, "address_not_taken"),
    ({"said_where_digest": "ab"}, "digest_malformed"),
    ({"said_on": _days(2)}, "day_ahead"),
    ({"said_on": "next week"}, "day_malformed"),
    ({"look_again_on": None}, "day_malformed"),
    ({"promised_for": "2026-02-30"}, "day_malformed"),
    ({"promised_for": _days(-31)}, "days_out_of_order"),
    ({"look_again_on": _days(-31)}, "days_out_of_order"),
    ({"look_again_on": ...}, "field_missing"),
    ({"done": True}, "field_unrecognised"),
    ({"supersedes": "x"}, "promise_not_current"),
])
def test_a_promise_that_is_not_one_is_refused_and_not_recorded(deployment, over, code):
    refused = _client(deployment.owner).post(_at(deployment), _body(**over), format="json")
    assert refused.json()["code"] == code and refused.json()["recorded"] is False
    assert refused.status_code == (409 if code == "promise_not_current" else 400)
    assert b"PLANTED" not in refused.content and not FixPromise.objects.exists()


@pytest.mark.django_db
@pytest.mark.parametrize("over, code", [
    ({"found": "done"}, "found_unknown"),
    ({"found": "installed"}, "found_unknown"),
    ({"looked_on": _days(2)}, "day_out_of_reach"),
    ({"looked_on": _days(-31)}, "day_out_of_reach"),
    ({"where": ...}, "text_malformed"),
    ({"found": "moved", "said_by": "x"}, "new_date_not_taken"),
    ({"found": "moved", "new_date": _days(9)}, "text_malformed"),
    ({"found": "moved", "said_by": "x", "new_date": _days(-40)}, "days_out_of_order"),
    ({"new_date": _days(9)}, "new_date_not_taken"),
    ({"found": "out"}, "look_again_on_not_taken"),
    ({"look_again_on": ...}, "look_again_on_not_taken"),
    ({"look_again_on": _days(0)}, "days_out_of_order"),
])
def test_a_look_that_is_not_one_is_refused_and_not_recorded(deployment, over, code):
    promise = _promise(deployment)
    refused = _client(deployment.owner).post(_at(deployment, promise), _seen(**over), format="json")
    assert (refused.status_code, refused.json()["code"]) == (400, code) and not PromiseLook.objects.exists()


@pytest.mark.django_db
def test_a_person_writes_as_an_admin_alone_and_sees_only_their_own(deployment):
    promise = _promise(deployment)
    owner = User.objects.create_user("eve", role="viewer")
    theirs = Deployment.objects.create(name="harbour", owner=owner)
    finding = Finding.objects.create(deployment=deployment, fingerprint="f", finding_type="t", title="T", severity="low")
    eve = _client(owner)
    assert eve.get(_at(theirs)).json()["promises"] == []
    assert eve.post(_at(theirs), _body(), format="json").status_code == 403
    assert eve.get(_at(deployment)).status_code == eve.get(_at(deployment, promise)).status_code == 404
    admin = _client(deployment.owner)
    assert admin.get(_at(theirs, promise)).status_code == 404, "a promise of another deployment"
    about = {"product_id": ..., "advisory_id": ..., "finding": str(finding.uuid)}
    assert admin.post(_at(theirs), _body(**about), format="json").json()["code"] == "finding_unknown"
    made = _promise(deployment, **about)
    assert made["finding"] == str(finding.uuid) and FixPromise.objects.count() == 2


@pytest.mark.django_db
def test_so_many_promises_are_watched_and_no_more(deployment, monkeypatch):
    monkeypatch.setattr(watch, "MAX_PROMISES", 1)
    monkeypatch.setattr(watch, "MAX_LOOKS", 1)
    first, client = _promise(deployment), _client(deployment.owner)
    assert client.post(_at(deployment), _body(), format="json").json()["code"] == "too_many_promises"
    second = _promise(deployment, supersedes=first["uuid"])
    assert client.post(_at(deployment, second), _seen(), format="json").status_code == 201
    assert client.post(_at(deployment, second), _seen(), format="json").json()["code"] == "too_many_looks"


# ------------------------------------------------------------------ the command, and the stops


@pytest.mark.django_db
def test_the_command_lists_what_is_due_and_exits_non_zero_while_any_is_overdue(deployment):
    waiting = _promise(deployment)
    due = _promise(deployment, look_again_on=_days(-1))
    out = io.StringIO()
    call_command("list_due_promises", stdout=out)
    assert due["uuid"] in out.getvalue() and waiting["uuid"] not in out.getvalue()
    assert "0 promise(s) overdue" in out.getvalue()
    corrected = _promise(deployment, promised_for=_days(-9), look_again_on=_days(-9))
    late = _promise(deployment, promised_for=_days(-3), look_again_on=_days(-3), supersedes=corrected["uuid"])
    out = io.StringIO()
    with pytest.raises(CommandError, match="1 promised fix"):
        call_command("list_due_promises", stdout=out)
    [first, second, count] = out.getvalue().splitlines()
    assert late["uuid"] in first and "overdue by 3 day(s)" in first and "nobody has looked since" in first
    assert due["uuid"] in second and "look_now" in second and count == "1 promise(s) overdue"
    assert "orrery" not in out.getvalue() and mail.outbox == []


@pytest.mark.django_db(transaction=True)
def test_each_write_is_one_insert_after_every_check(deployment):
    row = FixPromise.objects.get(uuid=_promise(deployment)["uuid"])
    now = datetime.now(UTC)
    with CaptureQueriesContext(connection) as queries:
        watch.promise(deployment, _body(), by=deployment.owner, now=now)
        watch.look(deployment, row, _seen(), by=deployment.owner, now=now)
    said = [query["sql"].split(" ")[0] for query in queries]
    assert [one for one in said if one not in ("SELECT", "BEGIN", "COMMIT")] == ["INSERT", "INSERT"]
    for at in [n for n, one in enumerate(said) if one == "BEGIN"]:
        assert said[at : at + 3] == ["BEGIN", "INSERT", "COMMIT"], said


def test_no_stop_is_on_these_routes_and_none_loads_the_watch(monkeypatch):
    for name in ("deployment-fix-promises", "deployment-fix-promise-looks"):
        assert name in stops.NOT_STOPS and name not in stops.STOP_ROUTES
    monkeypatch.setattr(fence, "FENCED", ("assurance.advisories.watch", "assurance.advisories.api"))
    sources = fence._sources()
    assert fence._fenced_paths(sources, fence._stop_modules(sources)) == []
    assert holdings.DIRECTORY_VARIABLE not in (fence.REPO / "assurance/advisories/watch.py").read_text(encoding="utf-8")
