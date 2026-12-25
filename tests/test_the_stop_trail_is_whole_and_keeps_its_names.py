"""The trail of what was done to stop and start an engine is served whole, with its names.

``GET /api/failsafe/audit/`` answered the newest 200 rows and said nothing of the rest, so a
reader took a part for all of it. And it read each person's name off their account, so
removing the account took the name out of every row they had made. The trail is now served a
page at a time and says how many rows there are, and a row keeps the name its person had when
it was written.

The body stays the plain list the console reads. What is said of the page is in its headers,
as on the other failsafe reads.
"""

from __future__ import annotations

import re
import uuid
from importlib import import_module

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.db import connection
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from failsafe.models import FailsafeAuditEvent, FailsafeCommand
from failsafe.signing import make_draft, required_signatures

pytestmark = pytest.mark.django_db
URL = "/api/failsafe/audit/"
User = get_user_model()


def _person(name=None, role="admin"):
    named = name or f"trail-{uuid.uuid4().hex[:8]}"
    return User.objects.create_user(username=named, password="pw", role=role)  # pragma: allowlist secret


def _client(user):
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _command(action="pause", engine="e-1"):
    return FailsafeCommand.objects.create(
        **make_draft(action, engine, "", 600), required_signatures=required_signatures(action))


def _rows(count, command=None, actor=None):
    name = "" if actor is None else actor.username
    return FailsafeAuditEvent.objects.bulk_create([
        FailsafeAuditEvent(command=command, event="drafted", actor=actor, actor_name=name, detail={"n": n})
        for n in range(count)])


def _pages(client, **query):
    """Every page of the trail ``query`` asks for, as a reader follows them: (rows, totals
    said, pages)."""
    rows, totals, pages, cursor = [], [], 0, None
    while True:
        answer = client.get(URL, query if cursor is None else {**query, "cursor": cursor})
        assert answer.status_code == 200, answer.content
        rows += answer.json()
        totals.append(answer["X-Failsafe-Total"])
        pages += 1
        more = answer["X-Failsafe-More"]
        assert more in ("true", "false") and (more == "true") == answer.has_header("X-Failsafe-Next")
        if more == "false":
            return rows, totals, pages
        cursor = answer["X-Failsafe-Next"]


def test_a_trail_longer_than_a_page_says_so_and_is_read_to_its_end():
    client = _client(_person())
    _rows(450)
    first = client.get(URL)
    assert len(first.json()) == 200 and isinstance(first.json(), list)
    assert (first["X-Failsafe-Total"], first["X-Failsafe-More"]) == ("450", "true")
    rows, totals, pages = _pages(client)
    assert [row["detail"]["n"] for row in rows] == list(range(449, -1, -1)), "newest first, each once"
    assert totals == ["450"] * 3 and pages == 3


@pytest.mark.parametrize("count", [0, 1, 199, 200])
def test_a_trail_of_one_page_says_that_it_is_all_of_it(count):
    _rows(count)
    rows, totals, pages = _pages(_client(_person()))
    assert (len(rows), totals, pages) == (count, [str(count)], 1)


def test_a_row_written_while_the_pages_are_read_moves_none_of_them():
    client = _client(_person())
    _rows(250)
    first = client.get(URL)
    _rows(30)
    rest = client.get(URL, {"cursor": first["X-Failsafe-Next"]})
    assert [row["detail"]["n"] for row in rest.json()] == list(range(49, -1, -1))
    assert rest["X-Failsafe-Total"] == "280"


def test_one_command_s_trail_is_counted_and_paged_on_its_own():
    client, mine = _client(_person()), _command()
    _rows(210, command=mine)
    _rows(40, command=_command())
    rows, totals, pages = _pages(client, command=str(mine.uuid))
    assert (len(rows), set(totals), pages) == (210, {"210"}, 2)
    assert {row["command_uuid"] for row in rows} == {str(mine.uuid)}


@pytest.mark.parametrize("query", ["command=nope", "cursor=nope", "cursor=-1", "cursor=" + "9" * 40, "cursor="])
def test_a_query_that_cannot_be_read_is_a_400_and_never_an_empty_trail(query):
    _rows(1)
    assert _client(_person()).get(f"{URL}?{query}").status_code == 400


def test_a_page_takes_a_fixed_number_of_queries():
    person = _person()
    _rows(5, command=_command(), actor=person)
    with CaptureQueriesContext(connection) as few:
        _client(person).get(URL)
    _rows(100, command=_command(), actor=person)
    with CaptureQueriesContext(connection) as many:
        _client(person).get(URL)
    assert len(many) == len(few) <= 3, [query["sql"][:80] for query in many]


# --- The names --------------------------------------------------------------------


def _made_by(person):
    """Rows of each kind a person makes through the routes, and the client that made them."""
    client = _client(person)
    engine = f"e-{uuid.uuid4().hex[:6]}"
    pause = client.post("/api/failsafe/commands/", {"action": "pause", "engine_id": engine}, format="json")
    resume = client.post("/api/failsafe/commands/", {"action": "resume", "engine_id": engine}, format="json")
    assert (pause.status_code, resume.status_code) == (201, 201)
    client.post(f"/api/failsafe/commands/{pause.data['uuid']}/signatures/", {"key_id": "nobody", "sig": "00"}, format="json")
    assert client.post(f"/api/failsafe/commands/{resume.data['uuid']}/cancel/", {}, format="json").status_code == 200
    return client


def test_the_name_stays_when_the_account_is_removed():
    leaver, reader = _person("the-leaver"), _person("the-reader")
    _made_by(leaver)
    before = _client(reader).get(URL).json()
    assert {row["event"] for row in before} >= {"drafted", "signature_rejected", "canceled"}
    assert {row["actor_username"] for row in before} == {"the-leaver"}
    leaver.delete()
    assert not FailsafeAuditEvent.objects.filter(actor__isnull=False).exists()
    assert _client(reader).get(URL).json() == before


def test_the_name_is_the_one_the_person_had_when_the_row_was_written():
    person = _person("old-name")
    _made_by(person)
    User.objects.filter(pk=person.pk).update(username="new-name")
    assert {row["actor_username"] for row in _client(person).get(URL).json()} == {"old-name"}


def test_a_draft_past_its_account_s_limit_names_who_superseded_the_oldest(settings):
    settings.FAILSAFE_UNSIGNED_STOP_DRAFTS_PER_ACCOUNT = 1
    person = _person("two-drafts")
    for engine in ("e-1", "e-2"):
        answer = _client(person).post("/api/failsafe/commands/", {"action": "pause", "engine_id": engine}, format="json")
        assert answer.status_code == 201
    rows = FailsafeAuditEvent.objects.values_list("event", "actor_name")
    assert ("superseded", "two-drafts") in rows and {name for _event, name in rows} == {"two-drafts"}


def test_a_row_nobody_made_names_nobody():
    _rows(1, command=_command())
    [row] = _client(_person()).get(URL).json()
    assert row["actor_username"] is None


def test_the_rows_written_before_get_the_name_of_an_account_that_is_still_there():
    """The migration's own step, over rows as they were: one of a person still here, one whose
    person was removed before a name was kept, which cannot be known any more."""
    person = _person("still-here")
    with_one, without = _rows(1, actor=person)[0], _rows(1)[0]
    FailsafeAuditEvent.objects.update(actor_name="")
    migration = import_module("failsafe.migrations.0008_a_stop_keeps_its_name")
    migration.keep_the_names(apps, None)
    with_one.refresh_from_db(), without.refresh_from_db()
    assert (with_one.actor_name, without.actor_name) == ("still-here", "")


# --- The report of it -------------------------------------------------------------

REPORT = "/api/audit/export-pdf/"


@pytest.fixture
def drawn(monkeypatch):
    """The report's page as text, instead of drawn: what it says is what is asked here."""
    from audit import views

    class Page:
        def __init__(self, string):
            self.string = string

        def write_pdf(self):
            return self.string.encode()

    monkeypatch.setattr(views, "HTML", Page)

    def ask(person, **query):
        answer = _client(person).get(REPORT, query)
        return answer, " ".join(re.sub(r"<[^>]+>", " ", answer.content.decode().split("</style>")[-1]).split())

    return ask


def test_the_report_prints_what_is_recorded_under_its_true_name(drawn):
    person = _person("the-operator")
    _made_by(person)
    answer, page = drawn(person)
    assert answer.status_code == 200 and answer["Content-Type"] == "application/pdf"
    assert "Stop trail" in page and "Cybersecurity Audit Logs" not in page
    for said in ("the-operator", "Drafted", "Canceled", "Signature rejected", "Pause", "Resume"):
        assert said in page, said
    total = FailsafeAuditEvent.objects.count()
    assert f"Rows 1 to {total} of {total}." in page and "It does not show that an engine received" in page


def test_the_report_says_which_rows_of_how_many_it_prints(drawn):
    person = _person()
    _rows(450)
    _answer, page = drawn(person)
    assert "Rows 1 to 200 of 450." in page
    cursor = re.search(r"cursor=(\d+)", page).group(1)
    _answer, page = drawn(person, cursor=cursor)
    assert "Rows 201 to 400 of 450." in page
    _answer, page = drawn(person, cursor=re.search(r"cursor=(\d+)", page).group(1))
    assert "Rows 401 to 450 of 450." in page and "cursor=" not in page


def test_an_empty_trail_and_an_unknown_name_are_said_and_not_left_blank(drawn):
    person = _person()
    assert "Nothing is recorded." in drawn(person)[1]
    _rows(1, command=_command())
    assert "not recorded" in drawn(person)[1]
    FailsafeAuditEvent.objects.update(detail={"by": "state read"}, command=None)
    page = drawn(person)[1]
    assert "state read" in page and "not on record any more" in page


def test_a_report_that_cannot_be_drawn_or_read_is_refused_in_words(monkeypatch, drawn):
    from audit import views

    assert _client(_person()).get(REPORT, {"cursor": "nope"}).status_code == 400
    monkeypatch.setattr(views, "HTML", None)
    answer = _client(_person()).get(REPORT)
    assert answer.status_code == 503 and "/api/failsafe/audit/" in answer.json()["detail"]


def test_only_an_admin_or_an_analyst_reads_the_report(drawn):
    assert [_client(_person(role=role)).get(REPORT).status_code for role in ("admin", "analyst", "viewer")] == [200, 200, 403]
