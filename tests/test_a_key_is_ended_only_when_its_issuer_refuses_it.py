"""A key of an incident is ended once its issuer has refused it over half an hour (``assurance.records.issuer_answers``).

- one refusal, or two within half an hour, say from when to ask again, and that the key is turned off already;
- deleted in a list of our own it is not ended, and one still accepted stands on top, with since when;
- a refusal by something else is not taken, an unclear try leaves what is open standing, and what was
  recorded by mistake is taken back by name;
- no key, no part of one and no digest of one is stored or said back;
- only an administrator records, and another customer's reader finds nothing.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.models import Deployment, Finding
from assurance.records.models import DependentsEntry

pytestmark = pytest.mark.django_db


def _ago(minutes: int) -> str:
    return (timezone.now() - timedelta(minutes=minutes)).isoformat()


class World:
    def __init__(self):
        users = get_user_model()
        self.ada = users.objects.create_user("ada", password=None, role="admin")
        self.reader = users.objects.create_user("reader", password=None)
        self.stranger = users.objects.create_user("stranger", password=None)
        self.dep = Deployment.objects.create(name="build desk", owner=self.reader)
        self.finding = Finding.objects.create(deployment=self.dep, title="somebody got in", severity="high")
        self.base = f"/api/assurance/deployments/{self.dep.uuid}/"

    def ask(self, who, method, path, body=None):
        client = APIClient()
        client.force_authenticate(user=who)
        return getattr(client, method)(self.base + path, body, format="json")

    def say(self, ref, part, says, document=None, *, why=None, status=201, head=None):
        body = {"part": part, "says": says, "document": document, "why": why, "supersedes": head}
        answer = self.ask(self.ada, "post", "dependents/", body if ref is None else {**body, "subject": ref})
        assert answer.status_code == status, answer.content
        return answer.json()["subject"] if status == 201 else answer.json()

    def key(self, name):
        ref = self.say(None, "what_it_is", "opened", {
            "kind": "key", "name": name, "used_at": "the build server", "made_at": None, "made_from": None})["ref"]
        self.say(ref, "in_an_incident", "named", {
            "issued_by": "the package registry", "incidents": [{"kind": "finding", "ref": str(self.finding.uuid)}],
            "others_may_have_it_since": _ago(600)})
        self.say(ref, "our_side", "done", {"did": "deleted_in_a_list", "where": "the build server's list", "at": _ago(300)})
        return ref

    def refuse(self, ref, *minutes, head=None):
        """The issuer's refusals, each so many minutes ago, recorded one after the other."""
        for ago in minutes:
            said = self.say(ref, "issuer_answer", "refused", _tried(ago), why="tried again", head=head)["issuer"]
            head = said["word"]["digest"]
        return said

    def listed(self):
        return self.ask(self.reader, "get", f"incident-keys/?finding={self.finding.uuid}").json()


@pytest.fixture
def world(db):
    return World()


def _tried(minutes, **more):
    return {"tried_at": _ago(minutes), "tried_by": "the night check", "answered_by": "issuer", "came_back": "401, key revoked", **more}


def test_only_the_issuers_refusal_ends_a_key_and_what_is_open_stands_on_top(world):
    a, b = world.key("a publish key"), world.key("b deploy key")
    read = world.listed()
    assert [key["issuer"]["says"] for key in read["keys"]] == ["not_known"] * 2 and read["counts"]["ended"] == 0
    assert read["keys"][0]["our_side"]["did"] == "deleted_in_a_list", "deleted in our own list, and not ended"

    refused = world.say(a, "issuer_answer", "refused", _tried(200, answered_by="something_else"), status=400)
    assert refused["code"] == "not_the_issuer"
    ended = world.refuse(a, 240, 200)
    assert (ended["ended"], ended["tried_by"], ended["tried_after_our_side_acted"]) == (True, "the night check", True)

    opened = world.say(b, "issuer_answer", "still_accepted", _tried(100, came_back="200"))
    read = world.listed()
    top = read["keys"][0]
    assert (top["ref"], top["issuer"]["says"]) == (b, "still_accepted")
    assert top["issuer"]["open_since"]["at"] == top["in_an_incident"]["others_may_have_it_since"]
    assert "1 of 2 keys on record are still accepted. 1 of 2" in read["counts"]["says"] and not read["counts"]["all_ended"]
    beside = world.ask(world.reader, "get", f"incident-records/?finding={world.finding.uuid}").json()["incidents"][0]["beside"]
    assert beside["keys"] == read["counts"]

    page = world.ask(world.reader, "get", f"dependents/{b}/text/").content.decode()
    assert "b deploy key is still accepted: open since" in page and "Only the issuer's refusal does" in page

    # A try with no clear answer, and an older refusal, leave it open. A later refusal ends it.
    head = opened["issuer"]["word"]["digest"]
    head = world.say(b, "issuer_answer", "not_known", why="the issuer did not answer", head=head)["issuer"]["word"]["digest"]
    still = world.say(b, "issuer_answer", "refused", _tried(150), why="an older try", head=head)["issuer"]
    assert still["says"] == "still_accepted" and "after a refusal" in still["open_since"]["is"]
    done = world.refuse(b, 40, 5, head=still["word"]["digest"])
    assert done["ended"] and world.listed()["counts"]["all_ended"]
    back = world.say(b, "issuer_answer", "taken_back", {"answer": done["answer"]}, why="another key was tried",
                     head=done["word"]["digest"])
    # The refusal before it stands, and by itself it ends nothing.
    assert (back["issuer"]["says"], back["issuer"]["ended"], back["history"][0]["was"]) == ("refused", False, "refused")


def test_a_key_refused_once_reads_as_turned_off_and_is_called_ended_after_half_an_hour(world):
    ref = world.key("a publish key")
    first = world.refuse(ref, 100)
    again = (datetime.fromisoformat(first["tried_at"]) + timedelta(minutes=30)).isoformat()
    assert (first["says"], first["ended"], first["ask_again_from"]) == ("refused", False, again)
    for said in (first["because"], first["line"]):
        assert "refused it once" in said and "turned off already" in said and f"again from {again} on" in said
    counts = world.listed()["counts"]
    assert (counts["ended"], counts["to_ask_again"], counts["all_ended"], counts["by_answer"]["refused"]) == (0, 1, False, 1)
    assert "0 of 1 keys on record are ended" in counts["says"] and "1 of 1 were refused and are turned off already" in counts["says"]

    soon = world.refuse(ref, 71, head=first["word"]["digest"])
    assert not soon["ended"] and "refused it 2 times" in soon["because"] and soon["ask_again_from"] == again
    done = world.refuse(ref, 69, head=soon["word"]["digest"])
    assert (done["ended"], done["because"], done["ask_again_from"], done["refused_since"]) == (True, None, None, first["tried_at"])
    assert "a publish key is ended: its issuer has refused it from" in done["line"] and world.listed()["counts"]["all_ended"]


def test_an_acceptance_or_a_use_between_two_refusals_begins_the_half_hour_anew(world):
    a, b, c = world.key("a publish key"), world.key("b deploy key"), world.key("c mail key")
    head = world.refuse(a, 200)["word"]["digest"]
    head = world.say(a, "issuer_answer", "still_accepted", _tried(190), why="tried again", head=head)["issuer"]["word"]["digest"]
    between = world.refuse(a, 160, head=head)
    assert not between["ended"] and between["refused_since"] == between["tried_at"]
    assert world.refuse(a, 120, head=between["word"]["digest"])["ended"]
    world.refuse(b, 200, 160)
    used = {"what": "a job", "since": None, "last_seen": _ago(180), "how_known": "the log", "moved": "not_known", "recovery_needs_it": "no"}
    seen = world.say(b, "uses", "not_whole", {"uses": [used]})["issuer"]
    assert (seen["says"], seen["ended"]) == ("refused", False)
    # Of the two that read as refused, the one that is ended comes last.
    world.refuse(c, 100)
    assert [(key["ref"], key["issuer"]["ended"]) for key in world.listed()["keys"]] == [(b, False), (c, False), (a, True)]


def test_a_key_seen_used_or_accepted_after_its_refusal_is_not_ended(world):
    ref = world.key("a publish key")
    world.say(ref, "old_one_refused", "yes", {
        "turned_off_at": _ago(300), "tried_at": _ago(250), "tried_from": "a laptop", "answer": "refused"})
    assert world.refuse(ref, 240, 200)["ended"]
    used = {"what": "a job", "since": None, "last_seen": _ago(20), "how_known": "the log", "moved": "not_known", "recovery_needs_it": "no"}
    assert world.say(ref, "uses", "not_whole", {"uses": [used]})["issuer"]["says"] == "not_known"
    other = world.key("b deploy key")
    world.say(other, "old_one_refused", "yes", {
        "turned_off_at": _ago(300), "tried_at": _ago(250), "tried_from": "a laptop", "answer": "refused"})
    assert world.say(other, "issuer_answer", "still_accepted", _tried(90))["revoked"]["reads"] == "no"
    # A word that is not as it was recorded ends nothing.
    DependentsEntry.objects.filter(subject_ref=ref, part="uses")._raw_delete("default")
    row = DependentsEntry.objects.filter(subject_ref=ref, part="issuer_answer").latest("version")
    from django.db import connection

    with connection.cursor() as cursor:
        cursor.execute("UPDATE assurance_dependentsentry SET by_name = 'nobody' WHERE id = %s", [row.pk])
    assert next(key for key in world.listed()["keys"] if key["ref"] == ref)["issuer"]["says"] == "not_known"


@pytest.mark.parametrize("held", ["sk-" + "a1B2" * 5, "sk-live-...x9K2", "****7Qx4", "sha256:" + "0a1b" * 3, "ab" * 20])
def test_no_key_no_part_of_one_and_no_digest_is_kept_or_said_back(world, held):
    ref = world.key("a publish key")
    before = DependentsEntry.objects.count()
    refused = world.say(ref, "issuer_answer", "refused", _tried(5, came_back=f"401 for {held}"), status=400)
    assert refused["code"] == "looks_like_a_key" and held not in str(refused) and DependentsEntry.objects.count() == before
    assert "No key, no part of one and no digest" in world.listed()["what_is_kept"]


def test_only_an_administrator_records_and_a_stranger_finds_nothing(world):
    ref = world.key("a publish key")
    body = {"subject": ref, "part": "issuer_answer", "says": "refused", "document": _tried(5)}
    assert world.ask(world.reader, "post", "dependents/", body).status_code == 403
    assert world.ask(world.stranger, "get", "incident-keys/").status_code == 404
