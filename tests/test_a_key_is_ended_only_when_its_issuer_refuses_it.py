"""A key of an incident is ended only by its issuer's refusal (``assurance.records.issuer_answers``).

- deleted in a list of our own it is not ended, and one still accepted stands on top, with since when;
- a refusal by something else is not taken, an unclear try leaves what is open standing, and what was
  recorded by mistake is taken back by name;
- no key, no part of one and no digest of one is stored or said back;
- only an administrator records, and another customer's reader finds nothing.
"""

from __future__ import annotations

from datetime import timedelta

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
    ended = world.say(a, "issuer_answer", "refused", _tried(200))["issuer"]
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
    done = world.say(b, "issuer_answer", "refused", _tried(5), why="tried again", head=still["word"]["digest"])["issuer"]
    assert done["ended"] and world.listed()["counts"]["all_ended"]
    back = world.say(b, "issuer_answer", "taken_back", {"answer": done["answer"]}, why="another key was tried",
                     head=done["word"]["digest"])
    assert back["issuer"]["says"] == "still_accepted" and back["history"][0]["was"] == "refused"


def test_a_key_seen_used_or_accepted_after_its_refusal_is_not_ended(world):
    ref = world.key("a publish key")
    world.say(ref, "old_one_refused", "yes", {
        "turned_off_at": _ago(300), "tried_at": _ago(250), "tried_from": "a laptop", "answer": "refused"})
    assert world.say(ref, "issuer_answer", "refused", _tried(200))["issuer"]["ended"]
    used = {"what": "a job", "since": None, "last_seen": _ago(20), "how_known": "the log", "moved": "not_known", "recovery_needs_it": "no"}
    assert world.say(ref, "uses", "not_whole", {"uses": [used]})["issuer"]["says"] == "not_known"
    other = world.key("b deploy key")
    world.say(other, "old_one_refused", "yes", {
        "turned_off_at": _ago(300), "tried_at": _ago(250), "tried_from": "a laptop", "answer": "refused"})
    assert world.say(other, "issuer_answer", "still_accepted", _tried(90))["revoked"]["reads"] == "no"
    # A word that is not as it was recorded ends nothing.
    DependentsEntry.objects.filter(subject_ref=ref, part="uses")._raw_delete("default")
    row = DependentsEntry.objects.get(subject_ref=ref, part="issuer_answer")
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
