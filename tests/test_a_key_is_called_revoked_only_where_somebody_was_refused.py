"""What still uses a key or a name before it is turned off (``assurance.records.dependents``).

- a key reads as revoked only where somebody tried the old one after it was turned off and was
  refused, and "not known" again when a use is seen after that try;
- "gone" is refused before that, and a key made from it is a key of its own;
- a key's value is refused, is not stored and is not said back;
- a resolver's answer from before the record was looked at reads "not known".
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.models import Deployment
from assurance.records.models import DependentsEntry

pytestmark = pytest.mark.django_db


@pytest.fixture
def say(db):
    ada = get_user_model().objects.create_user("ada", password=None, role="admin")
    dep, client = Deployment.objects.create(name="order desk", owner=ada), APIClient()
    client.force_authenticate(user=ada)

    def said(body, status=201):
        answer = client.post(f"/api/assurance/deployments/{dep.uuid}/dependents/", body, format="json")
        assert answer.status_code == status, answer.content
        return answer.json()["subject"] if status == 201 else answer.json()

    said.page = lambda ref: client.get(f"/api/assurance/deployments/{dep.uuid}/dependents/{ref}/text/").content.decode()
    return said


def _ago(minutes: int) -> str:
    return (timezone.now() - timedelta(minutes=minutes)).isoformat()


def _open(say, name, kind="key", made_from=None):
    return say({"part": "what_it_is", "says": "opened", "document": {
        "kind": kind, "name": name, "used_at": "the model supplier", "made_at": None, "made_from": made_from}})


def _uses(last_seen) -> dict:
    return {"uses": [{"what": "the night report", "since": None, "last_seen": last_seen, "how_known": "the supplier's usage page",
                      "moved": "not_moved", "recovery_needs_it": "yes"}]}


def _reads(read) -> dict:
    return {one["part"]: one["reads"] for one in read.get("states", read.get("layers"))}


def test_revoked_rests_on_a_refusal_somebody_saw(say):
    old = _open(say, "reports key of 2025")
    new, child = _open(say, "reports key of 2026"), _open(say, "a session key", made_from=old["ref"])
    ref = old["ref"]
    say({"subject": ref, "part": "new_one_made", "says": "yes", "document": {"new_one": new["ref"], "at": _ago(90)}})
    gone = {"subject": ref, "part": "old_one_gone", "says": "yes", "document": {"seen_at": _ago(1), "seen_in": "the supplier's list"}}
    assert say(gone, 400)["code"] == "not_refused_yet"
    tried = {"turned_off_at": _ago(30), "tried_at": _ago(40), "tried_from": "a laptop", "answer": "refused"}
    body = {"subject": ref, "part": "old_one_refused", "says": "yes", "document": tried}
    assert say(body, 400)["code"] == "not_tried_since", "a try from before it was turned off shows nothing"
    tried["tried_at"] = _ago(20)
    assert say({**body, "document": {**tried, "answer": "done, says the supplier"}}, 400)["code"] == "not_refused"
    read = say(body)
    assert (read["revoked"]["reads"], read["replaced_by"]["name"]) == ("yes", "reports key of 2026")
    assert _reads(read) == {"new_one_made": "yes", "both_work": "not known", "old_one_refused": "yes", "old_one_gone": "not known"}
    assert [one["ref"] for one in read["made_from_it"]["keys"]] == [child["ref"]] and "says nothing about them" in say.page(ref)
    assert _reads(say(gone))["old_one_gone"] == "yes"
    read = say({"subject": ref, "part": "uses", "says": "not_whole", "document": _uses(_ago(5))})
    assert (read["revoked"]["reads"], _reads(read)["old_one_gone"]) == ("not known", "not known"), "it was used after the try"
    assert "the recovery itself needs 1 of them" in read["uses"]["says"] and "something else may use it" in read["uses"]["says"]


def test_a_value_is_never_kept_and_an_old_answer_of_a_resolver_is_not_known(say):
    value = "sk-" + "a1B2" * 8
    body = {"part": "what_it_is", "says": "opened", "document": {
        "kind": "key", "name": f"reports {value}", "used_at": "x", "made_at": None, "made_from": None}}
    refused = say(body, 400)
    assert refused["code"] == "looks_like_a_key" and value not in str(refused) and not DependentsEntry.objects.exists()
    name = _open(say, "orders.example.com", kind="dns_name")

    def layer(part, minutes):
        return say({"subject": name["ref"], "part": part, "says": "as_meant", "document": {
            "saw": "192.0.2.7", "seen_at": _ago(minutes), "seen_from": "a laptop outside", "holds_until": None}})

    layer("resolver", 20)
    read = layer("record", 10)
    assert _reads(read) == {"record": "as meant", "resolver": "not known", "certificate": "not known"}
    assert say({"subject": name["ref"], "part": "old_one_gone", "says": "no", "why": "x"}, 400)["code"] == "part_unknown"
