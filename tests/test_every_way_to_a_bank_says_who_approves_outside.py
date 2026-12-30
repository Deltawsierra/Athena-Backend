"""Every way software can send money, and whether anybody outside it approves (``assurance.records.money_ways``).

- an approval the same software can grant, change or answer for is inside, however it is called, and
  one nobody has looked into is not known;
- the ways nobody outside approves stand on top, the largest first, and one of unknown amount is named;
- an old entry says how old it is, and evidence that no longer stands carries no approval;
- the list says it is no proof; only an administrator writes; each change is kept with from and to.
"""

from __future__ import annotations

from copy import deepcopy
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.economics import money_places
from assurance.models import Asset, Deployment, Evidence, Finding
from assurance.records import money_way_words as words
from assurance.records.models import MoneyWay

pytestmark = pytest.mark.django_db

NO = {"grant": "no", "change": "no", "answer_for": "no"}


def _ago(days: int) -> str:
    return (timezone.now() - timedelta(days=days, minutes=5)).isoformat()


def _way(name="payroll", most="50000.00", currency="EUR", **more):
    amount = None if most is None else {"amount": most, "currency": currency}
    return {
        "name": name, "writes_the_order": {"software": "Ledger", "asset": None},
        "carried_by": {"what": "a file over the bank's own line", "connection": None}, "pays_from": "the payroll account",
        "taken_by": "House Bank", "pays_at_most": {"in_one_order": None, "in_one_day": amount},
        "approval": _approval(), "source": {"kind": "person", "says": "the treasurer", "seen_at": _ago(1), "rests_on": []}, **more}


def _approval(**more):
    return {
        "there_is": "yes", "whose": "the treasurer", "stands_in": {"software": "the bank's portal", "asset": None},
        "software_can": NO, "asked_from": "every_order", "up_to": "no_limit",
        "held_back": {"at": _ago(3), "what": "a transfer to a new payee", "crossover": None}, **more}


NONE = {**dict.fromkeys(_approval()), "there_is": "no"}


@pytest.fixture
def desk(db):
    users = get_user_model()
    ada = users.objects.create_user("ada", password=None, role="admin")
    reader, stranger = (users.objects.create_user(name, password=None) for name in ("reader", "stranger"))
    dep = Deployment.objects.create(name="payments", owner=reader)

    def ask(method, body=None, who=ada, status=None):
        client = APIClient()
        client.force_authenticate(user=who)
        answer = getattr(client, method)(f"/api/assurance/deployments/{dep.uuid}/money-ways/", body, format="json")
        assert status is None or answer.status_code == status, answer.content
        return answer.json()

    def enter(document, status=201, **more):
        answer = ask("post", {"says": "there", "document": document, **more}, status=status)
        return answer["way"] if status == 201 else answer

    ask.enter, ask.dep, ask.reader, ask.stranger = enter, dep, reader, stranger
    return ask


@pytest.mark.parametrize(("change", "word"), [
    ({}, words.OUTSIDE),
    ({"software_can": {**NO, "grant": "yes"}}, words.INSIDE),
    ({"software_can": {**NO, "change": "yes"}}, words.INSIDE),
    ({"software_can": {**NO, "answer_for": "yes"}}, words.INSIDE),
    ({"stands_in": {"software": " LEDGER ", "asset": None}}, words.INSIDE),
    ({"software_can": {**NO, "change": "not_known"}}, words.NOT_KNOWN),
    ({"stands_in": None}, words.NOT_KNOWN),
    ({"asked_from": {"amount": "9000", "currency": "EUR"}}, words.NOBODY),
])
def test_an_approval_the_same_software_can_give_is_inside_however_it_is_called(change, word):
    way = _way(approval=_approval(**change))
    way["pays_at_most"]["in_one_order"] = {"amount": "8000", "currency": "EUR"}
    assert words.word(way)[0] == word
    assert words.word(_way(approval=NONE))[0] == words.NOBODY
    assert words.word(_way(approval={**NONE, "there_is": "not_known"}))[0] == words.NOT_KNOWN


def test_the_ways_nobody_outside_approves_stand_on_top_and_the_list_is_no_proof(desk):
    held = desk.enter(_way("held outside", "900000"))
    assert (held["approved"], held["approval"]["held_back"]["days_ago"]) == ("approved_outside", 3)
    desk.enter(_way("small", "900.00", approval=NONE))
    desk.enter(_way("large", "10000", approval=_approval(software_can={**NO, "change": "yes"}, held_back=None)))
    desk.enter(_way("nobody knows how much", None, approval=NONE))
    old = desk.enter(_way("old", "5000", source={"kind": "person", "says": "a note", "seen_at": _ago(200), "rests_on": []}))
    assert (old["source"]["old"], old["source"]["days_ago"]) == (True, 200) and "200 days ago" in old["says"][-1]

    read = desk("get", who=desk.reader, status=200)
    [euro] = read["on_top"]["by_currency"]
    assert [one["name"] for one in euro["ways"]] == ["large", "small"]
    assert [one["name"] for one in read["on_top"]["amount_not_known"]] == ["nobody knows how much"]
    assert [way["name"] for way in read["ways"]] == ["large", "small", "nobody knows how much", "held outside", "old"]
    assert read["counts"] == {"approved_outside": 2, "approved_inside": 1, "nobody": 2, "not_known": 0}
    assert "no proof that there is no other way" in read["holds"]


def test_the_money_finder_says_which_parts_no_way_names(desk):
    part, other = (Asset.objects.create(deployment=desk.dep, kind=Asset.Kind.TOOL, name=name, identifier=name)
                   for name in ("payout service", "refund service"))
    way = desk.enter(_way(writes_the_order={"software": "payout service", "asset": str(part.uuid)}))
    found = {place["part"]: place["ways"] for place in money_places.find(desk.dep)["proposals"]}
    assert (found[str(part.uuid)], found[str(other.uuid)]) == ([way["ref"]], [])


def test_evidence_that_no_longer_stands_carries_no_approval(desk):
    finding = Finding.objects.create(deployment=desk.dep, title="looked at the bank's portal", severity="low")
    evidence = Evidence.objects.create(finding=finding, source="portal", raw={})
    source = {"kind": "evidence", "says": "the portal's own page", "seen_at": _ago(1),
              "rests_on": [{"kind": "evidence", "ref": str(evidence.uuid)}]}
    assert desk.enter(_way(source=source))["approved"] == "approved_outside"
    Evidence.objects.filter(pk=evidence.pk).delete()
    [way] = desk("get")["ways"]
    assert (way["approved"], way["because"]) == ("not_known", "what the entry rests on no longer stands")


def test_each_change_is_kept_and_only_an_administrator_writes(desk):
    way = desk.enter(_way())
    changed = {"way": way["ref"], "supersedes": way["word"]["digest"]}
    assert desk.enter(_way(taken_by="Other Bank"), 400, **changed)["code"] == "reason_missing"
    way = desk.enter(_way(taken_by="Other Bank"), why="moved", **changed)
    first = way["history"][0]
    assert (first["by"], first["why"]) == ("ada", "moved")
    assert {"field": "taken_by", "from": "House Bank", "to": "Other Bank"} in first["changed"]
    gone = {"way": way["ref"], "says": "gone", "why": "the line was closed", "supersedes": way["word"]["digest"]}
    assert desk("post", gone, who=desk.reader)["detail"] and MoneyWay.objects.count() == 2
    desk("get", who=desk.stranger, status=404)
    desk("post", gone, status=201)
    read = desk("get")
    assert (read["total"], [one["name"] for one in read["gone"]]) == (0, ["payroll"])
    number = deepcopy(_way(pays_from="DE89 3704 0044 0532 0130 00"))
    refused = desk.enter(number, 400)
    assert refused["code"] == "looks_like_an_account" and "3704" not in str(refused)
    assert desk.enter(_way(writes_the_order={"software": "Ledger", "asset": str(desk.dep.uuid)}), 400)["code"] == "subject_unknown"
