"""The card of one failure (``assurance/records/failure_cards.py``).

Held here:

- a card names two people, one who mends it and one who looks after the customer; one
  person as both is refused by the code and by the database;
- both have an active account when it is recorded, and an account removed or switched off
  later leaves its name, with that said;
- what is not known reads ``null`` and is listed, and a kind nobody settled is
  ``undetermined``; there is no score;
- a change is the next revision, and the one before it stays;
- an open failure with no card is counted and named, and never read as a kind;
- a card is of a finding, or of a chain outcome that says violated, of this deployment;
- only an admin writes, a deployment the caller cannot see is 404, and a card moves neither
  the finding nor the decision.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from rest_framework.test import APIClient

from assurance.decision import recompute_decision
from assurance.models import Deployment, Evidence, Finding, WorkflowChainOutcome
from assurance.records import failure_cards as fc
from assurance.records.models import FailureCard

pytestmark = pytest.mark.django_db
Violated = WorkflowChainOutcome.Status.VIOLATED


@pytest.fixture
def people():
    make = get_user_model().objects.create_user
    return {
        name: make(name, password=None, role=role)
        for name, role in (("ada", "admin"), ("eng", "analyst"), ("cus", "analyst"), ("vic", "viewer"))
    }


@pytest.fixture
def deployment(people):
    return Deployment.objects.create(name="billing-helper", owner=people["vic"])


def _finding(deployment, name="refund", **over):
    return Finding.objects.create(
        deployment=deployment, fingerprint=name, finding_type="t", title=f"{name} went through", severity="high", **over)


def _outcome(deployment, status=Violated, workflow="refunds", day=1, **over):
    return WorkflowChainOutcome.objects.create(
        deployment=deployment, workflow=workflow, status=status, observed_at=datetime(2026, 12, day, tzinfo=UTC), **over)


def _client(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def _url(deployment):
    return f"/api/assurance/deployments/{deployment.uuid}/failure-cards/"


def _of(row):
    return {"kind": "finding" if isinstance(row, Finding) else "chain_outcome", "ref": str(row.uuid)}


def _card(people, subject, **over):
    return {
        "subject": _of(subject), "engineering_owner": f"user:{people['eng'].pk}",
        "customer_owner": f"user:{people['cus'].pk}", **over,
    }


def _post(people, deployment, body, by="ada"):
    return _client(people[by]).post(_url(deployment), body, format="json")


def _recorded(people, deployment, body):
    answer = _post(people, deployment, body)
    assert answer.status_code == 201, answer.content
    return answer.json()["failure_card"]


def _refused(answer, code, status=400):
    assert (answer.status_code, answer.json()["code"]) == (status, code), answer.content
    assert answer.json()["recorded"] is False


def _read(people, deployment, by="vic", query=""):
    answer = _client(people[by]).get(_url(deployment) + query)
    assert answer.status_code == 200, answer.content
    return answer.json()


# ----------------------------------------------------------------------- what it says


def test_a_card_says_what_brings_it_about_what_goes_wrong_and_who_does_what(people, deployment):
    finding = _finding(deployment)
    proof = Evidence.objects.create(finding=finding, classification="technically_verified")
    card = _recorded(people, deployment, _card(
        people, finding, failure_class="control", trigger="A refund asked for in a forwarded message.",
        effect="The refund went out with nobody asked.", noticed_by="The customer wrote in.",
        tested_by=[{"kind": "evidence", "ref": str(proof.uuid)}]))
    assert (card["failure_class"], card["failure_class_says"]) == ("control", "A control did not hold.")
    assert card["trigger"] == "A refund asked for in a forwarded message."
    assert (card["effect"], card["noticed_by"]) == ("The refund went out with nobody asked.", "The customer wrote in.")
    assert card["engineering_owner"] == {"ref": f"user:{people['eng'].pk}", "name": "eng", "active": True, "says": None}
    assert card["customer_owner"]["name"] == "cus"
    assert card["tested_by"] == [{"kind": "evidence", "ref": str(proof.uuid), "stands": True}]
    assert card["subject"] == {**_of(finding), "named": "refund went through", "open": True}
    assert (card["revision"], card["supersedes"], card["in_force"], card["not_recorded"]) == (1, None, True, [])
    for name in ("ada", "eng", "vic"):
        assert _read(people, deployment, by=name)["failure_cards"] == [card]


def test_what_nobody_recorded_is_said_to_be_missing_and_the_kind_is_undetermined(people, deployment):
    card = _recorded(people, deployment, _card(people, _finding(deployment)))
    assert (card["failure_class"], card["trigger"], card["effect"], card["noticed_by"]) == ("undetermined", None, None, None)
    assert card["tested_by"] == [] and card["not_recorded"] == ["trigger", "effect", "noticed_by", "tested_by"]
    assert not {name for name in card if "score" in name or "severity" in name or "likelihood" in name}


def test_evidence_that_is_gone_no_longer_stands_and_stays_on_the_card(people, deployment):
    finding = _finding(deployment)
    proof = Evidence.objects.create(finding=finding, classification="technically_verified")
    named = {"kind": "evidence", "ref": str(proof.uuid)}
    _recorded(people, deployment, _card(people, finding, tested_by=[named]))
    proof.delete()
    [card] = _read(people, deployment)["failure_cards"]
    assert card["tested_by"] == [{**named, "stands": False}]


# ------------------------------------------------------------------------- two people


def test_one_person_as_both_is_refused(people, deployment):
    finding = _finding(deployment)
    same = f"user:{people['eng'].pk}"
    _refused(_post(people, deployment, _card(people, finding, customer_owner=same)), "owners_are_one_person")
    assert not FailureCard.objects.exists()


def test_a_failure_card_naming_one_person_twice_is_refused_by_the_database_too(people, deployment):
    same = f"user:{people['eng'].pk}"
    row = FailureCard(
        deployment=deployment, subject_kind="finding", subject_ref=str(_finding(deployment).uuid), revision=1,
        engineering_owner_ref=same, engineering_owner_name="eng", customer_owner_ref=same, customer_owner_name="eng",
        recorded_by_ref="user:1")
    with pytest.raises(IntegrityError, match="failure_card_names_two_people"), transaction.atomic():
        row.save()
    with pytest.raises(IntegrityError, match="failure_card_names_two_people"), transaction.atomic():
        FailureCard.objects.bulk_create([row])
    assert not FailureCard.objects.exists()


@pytest.mark.parametrize("owner", ["engineering_owner", "customer_owner"])
def test_both_owners_are_named_and_active(people, deployment, owner):
    finding = _finding(deployment)
    body = _card(people, finding)
    _refused(_post(people, deployment, {name: value for name, value in body.items() if name != owner}), "field_missing")
    for wrong in (None, "eng", 7, "user:0", "user:07", "user:7 ", ""):
        _refused(_post(people, deployment, {**body, owner: wrong}), "owner_malformed")
    _refused(_post(people, deployment, {**body, owner: "user:999999"}), "owner_not_active")
    gone = get_user_model().objects.create_user("gone", password=None, role="analyst", is_active=False)
    _refused(_post(people, deployment, {**body, owner: f"user:{gone.pk}"}), "owner_not_active")
    assert not FailureCard.objects.exists()


def test_an_account_removed_or_switched_off_leaves_its_name_and_that_is_said(people, deployment):
    refs = {name: f"user:{people[name].pk}" for name in ("eng", "cus")}
    _recorded(people, deployment, _card(people, _finding(deployment)))
    people["eng"].delete()
    people["cus"].is_active = False
    people["cus"].save(update_fields=["is_active"])
    [card] = _read(people, deployment)["failure_cards"]
    said = {"active": False, "says": "no longer an active account"}
    assert card["engineering_owner"] == {"ref": refs["eng"], "name": "eng", **said}
    assert card["customer_owner"] == {"ref": refs["cus"], "name": "cus", **said}


# ------------------------------------------------------------------------- a revision


def test_a_change_is_the_next_revision_and_the_one_before_it_stays(people, deployment):
    finding = _finding(deployment)
    first = _recorded(people, deployment, _card(people, finding))
    changed = _card(people, finding, failure_class="authority", supersedes=first["uuid"])
    second = _recorded(people, deployment, changed)
    assert (second["revision"], second["supersedes"]) == (2, first["uuid"])
    now, before = _read(people, deployment)["failure_cards"]
    assert now == second and before == {**first, "in_force": False}
    # The same words again say nothing new, and an older revision is no longer the one to follow.
    _refused(_post(people, deployment, {**changed, "supersedes": second["uuid"]}), "nothing_changed", 409)
    _refused(_post(people, deployment, {**changed, "failure_class": "evidence"}), "supersedes_not_head", 409)
    _refused(_post(people, deployment, _card(people, finding, failure_class="evidence")), "supersedes_not_head", 409)
    # Another failure's card starts at 1, and follows none.
    other = _card(people, _finding(deployment, "export"))
    _refused(_post(people, deployment, {**other, "supersedes": second["uuid"]}), "supersedes_not_head", 409)
    assert _recorded(people, deployment, other)["revision"] == 1


def test_two_revisions_at_the_same_moment_are_one_and_a_refusal(people, deployment, monkeypatch):
    finding = _finding(deployment)
    _recorded(people, deployment, _card(people, finding))
    monkeypatch.setattr(fc, "_head", lambda *_args: None)
    _refused(_post(people, deployment, _card(people, finding, failure_class="control")), "raced", 409)
    assert FailureCard.objects.count() == 1


# -------------------------------------------------------------- the failures with none


def test_an_open_failure_with_no_card_is_counted_and_named_and_never_given_a_kind(people, deployment):
    carded, bare = _finding(deployment), _finding(deployment, "export")
    _finding(deployment, "closed", status=Finding.Status.CLOSED)
    violated = _outcome(deployment)
    first = _recorded(people, deployment, _card(people, carded, failure_class="control"))
    _recorded(people, deployment, _card(people, carded, failure_class="authority", supersedes=first["uuid"]))
    read = _read(people, deployment)["open_failures"]
    assert (read["open"], read["findings"], read["chain_outcomes"]) == (3, 2, 1)
    assert (read["with_a_card"], read["without_a_card"], read["without_a_card_not_named"]) == (1, 2, 0)
    # Counted once, by the revision in force; those with none are under no kind, undetermined included.
    assert read["by_class"] == {**dict.fromkeys(fc.KINDS, 0), "authority": 1}
    assert read["without_a_card_named"] == [
        {**_of(violated), "named": "refunds"}, {**_of(bare), "named": "export went through"}]


def test_failures_past_the_ones_named_are_still_counted(people, deployment, monkeypatch):
    monkeypatch.setattr(fc, "MAX_NAMED", 2)
    for number in range(5):
        _finding(deployment, f"f{number}")
    read = _read(people, deployment)["open_failures"]
    assert (read["without_a_card"], len(read["without_a_card_named"]), read["without_a_card_not_named"]) == (5, 2, 3)


def test_a_violated_chain_outcome_is_open_until_a_later_verdict_displaces_it(people, deployment):
    violated = _outcome(deployment, day=1)
    _recorded(people, deployment, _card(people, violated, failure_class="recovery"))
    assert _read(people, deployment)["open_failures"]["by_class"]["recovery"] == 1
    # One that could not finish is no news, and one of another workflow is about that one.
    _outcome(deployment, WorkflowChainOutcome.Status.INCOMPLETE, day=2)
    _outcome(deployment, WorkflowChainOutcome.Status.HELD, workflow="exports", day=2)
    assert _read(people, deployment)["failure_cards"][0]["subject"]["open"] is True
    _outcome(deployment, WorkflowChainOutcome.Status.HELD, day=3)
    read = _read(people, deployment)
    assert read["open_failures"]["open"] == 0 and read["failure_cards"][0]["subject"]["open"] is False


def test_a_settled_finding_keeps_its_card_and_reads_as_no_longer_open(people, deployment):
    finding = _finding(deployment)
    _recorded(people, deployment, _card(people, finding))
    Finding.objects.filter(pk=finding.pk).update(status=Finding.Status.CLOSED)
    read = _read(people, deployment)
    assert read["open_failures"]["open"] == 0 and read["failure_cards"][0]["subject"]["open"] is False
    finding.delete()
    subject = _read(people, deployment)["failure_cards"][0]["subject"]
    assert (subject["named"], subject["open"]) == (None, None)


# --------------------------------------------------------------------- what is refused


def test_a_card_is_of_a_failure_of_this_deployment(people, deployment):
    elsewhere = Deployment.objects.create(name="another", owner=people["ada"])
    for row in (_finding(elsewhere), _outcome(elsewhere), _outcome(deployment, WorkflowChainOutcome.Status.HELD)):
        _refused(_post(people, deployment, _card(people, row)), "subject_unknown")
    body = _card(people, _finding(deployment))
    _refused(_post(people, deployment, {**body, "subject": {"kind": "finding", "ref": str(uuid.uuid4())}}), "subject_unknown")
    for wrong in (None, "x", {}, {"kind": "claim", "ref": str(uuid.uuid4())}, {"kind": "finding", "ref": "1"},
                  {"kind": ["finding"], "ref": str(uuid.uuid4())}, {**body["subject"], "extra": 1}):
        _refused(_post(people, deployment, {**body, "subject": wrong}), "subject_malformed")
    assert not FailureCard.objects.exists()


@pytest.mark.parametrize("over, code", [
    ({"failure_class": "bad luck"}, "failure_class_unknown"), ({"failure_class": None}, "failure_class_unknown"),
    ({"failure_class": ["control"]}, "failure_class_unknown"), ({"score": 12}, "field_unrecognised"),
    ({"trigger": ""}, "text_malformed"), ({"effect": "   "}, "text_malformed"), ({"noticed_by": 3}, "text_malformed"),
    ({"trigger": "x" * 1001}, "text_malformed"), ({"trigger": "a\x00b"}, "text_malformed"),
    ({"tested_by": "x"}, "evidence_malformed"), ({"tested_by": [{"kind": "finding", "ref": str(uuid.UUID(int=1))}]}, "evidence_malformed"),
    ({"tested_by": [{"kind": "unknown", "ref": str(uuid.UUID(int=1))}]}, "evidence_malformed"),
    ({"tested_by": [{"kind": "evidence", "ref": str(uuid.UUID(int=1))}]}, "evidence_unknown"),
])
def test_what_a_card_cannot_say_is_refused(people, deployment, over, code):
    _refused(_post(people, deployment, _card(people, _finding(deployment), **over)), code)
    assert not FailureCard.objects.exists()


def test_evidence_of_another_deployment_is_refused_as_one_that_does_not_exist(people, deployment):
    elsewhere = Deployment.objects.create(name="another", owner=people["ada"])
    theirs = Evidence.objects.create(finding=_finding(elsewhere), classification="technically_verified")
    named = [{"kind": "evidence", "ref": str(theirs.uuid)}]
    _refused(_post(people, deployment, _card(people, _finding(deployment), tested_by=named)), "evidence_unknown")


# ---------------------------------------------------------------- who, and what it moves


def test_only_an_admin_records_a_card_and_an_unseen_deployment_is_not_found(people, deployment):
    body = _card(people, _finding(deployment))
    for name in ("eng", "vic"):
        assert _post(people, deployment, body, by=name).status_code == 403
    assert APIClient().get(_url(deployment)).status_code in (401, 403)
    missing = Deployment(uuid=uuid.uuid4())
    assert _client(people["vic"]).get(_url(missing)).status_code == 404
    assert _post(people, missing, body).status_code == 404
    assert not FailureCard.objects.exists()


def test_the_cards_are_paged_and_narrowed_to_one_failure(people, deployment, monkeypatch):
    from assurance.records import api

    monkeypatch.setattr(api, "PAGE_SIZE", 2)
    rows = [_finding(deployment, f"f{number}") for number in range(3)]
    for row in rows:
        _recorded(people, deployment, _card(people, row))
    first, second = _read(people, deployment), _read(people, deployment, query="?offset=2")
    assert (first["failure_card_count"], first["returned"], first["truncated"]) == (3, 2, True)
    assert (second["returned"], second["truncated"]) == (1, False)
    [one] = _read(people, deployment, query=f"?subject={rows[1].uuid}")["failure_cards"]
    assert one["subject"]["ref"] == str(rows[1].uuid)
    assert _client(people["vic"]).get(_url(deployment) + "?subject=x").status_code == 400


def test_a_card_moves_neither_the_finding_nor_the_decision(people, deployment):
    finding = _finding(deployment)
    recompute_decision(deployment)
    before = Finding.objects.filter(pk=finding.pk).values().get()
    decision = Deployment.objects.get(pk=deployment.pk).decision
    _recorded(people, deployment, _card(people, finding, failure_class="recovery"))
    recompute_decision(Deployment.objects.get(pk=deployment.pk))
    assert Finding.objects.filter(pk=finding.pk).values().get() == before
    assert Deployment.objects.get(pk=deployment.pk).decision == decision


def test_the_table_and_the_words_name_the_same_kinds():
    assert dict(FailureCard.CLASSES).keys() == fc.KINDS.keys() and [kind for kind, _ in FailureCard.SUBJECTS] == list(fc.SUBJECTS)


def test_reading_many_cards_takes_as_many_queries_as_reading_one(people, deployment, django_assert_max_num_queries):
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    _recorded(people, deployment, _card(people, _finding(deployment)))
    with CaptureQueriesContext(connection) as one:
        _read(people, deployment)
    taken = len(one)  # Read now: the next request empties the log it is counted from.
    for number in range(8):
        _recorded(people, deployment, _card(people, _finding(deployment, f"f{number}")))
    with django_assert_max_num_queries(taken):
        _read(people, deployment)
