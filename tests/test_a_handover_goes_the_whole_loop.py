"""One thread between this service and a stand-in for the other side, over both wires: from the first
document to closed, once from each side, with a stop in the middle of each. Closed changes no finding
and no release, and what the other side's word rests on is compared with what is here."""

from datetime import timedelta

import pytest
from django.core.management import call_command
from django.forms.models import model_to_dict
from django.utils import timezone
from mythos_core import outcome as oc

from assurance.handovers.models import KeptResult, Piece, Refusal, Row
from assurance.models import Finding
from tests.the_other_side import CASE, HOST, TASK, client, joined, own_engine

pytestmark = pytest.mark.django_db
__all__ = ["joined", "own_engine"]


def _ago(**units):
    return timezone.now() - timedelta(**units)


def _decision(system):
    answer = system.client.get(f"/api/assurance/deployments/{system.deployment.uuid}/decision-support/")
    assert answer.status_code == 200, answer.content
    said = answer.json()
    return said.pop("got_through_elsewhere"), said


def test_from_a_weak_spot_to_closed_with_a_stop_in_the_middle(joined, own_engine):
    northwind = joined["northwind"]
    side, finding = northwind.side, northwind.finding()
    call_command("fetch_handovers")
    call_command("fetch_handovers")
    (listed,) = northwind.get()["threads"]  # the service wrote one draft by itself, and it leaves nothing
    number = listed["handover"]
    assert (listed["state"], listed["strength"], listed["yes"]) == ("draft", "stated", None)
    assert side.fetch() == []
    words = northwind.get(f"{number}/words/")
    assert "Severity: high" in words["words"] and finding.title in words["rests_on"]["words"][0]
    for private in (finding.title, HOST, northwind.deployment.name):
        assert private not in str(words["as_it_stands"])
    northwind.hand_over(number)

    # The engagement is withdrawn and set running again before anybody here looks. That ends the yes.
    patch = client(northwind.analyst.__class__.objects.create_user("ada", password=None, role="admin")).patch
    for status in ("paused", "running"):
        assert patch(f"/api/pentest/engagements/{northwind.engagement.pk}/", {"status": status}).status_code == 200
    assert side.fetch() == []
    assert (northwind.thread(number)["state"], northwind.thread(number)["may"]["hand_over"]) == ("ended_by_a_stop", True)
    own_engine.says(state="paused")
    assert northwind.hand_over(number, 409)["stopped"] is True
    own_engine.says()
    northwind.hand_over(number)
    (weak_spot,) = side.fetch()
    assert (weak_spot["ref"], weak_spot["source"], weak_spot["kind"]) == (
        str(finding.uuid), "permission", "permission_not_checked")

    first = side.keep("s-501", _ago(hours=2, minutes=30), oc.VIOLATED)
    side.tried(number, "got_through", _ago(hours=2, minutes=30), first)
    call_command("fetch_handovers")
    thread = northwind.thread(number)
    assert (thread["state"], thread["documents"][-1]["result"]["kept_here"]) == ("answered", True)
    beside, decision = _decision(northwind)
    assert (beside["count"], beside["holds_back"], beside["known"]) == (1, False, True) and CASE not in str(beside)

    before = model_to_dict(Finding.objects.get(pk=finding.pk))
    plan = northwind.agreed_plan(finding)
    done = {"way_in": "found", "repair_class": "permission_check_added", "repair_at": _ago(minutes=50).isoformat()}
    northwind.step(number, "answer", 409, **done)  # nobody here took their answer on
    taken = northwind.step(number, "take-on", document=thread["documents"][-1]["document"])["thread"]
    assert taken["how_to_start"].startswith("Nothing was started")
    assert [one["done"] for one in taken["tasks"]] == [True, True]
    northwind.step(number, "answer", 201, **done)
    # Its own engine looks after the draft was written: what the person read is no longer so.
    northwind.own_engine_says(finding, "closed", 40)
    northwind.hand_over(number, 409)
    drafted = northwind.step(number, "answer", 201, **done)["thread"]["draft"]
    assert "own check held" in drafted["sentence"]
    northwind.hand_over(number)
    (checked,) = side.fetch()
    assert (checked["own_check"], checked["plan"], checked["case"]) == ("held", plan["digest"], CASE)

    # Its word that a repair run was of this plan is only a word: the replay handed in here ran another task.
    second = side.keep("s-517", _ago(minutes=20), oc.HELD, first=first["digest"])
    other = northwind.handed_in(finding, plan["digest"], tasks={"another task": "done"})
    side.tried(number, "did_not_get_through", _ago(minutes=20), second, first=first["digest"], plan=plan["digest"], replay=other)
    call_command("fetch_handovers")
    thread = northwind.thread(number)
    assert [one["code"] for one in thread["missing"]] == ["same_plan"]
    assert "other ordinary tasks" in thread["documents"][-1]["plan_here"]["why"]
    assert Piece.objects.count() == 1
    good = northwind.handed_in(finding, plan["digest"], tasks={TASK: "done"})
    northwind.step(number, "take-on", document=thread["documents"][-1]["document"])
    northwind.step(number, "answer", 201, **done)
    northwind.hand_over(number)
    assert len(side.fetch()) == 1
    side.tried(number, "did_not_get_through", _ago(minutes=20), second, first=first["digest"], plan=plan["digest"], replay=good)
    call_command("fetch_handovers")
    thread = northwind.thread(number)
    assert (thread["state"], thread["missing"], thread["documents"][-1]["plan_here"]["same"]) == ("closed", [], True)
    # What it taught, each once: the check was borne out, and the repair held once it was of the plan here.
    assert list(Piece.objects.values_list("name", "worked")) == [("permission", True), ("permission_check_added", True)]

    # Closed closes no finding, moves no decision, and leaves the closing gate as it was.
    assert model_to_dict(Finding.objects.get(pk=finding.pk)) == before
    beside, after = _decision(northwind)
    assert beside["count"] == 0 and after["decision"] == decision["decision"]
    # A scan of this service sees it once more: open again, without anybody writing a word.
    Finding.objects.filter(pk=finding.pk).update(last_seen=timezone.now())
    assert northwind.thread(number)["state"] == "open_again" and _decision(northwind)[0]["count"] == 1
    with pytest.raises(ValueError, match="never deleted"):
        Row.objects.filter(what="fetched").delete()


def test_from_got_through_to_closed_with_a_stop_in_the_middle(joined, own_engine):
    northwind = joined["northwind"]
    side, finding = northwind.side, northwind.finding(severity="low")
    first = side.keep("s-501", _ago(hours=3), oc.VIOLATED)
    number = side.got_through(first, _ago(hours=3))
    call_command("fetch_handovers")
    thread = northwind.thread(number)
    assert (thread["state"], thread["same_system"], thread["finding"]) == ("waiting", "same_system", None)
    opened = thread["documents"][0]["document"]
    assert northwind.step(number, "take-on", document=opened)["thread"]["tasks"][0]["done"] is False
    # A signed stop of the engine that came and went: whoever took it on has to do so again.
    from failsafe.models import FailsafeStopMark

    FailsafeStopMark.objects.create(
        engine_id="engine-1", created_at=timezone.now(), stop_uuid=side.pair, action="pause", last_ready_at=timezone.now())
    assert northwind.thread(number)["state"] == "waiting"
    plan = northwind.agreed_plan(finding)
    done = {
        "way_in": "found", "finding": str(finding.uuid), "repair_class": "permission_check_added",
        "repair_at": _ago(minutes=50).isoformat()}
    northwind.step(number, "answer", 409, **done)
    northwind.step(number, "take-on", document=opened)
    northwind.own_engine_says(finding, "closed", 40)
    northwind.step(number, "answer", 201, **done)
    northwind.hand_over(number)
    (checked,) = side.fetch()
    assert (checked["ref"], checked["repair"], checked["own_check"]) == (str(finding.uuid), "in_place", "held")

    # A result its engine signed for another customer, or under a key nobody here trusts, counts for nothing.
    stranger = side.keep("s-516", _ago(minutes=25), oc.HELD, first=first["digest"], tenant="contoso-test")
    replay = northwind.handed_in(finding, plan["digest"])
    side.tried(number, "did_not_get_through", _ago(minutes=25), stranger, first=first["digest"], plan=plan["digest"], replay=replay)
    call_command("fetch_handovers")
    assert "signed_result" in [one["code"] for one in northwind.thread(number)["missing"]]
    assert [one.code for one in Refusal.objects.all()] == ["result_does_not_hold"]
    newest = northwind.thread(number)["documents"][-1]["document"]
    northwind.step(number, "take-on", document=newest)
    northwind.step(number, "answer", 201, **done)
    northwind.hand_over(number)
    side.fetch()
    second = side.keep("s-517", _ago(minutes=20), oc.HELD, first=first["digest"])
    side.tried(number, "did_not_get_through", _ago(minutes=20), second, first=first["digest"], plan=plan["digest"], replay=replay)
    call_command("fetch_handovers")
    thread = northwind.thread(number)
    assert (thread["state"], thread["missing"]) == ("closed", [])
    assert Finding.objects.get(pk=finding.pk).status == "open"
    kept = KeptResult.objects.values_list("answer", flat=True)
    assert len(kept) == 2 and not any(b"records" in bytes(one) for one in kept)


def test_the_own_check_is_this_services_own_engine_after_the_repair_and_nothing_else(joined):
    from assurance.handovers import ours

    northwind = joined["northwind"]
    finding, since = northwind.finding(), _ago(minutes=60)
    northwind.handed_in(finding, None)  # a replay that stopped everything, made by the other side's runner
    northwind.own_engine_says(finding, "closed", 90)
    assert ours.own_check(finding, since).word == "not_checked"
    northwind.own_engine_says(finding, "closed", 40)
    assert ours.own_check(finding, since).word == "held"
    northwind.own_engine_says(finding, "still_open", 30)
    assert ours.own_check(finding, since).word == "did_not_hold"
