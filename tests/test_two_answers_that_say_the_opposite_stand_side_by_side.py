"""Where the newest word of each side says the opposite of the other's, both are shown, with what would settle it."""

from types import SimpleNamespace

import pytest
from django.core.management import call_command
from mythos_core import handover as ho
from mythos_core import outcome as oc

from assurance.handovers import threads
from tests.test_a_handover_goes_the_whole_loop import _ago
from tests.test_a_handover_goes_the_whole_loop import *  # noqa: F403 - its fixtures

pytestmark = pytest.mark.django_db

T1, T2 = "2026-12-30T10:00:00.000000Z", "2026-12-30T12:00:00.000000Z"
JUST_AFTER = "2026-12-30T10:00:01.000000Z"


def seen(strength="seen"):
    return {"from": "checking", "what": "weak_spot", "strength": strength, "seen_at": T1}


def checked(way_in="found", repair="in_place", own_check="held", repair_at=T1):
    return {"from": "checking", "what": "checked", "way_in": way_in, "repair": repair, "own_check": own_check, "repair_at": repair_at}


def tried(came_to, at=T2):
    return {"from": "trying", "what": "tried", "came_to": came_to, "tried_at": at}


THROUGH, NOT_THROUGH = tried("got_through"), tried("did_not_get_through")
FIRST = {"from": "trying", "what": "got_through", "seen_at": T1}
NOTHING_FOUND = checked("not_found", "none", "not_checked", None)


@pytest.mark.parametrize(("documents", "settles"), [
    ([checked(), THROUGH], "check_again_then_try_again"),
    ([THROUGH, checked()], "check_again_then_try_again"),
    ([FIRST, NOTHING_FOUND], "look_again_by_the_case"),
    ([checked(own_check="did_not_hold"), NOT_THROUGH], "try_it_as_it_was_seen"),
    ([seen(), NOT_THROUGH], "try_it_as_it_was_seen"),
    # What only came one after the other, or is not known, is no disagreement.
    ([FIRST, checked()], None),
    ([checked(), tried("got_through", JUST_AFTER)], None),
    ([checked(repair_at=T2), tried("got_through", T1)], None),
    ([checked(), NOT_THROUGH], None),
    ([NOTHING_FOUND, NOT_THROUGH], None),
    ([seen(), THROUGH], None),
    ([seen("likely"), NOT_THROUGH], None),
    ([checked(), tried("could_not_tell")], None),
    ([checked(own_check="not_checked"), THROUGH], None),
    ([seen(), {**tried("not_tried"), "tried_at": None}], None),
    ([checked(), THROUGH, NOT_THROUGH], None),
    ([checked()], None),
    ([], None),
])
def test_only_words_that_say_the_opposite_are_two_views(monkeypatch, documents, settles):
    monkeypatch.setattr(ho, "sentence", lambda one, names: f"{names[one['from']]}: {one['what']}")
    found = threads.two_views(SimpleNamespace(digest=f"d{n}", document=one) for n, one in enumerate(documents))
    assert (found and found["settles"]) == settles
    if found:
        assert found["settles_says"] == threads.SETTLES[settles]
        assert found["ours"]["says"].startswith("Athena: ") and found["theirs"]["says"].startswith("Achilles: ")


def test_a_repair_that_held_here_and_gave_way_there_is_served_as_both(joined, own_engine):
    northwind = joined["northwind"]
    side, finding = northwind.side, northwind.finding(severity="low")
    first = side.keep("s-601", _ago(hours=3), oc.VIOLATED)
    number = side.got_through(first, _ago(hours=3))
    call_command("fetch_handovers")
    assert northwind.thread(number)["two_views"] is None, "one side alone is no disagreement"
    northwind.step(number, "take-on", document=northwind.thread(number)["documents"][0]["document"])
    plan = northwind.agreed_plan(finding)
    northwind.own_engine_says(finding, "closed", 40)
    northwind.step(number, "answer", 201, way_in="found", finding=str(finding.uuid), repair_class="permission_check_added",
                   repair_at=_ago(minutes=50).isoformat())
    northwind.hand_over(number)
    side.fetch()
    assert northwind.thread(number)["two_views"] is None, "it got through before the repair: that says nothing against it"
    again = side.keep("s-602", _ago(minutes=20), oc.VIOLATED, first=first["digest"])
    side.tried(number, "got_through", _ago(minutes=20), again, first=first["digest"], plan=plan["digest"])
    call_command("fetch_handovers")
    thread = northwind.thread(number)
    both, documents = thread["two_views"], {one["document"]: one for one in thread["documents"]}
    assert both["settles"] == "check_again_then_try_again" and thread["state"] != "closed"
    assert documents[both["ours"]["document"]]["what"] == "checked" and documents[both["theirs"]["document"]]["what"] == "tried"
    assert both["ours"]["says"] == documents[both["ours"]["document"]]["sentence"]
    assert finding.__class__.objects.get(pk=finding.pk).status == "open"
