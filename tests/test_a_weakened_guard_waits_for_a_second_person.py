"""A guard somebody turned off, lowered or paused stays on the list until somebody else has looked or put it back;
the change itself waits for nobody."""

from __future__ import annotations

from uuid import uuid4

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone

from accounts.models import RoleGrant
from assurance.weakened import acts
from assurance.weakened.models import WeakenedGuardSeen
from audit import gateway_record as gr
from failsafe.models import FailsafeCommand
from safety.models import GatewayModeChange
from tests.test_a_scan_may_do_what_its_permissions_say import World

pytestmark = pytest.mark.django_db
LIST, SEEN = "assurance/weakened-guards/", "assurance/weakened-guards/seen/"


class Listed(World):
    def waiting(self, who=None):
        return self.ask(who or self.boss, "get", LIST).json()["waiting"]

    def seen(self, entry, who):
        return self.ask(who, "post", SEEN, {"id": entry["id"]})

    def tell(self, act, who=None, **more):
        return self.ask(who or self.boss, "post", LIST, {"change": str(uuid4()), "act": act, **more})


@pytest.fixture
def world(monkeypatch):
    return Listed(monkeypatch)


def test_a_permission_turned_on_is_in_force_at_once_and_waits_for_another_person(world):
    assert world.waiting() == []
    assert world.default("email_report", on=True, why="They asked").json()["permissions"]
    (one,) = world.waiting()
    assert (one["by"], one["why"], one["needs"], one["yours"], one["page"]) == (["admin-1"], "They asked", 1, True, "/permissions")
    assert world.seen(one, world.boss).json()["code"] == "you_did_it" and world.waiting()
    assert world.ask(world.viewer, "get", LIST).status_code == 403 and world.seen(one, world.viewer).status_code == 403
    assert world.seen(one, world.analyst).status_code == 201 and world.waiting() == []
    # Turned off is no entry, and turned on again is one of its own.
    world.default("email_report", on=False)
    world.default("email_report", on=True, why="Again")
    assert len(world.waiting()) == 1


def test_whoever_did_it_does_not_close_it_by_putting_it_back_and_another_person_does(world):
    world.default("open_tickets", on=True, why="x")
    world.default("open_tickets", on=False)
    assert len(world.waiting()) == 1
    other = get_user_model().objects.create_user("admin-2", password=None, role="admin")
    world.default("open_tickets", on=True, why="y")
    assert len(world.waiting()) == 2
    world.default("open_tickets", who=other, on=False)
    page = world.ask(world.boss, "get", LIST).json()
    assert page["waiting"] == [] and page["over"][0]["put_back"]["by"] == ["admin-2"]


def test_the_gateway_an_engine_put_back_to_work_and_a_new_administrator_are_on_it(world):
    GatewayModeChange.objects.create(before=gr.ENFORCING, mode=gr.SHADOW, why="turned_off", by_pk=world.boss.pk, by_username="admin-1")
    GatewayModeChange.objects.create(before=gr.ENFORCING, mode=gr.SHADOW, why="setting")
    GatewayModeChange.objects.create(before=gr.ENFORCING, mode=gr.SHADOW, why="expired")
    for signers in (["admin-1"], ["admin-1", "admin-2"]):
        FailsafeCommand.objects.create(
            engine_id="engine-1", action="resume", nonce=str(uuid4()), issued_at="", expires_at="", ready_at=timezone.now(),
            signatures=[{"submitted_by": name} for name in signers])
    RoleGrant.record(get_user_model().objects.create_user("admin-3", password=None, role="admin"), world.boss)
    waiting = {one["id"].split(":")[0] + str(len(one["by"])): one for one in world.waiting()}
    assert set(waiting) == {"gateway1", "gateway0", "failsafe1", "role2"}
    assert world.seen(waiting["failsafe1"], world.boss).status_code == 409
    # Whoever was made an administrator is no second person for it.
    new = get_user_model().objects.get(username="admin-3")
    assert world.seen(waiting["role2"], new).json()["code"] == "you_did_it"
    # Nobody knows who did it: two different people look.
    assert world.seen(waiting["gateway0"], world.boss).status_code == 201
    assert world.seen(waiting["gateway0"], world.boss).json()["code"] == "seen_already"
    assert waiting["gateway0"]["id"] in [one["id"] for one in world.waiting()]
    world.seen(waiting["gateway0"], world.analyst)
    assert waiting["gateway0"]["id"] not in [one["id"] for one in world.waiting()]


def test_a_console_tells_what_it_did_once_and_a_change_from_before_the_list_is_not_on_it(world, monkeypatch):
    told = {"change": str(uuid4()), "act": "kill_switch_let_go"}
    assert world.ask(world.boss, "post", LIST, told).status_code == 201
    assert world.ask(world.boss, "post", LIST, told).json() == {"stored": True, "again": True}
    assert world.tell("made_up").status_code == 400
    world.tell("detector_off", subject="4", detail="Phishing")
    assert [one["detail"] for one in world.waiting()] == ["", "Phishing"] and acts.began() < timezone.now()
    world.tell("detector_on", world.analyst, subject="4")
    (left,) = world.waiting()
    with pytest.raises(ValueError):
        WeakenedGuardSeen.objects.create(entry=left["id"], by_ref="user:0").delete()
    monkeypatch.setattr(acts, "began", lambda: timezone.now())
    assert world.waiting() == []
