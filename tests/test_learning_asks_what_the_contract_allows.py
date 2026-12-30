"""What a scan shows is learned from only where the recorded contracts let it be; the word goes with the launch to an
engine that takes it; and no stop reads any of it, waits for it or fails with it."""

from __future__ import annotations

import pytest
from django.db import DatabaseError, connection
from mythos_core import scan_permissions as core

from ai_engine.services import cyberengine_client as engine
from assurance.contracts import learning
from assurance.contracts.models import ContractRecord
from assurance.scan_permissions import rule, signing
from pentest.models import PentestScan
from tests.contracts_made_up import contract
from tests.test_a_launch_carries_its_signed_permissions import RING
from tests.test_a_scan_may_do_what_its_permissions_say import ENGINE, HOST
from tests.test_what_a_recorded_contract_allows import Recorded

pytestmark = pytest.mark.django_db
YES, NO = "patterns_only", "learn_nothing"


@pytest.fixture
def world(monkeypatch, settings, client):
    made = Recorded(monkeypatch, settings)
    made.client = client
    made.understood = {"permissions", "permissions.learning"}
    return made


def _may(host=HOST):
    return learning.of_a_scan(host).on


def _taught(world, sent, launch_id):
    """What an engine that takes the word reads of a set."""
    return core.read_set(
        sent, RING, ships={**rule.SHIPS, "learning": False}, product="athena", customer="northwind", launch_id=launch_id,
        target_host=HOST).permissions["learning"]


def _another(world, name, said=YES):
    assert world.ask(world.boss, "post", "assurance/contracts/", {
        "record": contract(hosts=[f"{name}.invalid"], customer=name, learning=said)}).status_code == 201


def test_only_a_contract_in_force_teaches_others_and_from_three_customers_up(world):
    assert _may() and learning.of_a_scan(HOST).says == "No contract recorded"
    world.record(learning=NO)
    assert not _may()
    world.record(learning=YES, epoch=1)
    assert _may(), "one customer alone teaches nobody but itself"
    assert not _may("unknown.invalid"), "where contracts are recorded, a system without one teaches nothing"
    _another(world, "contoso")
    _another(world, "fabrikam", NO)
    assert not _may() and "2 of the 3" in learning.of_a_scan(HOST).says
    _another(world, "tailspin")
    assert _may() and not _may("fabrikam.invalid")
    world.take_back(customer="contoso", everything=True)
    assert not _may()


def test_the_word_goes_with_the_launch_and_a_taking_back_reaches_the_run(world):
    world.start()
    scan = PentestScan.objects.get()
    assert _taught(world, world.sent[0]["permissions"], scan.launch_key) == core.Decision(True, "default")
    world.record(learning=YES)
    world.start()
    scan = PentestScan.objects.latest("pk")
    assert _taught(world, world.sent[1]["permissions"], scan.launch_key) == core.Decision(True, "customer")
    back = world.take_back(boxes=["learning"]).json()
    assert "/api/memory/learning/freeze" in back["learned_before"]
    newest = world.engine_asks(scan.launch_key, since=1).json()["set"]
    assert _taught(world, newest, scan.launch_key) == core.Decision(False, "order")
    assert world.take_back(boxes=["no_mark"]).json()["learned_before"] is None


def test_an_older_engine_is_sent_what_it_knows_and_the_page_says_that_it_is_not_told(world):
    world.understood = {"permissions"}
    told = lambda: world.ask(world.analyst, "get", "assurance/contracts/").json()["learning"]
    assert told()["says"].startswith("No contract recorded") and "The engine is not told" in told()["engine"]
    world.record(learning=NO)
    world.start()
    assert world.told(world.sent[0]["permissions"], PentestScan.objects.get().launch_key).read
    signing._said, world.understood = None, {"permissions", "permissions.learning"}
    assert told() == {"says": "No recorded customer allows it now, so nothing new is learned. "
                              "A system with no contract recorded teaches nothing.", "engine": None}


@pytest.mark.parametrize("broken", ["the contracts cannot be read", "a taking back fails", "the engine does not answer"])
def test_a_stop_a_pause_and_a_kill_go_as_ever(world, monkeypatch, broken):
    world.record(learning=YES)
    world.start()
    scan, stopped = PentestScan.objects.get(), []

    def abort(client, run, reason=None):
        stopped.append(run)
        if broken == "the engine does not answer":
            raise engine.EngineError("no answer", kind=engine.ENGINE_UNREACHABLE)
        return {"detail": "in force"}

    monkeypatch.setattr(f"{ENGINE}.abort_scan", abort)
    if broken == "the contracts cannot be read":
        with connection.cursor() as cursor:
            cursor.execute("DROP TABLE assurance_contractrecord")
    elif broken == "a taking back fails":
        def fails(*_a, **_k):
            raise DatabaseError("the disk is full")
        monkeypatch.setattr(ContractRecord, "save", fails)
        refused = world.take_back(everything=True)
        assert (refused.status_code, refused.json()["code"]) == (503, "not_stored")
    else:
        def nobody(client):
            raise AssertionError("a taking back asks the engine for nothing")
        monkeypatch.setattr(f"{ENGINE}.understands", nobody)
        assert world.take_back(everything=True).status_code == 201
        assert not _may()

    assert world.ask(world.boss, "post", f"pentest/scans/{scan.uuid}/stop/").status_code in (200, 202)
    assert world.ask(world.boss, "patch", f"pentest/engagements/{world.engagement.pk}/", {"status": "paused"}).status_code == 200
    for action in ("pause", "terminate"):
        assert world.ask(
            world.boss, "post", "failsafe/commands/", {"engine_id": "engine-1", "action": action, "reason": "x"}).status_code == 201
    assert scan.engine_run_id in stopped
