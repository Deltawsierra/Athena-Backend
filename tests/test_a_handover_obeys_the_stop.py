"""Stopped, or not known: nothing goes out, nothing comes in, nothing is taken on. And no stop reads,
waits for or knows of the handovers."""

import re
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest
from django.core.management import call_command
from django.db import OperationalError
from django.utils import timezone
from mythos_core import outcome as oc

from assurance.decision import recompute_decision
from assurance.handovers import gate, views
from pentest.models import Engagement
from tests.the_other_side import client, joined, own_engine

pytestmark = pytest.mark.django_db
__all__ = ["joined", "own_engine"]


def _engagement(system, **to):
    row = Engagement.objects.get(pk=system.engagement.pk)
    for name, value in to.items():
        setattr(row, name, value)
    row.save()


def _pause(system, paused):
    recompute_decision(system.deployment, paused=paused)


#: What means here that this system's work is stopped, and what ends it. Then what is not known.
STOPS = {
    "the engine is stood down": (lambda s, e: e.says(state="stood_down"), lambda s, e: e.says(), True),
    "the engine holds itself": (lambda s, e: e.says(held=True), lambda s, e: e.says(), True),
    "the engagement is withdrawn": (
        lambda s, e: _engagement(s, status="cancelled"), lambda s, e: _engagement(s, status="running"), True),
    "its window is over": (
        lambda s, e: _engagement(s, testing_window_end=timezone.now() - timedelta(minutes=1)),
        lambda s, e: _engagement(s, testing_window_end=timezone.now() + timedelta(days=1)), True),
    "the system is paused": (lambda s, e: _pause(s, True), lambda s, e: _pause(s, False), True),
    "the engine does not answer": (lambda s, e: e.says(code=503), lambda s, e: e.says(), None),
    "the engine has no governor": (lambda s, e: e.says(enabled=False, state=None), lambda s, e: e.says(), None),
}


@pytest.mark.parametrize("name", STOPS)
def test_stopped_or_not_known_lets_nothing_out_and_takes_nothing_on(joined, own_engine, name):
    stop, lift, stopped = STOPS[name]
    northwind = joined["northwind"]
    side, finding = northwind.side, northwind.finding()
    result = side.keep("s-1", timezone.now() - timedelta(hours=1), oc.VIOLATED)
    came = side.got_through(result, timezone.now() - timedelta(hours=1))
    call_command("fetch_handovers")
    ours = next(one["handover"] for one in northwind.get()["threads"] if one["finding"] == str(finding.uuid))
    northwind.hand_over(ours)
    waiting = northwind.thread(came)
    assert waiting["may"]["take_on"]

    stop(northwind, own_engine)
    asked = side.asked
    with pytest.raises(SystemExit):
        call_command("fetch_handovers")
    assert side.asked == asked and side.fetch() == []
    said = northwind.step(came, "take-on", 409, document=waiting["documents"][0]["document"])
    assert said["stopped"] is stopped and northwind.get()["stopped"] is stopped
    lift(northwind, own_engine)
    # Lifting revives no yes. That it was not known for a while ends none.
    assert len(side.fetch()) == (0 if stopped else 1)


@pytest.mark.parametrize("name", ["the engagement is withdrawn", "its window is over", "the system is paused"])
def test_a_stop_that_came_and_went_between_two_looks_ends_every_open_yes(joined, own_engine, name):
    stop, lift, _ = STOPS[name]
    northwind = joined["northwind"]
    northwind.finding()
    call_command("fetch_handovers")
    number = northwind.get()["threads"][0]["handover"]
    northwind.hand_over(number)
    stop(northwind, own_engine)
    lift(northwind, own_engine)
    assert northwind.side.fetch() == [] and northwind.thread(number)["state"] == "ended_by_a_stop"
    northwind.hand_over(number)
    assert len(northwind.side.fetch()) == 1


def test_a_step_that_is_written_never_reads_as_not_done(joined, monkeypatch):
    northwind = joined["northwind"]
    northwind.finding()
    call_command("fetch_handovers")
    number = northwind.get()["threads"][0]["handover"]
    draft = northwind.get(f"{number}/words/")["draft"]
    with monkeypatch.context() as broken:

        def silent(*_args):
            raise OperationalError("the disk is full")

        broken.setattr(views.HandoversView, "shown", silent)
        said = northwind.step(number, "hand-over", 201, draft=draft)
        assert said["thread"] is None and "it was done" in said["detail"]
        # A read that fails did nothing, and may say so.
        assert "nothing was done" in northwind.get(f"{number}/", 503)["detail"]
    assert northwind.thread(number)["state"] == "ready", "it was written, once"


@pytest.mark.django_db(transaction=True)
def test_every_stop_goes_while_every_route_here_hangs(joined, monkeypatch, django_user_model):
    northwind = joined["northwind"]
    admin = client(django_user_model.objects.create_user("ada", password=None, role="admin"))
    go_on, inside, answers = threading.Event(), [], []

    def hangs(deployment):
        inside.append(deployment)
        go_on.wait(30)
        return gate.Asked(None, why="it hung")

    monkeypatch.setattr(gate, "ask", hangs)

    def call():
        from django.db import connection

        try:
            answers.append(northwind.client.get(northwind.root).status_code)
        finally:
            connection.close()

    callers = [threading.Thread(target=call) for _ in range(8)]
    try:
        for one in callers:
            one.start()
        until = time.monotonic() + 20
        while (len(answers) < 6 or len(inside) < 2) and time.monotonic() < until:
            time.sleep(0.01)
        # Two of the eight threads of a process are held, and the others were told so at once.
        assert (len(inside), answers) == (2, [503] * 6)
        order = {"action": "terminate", "engine_id": "engine-1", "reason": "a test"}
        assert admin.post("/api/failsafe/commands/", order, format="json").status_code == 201
        paused = admin.post(
            f"/api/assurance/deployments/{northwind.deployment.uuid}/recompute/", {"paused": True}, format="json")
        assert paused.status_code == 200, paused.content
        withdrawn = admin.patch(
            f"/api/pentest/engagements/{northwind.engagement.pk}/", {"status": "cancelled"}, format="json")
        assert withdrawn.status_code == 200, withdrawn.content
        stopped = admin.post(f"/api/pentest/scans/{northwind.scan.uuid}/stop/", {}, format="json")
        assert stopped.status_code in (200, 202, 409), stopped.content
        assert answers == [503] * 6
    finally:
        go_on.set()
        for one in callers:
            one.join()


def test_nothing_a_stop_runs_through_names_the_handovers():
    """The settings, the list of routes and the answer of the decision name them, and nothing else does."""
    root = Path(__file__).resolve().parent.parent
    named = set()
    for folder in ("safety", "failsafe", "accounts", "pentest", "audit", "ai_engine", "assurance", "detection", "deployment"):
        for file in (root / folder).rglob("*.py"):
            where = file.relative_to(root).as_posix()
            if not where.startswith("assurance/handovers/") and re.search(
                    r"(from|import)\s+\S*\bhandovers\b", file.read_text("utf-8")):
                named.add(where)
    # The reader of signed results asks for a pair only inside the reading of one signed for another name.
    assert named == {"assurance/views.py", "assurance/achilles_results.py"}
    for where in named:
        text = (root / where).read_text("utf-8")
        assert not re.search(r"^(from|import)\s+\S*\bhandovers\b", text, re.MULTILINE), where
