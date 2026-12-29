"""One request says of each deployment its state and since when, its changes, and what waits for a
person. A cut is said, what could not be read is "not known", and no stop reads any of it."""

from __future__ import annotations

import ast
from datetime import timedelta
from pathlib import Path
from unittest import mock

import pytest
from django.db import OperationalError
from django.db.models import Exists, OuterRef
from django.utils import timezone

from assurance.decision import recompute_decision
from assurance.models import DecisionTransition, Deployment, WorkflowChainOutcome
from assurance.revision import logged_head
from assurance.watching import last_hours, waits
from assurance.watching.models import HeardSpan, WatchersExpected

pytestmark = pytest.mark.django_db
ROOT = Path(__file__).resolve().parent.parent


def _all():
    """What the route gives an administrator, from the same rows."""
    outcomes = Exists(WorkflowChainOutcome.objects.filter(deployment=OuterRef("pk")))
    return last_hours.last_hours(Deployment.objects.annotate(has_chain_outcomes=outcomes, **logged_head()))


def test_the_state_its_beginning_its_changes_and_the_pause_that_waits():
    shop = Deployment.objects.create(name="shop")
    recompute_decision(shop, paused=False)
    recompute_decision(shop, paused=True)
    one = _all()["deployments"][0]
    newest = DecisionTransition.objects.filter(deployment=shop).order_by("-revision").first()
    assert one["state"] == {
        "known": True, "decision": "paused", "label": "Deployment paused", "since": newest.created_at.isoformat()}
    assert one["changes"][-1] == {"at": newest.created_at.isoformat(), "from": newest.from_decision or None, "to": "paused"}
    assert one["waits"]["answer"] == "yes"
    assert [(r["reason"], r["go_to"]) for r in one["waits"]["reasons"]] == [("paused", "decision")]


def test_a_cut_is_said_and_leaves_out_no_pause(monkeypatch):
    monkeypatch.setattr(last_hours, "DEPLOYMENTS_AT_MOST", 2)
    paused = Deployment.objects.create(name="paused")
    recompute_decision(paused, paused=True)
    for number in range(3):
        Deployment.objects.create(name=f"later {number}")
    said = _all()
    assert (said["count"], said["cut"], len(said["deployments"])) == (4, True, 2)
    assert said["cut_says"].startswith("2 more") and said["deployments"][0]["name"] == "paused"


def test_a_pause_that_stands_in_the_log_alone_is_left_out_by_no_cut(monkeypatch):
    monkeypatch.setattr(last_hours, "DEPLOYMENTS_AT_MOST", 2)
    held = Deployment.objects.create(name="held")
    recompute_decision(held, paused=False)
    held.refresh_from_db()
    DecisionTransition.objects.create(
        deployment=held, revision=held.decision_revision + 1, from_decision=held.decision or "", to_decision="paused")
    for number in range(3):
        Deployment.objects.create(name=f"later {number}")
    first = _all()["deployments"][0]
    assert (first["name"], first["state"]["decision"]) == ("held", "paused")


def test_what_was_too_much_to_read_is_not_known(monkeypatch):
    from assurance.watching import heard

    monkeypatch.setattr(last_hours, "ROWS_AT_MOST", 1)
    shop, now = Deployment.objects.create(name="shop"), timezone.now()
    for hours in (9, 6, 3):
        heard.hear(shop.pk, "camera", now - timedelta(hours=hours))
    (camera,) = _all()["deployments"][0]["watchers"]
    assert camera["pieces"][0]["state"] == "not_known" and camera["now"] == "not_expected"


def test_a_place_that_cannot_be_read_is_never_nothing(monkeypatch):
    shop = Deployment.objects.create(name="shop")
    states = {shop.pk: (True, "ready")}
    assert waits.of(states)[shop.pk]["answer"] == "nothing_found"
    broken = mock.Mock(side_effect=OperationalError("no such table"))
    monkeypatch.setattr(waits, "_LOOKS", (("legal_review_open", broken),))
    assert waits.of(states)[shop.pk] == {"answer": "not_known", "reasons": [], "not_read": ["legal_review_open"]}
    assert waits.of({shop.pk: (False, None)})[shop.pk]["not_read"] == ["state", "legal_review_open"]


def test_many_deployments_cost_no_more_questions_each(django_assert_max_num_queries):
    for number in range(12):
        Deployment.objects.create(name=str(number))
    with django_assert_max_num_queries(16) as asked:
        _all()
    assert all(query["sql"].lstrip().upper().startswith("SELECT") for query in asked.captured_queries)


def test_no_stop_and_no_decision_imports_it():
    """And a row written here holds no lock on the deployment that a pause writes."""
    assert not any(model._meta.get_field("deployment").db_constraint for model in (HeardSpan, WatchersExpected))
    paths = [
        *(ROOT / "safety").glob("*.py"), *(ROOT / "failsafe").glob("*.py"), *(ROOT / "pentest").glob("*.py"),
        ROOT / "assurance" / "decision.py", ROOT / "assurance" / "revision.py", ROOT / "accounts" / "views.py",
    ]
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom):
                assert "watching" not in (node.module or "").split("."), path.name
                assert "watching" not in [alias.name for alias in node.names], path.name
