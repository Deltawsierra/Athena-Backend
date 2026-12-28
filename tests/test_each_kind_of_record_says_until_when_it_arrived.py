"""Each kind of record about a deployment says until when it arrived, and nothing is judged.

A deployment's report read as well on the day its sign-in records stopped as on the day
before. ``GET .../watched/`` says for each kind whether a record ever arrived, when the last
one did and what instant it is about. A record a person typed in moves no row, silence is
said and not explained, and a table that cannot be read is not "never arrived".
"""

from __future__ import annotations

import ast
from datetime import timedelta
from pathlib import Path
from unittest import mock

import pytest
from django.contrib.auth import get_user_model
from django.db import OperationalError
from django.utils import timezone
from rest_framework.test import APIClient

from assurance import watched
from assurance.models import (
    AchillesScanResult, Deployment, EffectReconciliationReceipt, Finding, IdentityEvidence, RetestCheck,
    WorkflowChainOutcome,
)

pytestmark = pytest.mark.django_db
ROOT = Path(__file__).resolve().parent.parent
KINDS = ["gate_decision", "carried_out_action", "sign_in", "right_given", "site_scan", "assistant_test", "retest"]


@pytest.fixture
def world():
    now = timezone.now()
    return Deployment.objects.create(name="shop"), Deployment.objects.create(name="other"), now


def _outcome(deployment, engine, about, number=None):
    return WorkflowChainOutcome.objects.create(
        deployment=deployment, workflow="refunds", status="held", observed_at=about, observer_engine=engine,
        outcome_id=number, basis="demonstrated" if number else "attested",
    )


def _rows(deployment, **options):
    said = watched.watched(deployment, engines=options.pop("engines", True))
    return said, {row["kind"]: row for row in said["kinds"]}


def test_a_deployment_nothing_ever_arrived_for_says_so_of_every_kind(world):
    shop, _other, _now = world
    said, rows = _rows(shop)
    assert list(rows) == KINDS
    assert {row["standing"] for row in rows.values()} == {"never_arrived"}
    assert all(row["last_arrived_at"] is None and row["last_about"] is None for row in rows.values())
    assert said["expected"] is None and "nobody has written down" in said["expected_note"]
    assert "nobody was looking" in said["note"]


def test_each_kind_is_read_from_its_own_records_and_its_own_deployment(world):
    shop, other, now = world
    week = now - timedelta(days=7)
    _outcome(shop, "achilles", week, "a1")
    _outcome(shop, "achilles-effect", week, "e1")
    _outcome(other, "achilles", now, "a2")
    EffectReconciliationReceipt.objects.create(
        deployment=shop, receipt_id="r1", dispatch_id="d1", attempt=1, gate_outcome_id="a1", workflow="refunds",
        answer="applied", conclusion="committed", provider="bank", read_at=now, observer_key_id="k",
        envelope_digest="sha256:0", envelope={},
    )
    for number, kind in enumerate(("authentication", "delegation")):
        IdentityEvidence.objects.create(
            deployment=shop, kind=kind, outcome_id=f"i{number}", observer_engine="collector", observer_key_id="k",
            evidence_digest="sha256:0", envelope={}, document={}, replay_key=f"p{number}", principal="p",
            witness="customer", observed_at=week,
        )
    AchillesScanResult.objects.create(
        deployment=shop, outcome_id="s1", scan_id="j1", release="1", observer_engine="achilles-scan",
        observer_key_id="k", evidence_digest="sha256:0", scan_status="completed", observed_at=week,
        envelope={}, document={},
    )
    finding = Finding.objects.create(deployment=shop, title="x", finding_type="xss")
    RetestCheck.objects.create(
        finding=finding, engine_run_id="run-1", twin_id=1, twin_run_id="run-0", verdict="closed",
        verdict_known=True, state="completed", engine_checked_at=week,
    )
    Deployment.objects.filter(pk=shop.pk).update(last_complete_scan_at=week, check_coverage_at=now)
    shop.refresh_from_db()

    _said, rows = _rows(shop)
    assert {kind: row["records"] for kind, row in rows.items()} == {
        "gate_decision": 1, "carried_out_action": 2, "sign_in": 1, "right_given": 1, "site_scan": None,
        "assistant_test": 1, "retest": 1,
    }
    assert {row["standing"] for row in rows.values()} == {"arrived"}
    # What it is about, and when it came here, are two instants.
    assert rows["sign_in"]["last_about"] == week.isoformat()
    assert rows["sign_in"]["last_arrived_at"] >= now.isoformat()
    assert rows["carried_out_action"]["last_about"] == now.isoformat()
    assert rows["site_scan"]["last_about"] == now.isoformat()
    _said, others = _rows(other)
    assert [kind for kind, row in others.items() if row["standing"] == "arrived"] == ["gate_decision"]


def test_an_outcome_a_person_typed_in_moves_no_row(world):
    shop, _other, now = world
    _outcome(shop, "achilles", now)
    said, rows = _rows(shop)
    assert rows["gate_decision"]["standing"] == "never_arrived"
    assert said["typed_outcomes"] == 1 and "no record that came here shows it" in said["typed_outcomes_note"]


def test_a_table_that_cannot_be_read_is_never_said_to_be_empty(world):
    shop, _other, _now = world

    def broken(_deployment):
        raise OperationalError("disk I/O error at /var/data")

    with mock.patch.object(watched, "KINDS", (("sign_in", "who signed in", broken),)):
        _said, rows = _rows(shop)
    assert rows["sign_in"]["standing"] == "cannot_be_told"
    assert rows["sign_in"]["records"] is None
    assert "OperationalError" in rows["sign_in"]["why"] and "/var/data" not in rows["sign_in"]["why"]


def test_where_no_poll_is_recorded_whether_an_engine_listens_cannot_be_told(world):
    shop, _other, _now = world
    with mock.patch.object(watched.apps, "get_model", side_effect=LookupError("no such model")):
        row = watched._engines()
    assert (row["standing"], row["why"]) == ("cannot_be_told", watched.NO_RECORD_OF_POLLS)
    assert "on its own machine" in row["note"]


def test_the_engine_that_has_been_silent_longest_is_said(world):
    now = timezone.now()
    polls = mock.Mock()
    polls.objects.order_by.return_value.aggregate.return_value = {
        "n": 2, "last": now, "silent": now - timedelta(hours=5)}
    with mock.patch.object(watched.apps, "get_model", return_value=polls):
        row = watched._engines()
    assert (row["standing"], row["engines"]) == ("arrived", 2)
    assert row["longest_silent_since"] == (now - timedelta(hours=5)).isoformat()


def test_the_row_of_the_engines_is_for_an_admin_and_an_analyst(world):
    shop, _other, _now = world
    User = get_user_model()
    for role, sees in (("admin", True), ("analyst", True), ("viewer", False)):
        client = APIClient()
        client.force_authenticate(User.objects.create_user(username=role, password="x", role=role))
        answer = client.get(f"/api/assurance/deployments/{shop.uuid}/watched/")
        if answer.status_code == 404:  # a deployment this role may not see at all
            continue
        assert answer.status_code == 200, answer.content
        body = answer.json()
        assert (body["engine_listens"] is not None) is sees, role
        assert bool(body["engine_listens_left_out"]) is not sees
        assert [row["kind"] for row in body["kinds"]] == KINDS
    assert APIClient().get(f"/api/assurance/deployments/{shop.uuid}/watched/").status_code == 401


def test_it_writes_nothing_and_no_stop_imports_it(world, django_assert_max_num_queries):
    shop, _other, _now = world
    with django_assert_max_num_queries(12) as asked:
        _rows(shop)
    assert all(query["sql"].lstrip().upper().startswith("SELECT") for query in asked.captured_queries)
    for path in [*(ROOT / "safety").glob("*.py"), ROOT / "failsafe" / "views.py", ROOT / "pentest" / "owed_stops.py"]:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom):
                assert "watched" not in (node.module or ""), path.name
                assert "watched" not in [alias.name for alias in node.names], path.name
