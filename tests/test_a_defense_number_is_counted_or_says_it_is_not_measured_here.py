"""How well the defenses worked, figure by figure, from what is on record
(``assurance.records.defense_numbers``)."""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from assurance import effect_reconciliation
from assurance.models import Deployment, Finding, FindingStatusChange, RemediationEvent, RetestCheck
from assurance.records import defense_numbers as dn
from assurance.repair_states import record_verification
from safety import stops
from tests import assurance_record_rows as given
from tests import signed_chains
from tests.test_spine_authority_chain import WF, _world

pytestmark = pytest.mark.django_db


@pytest.fixture
def system():
    ada, client = get_user_model().objects.create_user("ada", password=None, role="admin"), APIClient()
    client.force_authenticate(user=ada)
    return Deployment.objects.create(name="order desk", owner=ada), client


def _read(system, query="") -> dict:
    deployment, client = system
    answer = client.get(f"/api/assurance/deployments/{deployment.uuid}/defense-numbers/{query}")
    assert answer.status_code == 200, answer.content
    return answer.json()


def _of(read: dict, key: str) -> dict:
    return next(one for one in read["figures"] if one["key"] == key)


def _finding(deployment, n, **more) -> Finding:
    return Finding.objects.create(deployment=deployment, fingerprint=f"f{n}", finding_type="x", title="x",
                                  **{"severity": "critical", "last_seen": timezone.now() - timedelta(days=9), **more})


def _look(finding, n, verdict, at):
    RetestCheck.objects.create(finding=finding, engine_run_id=f"run-{finding.pk}-{n}", twin_id=1, twin_run_id="t", verdict=verdict,
                               verdict_known=True, state="completed", collected_at=at)


def test_with_nothing_on_record_every_figure_reads_not_measured_and_none_reads_none(system):
    read = _read(system)
    assert {one["key"] for one in read["figures"]} == set(dn.FIGURES) and read["measured_count"] == 0
    for one in read["figures"]:
        assert (one["measured"], one["reads"], [row["count"] for row in one["rows"] if row["count"] is not None]) == (False, "not measured", [])
        assert one["not_measured_because"] and one["does_not_prove"]
        assert one["counted_here"] or one["could_be_counted_by"], one["key"]
    assert not {"score", "total"} & set(read)


def test_each_count_has_its_base_and_the_range_that_what_nobody_could_tell_leaves(system):
    deployment, _client = system
    said, now = timezone.now() - timedelta(days=5), timezone.now()
    verdicts = [("still_open",), ("closed", "still_open"), ("inconclusive",), ()]
    for n, looks in enumerate(verdicts):
        finding = _finding(deployment, n)
        event = RemediationEvent.objects.create(finding=finding, from_state="in_review", to_state="resolved")
        RemediationEvent.objects.filter(pk=event.pk).update(created_at=said)
        FindingStatusChange.objects.create(finding=finding, from_status="retesting", to_status="closed", changed_at=said, changed_by_ref="user:1")
        for k, verdict in enumerate(looks):
            _look(finding, k, verdict, said + timedelta(days=1 + k))
    FindingStatusChange.objects.create(finding=finding, from_status="closed", to_status="open", changed_at=now, changed_by_ref="user:1")
    for n, by in enumerate(({"rule": "a-rule"}, {"changed_by_ref": "user:1"}, {})):
        FindingStatusChange.objects.create(
            finding=_finding(deployment, f"held{n}"), from_status="contained", to_status="open", changed_at=said, **by)
    record_verification(finding, property_name="p", kind="root_fix", attack_retest="failed")
    read = _read(system)

    def counts(key):
        [row] = _of(read, key)["rows"]
        return row["count"], row["of"], row["unknown"], (row["range"]["low"], row["range"]["high"], row["range"]["of"])

    assert counts("said_done_and_was_not") == (1, 2, 2, (1, 3, 4))
    assert counts("critical_regressions") == (2, 3, 1, (2, 3, 4))
    assert counts("holds_moved_on_without_a_decision") == (1, 2, 1, (1, 2, 3))
    assert counts("repair_original_failure_removed") == (1, 1, 0, (1, 1, 1))
    ordinary = _of(read, "repair_business_invariants_preserved")
    assert (ordinary["measured"], ordinary["rows"][0]["count"], ordinary["rows"][0]["unknown"]) == (False, None, 1)
    # Another period holds none of it, and another customer's figures are not served.
    assert _of(_read(system, "?from=2020-01-01&to=2020-02-01"), "critical_regressions")["reads"] == "not measured"
    other = APIClient()
    other.force_authenticate(get_user_model().objects.create_user("other", password=None, role="viewer"))
    assert other.get(f"/api/assurance/deployments/{deployment.uuid}/defense-numbers/").status_code == 404


def test_a_run_is_shown_by_its_family_with_its_own_bound_and_a_part_of_a_period_is_no_figure(system, monkeypatch):
    deployment, _client = system
    given.words(monkeypatch)
    run = given.Rows(deployment, deployment.owner).measured_run()
    figures = _read(system)["figures"]
    rows = [row for one in figures for row in one["rows"] if row["source"] == "run"]
    assert rows and {(row["run"], row["family"]) for row in rows} == {(str(run.uuid), run.family)}
    assert all(row["figure"]["assumptions"] for row in rows if "upper_95" in row["figure"])
    _finding(deployment, 1)
    FindingStatusChange.objects.create(finding=_finding(deployment, 2), from_status="open", to_status="closed", changed_by_ref="user:1")
    monkeypatch.setattr(dn, "MAX_READ", 0)
    one = _of(_read(system), "critical_regressions")
    assert (one["reads"], one["not_measured_because"]) == ("not measured", dn.TOO_MANY)


@pytest.mark.usefixtures("engine_keyring")
def test_an_effect_counts_only_while_its_signature_verifies_and_contradicting_answers_leave_it_in_doubt(monkeypatch):
    def said(gate, *answers, seen=False):
        dispatch, left = uuid.uuid4().hex, timezone.now() - timedelta(minutes=10)
        for answer in answers:
            envelope, _document = signed_chains.reconciliation(deployment, WF, gate, answer, dispatch_id=dispatch, dispatched_at=left)
            effect_reconciliation.ingest(deployment, envelope)
        if seen:
            signed_chains.record_observed_effect(deployment, WF, gate, timezone.now() - timedelta(minutes=1), dispatch_id=dispatch)

    deployment, client, permit, _ = _world()
    said(permit.outcome_id, "applied")
    said(permit.outcome_id, "cannot_say")
    said(permit.outcome_id, "cannot_say", "not_applied")
    said(permit.outcome_id, "applied", "not_applied")
    said(permit.outcome_id, "cannot_say", seen=True)
    [doubted], [seen] = (_of(_read((deployment, client)), key)["rows"] for key in ("unknown_outcomes", "boundary_transitions"))
    assert (doubted["count"], doubted["of"], doubted["unknown"], seen["count"], seen["of"], seen["unknown"]) == (2, 5, 0, 1, None, 0)
    monkeypatch.setattr(dn.observed_outcomes, "trusted_keyring", lambda: None)
    read = _read((deployment, client))
    [doubted], [seen] = (_of(read, key)["rows"] for key in ("unknown_outcomes", "boundary_transitions"))
    assert (doubted["count"], doubted["of"], doubted["unknown"], seen["count"], seen["unknown"]) == (None, 0, 5, 0, 1)


def test_the_number_of_statements_does_not_grow_and_no_stop_reads_it(system):
    deployment, _client = system

    def asked() -> int:
        with CaptureQueriesContext(connection) as caught:
            _read(system)
        assert not [one["sql"] for one in caught if not one["sql"].lstrip().upper().startswith(("SELECT", "SAVEPOINT", "RELEASE"))]
        return len(caught)

    def closings(numbers):
        for n in numbers:
            FindingStatusChange.objects.create(finding=_finding(deployment, n), from_status="open", to_status="closed", changed_by_ref="user:1")

    closings(range(2))
    few = asked()
    closings(range(2, 20))
    assert asked() == few
    assert "deployment-defense-numbers" in stops.NOT_STOPS and "deployment-defense-numbers" not in stops.EXEMPT_ROUTES
