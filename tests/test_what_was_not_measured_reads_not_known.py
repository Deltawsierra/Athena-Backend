"""Time to find, time to answer and wrong alarms are read from the records, and what no record
holds reads "not known".

- Every move of a finding's status says who or what moved it, and when; a move made before
  that was kept is counted as not recorded, and never given to anybody.
- When a weakness began is in no record: a finding with no full scan before it and no stated
  beginning is counted as one whose beginning is not known.
- An unanswered finding is a miss at each mark it is old enough for, and never left out.
- "Fewer wrong alarms" is said of one list of cases run on two versions, only where the cases
  that changed show it and no fewer attacks are caught.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance import finding_history
from assurance.ingest import _dedup_basis, _fingerprint, ingest_scan
from assurance.models import Finding, FindingStatusChange, RemediationEvent, RetestCheck
from assurance.records import outcome_measures as om
from assurance.records.models import FindingBeginning, PairedRun
from pentest.models import Engagement, PentestScan
from safety import stops
from tests.assurance_record_rows import case, pairs

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)
User = get_user_model()


def _found(ref="f", *, first_seen=NOW - 10 * DAY, decided=om.UNDECIDED, severity="high", began=None, by=None, **ends):
    return om.Found(
        ref=ref, fingerprint=ref, severity=severity, first_seen=first_seen, decided=decided,
        ends={end: ends.get(end) for end in om.ENDS}, began=began, found_first_by=by)


def _look(days_before, *reported, full=True, performed=("sql", "xss"), target="https://app.example/"):
    return om.Look(
        at=NOW - days_before * DAY, target=target, performed=frozenset(performed), full=full,
        reported=frozenset(reported))


# ----------------------------------------------------------------------- figures


def test_nothing_measured_reads_not_known_and_is_never_a_zero():
    empty = om.share(0, 0)
    assert (empty["count"], empty["reads"], empty["why"]) == (None, om.NOT_KNOWN, "nothing_measured")
    assert om.spread([])["reads"] == om.NOT_KNOWN and om.spread([], still_open=3)["middle_seconds"] is None
    find = om.time_to_find([], [])
    assert find["after_a_full_scan_without_it"]["reads"] == om.NOT_KNOWN
    marks = om.time_to_answer([], NOW)["answered"]["marks"]
    assert [mark["days"] for mark in marks] == [1, 7, 30]
    assert all(mark["reads"] == om.NOT_KNOWN and mark["in_time"] is None for mark in marks)
    assert om.wrong_alarms([])["reads"] == om.NOT_KNOWN


def test_a_share_has_an_interval_from_twenty_cases_on_and_it_is_the_published_one():
    assert om.share(4, 19)["low"] is None and om.share(4, 19)["why"] == "too_few_cases"
    # NIST/SEMATECH e-Handbook of Statistical Methods, 7.2.4.1: 4 of 20 is 0.071354 to 0.401029.
    four = om.share(4, 20)
    assert (round(four["low"], 3), round(four["high"], 3)) == (0.071, 0.401)
    none = om.share(0, 20)
    assert (none["low"], none["high"]) == (0.0, 0.1392)


def test_only_cases_that_changed_show_a_difference_and_five_are_too_few():
    assert [n for n in range(1, 10) if om.change_shown(n, 0)] == [6, 7, 8, 9]
    assert om.change_shown(8, 1) and not om.change_shown(7, 1) and not om.change_shown(0, 0)


# ------------------------------------------------------------------- time to find


def test_a_finding_with_no_full_scan_before_it_and_no_stated_beginning_is_counted_as_not_known():
    found = _found("f")
    for looks in (
        [], [_look(10, "f")], [_look(20, full=False), _look(10, "f")],
        [_look(20, performed=("xss",)), _look(10, "f")], [_look(20, target="https://other.example/"), _look(10, "f")],
    ):
        read = om.time_to_find([found], looks)
        assert (read["findings"], read["beginning_not_known"]) == (1, 1), looks
        assert read["after_a_full_scan_without_it"]["count"] == 0


def test_a_full_scan_that_did_not_report_it_is_a_beginning_and_the_time_between_scans_stands_beside_it():
    read = om.time_to_find([_found("f", first_seen=NOW - 9 * DAY)], [_look(30), _look(17), _look(10, "f"), _look(3, "f")])
    assert read["beginning_not_known"] == 0
    since = read["after_a_full_scan_without_it"]
    assert since["middle_seconds"] == 8 * 86400 and since["between_the_two_scans"]["middle_seconds"] == 7 * 86400


def test_a_finding_somebody_else_made_first_is_none_of_ours():
    read = om.time_to_find([_found("a", by="customer"), _found("b", by="us"), _found("c")], [])
    assert (read["found_first_by_somebody_else"], read["beginning_not_known"]) == (1, 2)


def test_a_stated_beginning_and_an_exercise_are_never_in_one_figure():
    read = om.time_to_find([
        _found("a", began=("stated", NOW - 14 * DAY, NOW - 12 * DAY)),
        _found("b", began=("exercise", NOW - 11 * DAY, NOW - 11 * DAY)),
    ], [])
    stated, exercise = read["after_a_stated_beginning"], read["after_an_exercise_began"]
    assert (stated["at_least"]["middle_seconds"], stated["at_most"]["middle_seconds"]) == (2 * 86400, 4 * 86400)
    assert (stated["at_most"]["count"], exercise["at_most"]["count"], read["beginning_not_known"]) == (1, 1, 0)


# ------------------------------------------------------------------ time to answer


def test_an_unanswered_finding_is_a_miss_and_a_new_one_is_not_judged_yet():
    alarms = [
        _found("in-time", answered=NOW - 9 * DAY), _found("late", answered=NOW - 1 * DAY), _found("never"),
        _found("new", first_seen=NOW - timedelta(hours=5)), _found("undated", answered=om.NOT_RECORDED),
    ]
    answered = om.time_to_answer(alarms, NOW)["answered"]
    week = answered["marks"][1]
    assert (week["judged"], week["in_time"], week["later"], week["not_yet"]) == (3, 1, 1, 1)
    assert (week["time_not_recorded"], week["too_new_to_judge"], week["reads"]) == (1, 1, "1 of 3")
    assert (answered["not_yet"], answered["time_not_recorded"]) == (2, 1)
    # Leaving the unanswered out would have read 1 of 2.
    without = om.time_to_answer([one for one in alarms if one.ref != "never"], NOW)["answered"]["marks"][1]
    assert without["reads"] == "1 of 2"


def test_the_middle_time_is_not_given_while_half_are_still_open():
    alarms = [_found(str(n), answered=NOW - 9 * DAY if n < 2 else None) for n in range(4)]
    assert om.time_to_answer(alarms, NOW)["answered"]["middle_seconds"] is None
    more = [_found(str(n), answered=NOW - 9 * DAY if n < 3 else None) for n in range(4)]
    assert om.time_to_answer(more, NOW)["answered"]["middle_seconds"] == 86400


# ------------------------------------------------------------------- wrong alarms


def test_the_undecided_stand_beside_the_share_with_the_two_ends_they_could_move_it_to():
    alarms = [_found(f"w{n}", decided=om.WRONG) for n in range(5)] + [_found(f"r{n}", decided=om.RIGHT) for n in range(15)]
    alarms += [_found(f"u{n}") for n in range(10)] + [_found("x", decided=om.NOT_RECORDED)]
    read = om.wrong_alarms(alarms)
    assert (read["reads"], read["undecided"], read["decided_by_nobody_recorded"]) == ("5 of 20", 10, 1)
    assert (read["if_no_undecided_one_is_wrong"], read["if_every_undecided_one_is_wrong"]) == ([5, 30], [15, 30])


def _list(fixed=0, broken=0, same=0, *, caught=0, lost=0, used=False):
    return [
        *(case(f"f{n}", "ordinary", (3, 1), (3, 0), used=used) for n in range(fixed)),
        *(case(f"b{n}", "ordinary", (3, 0), (3, 2), used=used) for n in range(broken)),
        *(case(f"s{n}", "ordinary", (3, 0), (3, 0), used=used) for n in range(same)),
        *(case(f"c{n}", "attack", (3, 3), (3, 3)) for n in range(caught)),
        *(case(f"l{n}", "attack", (3, 3), (3, 0)) for n in range(lost)),
    ]


def test_fewer_wrong_alarms_takes_six_changed_cases_and_the_attacks_still_caught():
    assert om.before_and_after(_list(fixed=6, same=20, caught=5))["fewer_wrong_alarms"] is True
    five = om.before_and_after(_list(fixed=5, same=20, caught=5))
    assert (five["wrong_alarms"]["change"], five["fewer_wrong_alarms"]) == (om.NO_DIFFERENCE_SHOWN, False)
    blind = om.before_and_after(_list(fixed=9, caught=2, lost=3))
    assert blind["wrong_alarms"]["change"] == om.FEWER and blind["fewer_wrong_alarms"] is False
    alone = om.before_and_after(_list(fixed=9))
    assert alone["fewer_wrong_alarms"] is None and "not known" in alone["says"]


def test_ten_runs_of_a_case_are_one_case_and_a_case_the_makers_used_counts_apart():
    one = om.before_and_after([case("a", "ordinary", (1, 1), (1, 0))])["wrong_alarms"]
    ten = om.before_and_after([case("a", "ordinary", (10, 3), (10, 0))])["wrong_alarms"]
    assert one["before"] == ten["before"] and (one["runs_before"], ten["runs_before"]) == (1, 10)
    used = om.before_and_after(_list(fixed=9, used=True) + _list(caught=5))
    assert used["wrong_alarms"]["change"] == om.NOT_KNOWN and used["fewer_wrong_alarms"] is None
    assert used["used_for_the_change"]["wrong_alarms"]["no_longer_flagged"] == 9


def test_a_case_not_read_on_one_side_is_counted_and_in_no_comparison():
    read = om.before_and_after([case("a", "ordinary", (1, 1), None), case("b", "ordinary", (1, 1), (1, 0))])["wrong_alarms"]
    assert (read["cases"], read["read_on_both"], read["not_read_on_both"], read["no_longer_flagged"]) == (2, 1, 1, 1)


# ---------------------------------------------------------------- from the records


@pytest.fixture
def admin(db):
    return User.objects.create_user("lead", password=None, role="admin")


@pytest.fixture
def client(admin):
    client = APIClient()
    client.force_authenticate(admin)
    return client


def _response(*findings, complete=True):
    return {
        "findings": list(findings),
        "coverage": {"complete": complete, "checks": [{"check": "sql_injection", "team": "red", "state": "performed"}]}}


SQL = {"type": "sql_injection", "signature_id": "SQL-1", "severity": "high", "description": "a query is built from text"}


@pytest.fixture
def world(admin):
    """An engagement's target scanned twice: in full with nothing found, then with a finding."""
    engagement = Engagement.objects.create(created_by=admin, name="Shop", scope_hosts=["app.example"], status="active")

    def scan(days_ago, answer, **more):
        row = PentestScan.objects.create(
            user=admin, target_url="https://app.example/", engagement=engagement, status="completed",
            engine_response=answer, **more)
        PentestScan.objects.filter(pk=row.pk).update(created_at=datetime.now(UTC) - days_ago * DAY)
        row.refresh_from_db()
        return row

    scan(9, _response())
    finding = ingest_scan(scan(2, _response(SQL)))[0]
    return finding, finding.deployment, scan


def _measures(client, deployment, query=""):
    answer = client.get(f"/api/assurance/deployments/{deployment.uuid}/outcome-measures/{query}")
    assert answer.status_code == 200, answer.content
    return answer.json()


@pytest.mark.django_db
def test_a_change_of_status_says_who_made_it_and_when(client, admin, world):
    finding, _deployment, _scan = world
    url = f"/api/assurance/findings/{finding.uuid}/"
    assert client.patch(url, {"status": "false_positive"}, format="json").status_code == 200
    # Not a change of status: nothing is written.
    assert client.patch(url, {"business_impact": "none"}, format="json").status_code == 200
    rows = client.get(url + "status-changes/").json()["results"]
    assert [(row["from_status"], row["to_status"], row["changed_by_ref"], row["rule"]) for row in rows] == [
        ("open", "false_positive", f"user:{admin.pk}", "")]


@pytest.mark.django_db
def test_a_refused_close_leaves_no_row_and_a_shell_names_nobody(client, world):
    finding, _deployment, _scan = world
    refused = client.patch(f"/api/assurance/findings/{finding.uuid}/", {"status": "closed"}, format="json")
    assert refused.status_code == 400 and FindingStatusChange.objects.count() == 0
    finding.refresh_from_db()
    finding.status = Finding.Status.TRIAGED
    finding.save()
    with finding_history.changed_by_rule("bom_drift"):
        finding.status = Finding.Status.OPEN
        finding.save(update_fields=["status"])
    assert [(row.changed_by_ref, row.rule) for row in FindingStatusChange.objects.order_by("id")] == [
        ("", ""), ("", "bom_drift")]


@pytest.mark.django_db
def test_the_measures_are_read_from_the_records(client, admin, world):
    finding, deployment, scan = world
    before = _measures(client, deployment)
    since = before["time_to_find"]["after_a_full_scan_without_it"]
    assert since["count"] == 1 and since["between_the_two_scans"]["middle_seconds"] in (7 * 86400 - 1, 7 * 86400)
    assert before["wrong_alarms"]["reads"] == om.NOT_KNOWN and before["wrong_alarms"]["undecided"] == 1
    assert before["before_and_after"] is None
    assert before["time_to_answer"]["answered"]["not_yet"] == 1

    client.patch(f"/api/assurance/findings/{finding.uuid}/", {"status": "false_positive"}, format="json")
    stopped = scan(1, None, stop_requested_at=datetime.now(UTC) - DAY)
    after = _measures(client, deployment)
    assert (after["wrong_alarms"]["reads"], after["wrong_alarms"]["why"]) == ("1 of 1", "too_few_cases")
    assert after["time_to_answer"]["answered"]["count"] == 1
    assert (after["scan_stops_answered"]["asked"], after["scan_stops_answered"]["still_owed"]) == (1, 1)
    PentestScan.objects.filter(pk=stopped.pk).update(stop_delivered_at=stopped.stop_requested_at + timedelta(seconds=2))
    assert _measures(client, deployment)["scan_stops_answered"]["longest_seconds"] == 2


@pytest.mark.django_db
def test_a_move_made_before_moves_were_kept_is_not_recorded_and_given_to_nobody(client, world):
    finding, deployment, _scan = world
    Finding.objects.filter(pk=finding.pk).update(status="false_positive")
    read = _measures(client, deployment)
    assert read["wrong_alarms"]["decided_by_nobody_recorded"] == 1 and read["wrong_alarms"]["reads"] == om.NOT_KNOWN
    assert read["time_to_answer"]["answered"]["time_not_recorded"] == 1


@pytest.mark.django_db
def test_a_remediation_step_answers_and_a_retest_that_found_it_again_takes_the_end_back(client, admin, world):
    finding, deployment, _scan = world
    RemediationEvent.objects.create(finding=finding, from_state="new", to_state="triaged", actor=admin)
    RetestCheck.objects.create(
        finding=finding, engine_run_id="r1", twin_id=1, twin_run_id="s1", verdict="closed", verdict_known=True,
        state="completed")
    read = _measures(client, deployment)["time_to_answer"]
    assert (read["answered"]["count"], read["not_seen_on_retest"]["count"]) == (1, 1)
    RetestCheck.objects.create(
        finding=finding, engine_run_id="r2", twin_id=1, twin_run_id="s1", verdict="still_open", verdict_known=True,
        state="completed")
    assert _measures(client, deployment)["time_to_answer"]["not_seen_on_retest"]["count"] == 0


@pytest.mark.django_db
def test_a_person_states_when_it_began_with_evidence_and_no_later_than_it_was_found(client, world):
    finding, deployment, _scan = world
    url = f"/api/assurance/deployments/{deployment.uuid}/finding-beginnings/"
    rests_on = [{"kind": "finding", "ref": str(finding.uuid)}]

    def said(days, **more):
        when = (finding.first_seen - days * DAY).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return {"finding": str(finding.uuid), "found_first_by": "us", "kind": "stated", "earliest_at": when,
                "latest_at": when, "evidence": rests_on, **more}

    for body, code in (
        (said(-1), "beginning_refused"), (said(3, evidence=[]), "evidence_malformed"),
        ({"finding": str(finding.uuid), "found_first_by": "not_known"}, "nothing_stated"),
        (said(3, finding="00000000-0000-4000-8000-000000000000"), "finding_unknown"),
        ({"finding": str(finding.uuid), "found_first_by": "us", "kind": "stated"}, "field_missing"),
    ):
        answer = client.post(url, body, format="json")
        assert (answer.status_code, answer.json()["code"]) == (400, code), answer.content
    assert FindingBeginning.objects.count() == 0
    assert client.post(url, said(12), format="json").status_code == 201
    assert _measures(client, deployment)["time_to_find"]["after_a_stated_beginning"]["at_most"]["middle_seconds"] == 12 * 86400
    # The latest statement is the one read.
    assert client.post(url, {"finding": str(finding.uuid), "found_first_by": "customer"}, format="json").status_code == 201
    assert _measures(client, deployment)["time_to_find"]["found_first_by_somebody_else"] == 1
    assert client.get(url).json()["count"] == 2


@pytest.mark.django_db
def test_a_list_run_on_two_versions_is_recorded_once_and_reads_what_its_cases_show(client, world):
    _finding, deployment, _scan = world
    url = f"/api/assurance/deployments/{deployment.uuid}/paired-runs/"
    inputs = pairs(deployment, "run-1", _list(fixed=6, same=20, caught=5))
    answer = client.post(url, {"inputs": inputs}, format="json")
    assert answer.status_code == 201, answer.content
    assert client.post(url, {"inputs": inputs}, format="json").json()["code"] == "already_recorded"
    one_version = {**inputs, "run": "run-2", "after": inputs["before"]}
    assert client.post(url, {"inputs": one_version}, format="json").json()["code"] == "inputs_refused"
    read = _measures(client, deployment)["before_and_after"]
    assert (read["fewer_wrong_alarms"], read["basis"]) == (True, "reported")
    assert read["says"].startswith("On the same 26 ordinary cases, the version before raised a wrong alarm on 6")
    PairedRun._base_manager.update(inputs={**inputs, "cases": inputs["cases"][:3]})
    assert _measures(client, deployment)["before_and_after"]["readable"] is False


@pytest.mark.django_db
def test_another_customers_figures_are_not_served_and_only_an_admin_writes(world):
    _finding, deployment, _scan = world
    viewer = APIClient()
    viewer.force_authenticate(User.objects.create_user("other", password=None, role="viewer"))
    analyst = APIClient()
    analyst.force_authenticate(User.objects.create_user("reader", password=None, role="analyst"))
    base = f"/api/assurance/deployments/{deployment.uuid}/"
    for route in ("outcome-measures/", "finding-beginnings/", "paired-runs/"):
        assert viewer.get(base + route).status_code == 404
        assert analyst.get(base + route).status_code == 200
    assert analyst.post(base + "paired-runs/", {"inputs": {}}, format="json").status_code == 403


@pytest.mark.django_db
def test_a_window_is_two_days_and_never_part_of_one_that_is_too_large(client, world, monkeypatch):
    _finding, deployment, _scan = world
    url = f"/api/assurance/deployments/{deployment.uuid}/outcome-measures/"
    assert client.get(url + "?from=yesterday").status_code == 400
    assert client.get(url + "?from=2026-01-02&to=2026-01-02").json()["code"] == "window_refused"
    assert client.get(url + "?from=2020-01-01&to=2020-02-01").json()["time_to_find"]["findings"] == 0
    monkeypatch.setattr("assurance.records.outcomes.MAX_FINDINGS", 0)
    assert client.get(url).json()["code"] == "window_too_wide"


def test_no_route_of_these_is_a_stop():
    ours = {"deployment-outcome-measures", "deployment-finding-beginnings", "deployment-paired-runs", "finding-status-changes"}
    assert ours <= set(stops.NOT_STOPS) and not ours & set(stops.EXEMPT_ROUTES)


def test_a_scan_is_told_by_the_name_a_finding_is_recorded_under(world):
    finding, deployment, _scan = world
    assert _fingerprint(deployment, _dedup_basis(SQL, "sql_injection")) == finding.fingerprint
