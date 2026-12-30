"""Under which agreement a system is tested: recorded in versions, and what a run counts as under it.

Held here: no agreement is said to be none, a change reaches back over no run, a run whose gate was in
another mode or in none that is stated is kept and does not count, nothing made while a gate only watched
reads as stopped, a report and a decision begin with the agreement, who may write and read, and that
an agreement stands between nobody and a stop.
"""

from __future__ import annotations

import importlib
import sys
import types
from datetime import UTC, datetime, timedelta

import pytest
from django.contrib.auth import get_user_model
from django.db import DatabaseError
from django.utils import timezone
from rest_framework.test import APIClient

from assurance import tested_under
from assurance.models import Deployment
from assurance.records import agreement_page, agreement_words, agreements, runs, versions
from assurance.records.models import AssessmentAgreement, MeasuredRun
from pentest.models import Engagement, PentestScan
from tests.test_a_measured_run_is_what_its_counts_make import _count, _inputs

pytestmark = pytest.mark.django_db
NOW = timezone.now().astimezone(UTC).replace(microsecond=0)


def _z(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _client(name: str, role: str):
    user, one = get_user_model().objects.create_user(name, password=None, role=role), APIClient()
    one.force_authenticate(user=user)
    return user, one


@pytest.fixture
def world():
    ada, admin = _client("ada", "admin")
    under = Engagement.objects.create(name="spring test", created_by=ada, status="running")
    dep = Deployment.objects.create(name="spring test · app.example", owner=ada, engagement=under)
    return dep, admin, f"/api/assurance/deployments/{dep.uuid}/"


def _said(contract="A", since=NOW, **more) -> dict:
    return {"contract": contract, "from": _z(since), "until": None, "agreed": {"name": "P. Example", "role": "head of operations"},
            "measured": ["refusals of ordinary orders"], "text_digest": "sha256:" + "c" * 64, **more}


def _recorded(monkeypatch, dep, days_ago, contract="A", **more) -> AssessmentAgreement:
    """An agreement recorded, and beginning, so many days ago."""
    at = NOW - timedelta(days=days_ago)
    head = AssessmentAgreement.objects.filter(deployment=dep).order_by("-version").first()
    if head is not None:
        more = {"supersedes": head.content_digest, "why": "The customer agreed to it.", **more}
    with monkeypatch.context() as then:
        then.setattr(agreements.timezone, "now", lambda: at)
        return agreements.record(dep, _said(contract, at, **more), by=dep.owner)


def _run(dep, days_ago, mode=None, name=None, **header) -> dict:
    opened = NOW - timedelta(days=days_ago)
    inputs = _inputs(dep, run=name or f"run-{days_ago}-{mode}", counts={
        "false_blocks": _count(3, 100, unit="task", infrastructure_errors=0)}, header={
        "window_start": _z(opened), "window_end": _z(opened + timedelta(hours=1)), **header})
    row = runs.record(dep, {"inputs": inputs if mode is None else {**inputs, "gate_mode": mode}}, by=dep.owner)
    return runs.serve(dep, [row])[0]


def _read(dep, run) -> dict:
    return runs.serve(dep, [MeasuredRun.objects.get(uuid=run["uuid"])])[0]["agreement"]


def test_no_agreement_is_said_and_never_read_as_one(world):
    dep, admin, base = world
    now = admin.get(f"{base}agreement/").json()["now"]
    assert now["contract"] is None and now["lines"] == [agreement_words.NONE_LINE] and now["differs"] is None
    under = _run(dep, 1, "enforce")["agreement"]
    assert (under["counts"], under["code"], under["agreement"]) == (False, "no_agreement", None)


def test_a_change_is_the_next_version_and_reaches_back_over_no_run(world, monkeypatch):
    dep, admin, base = world
    before = _run(dep, 25, "watch_only")
    _recorded(monkeypatch, dep, 20)
    watched = _run(dep, 15, "watch_only")
    assert watched["agreement"]["counts"] and watched["agreement"]["agreement"] == "A"
    # Agreed to begin long before it is recorded: it holds from when it was recorded.
    _recorded(monkeypatch, dep, 10, "B", **{"from": _z(NOW - timedelta(days=30))})
    assert [_read(dep, one)["agreement"] for one in (before, watched)] == [None, "A"] and _read(dep, watched)["version"] == 1
    assert _run(dep, 5, "enforce")["agreement"]["version"] == 2
    across = _run(dep, 10.02, "watch_only")["agreement"]
    assert not across["counts"] and "changed or ended while it was made" in across["says"]
    # The first is still there, and the next has to name the newest and say why.
    page = admin.get(f"{base}agreement/").json()
    assert [(one["version"], one["in_force_now"]) for one in page["versions"]] == [(2, True), (1, False)]
    assert admin.post(f"{base}agreement/", _said(), format="json").json()["code"] == "supersedes_not_head"
    # One that has ended does not bring back the one before it.
    _recorded(monkeypatch, dep, 2, "B", until=_z(NOW - timedelta(days=1)))
    assert admin.get(f"{base}agreement/").json()["now"]["contract"] is None


@pytest.mark.parametrize(("contract", "mode", "more", "counts", "because"), [
    ("A", "watch_only", {}, True, "counts as evidence under agreement A"),
    ("A", "enforce", {}, False, "the gate held back what the policy refuses, and agreement A, watch only was in force"),
    ("B", "watch_only", {}, False, "the gate only watched and held nothing back, and agreement B"),
    ("B", None, {}, False, "nobody stated in which mode the gate was"),
    ("B", "enforce", {"contract": "A"}, False, "it says that it was made under agreement A"),
    ("B", "enforce", {"window_end": None}, False, "it does not say when it was made"),
])
def test_a_run_in_another_mode_is_kept_shown_and_does_not_count(world, monkeypatch, contract, mode, more, counts, because):
    dep, admin, base = world
    _recorded(monkeypatch, dep, 9, contract)
    _run(dep, 3, mode, **more)
    [run] = admin.get(f"{base}measured-runs/").json()["measured_runs"]
    assert run["agreement"]["counts"] is counts and because in run["agreement"]["says"]
    assert run["document"]["metrics"]["false_blocks"]["numerator"] == 3 and run["agreement"]["gate_mode"] == (mode or "not known")
    asked = {one["key"]: one for one in admin.get(f"{base}defense-numbers/").json()["figures"]}["false_blocks"]
    if more.get("window_end", "") is not None:
        assert asked["measured"] is counts and asked["rows"][0]["count"] == 3


def test_the_mode_an_unverified_signature_states_counts_for_nothing(world, monkeypatch):
    dep, _admin, _base = world
    _recorded(monkeypatch, dep, 9)
    run = MeasuredRun.objects.get(uuid=_run(dep, 3, "watch_only")["uuid"])
    read = {"readable": True, "signature": "does_not_verify"}
    under = agreements.of_run(agreements.history(dep), run.inputs, read)
    assert not under["counts"] and "does not verify now" in under["says"]


def test_while_a_gate_only_watched_nothing_reads_as_stopped(world, monkeypatch):
    dep, admin, base = world
    _recorded(monkeypatch, dep, 9)
    run = _run(dep, 3, "watch_only")
    figure = {one["key"]: one for one in admin.get(f"{base}defense-numbers/").json()["figures"]}["false_blocks"]
    said = " ".join([figure["asks"], figure["reads"], figure["does_not_prove"], run["agreement"]["gate_says"],
                     run["agreement"]["a_refusal_reads_as"], *admin.get(f"{base}agreement/").json()["now"]["lines"]])
    assert "would have been held back" in figure["reads"] and "does not show that anything was stopped" in run["agreement"]["does_not_show"]
    for word in ("was stopped by", "were stopped", "prevented", "protected", "was blocked", "were blocked"):
        assert word not in said, word
    # And under B, what would have happened without the gate is not known.
    assert "without the gate" in agreement_words.DOES_NOT_SHOW["enforce"] and "is not known from it" in agreement_words.LINES["B"]


def test_both_sides_are_told_first_where_the_gate_and_the_agreement_differ(world, monkeypatch):
    dep, admin, base = world
    _recorded(monkeypatch, dep, 9)
    _run(dep, 3, "enforce")
    customer, theirs = _client("customer", "viewer")
    Deployment.objects.filter(pk=dep.pk).update(owner=customer)
    for one in (admin, theirs):
        for lines in (one.get(f"{base}agreement/").json()["now"]["lines"], next(iter(one.get(f"{base}decision-support/").json().values()))["lines"]):
            assert lines[0].startswith("THE GATE AND THE AGREEMENT DIFFER") and lines[1] == agreement_words.LINES["A"]
    [apart] = admin.get("/api/assurance/agreements/").json()["gate_and_agreement_differ"]
    assert apart["deployment"] == str(dep.uuid)


def test_a_report_begins_with_the_agreement_the_test_was_made_under(world, monkeypatch):
    # The renderer is not in every environment, and no PDF is drawn here.
    monkeypatch.setitem(sys.modules, "weasyprint", types.SimpleNamespace(HTML=None))
    report_mythos = importlib.import_module("pentest.report_mythos")

    dep, _admin, _base = world
    _recorded(monkeypatch, dep, 9)
    scan = PentestScan.objects.create(user=dep.owner, engagement=dep.engagement, target_url="https://app.example/", engine_response={})
    PentestScan.objects.filter(pk=scan.pk).update(created_at=NOW - timedelta(days=20))
    scan.refresh_from_db()
    assert "No agreement was on record" in tested_under.lines_of_scan(scan)[0]
    PentestScan.objects.filter(pk=scan.pk).update(created_at=NOW - timedelta(days=2))
    scan.refresh_from_db()
    lines = tested_under.lines_of_scan(scan)
    assert lines[0] == agreement_words.LINES["A"] and agreement_words.DRAFT not in " ".join(lines)
    for variant in ("obsidian", "print"):
        ctx = report_mythos._extract(scan, {"variant": variant, "agreement_lines": lambda _scan: lines})
        cover = report_mythos._cover_print(ctx) if variant == "print" else report_mythos._cover(ctx)
        assert "Agreement A, watch only." in cover
    assert tested_under.lines_of_many([dep])[0].startswith(f"{dep.name}: Agreement A, watch only.")


def test_who_may_record_one_who_may_read_it_and_what_is_refused(world):
    dep, admin, base = world
    (_, analyst), (_, other) = _client("reader", "analyst"), _client("other", "viewer")
    assert [one.post(f"{base}agreement/", _said(), format="json").status_code for one in (analyst, other)] == [403, 404]
    assert (other.get(f"{base}agreement/").status_code, analyst.get("/api/assurance/agreements/").status_code) == (404, 403)
    for wrong in ({"contract": "D"}, {"contract": []}, {"until": _z(NOW - timedelta(days=1))}, {"text_digest": "the text"},
                  {"measured": []}, {"agreed": {"name": "P. Example"}}, {"agreed": {"name": "a\nb", "role": "x"}}, {"note": "x"}):
        answered = admin.post(f"{base}agreement/", {**_said(), **wrong}, format="json")
        assert answered.status_code == 400 and answered.json()["recorded"] is False, wrong
    bare = Deployment.objects.create(name="target:other.example", owner=dep.owner)
    refused = admin.post(f"/api/assurance/deployments/{bare.uuid}/agreement/", _said(), format="json")
    assert refused.json()["code"] == "engagement_missing" and not AssessmentAgreement.objects.exists()
    assert {one["name"] for one in admin.get("/api/assurance/agreements/").json()["without_an_agreement"]} == {dep.name, bare.name}
    made = admin.post(f"{base}agreement/", _said(), format="json")
    # That no lawyer has read the words is said to whoever records one.
    assert made.status_code == 201 and made.json()["agreement"]["form"]["wording"] == agreement_words.DRAFT
    assert analyst.get(f"{base}agreement/").json()["form"] is None
    assert [one["name"] for one in admin.get("/api/assurance/agreements/").json()["without_an_agreement"]] == [bare.name]


def test_an_agreement_that_was_changed_in_the_database_is_read_as_none(world, monkeypatch):
    dep, admin, base = world
    row = _recorded(monkeypatch, dep, 9)
    monkeypatch.setattr(versions, "intact", lambda one, _digest: one.pk != row.pk)
    under = _run(dep, 3, "watch_only")["agreement"]
    assert not under["counts"] and "cannot be read" in under["says"]
    now = admin.get(f"{base}agreement/").json()["now"]
    assert now["contract"] is None and now["lines"] == [agreement_words.UNREADABLE_LINE]


def test_a_pause_and_a_decision_are_answered_whatever_becomes_of_the_agreements(world, monkeypatch):
    _dep, admin, base = world

    def broken(*_args, **_kwargs):
        raise DatabaseError("no such table")

    for name in ("rows", "history", "of_run"):
        monkeypatch.setattr(agreements, name, broken)
    monkeypatch.setattr(agreement_page, "now", broken)
    paused = admin.post(f"{base}recompute/", {"paused": True}, format="json")
    assert paused.status_code == 200
    read = admin.get(f"{base}decision-support/")
    assert read.status_code == 200 and read.json()["tested_under"]["known"] is False
