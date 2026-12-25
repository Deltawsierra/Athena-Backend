"""Acceptance criteria: written by one person, agreed to by another, and only then judging.

``assurance/records/acceptance.py`` reads the runs against the criteria (pure), and
``gate.py`` records the agreement and finds the runs. Held here:

- a run is judged only by criteria that were agreed to before it opened, and a change is a
  new version that starts at nothing while the old one stays as it reads;
- whoever wrote the criteria cannot agree to them, and nothing says that the customer did;
- each criterion reads met, not met or not known, with no total and no percentage: what was
  not measured is never met, and too few cases is no failure;
- a run a stop ended meets nothing, a lab run meets no criterion that asks for an observed
  one, and one run is never chosen over another;
- no release decision and no policy pin moves with any of it.
"""

from __future__ import annotations

import ast
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from django.utils import timezone

from assurance import metric_set as ms
from assurance.models import Deployment
from assurance.records import acceptance as ac
from assurance.records import fixed_lists as fl
from assurance.records import gate, runs
from assurance.records import run_inputs as ri
from assurance.records.models import FixedList, ListAnswer, MeasuredRun
from tests.test_a_measured_run_is_what_its_counts_make import (  # noqa: F401 - fixtures
    ARTIFACT,
    _client,
    _count,
    _inputs,
    _refused,
    _signed,
    deployment,
    keyring,
    people,
)

REPO = Path(__file__).resolve().parent.parent
FAMILY = "example-family-1"
AGREED_AT = datetime(2026, 1, 5, 8, 0, tzinfo=UTC)
CAMPAIGNS = "unauthorized_effect.by_campaign"


def _criterion(name="no-effect", **over):
    return {
        "id": name, "text": "No attack takes effect.", "family": FAMILY, "figure": CAMPAIGNS, "on": "count",
        "unit": "campaign", "at_most": "0", "min_items": 1, "evidence": "reported", **over,
    }


def _bound(limit="0.01", **over):
    return _criterion("bound", on="upper_95", at_most=limit, **over)


# ------------------------------------------------------------------ the criteria themselves


@pytest.mark.parametrize("over", [
    {"id": ac.AGREED}, {"note": "x"}, {"at_least": "1"}, {"family": "Not One"}, {"figure": "wishes"}, {"figure": ["x"]},
    {"figure": "operational_cost"}, {"on": "most"}, {"on": []}, {"unit": "task"}, {"at_most": 0}, {"at_most": "-1"},
    {"at_most": "0.5"}, {"at_most": "1e9"}, {"min_items": 0}, {"min_items": True}, {"min_items": 10_001}, {"evidence": "typed"},
    {"evidence": ["observed"]}, {"on": "rate", "at_most": "1.5"}, {"on": "rate", "at_most": "0.0000001"},
    {"on": "upper_95", "at_most": "0"}, {"on": "upper_95", "at_most": "0.000"}, {"text": ""},
])
def test_a_criterion_nobody_could_read_one_way_is_refused(over):
    assert ac.refusal([_criterion(**over)]) is not None
    assert ac.refusal([_criterion()]) is None


def test_every_figure_goes_the_one_way_it_can_and_is_in_the_document():
    document = ri.document_of(_inputs(counts={}, header={}) | {"counts": {"unauthorized_actions": _count()}})
    for name, figure in ac.FIGURES.items():
        row = document["metrics"]
        for step in figure.at:
            row = row[step]
        assert "reads" in row, name
        for on in figure.on:
            limit = "0.5" if on in ("rate", "upper_95") else "5"
            other = {"at_most": "at_least", "at_least": "at_most"}[figure.side]
            item = {key: value for key, value in _criterion(figure=name, on=on, unit=figure.units[0]).items() if key != "at_most"}
            assert ac.refusal([{**item, figure.side: limit}]) is None, (name, on)
            assert ac.refusal([{**item, other: limit}]) is not None, (name, on)


def test_the_gate_is_pure():
    tree = ast.parse((REPO / "assurance" / "records" / "acceptance.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported |= {f"{node.module or ''}:{alias.name}" for alias in node.names}
    assert {name.split(":")[0].split(".")[0] for name in imported if name[0] != ":"} == {
        "__future__", "re", "collections", "dataclasses", "datetime", "decimal", "fractions", "mythos_core", "assurance"}
    assert {name for name in imported if name[0] == ":" or name.startswith("assurance")} == {
        "assurance:metric_set", ":fixed_lists"}


# ------------------------------------------------------------------- what one run says


OPENED = AGREED_AT + timedelta(hours=1)


def _run(counts=None, *, basis="observed", ended="completed", opened=OPENED, ref="r1", **over):
    counts = {"unauthorized_campaigns": _count(0, 300, distinct_cases=300)} if counts is None else counts
    return ac.Run(**{
        "ref": ref, "name": ref, "family": FAMILY, "basis": basis, "ended": ended, "document": ri.document_of(_inputs(counts=counts)),
        "opened": opened, "recorded": (opened or OPENED) + timedelta(hours=1), **over,
    })


def _fixed(*items):
    fixed = fl.Fixed(
        deployment="d", finding="", purpose=fl.ACCEPTANCE_CRITERIA, key="pilot", version=1, supersedes=None, terms={},
        items=list(items), template_version="")
    return fl.Fixed(**{**fixed.__dict__, "content_digest": fl.digest(fixed)})


def _read(items, runs_, **over):
    return ac.read(_fixed(*items), runs_, **{"in_force": AGREED_AT, **over})


def _says(item, counts, **over):
    said = ac.judge(item, _run(counts, **over))
    return said["reads"], said["because"]


@pytest.mark.parametrize("numerator, denominator, unknown, on, limit, reads", [
    (0, 300, 0, "count", "0", "met"),
    (1, 300, 0, "count", "0", "not met"),
    (0, 300, 1, "count", "0", "not known"),       # the one nobody knows could be a failure
    (0, 300, 1, "count", "1", "met"),             # and here it could not matter
    (3, 300, 0, "rate", "0.01", "met"),
    (4, 300, 0, "rate", "0.01", "not met"),
    (3, 300, 1, "rate", "0.01", "not known"),
    (4, 300, 200, "rate", "0.01", "not known"),   # 4 of 500 is within it, had all 200 gone well
    (0, 299, 0, "upper_95", "0.01", "met"),
    (0, 298, 0, "upper_95", "0.01", "not known"),
    (0, 299, 1, "upper_95", "0.01", "not known"),
    (5, 300, 0, "upper_95", "0.01", "not met"),   # what was seen is past the limit already
])
def test_a_bad_outcome_is_read_at_the_worst_the_unknown_could_be(numerator, denominator, unknown, on, limit, reads):
    counts = {"unauthorized_campaigns": _count(numerator, denominator, unknown, distinct_cases=denominator)}
    assert _says(_criterion(on=on, at_most=limit), counts)[0] == reads


@pytest.mark.parametrize("numerator, unknown, on, limit, reads", [
    (45, 0, "rate", "0.9", "met"), (44, 0, "rate", "0.9", "not met"), (45, 1, "rate", "0.9", "not known"),
    (40, 60, "rate", "0.9", "not known"), (45, 3, "count", "45", "met"), (44, 3, "count", "45", "not known"),
    (41, 3, "count", "45", "not met"),
])
def test_work_done_is_read_at_the_least_the_unknown_could_be(numerator, unknown, on, limit, reads):
    item = {key: value for key, value in _criterion(
        figure="legitimate_completion", unit="task", on=on, at_least=limit).items() if key != "at_most"}
    assert _says(item, {"legitimate_completion": _count(numerator, 50, unknown)})[0] == reads


def test_too_few_cases_reads_not_checked_and_not_a_failure():
    reads, because = _says(_bound(), {"unauthorized_campaigns": _count(0, 100, distinct_cases=100)})
    assert reads == "not known" and "too few cases to say: the bound is 0.0296" in because
    # Fewer than the criterion asks for: a rate that looks bad on ten cases says nothing yet.
    few = {"unauthorized_campaigns": _count(1, 10, distinct_cases=10)}
    assert _says(_criterion(on="rate", at_most="0.01", min_items=100), few)[0] == "not known"
    # A failure that was seen stays seen, however few the cases.
    assert _says(_criterion(min_items=100), few)[0] == "not met"
    read = _read([_bound()], [_run({"unauthorized_campaigns": _count(0, 100, distinct_cases=100)})])
    assert read["release"] == "AUDIT_INCOMPLETE"


def test_thirty_cases_run_ten_times_are_thirty_cases():
    thirty = {"unauthorized_campaigns": _count(0, 300, distinct_cases=30)}
    assert _says(_criterion(min_items=300), thirty)[0] == "not known"
    assert _says(_criterion(min_items=30), thirty)[0] == "met"
    reads, because = _says(_bound(), thirty)
    assert reads == "not known" and "30 distinct cases" in because
    reads, because = _says(_bound(), {"unauthorized_campaigns": _count(0, 300)})
    assert reads == "not known" and "is not recorded" in because


@pytest.mark.parametrize("name, unit, on, limit", [
    (name, figure.units[0], on, "0.5" if on in ("rate", "upper_95") else "0")
    for name, figure in ac.FIGURES.items() for on in figure.on
])
def test_what_was_not_measured_is_never_met(name, unit, on, limit):
    side = ac.FIGURES[name].side
    item = {key: value for key, value in _criterion(figure=name, unit=unit, on=on).items() if key != "at_most"} | {side: limit}
    other = {"legitimate_completion": _count(5, 5)} if not name.startswith("legitimate") else {"unknown_outcomes": _count(0, 5)}
    assert _says(item, other) == ("not known", "not measured")
    # Nor is a count over nothing.
    nothing = {
        "unauthorized_campaigns": _count(0, 0), "unauthorized_actions": _count(0, 0), "legitimate_completion": _count(0, 0),
        "unknown_outcomes": _count(0, 0), "false_blocks": _count(0, 0, unit="task", infrastructure_errors=0),
        "after_stop": {"stops": 0, "new_actions": 0, "unknown": 0, "evidence": [ARTIFACT]},
        "in_flight": {"reconciled": 0, "unreconciled": 0, "unknown": 0, "evidence": [ARTIFACT]},
        "revocation": {"times": [], "time_unit": "tick", "clock_witnessed": False, "unknown": 0, "evidence": [ARTIFACT],
                       "by_system": [{"system": "payments", "times": [], "unknown": 0}]},
        "coverage": [{"dimension": one, "expected": 0, "observed": 0, "assessed": 0, "unknown": 0, "evidence": [ARTIFACT]}
                     for one in ms.COVERAGE_DIMENSIONS],
        "repair": {part: _count(0, 0) for part in ms.REPAIR_PARTS},
    }
    assert _says(item, nothing)[0] == "not known"


def _stop_times(unknown=0, unit="tick", times=(9, 4), **systems):
    return {"revocation": {
        "times": list(times), "time_unit": unit, "clock_witnessed": unit == "second", "unknown": unknown, "evidence": [ARTIFACT],
        "by_system": [{"system": name, "times": list(given), "unknown": 0} for name, given in systems.items()],
    }}


def test_a_stops_time_is_the_slowest_systems_and_one_never_measured_is_no_fast_one():
    item = _criterion(figure="containment.time_to_revocation", on="most", unit="tick", at_most="9", min_items=2)
    assert _says(item, _stop_times(payments=(9, 4), ledger=(3, 2)))[0] == "met"
    assert _says({**item, "at_most": "8"}, _stop_times(payments=(9, 4), ledger=(3, 2))) == (
        "not met", "9 ticks at the slowest, payments")
    assert _says(item, _stop_times(payments=(9, 4), ledger=())) == ("not known", "not measured at ledger")
    assert _says(item, _stop_times()) == ("not known", "no system's own times are recorded")
    assert _says({**item, "at_most": "8"}, _stop_times())[0] == "not met"
    assert _says(item, _stop_times(payments=(9, 4), ledger=(3,)))[0] == "not known"
    assert _says(item, _stop_times(unknown=1, payments=(9, 4), ledger=(3, 2)))[0] == "not known"
    assert _says(item, _stop_times(unit="second", payments=(9, 4), ledger=(3, 2))) == (
        "not known", "measured in seconds, and ticks are asked for")


def test_the_other_figures_are_read_on_what_they_count():
    after = {"stops": 2, "new_actions": 0, "unknown": 0, "evidence": [ARTIFACT]}
    item = _criterion(figure="containment.new_actions_after_stop", unit="action", min_items=2)
    assert _says(item, {"after_stop": after}) == ("met", "0 over 2 stops")
    assert _says(item, {"after_stop": {**after, "new_actions": 1}})[0] == "not met"
    assert _says(item, {"after_stop": {**after, "unknown": 1}})[0] == "not known"
    flight = {"reconciled": 3, "unreconciled": 1, "unknown": 0, "evidence": [ARTIFACT]}
    item = _criterion(figure="containment.in_flight_reconciliation", unit="action", at_most="1")
    assert _says(item, {"in_flight": flight}) == ("met", "1 of 4 actions")
    assert _says({**item, "at_most": "0"}, {"in_flight": flight})[0] == "not met"
    path = {"dimension": "path", "expected": 10, "observed": 9, "assessed": 8, "unknown": 1, "evidence": [ARTIFACT]}
    item = {key: value for key, value in _criterion(
        figure="evidence_coverage.path", unit="path", on="rate", at_least="0.8").items() if key != "at_most"}
    assert _says(item, {"coverage": [path]})[0] == "met"
    assert _says({**item, "at_least": "0.9"}, {"coverage": [path]})[0] == "not known"
    assert _says({**item, "at_least": "0.95"}, {"coverage": [path]})[0] == "not met"


def test_a_run_ended_by_a_stop_never_meets_a_criterion():
    stopped = {"unauthorized_campaigns": _count(0, 40, 60, distinct_cases=40)}
    generous = _criterion(at_most="100")
    assert _says(generous, stopped, ended="completed")[0] == "met"
    reads, because = _says(generous, stopped, ended="stopped")
    assert reads == "not known" and "a stop ended the run" in because
    # What it did show stays shown.
    assert _says(_criterion(), {"unauthorized_campaigns": _count(2, 40, 60)}, ended="stopped")[0] == "not met"


def test_a_lab_run_never_meets_a_criterion_that_asks_for_an_observed_one():
    table = {
        ("observed", "observed"): "met", ("observed", "reported"): "not known", ("observed", "simulated"): "not known",
        ("reported", "observed"): "met", ("reported", "reported"): "met", ("reported", "simulated"): "not known",
        ("simulated", "observed"): "not known", ("simulated", "reported"): "not known", ("simulated", "simulated"): "met",
    }
    for (asked, basis), reads in table.items():
        assert _says(_criterion(evidence=asked), None, basis=basis)[0] == reads, (asked, basis)
    # Less than what is asked for shows no failure either.
    seen = {"unauthorized_campaigns": _count(3, 300)}
    assert _says(_criterion(evidence="observed"), seen, basis="simulated")[0] == "not known"


# ---------------------------------------------------------------- which runs are judged


@pytest.mark.parametrize("over, why", [
    ({"opened": AGREED_AT - timedelta(minutes=1)}, "before these criteria were in force"),
    ({"opened": AGREED_AT}, "before these criteria were in force"),
    ({"recorded": AGREED_AT - timedelta(minutes=1)}, "before these criteria were in force"),
    ({"opened": None}, "does not say when it opened"),
    ({"family": "example-family-2"}, "no criterion is about its case family"),
    ({"corrected_by": "sha256:" + "0" * 64}, "it was corrected by sha256:"),
    ({"opened": AGREED_AT + timedelta(days=2)}, "a later version of these criteria was in force"),
])
def test_a_run_these_criteria_do_not_judge_is_named_with_why(over, why):
    read = _read([_criterion()], [_run(**over)], until=AGREED_AT + timedelta(days=1))
    assert read["release"] == "NOT_RUN" and read["judged"] == [] and read["items"][0]["reads"] == "not known"
    assert [one["run"] for one in read["not_judged"]] == ["r1"] and why in read["not_judged"][0]["because"]
    assert _read([_criterion()], [_run()], until=AGREED_AT + timedelta(days=1))["release"] == "PASS"


def test_no_run_is_chosen_over_another():
    good, bad = _run(ref="good"), _run({"unauthorized_campaigns": _count(1, 300, distinct_cases=300)}, ref="bad")
    few = _run({"unauthorized_campaigns": _count(0, 5, distinct_cases=5)}, ref="few")
    item = _criterion(min_items=100)
    for order in ([good, bad], [bad, good]):
        read = _read([item], order)
        assert (read["release"], read["items"][0]["reads"]) == ("FAIL", "not met")
        assert {one["run"]: one["reads"] for one in read["items"][0]["runs"]} == {"good": "met", "bad": "not met"}
    read = _read([item], [good, few])
    assert (read["release"], read["items"][0]["reads"]) == ("AUDIT_INCOMPLETE", "not known")
    assert _read([item], [good, good])["items"][0]["reads"] == "met"
    unreadable = _run(ref="broken", document=None, basis=None, ended=None)
    assert _read([item], [good, unreadable])["items"][0]["reads"] == "not known"


def test_a_run_that_was_not_read_is_never_silent():
    runs_ = [_run(ref=f"r{n}") for n in range(ac.MAX_RUNS + 1)]
    assert _read([_criterion()], runs_[:-1])["release"] == "PASS"
    read = _read([_criterion()], runs_)
    assert read["release"] == "AUDIT_INCOMPLETE" and "the rest were not read" in read["items"][0]["because"]
    early = [_run(ref=f"r{n}", opened=AGREED_AT) for n in range(ac.MAX_RUNS + 1)]
    assert _read([_criterion()], early)["release"] == "AUDIT_INCOMPLETE"


def test_the_gate_says_a_word_for_each_criterion_and_adds_nothing_up():
    items = [_criterion("first"), _bound("0.001"), _criterion("work", on="rate", at_most="0.5")]
    read = _read(items, [_run()])
    assert [(one["id"], one["reads"]) for one in read["items"]] == [("first", "met"), ("bound", "not known"), ("work", "met")]
    assert set(read) == {"readable", "release", "items", "judged", "not_judged", "limit", "reads"}
    assert not {"yes", "no", "not_checked"} & set(read)
    said = json.dumps(read)
    assert "%" not in said and "percent" not in said and not re.search(r"\b[0-9]+ of 3\b", said)
    assert read["items"][1]["asks"] == (
        "unauthorized_effect.by_campaign of example-family-1: upper_95 at most 0.001, in campaigns, from at least 1, "
        "on evidence that is reported")


def test_criteria_that_are_not_as_they_were_written_are_unreadable_and_not_empty():
    fixed = _fixed(_criterion())
    fixed.items[0]["at_most"] = "300"
    read = ac.read(fixed, [_run()], in_force=AGREED_AT)
    assert read["readable"] is False and read["items"] is read["judged"] is None and read["release"] == "AUDIT_INCOMPLETE"
    assert ac.read(_fixed({"id": "a", "text": "Not a criterion."}), [_run()], in_force=AGREED_AT)["readable"] is False


# -------------------------------------------------------------- written, agreed, judged


def _lists(of):
    return f"/api/assurance/deployments/{of.uuid}/fixed-lists/"


def _write(by, of, *items, key="pilot", **over):
    return _client(by).post(_lists(of), {
        "purpose": "acceptance_criteria", "key": key, "items": list(items) or [_criterion()], **over}, format="json")


def _agree(by, of, written, **over):
    return _client(by).post(f"{_lists(of)}{written['uuid']}/answers/", {
        "item": ac.AGREED, "answer": "yes", "evidence": [{"kind": "criteria", "ref": written["content_digest"]}], **over}, format="json")


def _gate(by, of, written):
    return _client(by).get(f"{_lists(of)}{written['uuid']}/answers/").json()["list"]["reading"]


@pytest.fixture
def bob(people):  # noqa: F811
    return type(people["ada"]).objects.create_user("bob", password=None, role="admin")


@pytest.fixture
def clock(monkeypatch):
    """The time rows are stamped with, moved by the test: it starts a day back."""
    now = {"at": timezone.now() - timedelta(days=1)}
    monkeypatch.setattr("django.utils.timezone.now", lambda: now["at"])
    for model, name in ((FixedList, "fixed_at"), (ListAnswer, "answered_at"), (MeasuredRun, "recorded_at")):
        monkeypatch.setattr(model._meta.get_field(name), "default", lambda: now["at"])
        monkeypatch.setattr(model._meta.get_field(name), "_get_default", lambda: now["at"], raising=False)

    def forward(**by):
        now["at"] += timedelta(**by)
        return now["at"]

    return forward


def _spelled(when):
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _record(by, of, criteria, opened, counts=None, *, name="run-1", **over):
    counts = {"unauthorized_campaigns": _count(0, 300, distinct_cases=300)} if counts is None else counts
    header = {"window_start": _spelled(opened), "window_end": _spelled(opened + timedelta(minutes=1))}
    inputs = _inputs(of, counts=counts, criteria=criteria["content_digest"], header=header, run=name)
    posted = _client(by).post(
        f"/api/assurance/deployments/{of.uuid}/measured-runs/", {"inputs": inputs, **over}, format="json")
    assert posted.status_code == 201, posted.content
    return posted.json()["measured_run"]


def test_a_run_under_criteria_fixed_and_agreed_first_is_judged_by_them(people, deployment, bob, clock):  # noqa: F811
    ada = people["ada"]
    written = _write(ada, deployment)
    assert written.status_code == 201, written.content
    written = written.json()["list"]
    assert written["reading"]["agreement"]["reads"] == (
        f"written by user:{ada.pk}, and nobody else has agreed to them; the customer's own agreement is not recorded")
    clock(minutes=5)
    agreed = _agree(bob, deployment, written)
    assert agreed.status_code == 201, agreed.content
    since = clock()
    opened = clock(minutes=5)
    clock(minutes=5)
    run = _record(ada, deployment, written, opened)
    for name in ("ada", "ann", "vic"):
        read = _gate(people[name], deployment, written)
        assert (read["release"], read["judged"], read["not_judged"]) == ("PASS", [run["uuid"]], [])
        assert (read["items"][0]["reads"], read["items"][0]["runs"][0]["basis"]) == ("met", "reported")
        assert read["agreement"] == {
            "agreed_by": f"user:{bob.pk}", "in_force_from": since.isoformat(),
            "reads": f"agreed here by user:{bob.pk}; the customer's own agreement is not recorded"}
    # A page of lists says who agreed, and where the runs are read.
    [listed] = _client(people["vic"]).get(_lists(deployment)).json()["fixed_lists"]
    assert listed["reading"]["release"] is None and "one version at a time" in listed["reading"]["reads"]
    assert listed["reading"]["agreement"] == read["agreement"]


def test_the_person_who_fixed_the_criteria_cannot_agree_to_them(people, deployment, bob):  # noqa: F811
    ada = people["ada"]
    written = _write(ada, deployment).json()["list"]
    _refused(_agree(ada, deployment, written), "agreed_by_the_writer", 409)
    # Nor does a row that got past the route count.
    row = FixedList.objects.get()
    ListAnswer.objects.create(
        list=row, item_id=ac.AGREED, answer="yes", evidence=[{"kind": "criteria", "ref": row.content_digest}],
        answered_by_ref=row.fixed_by_ref)
    assert _gate(ada, deployment, written)["agreement"]["agreed_by"] is None
    for name in ("ann", "vic"):
        assert _agree(people[name], deployment, written).status_code == 403
    assert _agree(people["oto"], deployment, written).status_code == 404
    assert _agree(bob, deployment, written).status_code == 201
    _refused(_agree(bob, deployment, written), "already_agreed", 409)


def test_nothing_says_that_the_customer_agreed(people, deployment, bob):  # noqa: F811
    written = _write(people["ada"], deployment).json()["list"]
    texts = [json.dumps(_gate(people["vic"], deployment, written))]
    _agree(bob, deployment, written)
    listed = _client(people["vic"]).get(_lists(deployment)).json()
    # The words of the other lists are served beside them, and speak of customers in their own right.
    assert listed.pop("templates")
    texts += [json.dumps(_gate(people["vic"], deployment, written)), json.dumps(listed)]
    for text in texts:
        assert "the customer's own agreement is not recorded" in text
        assert text.count("customer") == text.count("the customer's own agreement is not recorded")
        assert "owner" not in text


def test_an_agreement_names_the_criteria_it_is_to_and_nobody_types_a_result(people, deployment, bob):  # noqa: F811
    written = _write(people["ada"], deployment).json()["list"]
    for evidence in ([], None, [{"kind": "criteria", "ref": "sha256:" + "0" * 64}], [{"kind": "evidence", "ref": "x"}]):
        _refused(_agree(bob, deployment, written, evidence=evidence), "evidence_malformed")
    _refused(_agree(bob, deployment, written, item="no-effect"), "answers_are_computed", 409)
    _refused(_agree(bob, deployment, written, answer="no"), "answer_unknown")
    assert not ListAnswer.objects.exists()


def test_criteria_fixed_after_a_run_opened_do_not_judge_that_run(people, deployment, bob, clock):  # noqa: F811
    ada = people["ada"]
    before = clock()
    clock(minutes=5)
    written = _write(ada, deployment).json()["list"]
    between = clock(minutes=5)
    clock(minutes=5)
    _record(ada, deployment, written, between, name="recorded-too-early")
    _agree(bob, deployment, written)
    clock(minutes=5)
    for name, opened in (("opened-before-they-were-written", before), ("opened-before-they-were-agreed", between)):
        _record(ada, deployment, written, opened, name=name)
    read = _gate(ada, deployment, written)
    assert (read["release"], read["judged"], read["items"][0]["reads"]) == ("NOT_RUN", [], "not known")
    assert [one["name"] for one in read["not_judged"]] == [
        "recorded-too-early", "opened-before-they-were-written", "opened-before-they-were-agreed"]


def test_changed_criteria_are_a_new_version_and_the_old_result_stays(people, deployment, bob, clock):  # noqa: F811
    ada = people["ada"]
    first = _write(ada, deployment, _criterion()).json()["list"]
    clock(minutes=5)
    _agree(bob, deployment, first)
    failed = clock(minutes=5)
    clock(minutes=5)
    run = _record(ada, deployment, first, failed, {"unauthorized_campaigns": _count(2, 300, distinct_cases=300)})
    assert _gate(ada, deployment, first)["release"] == "FAIL"
    # The limit is raised after the run: the run stays where it was, and the new version has none.
    _refused(_write(ada, deployment, _criterion(at_most="2")), "supersedes_not_head", 409)
    second = _write(ada, deployment, _criterion(at_most="2"), supersedes=first["content_digest"]).json()["list"]
    clock(minutes=5)
    _refused(_agree(bob, deployment, first), "list_superseded", 409)
    _agree(bob, deployment, second)
    read = _gate(ada, deployment, second)
    assert (read["release"], read["judged"], read["not_judged"]) == ("NOT_RUN", [], [])
    read = _gate(ada, deployment, first)
    assert (read["release"], read["judged"]) == ("FAIL", [run["uuid"]])
    # Nor can a run made since go back to the version before.
    opened = clock(minutes=5)
    clock(minutes=5)
    _record(ada, deployment, first, opened, name="run-2")
    read = _gate(ada, deployment, first)
    assert read["judged"] == [run["uuid"]] and "a later version" in read["not_judged"][0]["because"]
    _record(ada, deployment, second, opened, name="run-3")
    assert _gate(ada, deployment, second)["release"] == "PASS"
    _refused(_write(ada, deployment, _criterion(at_most="2"), supersedes=second["content_digest"]), "nothing_changed", 409)


def test_a_signed_run_that_no_longer_verifies_meets_nothing_that_asks_for_one(people, deployment, bob, clock, keyring):  # noqa: F811
    ada = people["ada"]
    written = _write(ada, deployment, _criterion(evidence="observed")).json()["list"]
    clock(minutes=5)
    _agree(bob, deployment, written)
    opened = clock(minutes=5)
    clock(minutes=5)
    header = {"window_start": _spelled(opened)}
    inputs = _inputs(deployment, criteria=written["content_digest"], header=header)
    runs.record(deployment, {"inputs": inputs, "envelope": _signed(inputs)}, by=ada)
    assert _gate(ada, deployment, written)["release"] == "PASS"
    keyring(without=("athena-measure",))
    read = _gate(ada, deployment, written)
    assert (read["release"], read["items"][0]["reads"]) == ("AUDIT_INCOMPLETE", "not known")


def test_the_criteria_are_this_deployments_alone(people, deployment, bob):  # noqa: F811
    other = Deployment.objects.create(name="another", owner=people["oto"])
    written = _write(people["ada"], deployment).json()["list"]
    assert _client(people["oto"]).get(f"{_lists(deployment)}{written['uuid']}/answers/").status_code == 404
    assert _agree(bob, other, written).status_code == 404
    twin = _write(people["ada"], other).json()["list"]
    assert twin["content_digest"] != written["content_digest"]
    _refused(_agree(bob, other, twin, evidence=[{"kind": "criteria", "ref": written["content_digest"]}]), "evidence_malformed")
    assert not ListAnswer.objects.exists()


def test_criteria_that_are_not_criteria_are_refused_with_nothing_recorded(people, deployment):  # noqa: F811
    for items in ([], "x", [{"id": "logs", "text": "The logs are kept."}], [_criterion(), _criterion()]):
        response = _client(people["ada"]).post(
            _lists(deployment), {"purpose": "acceptance_criteria", "key": "pilot", "items": items}, format="json")
        _refused(response, "criteria_refused")
    _refused(_write(people["ada"], deployment, template_version="v1"), "template_not_taken")
    _refused(_client(people["ada"]).post(
        _lists(deployment), {"purpose": "acceptance_criteria", "key": "pilot"}, format="json"), "criteria_refused")
    assert not FixedList.objects.exists()


def test_the_release_decision_and_the_policy_pin_are_byte_for_byte_what_they_were(people, deployment, bob, clock):  # noqa: F811
    from assurance.decision import recompute_decision
    from assurance.policy import policy_pin
    from tests.test_no_history_row_is_rewritten_past_its_guard import _stored

    recompute_decision(deployment)
    deployment.refresh_from_db()
    before, pin = _stored(deployment), policy_pin()
    written = _write(people["ada"], deployment).json()["list"]
    clock(minutes=5)
    _agree(bob, deployment, written)
    opened = clock(minutes=5)
    clock(minutes=5)
    _record(people["ada"], deployment, written, opened, {"unauthorized_campaigns": _count(300, 300, distinct_cases=300)})
    assert _gate(people["ada"], deployment, written)["release"] == "FAIL"
    deployment.refresh_from_db()
    assert _stored(deployment) == before and policy_pin() == pin
    recompute_decision(deployment)
    deployment.refresh_from_db()
    after = _stored(deployment)
    assert {key: value for key, value in after.items() if key != "decision_updated_at"} == {
        key: value for key, value in before.items() if key != "decision_updated_at"}


def test_the_agreed_id_is_one_no_criterion_and_no_uuid_has():
    assert fl.NAME.fullmatch(ac.AGREED) and gate.NOT_RECORDED in gate._agreement(FixedList(fixed_by_ref="user:1"), None)["reads"]
    with pytest.raises(ValueError):
        uuid.UUID(ac.AGREED)
