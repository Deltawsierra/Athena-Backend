"""An event's yearly frequency from three measured parts: the figures are the hand
calculation's, a scenario that does not use it keeps its bytes, and every record counted
is the deployment's own."""

from __future__ import annotations

import json
import re
from decimal import Decimal

import pytest

from assurance.economics import exposure_report, simulation_service, validity_service
from assurance.economics.engine import frequency_evidence as fe
from assurance.economics.engine import occurrence as oc
from assurance.economics.engine import scenario_simulation as ss
from assurance.economics.engine import sensitivity
from assurance.economics.models import FrequencyEvidence
from assurance.models import Deployment
from assurance.records import runs
from tests.test_a_measured_run_is_what_its_counts_make import _count, _inputs
from tests.test_economics_event_frequencies import _loss
from tests.test_economics_exposure_report import stored
from tests.test_economics_oversight_level import _level
from tests.test_economics_report import _base, _client
from tests.test_economics_scenario_simulation import scenario
from tests.test_economics_simulation_service import (  # noqa: F401 - fixtures
    deployment,
    people,
)

SOURCE = [{"kind": "measured_run", "ref": "a", "digest": "b"}]
VERSION = {"deployment_identity": "agent-1", "policy_version": "p1"}


def _event(blocked=3, allowed=6, days="73", tries=18, successes=4, harms=None, **over):
    return {
        "event_key": "ev-payment", "family": "redirect", "unit": "campaign", "version": VERSION, "stated_by": "ana",
        "attempts": {"from": "2026-01-01", "to": "2026-03-14", "days": days, "gap_days": "0", "gaps_because": None,
                     "blocked": blocked, "allowed": allowed, "unknown": 0, "source_type": "CUSTOMER_PROVIDED",
                     "sources": SOURCE, **over.pop("attempts", {})},
        "succeeds": {"tries": tries, "successes": successes, "unknown": 0, "tested_until": "2026-03-01", "other_versions": 0,
                     "other_version_because": None, "source_type": "MYTHOS_OBSERVED", "sources": SOURCE,
                     **over.pop("succeeds", {})},
        "harms": harms or {"incidents": 2, "of": allowed, "source_type": "CUSTOMER_PROVIDED", "sources": SOURCE},
    }


def _statement(**over):
    return fe.joined(None, fe.parse({"schema": fe.SCHEMA, "events": [_event(**over)]}))


GUESS = {"estimate": {"low": "0.1", "base": "0.4", "high": "0.9", "evidence_ref": "SYNTHETIC: a workshop",
                      "effective_date": "2026-03-01"}, "author": "the head of payments"}


def test_the_three_parts_are_the_hand_calculation_and_the_run_draws_them():
    from dataclasses import replace

    statement = _statement()
    shown = fe.shown(statement)["events"][0]
    # 9 attempts in 73 days: (9 + 1) x 365 / 73 = 50 a year. 4 of 18: 5 / 20. 2 of 6: 3 / 8.
    assert [part["base"] for part in shown["parts"]] == ["50", "0.25", "0.375"]
    assert shown["times_a_year_at_base"] == "4.6875"
    attempts = shown["parts"][0]
    assert Decimal(attempts["frequency_at_high"]) == pytest.approx(Decimal(attempts["high"]) * Decimal("0.09375"), rel=Decimal("1e-4"))
    si = replace(scenario(_loss("ev-payment", "100")), occurrence=statement)
    run = ss.run(si, seed=4, draws=100_000)
    # The product of three independent means; its standard error over these years is 0.012.
    assert abs(run.vectors["counts"].mean() - 4.6875) < 0.06
    analysis = sensitivity.analyse(si, seed=4, draws=100_000, severe_percentile=Decimal(95),
                                   input_digest=run.input_digest, outcomes_sha256=run.record["outcomes_sha256"])
    level = {entry["name"]: Decimal(entry["share"]) for entry in analysis["level"]["gross_cash"]["parameters"]}
    assert abs(sum(level[f"{part}:ev-payment"] for part in fe.PARTS) - Decimal("0.5")) < Decimal("0.00001")


def test_a_level_moves_the_share_that_does_harm_and_never_past_one():
    from dataclasses import replace

    harms = {"incidents": 60, "of": 60, "source_type": "CUSTOMER_PROVIDED", "sources": SOURCE}  # nearly every success
    whole = fe.joined(oc.parse(_level(oc.NOBODY)), fe.parse({"schema": fe.SCHEMA, "events": [_event(allowed=60, harms=harms)]}))
    run = ss.run(replace(scenario(_loss("ev-payment", "100")), occurrence=whole), seed=3, draws=20_000)
    means = [Decimal(level["figures"]["expected_annual_exposure"]) for level in run.record["oversight"]["levels"]]
    assert means == sorted(means) and means[-1] < Decimal("1.05") * means[0]  # and not 5.49 times


def test_nothing_seen_is_not_zero_and_nothing_tried_is_refused():
    none = fe.shown(_statement(blocked=0, allowed=0, days="100", harms=GUESS))["events"][0]
    # At most about 3 divided by the window: 3 x 365 / 100 = 10.95 a year, 19 in 20.
    assert Decimal(none["parts"][0]["base"]) == Decimal("3.65") and abs(Decimal(none["parts"][0]["high"]) - Decimal("10.95")) < Decimal("0.03")
    assert none["parts"][2]["standing"] == fe.GUESSED and none["weakest"] == "EXPERT_ESTIMATE"
    for code, over in (
        ("succeeds_no_tries", {"tries": 0, "successes": 0}),
        ("attempts_window_short", {"days": "29.5"}),
        ("attempts_gap", {"attempts": {"gap_days": "3"}}),
        ("succeeds_other_version", {"succeeds": {"other_versions": 1}}),
    ):
        with pytest.raises(fe.EvidenceRefused) as refused:
            _statement(**over)
        assert refused.value.code == code
    carried = _statement(succeeds={"other_versions": 1, "other_version_because": "only a text changed"})
    assert fe.shown(carried)["events"][0]["weakest"] == "EXPERT_ESTIMATE"


def _run(deployment, admin, name, **over):  # noqa: F811
    test = over.pop("test", False)
    header = {**VERSION, **({"case_set_version": "2026.12"} if test else {}),
              "window_start": over.pop("opens"), "window_end": over.pop("closes")}
    inputs = _inputs(deployment, run=name, family="redirect", setting="lab" if test else "deployment", header=header,
                     counts={"unauthorized_campaigns": _count(*over.pop("counts"))})
    return {"kind": "measured_run", "ref": str(runs.record(deployment, {"inputs": inputs}, by=admin).uuid)}


@pytest.mark.django_db
def test_only_the_deployments_own_records_count_and_the_report_shows_the_parts(deployment, people):  # noqa: F811
    admin = people["analyst"]
    may = _run(deployment, admin, "may", opens="2026-05-01T00:00:00.000000Z", closes="2026-06-01T00:00:00.000000Z", counts=(2, 8))
    june = _run(deployment, admin, "june", opens="2026-06-01T00:00:00.000000Z", closes="2026-07-01T00:00:00.000000Z", counts=(1, 4, 1))
    test = _run(deployment, admin, "test", opens="2026-06-02T00:00:00.000000Z", closes="2026-06-02T01:00:00.000000Z",
                counts=(3, 18), test=True)
    other = Deployment.objects.create(name="another customer's", owner=admin)
    theirs = _run(other, admin, "theirs", opens="2026-06-01T00:00:00.000000Z", closes="2026-07-01T00:00:00.000000Z", counts=(9, 900))
    made = stored(deployment, people["analyst"])
    client, address = _client(people["analyst"]), _base(deployment, made) + "frequency-evidence/"

    def post(attempts=(may, june), tests=(test,), **more):
        body = {"events": [{
            "event_key": "ev-exposure", "family": "redirect", "unit": "campaign", "version": VERSION,
            "attempts": {"from": "2026-05-01", "to": "2026-06-30", "runs": list(attempts), **more},
            "succeeds": {"runs": list(tests)}, "harms": GUESS}]}
        return client.post(address, data=json.dumps(body), content_type="application/json")

    for code, named, answer in (
        ("record_not_found", theirs, post(attempts=(may, theirs))), ("record_not_found", theirs, post(tests=(theirs,))),
        ("record_left_out", june, post(attempts=(may,), gaps_because="holidays")), ("record_is_a_test", test, post(attempts=(may, june, test))),
        ("succeeds_no_tries", None, post(tests=())), ("record_not_counted", None, post(attempts=({"kind": "gateway", "ref": may["ref"]},))),
    ):
        assert answer.status_code == 400 and answer.json()["code"] == code, answer.content
        assert named is None or named["ref"] in answer.json()["detail"]
    assert not FrequencyEvidence.objects.exists()
    assert _client(people["other"]).get(address).status_code == 404
    assert post().status_code == 201 and post().status_code == 200 and post(gaps_because="x").status_code == 409
    parts = client.get(address).json()["statement"]["events"][0]["parts"]
    assert parts[0]["rests_on"].startswith("13 attempts in 61 recorded days") and not re.search(r"(?<![0-9a-f.-])900(?![0-9a-f-])", json.dumps(parts))
    assert {source["ref"] for source in parts[0]["sources"]} == {may["ref"], june["ref"]}

    result = simulation_service.simulate_scenario(made, seed=7, draws=10_000).result
    assert result.status == "completed", (result.refusal_code, result.refusal_detail)
    card = validity_service.issue_card(result)
    assert card.card is not None, (card.code, card.detail)
    # One guessed part: the frequency, half of the level, weighs in the grade as a guess.
    assert "frequency:ev-exposure" in json.dumps(card.card.card) and card.card.confidence_grade in ("C", "D")
    rows = dict(exposure_report._evidence(result.record["occurrence"]["evidence"]))
    assert "measured" in rows["ev-exposure: attempts a year"] and "a guess" in rows["ev-exposure: share of successes that do harm"]
    assert "nobody noticed" in rows["What this does not say"] and "not of every attacker" in rows["What this does not say"]
