"""An event at a frequency of its own: a scenario without a statement keeps its very
bytes, events come as often as stated, two that come together share one moment, and a
statement is recorded once, read by the run and shown in the report."""

from __future__ import annotations

from decimal import Decimal

import numpy as np
import pytest

from assurance.economics.engine import occurrence as oc
from assurance.economics.engine import scenario_simulation as ss
from assurance.economics.engine import sensitivity
from assurance.economics.engine.formulas import evaluate
from assurance.economics.engine.loss import LossEvent
from tests.test_economics_known_answers import example_a
from tests.test_economics_scenario_simulation import (
    _flat_event,
    _gamma_event,
    _policy,
    p,
    scenario,
    stated,
)
from tests.test_economics_scenarios import _entry


def _rate(low, base, high, rate):
    return _entry("count", low, base, high, source_type="INDUSTRY_BENCHMARK", distribution=stated("poisson", rate=rate).as_json())


def _loss(key, amount) -> LossEvent:
    value = p(f"{key}.amount", "money", amount)
    return LossEvent(key, "USD", (evaluate(key, "notification", "lump_sum", 1, {"amount": value},
                                           as_of=example_a().components[0].as_of),))


def _with(si, body):
    from dataclasses import replace

    return replace(si, occurrence=oc.parse(body))


def _three_old_runs():
    """Three examples of the simulation's own tests: per occurrence, a year of one
    event, and a year under a policy."""
    frequency = p(ss.FREQUENCY_PARAMETER, "count", "2", "3", "4", source="INDUSTRY_BENCHMARK")
    event, held = _gamma_event()
    yield ss.run(scenario(event, stated=held), seed=11, draws=10_000)
    three = {ss.FREQUENCY_PARAMETER: stated("poisson", rate="3")}
    yield ss.run(scenario(event, stated={**held, **three}, frequency=frequency), seed=11, draws=10_000)
    yield ss.run(scenario(_flat_event(), policy=_policy(), stated=three, frequency=frequency), seed=5, draws=20_000)


#: Taken from the code as it was before an event could state a frequency, with this numpy.
BEFORE_NUMPY = "2.3.3"
BEFORE = (
    ("sha256:755ac0f71f3cea8a28b91acc9917f313bd1e9f30c16c67ad3a1f6c9899565e1f",
     "sha256:f986865c6c3ab88b22d0a54703918c87a69c8cbde78a17852e432cb04b57030a"),
    ("sha256:d41d6e11e3ffa14468c9c79262845ebeb4881d59068faf033fa2540a665539a8",
     "sha256:92b20e979fedb3d316d8d5b06fd3f735b63599f3b9acbf3e3318789dfd0b4620"),
    ("sha256:48ba94dacfc5948a4a2ddc40eabff065eed9a8670fb6dbff05c009cfe7bf12a1",
     "sha256:982eb46e0a453912abf30fddfdc1dde578378b75ebd0f7bac465e8e93ac45cd6"),
)


def test_a_scenario_that_states_nothing_gives_the_very_bytes_it_gave():
    if np.__version__ != BEFORE_NUMPY:
        pytest.skip(f"the digests before were taken with numpy {BEFORE_NUMPY}; numpy's version is in every one")
    assert tuple((run.input_digest, run.digest) for run in _three_old_runs()) == BEFORE


def test_two_events_come_as_often_as_each_states_and_each_loss_is_its_own():
    si = _with(scenario(_loss("ev-mishap", "10"), _loss("ev-disaster", "50000"), policy=_policy("5")), {"events": [
        {"event_key": "ev-mishap", "frequency": _rate("6", "8", "10", "8")},
        {"event_key": "ev-disaster", "frequency": _rate("0.01", "0.02", "0.04", "0.02")},
    ]})
    run = ss.run(si, seed=4, draws=100_000)
    assert run.record["schema"] == ss.SCHEMA_OCCURRENCE and run.inputs["schema"] == ss.INPUTS_SCHEMA_OCCURRENCE
    held = {e["event_key"]: e for e in run.record["occurrence"]["events"]}
    for key, rate in (("ev-mishap", Decimal(8)), ("ev-disaster", Decimal("0.02"))):
        low, high = map(Decimal, held[key]["times_a_year_interval"])
        middle = (low + high) / 2
        assert abs(middle - rate) <= 2 * (high - low), held[key]  # within twice the interval: never by one seed's luck
    # Each event's policy terms are its own: 5 retained each time either comes.
    assert np.array_equal(run.vectors["annual/retained_cash"], 5.0 * run.vectors["counts"])
    shares = [Decimal(e["share_of_total"]) for e in held.values()]
    assert abs(sum(shares) - 1) <= Decimal("0.000002") and shares[0] > Decimal("0.99")
    analysis = sensitivity.analyse(si, seed=4, draws=100_000, severe_percentile=Decimal(95),
                                   input_digest=run.input_digest, outcomes_sha256=run.record["outcomes_sha256"])
    level = analysis["level"]["gross_cash"]["parameters"]
    assert abs(sum(Decimal(e["share"]) for e in level) - 1) < Decimal("0.0001")
    assert {e["name"] for e in level if e["frequency"]} == {"frequency:ev-mishap", "frequency:ev-disaster"}


def test_a_loss_of_two_events_that_come_together_is_counted_once():
    frequency = p(ss.FREQUENCY_PARAMETER, "count", "2", "3", "4", source="INDUSTRY_BENCHMARK")
    si = scenario(_loss("ev-leak", "100"), _loss("ev-notice", "7"), frequency=frequency,
                  stated={ss.FREQUENCY_PARAMETER: stated("poisson", rate="3")})
    before = ss.run(si, seed=9, draws=20_000)
    always = ss.run(_with(si, {"events": [{"event_key": "ev-notice", "comes_with": "ev-leak"}]}), seed=9, draws=20_000)
    assert np.array_equal(always.vectors["annual/gross_cash"], before.vectors["annual/gross_cash"])
    some = ss.run(_with(si, {"events": [{"event_key": "ev-notice", "comes_with": "ev-leak",
                                         "share": _entry("ratio", "0.25")}]}), seed=9, draws=20_000)
    came = some.vectors["came/ev-notice"]
    assert abs(came.mean() - 0.25) < 0.01
    assert some.vectors["annual/gross_cash"].sum() == 100 * came.size + 7 * came.sum()
    with pytest.raises(oc.OccurrenceRefused) as refused:
        oc.parse({"events": [{"event_key": "ev-notice", "comes_with": "ev-leak", "frequency": _rate("1", "2", "3", "2")}]})
    assert refused.value.code == "occurrence_counted_twice"
