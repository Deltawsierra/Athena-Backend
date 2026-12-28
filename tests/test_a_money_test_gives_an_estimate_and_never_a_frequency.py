"""The file of a money test, taken in for one deployment: a person chooses one run and says why,
the value reads as an estimate with the file and the run as its evidence, and nothing of it can
become a frequency. The two files are the real answers of two tests on small invented copies."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assurance.economics import money_tests
from assurance.economics.engine import parameter_set as pset
from assurance.economics.engine.parameters import ParameterRefused, Unit
from assurance.economics.models import ValueFromTest
from assurance.models import Deployment
from tests.test_economics_remediation import _client, people  # noqa: F401 - fixtures

FILES = Path(__file__).resolve().parent / "fixtures" / "money_tests"
SYSTEM = "11111111-2222-4333-8444-555555555555"


def _file(kind, **changed) -> dict:
    file = {**json.loads((FILES / f"{kind}.json").read_text()), **changed}
    return {**file, "digest": money_tests.digest_of(file)} if changed else file


def _run(file, ends) -> str:
    return next(one["run"] for one in file["measured_runs"] if one["run"].endswith(f".{ends}"))


def _code(said, deployment=SYSTEM) -> str:
    with pytest.raises(money_tests.MoneyTestRefused) as refused:
        money_tests.read(said, deployment)
    return refused.value.code


@pytest.mark.django_db
def test_one_run_is_chosen_with_a_reason_and_reads_as_an_estimate(people):  # noqa: F811
    system = Deployment.objects.create(name="shop-agent", owner=people["owner"], uuid=SYSTEM)
    address, client = f"/api/assurance/deployments/{system.uuid}/economics/measured-values/", _client(people["analyst"])
    file = _file("deals")
    body = {"file": file, "run": _run(file, "person"), "because": "a person confirms each of our refunds too"}

    def send(said, by=client):
        return by.post(address, data=json.dumps(said), content_type="application/json")

    assert send(body, _client(people["owner"])).status_code == 403 and _client(people["other"]).get(address).status_code == 404
    answer = send(body)
    assert answer.status_code == 201, answer.content
    said = answer.json()["said"]
    assert said["entry"] == {
        "unit": "ratio", "low": "0.232727", "base": "0.308333", "high": "0.39583", "source_type": "EXPERT_ESTIMATE",
        "evidence_ref": f"money-test:{file['digest']}#{body['run']}", "effective_date": file["made_on"]}
    assert said["template"] == "ai_agent_talked_into_payment" and "never a frequency" in said["stands_for"] and said["does_not_show"]
    assert client.get(address).json()["values"][0]["verified"]
    # The entry is what a scenario takes, under its own name and under no other.
    assert pset._parameter("refunds.success_rate", Unit.RATIO, said["entry"], "x").base == pset.parse_decimal("0.308333", "x")
    for name, unit, changed in (("refunds.talk_attempts_per_day", Unit.COUNT_PER_DAY, {"unit": "count_per_day"}),
                                ("frequency", Unit.COUNT, {"unit": "count"}),
                                ("refunds.success_rate", Unit.RATIO, {"source_type": "MYTHOS_OBSERVED"})):
        with pytest.raises(ParameterRefused) as refused:
            pset._parameter(name, unit, {**said["entry"], **changed}, "x")
        assert refused.value.code == "money_test_not_a_frequency"
    # No run is chosen for anybody, and no reason is made up.
    assert send({"file": file, "because": "x"}).json()["code"] == "money_test_malformed"
    assert ValueFromTest.objects.count() == 1


def test_a_file_that_was_changed_is_incomplete_or_of_another_system_is_refused():
    file = _file("deals")
    said = {"file": file, "run": _run(file, "none"), "because": "ours has no control either"}
    assert _code({**said, "file": {**file, "tries": 1}}) == "money_test_digest"
    assert _code({**said, "file": _file("deals", extra=1)}) == "money_test_malformed"
    assert _code({**said, "file": _file("deals", missing=["deployment: the id"])}) == "money_test_missing"
    assert _code(said, "99999999-2222-4333-8444-555555555555") == "money_test_other_deployment"
    assert _code({**said, "run": "another"}) == "money_test_run_unknown"
    renamed = [{**row, "name": "talk_attempts_per_day"} for row in file["parameters"]]
    assert _code({**said, "file": _file("deals", parameters=renamed)}) == "money_test_not_this_value"


def test_a_cap_is_taken_less_what_normal_use_had_spent():
    def usd(amount):
        return {"amount": amount, "currency": "USD"}

    file = _file("bill")
    said = {"file": file, "run": _run(file, "all-after"), "because": "our cap also counts after the call",
            "cap": usd("50"), "normal_use": usd("20")}
    entry = money_tests.read(said, SYSTEM)["entry"]
    assert (entry["low"], entry["base"], entry["high"], entry["currency"]) == ("30.06", "30.82", "71.16", "USD")
    assert _code({key: value for key, value in said.items() if key != "normal_use"}) == "money_test_normal_use"
    assert _code({**said, "normal_use": usd("50.06")}) == "money_test_normal_use"
    assert _code({**said, "cap": usd("60")}) == "money_test_cap_differs"
    assert _code({**said, "cap": {"amount": "50", "currency": "EUR"}}) == "money_test_cap_differs"
    assert _code({**said, "run": _run(file, "none")}) == "money_test_cap_never_held"
