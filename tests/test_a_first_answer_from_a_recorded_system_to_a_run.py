"""One walk through the routes: from what is recorded of a system, over a proposal a person takes
and the questions they answer, to a finished run. No figure before enough is answered; "I do not
know" stays open or is marked as an assumption; another customer's records never appear."""

from __future__ import annotations

import json

import pytest

from assurance.economics.first_models import GuidedAnswer, GuidedRound
from assurance.models import Asset, Deployment, Provider
from tests.test_economics_pack_builds import (  # noqa: F401 - fixtures
    _client,
    _finding,
    deployment,
    people,
)

AI = "mythos.economics.ai-pack/v1"
RANGES = {
    "frequency": ("0.2", "0.5", "2"),
    "talk_attempts_per_day": ("1", "6", "40"),
    "success_rate": ("2", "5", "15"),
    "paid_out_per_case": ("80", "150", "400"),
    "incident_response_cost": ("2000", "6000", "20000"),
}


def _post(client, path, body, expect=201):
    answer = client.post(path, data=json.dumps(body), content_type="application/json")
    assert answer.status_code == expect, answer.content
    return answer.json()


@pytest.mark.django_db
def test_from_a_recorded_tool_over_the_questions_to_a_finished_run(deployment, people):  # noqa: F811
    tool = Asset.objects.create(
        deployment=deployment,
        kind="tool",
        name="shop desk",
        identifier="tool://desk",
        metadata={"permissions": ["refunds:create"]},
    )
    finding = _finding(deployment)
    analyst = _client(people["analyst"])
    base = f"/api/assurance/deployments/{deployment.uuid}/economics/"
    (place,) = [
        p
        for p in analyst.get(base + "money-places/").json()["proposals"]
        if p["kind"] == "refunds"
    ]
    assert (place["word"], place["record"]["uuid"], place["standing"]) == (
        "seen",
        str(tool.uuid),
        "waits",
    )
    fit = place["fits"][0]
    start = {
        "pack": fit["pack"],
        "template": fit["template"],
        "currency": "USD",
        "title": "Refunds by the desk agent",
        "place": place["place"],
    }
    assert _post(analyst, base + "guided/", start, 400)["code"] == "place_not_taken"
    _post(
        analyst,
        base + "money-places/",
        {
            "place": place["place"],
            "record_digest": place["record_digest"],
            "decision": "taken",
            "reason": "The desk agent gives refunds.",
        },
    )
    held = _post(analyst, base + "guided/", start)
    here = f"{base}guided/{held['round']}/"
    asked = [q["question"] for q in held["questions"]]
    assert asked[0] == "frequency" and set(asked[1:4]) == {
        "talk_attempts_per_day",
        "hours_until_noticed",
        "success_rate",
    }
    assert held["draft"] is None and len(held["missing"]) == len(asked)
    assert (
        held["second_opinion"]["on"] is False
        and held["second_opinion"]["model"] is None
    )

    # Too narrow by the person's own word: asked for a wider one, and nothing is kept.
    narrow = {
        "question": "frequency",
        "low": "1",
        "high": "2",
        "likeliest": "1",
        "surprised_outside": False,
    }
    assert (
        _post(analyst, here + "answers/", narrow, 400)["code"]
        == "guided_range_too_narrow"
    )
    assert not GuidedAnswer.objects.exists()

    for name in asked:
        if name in RANGES:
            low, likeliest, high = RANGES[name]
            body = {
                "low": low,
                "high": high,
                "likeliest": likeliest,
                "surprised_outside": True,
            }
        elif name == "hours_until_noticed":
            body = {"not_known": "starting_value"}
        elif name == "recovery_rate":
            body = {"exact": "40", "stands_in": "the ledger of last year"}
        else:
            body = {"not_known": "leave_open"}
        assert held["draft"] is None
        held = _post(analyst, here + "answers/", {"question": name, **body})
    assert held["missing"] == [] and held["next"] is None
    assert held["left_out"]["costs"] == ["case handling"]

    draft = held["draft"]
    assert (
        "handling_cost_per_case" not in draft["attributes"]
    )  # open, and no nought in its place
    assumed = draft["attributes"]["hours_until_noticed"]
    assert (
        assumed["evidence_ref"].startswith("ASSUMPTION")
        and assumed["source_type"] == "EXPERT_ESTIMATE"
    )
    recovery = draft["parameter_set"]["variables"]["recovery_rate"]
    assert (recovery["base"], recovery["source_type"]) == ("0.4", "CUSTOMER_PROVIDED")
    assert "the ledger of last year" in recovery["evidence_ref"]

    chosen = {"part": str(tool.uuid), "finding": str(finding.uuid)}
    assert (
        _post(analyst, here + "confirm/", {"digest": "sha256:0", **chosen}, 409)["code"]
        == "guided_read_differs"
    )
    done = _post(analyst, here + "confirm/", {"digest": draft["digest"], **chosen})[
        "confirmed"
    ]
    assert done["run"] is None
    scenario = f"{base}scenarios/{done['scenario']}/"
    (event,) = analyst.get(scenario + "events/").json()["events"]
    assert event["template"]["template_id"] == fit["template"]
    assert event["unknown_components"] == ["case-handling"]
    _post(analyst, scenario + "simulate/", {"seed": 7, "policy": "quick_10k"})
    assert analyst.get(here).json()["confirmed"]["run"]
    late = {"question": "frequency", "not_known": "leave_open"}
    assert (
        _post(analyst, here + "answers/", late, 409)["code"]
        == "guided_confirmed_already"
    )


@pytest.mark.django_db
def test_another_customers_record_round_and_decision_never_appear(deployment, people):  # noqa: F811
    other = Deployment.objects.create(name="elsewhere", owner=people["admin"])
    provider = Provider.objects.create(name="Quillmark Models", kind="model_provider")
    Asset.objects.create(
        deployment=other,
        kind="model",
        name="quillmark refund model",
        identifier="m",
        provider=provider,
    )
    theirs = GuidedRound(
        deployment=other,
        author=people["admin"],
        said={
            "pack": AI,
            "template": "ai_runaway_bill",
            "version": 1,
            "currency": "USD",
            "title": "Quillmark bill",
            "place": None,
        },
    )
    theirs.save()
    base = f"/api/assurance/deployments/{deployment.uuid}/economics/"
    analyst, owner = _client(people["analyst"]), _client(people["viewer"])
    found = analyst.get(base + "money-places/").json()
    assert found["proposals"] == [] and len(found["asked"]) == 8
    assert (
        "uillmark"
        not in json.dumps(found) + analyst.get(base + "guided/").content.decode()
    )
    assert analyst.get(f"{base}guided/{theirs.uuid}/").status_code == 404
    assert (
        owner.get(
            f"/api/assurance/deployments/{other.uuid}/economics/money-places/"
        ).status_code
        == 404
    )
    assert _client().get(base + "money-places/").status_code in (401, 403)
