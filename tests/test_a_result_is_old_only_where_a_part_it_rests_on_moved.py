"""Which parts a result rests on, and who does the retest it owes (``assurance.records.result_parts``),
and the footing a derivation writes by itself (``assurance.claim_footing.note_derived``).

- a part that moves makes old the results that rested on it, and no other;
- a retest that is owed has nobody until somebody is named with a day, for a reason where it changes;
- a derived bill of materials is bound to the routes that serve, without anybody recording it.
"""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance import claim_footing
from assurance.claims import derive_claims
from assurance.models import Asset, Deployment, Finding

pytestmark = pytest.mark.django_db


@pytest.fixture
def world():
    ada = get_user_model().objects.create_user("ada", password=None, role="admin")
    deployment = Deployment.objects.create(name="support-agent", owner=ada)
    asset = Asset.objects.create(
        deployment=deployment, kind=Asset.Kind.MODEL, name="m", identifier="m", metadata={"model": "m-1", "tokenizer": "t-1"})
    finding = Finding.objects.create(deployment=deployment, fingerprint="fp", finding_type="x", title="x", severity="low")
    return ada, deployment, asset, finding


def _post(world, more, body, status=201):
    ada, deployment, *_ = world
    client = APIClient()
    client.force_authenticate(user=ada)
    answer = client.post(f"/api/assurance/deployments/{deployment.uuid}/result-parts/{more}", body, format="json")
    assert answer.status_code == status, answer.content
    return answer.json()["result_parts"] if status == 201 else answer.json()["code"]


def _reads(read) -> dict:
    return {one["test"]: one["reads"] for one in read["results"]}


def test_a_part_that_moves_opens_the_results_that_rest_on_it_and_no_other(world):
    ada, deployment, asset, finding = world
    parser = {"kind": "parser", "name": "reports", "version": "1.0"}
    clock = {"kind": "clock", "name": "gateway", "version": "ntp-1"}
    route = {"kind": "model_route", "name": str(asset.uuid), "version": claim_footing.routes_now(deployment)[str(asset.uuid)]}
    assert _post(world, "", {**route}, 400) == "read_not_said"
    _post(world, "", parser)
    _post(world, "", clock)
    result = {"kind": "finding", "ref": str(finding.uuid)}
    for test, parts in (("reads a report", [parser]), ("keeps the hour", [clock]), ("asks the model", [route]),
                        ("graded", [{"kind": "grader", "name": "g", "version": "3"}])):
        read = _post(world, "footings/", {"test": test, "result": result, "parts": parts})
    assert _reads(read) == {"reads a report": "holds", "keeps the hour": "holds", "asks the model": "holds", "graded": "not known"}
    asset.metadata = {**asset.metadata, "tokenizer": "t-2"}
    asset.save()
    read = _post(world, "", {**parser, "version": "1.1"})
    assert _reads(read) == {"reads a report": "old", "keeps the hour": "holds", "asks the model": "old", "graded": "not known"}
    assert (read["owed_count"], read["without_owner_count"]) == (2, 2)

    [owed] = [one for one in read["retests_owed"] if one["what"] == "reads a report"]
    names = {"owed": "result", "ref": owed["ref"], "owner": f"user:{ada.pk}", "due_on": "2999-01-01"}
    read = _post(world, "owners/", names)
    [owed] = [one for one in read["retests_owed"] if one["what"] == "reads a report"]
    assert (owed["owner"]["name"], owed["due_on"], owed["late"]) == ("ada", "2999-01-01", False)
    assert _post(world, "owners/", {**names, "due_on": "2999-02-01"}, 400) == "reason_missing"
    # The same test run again on the parts in use answers it.
    read = _post(world, "footings/", {"test": "reads a report", "result": result, "parts": [{**parser, "version": "1.1"}]})
    assert _reads(read)["reads a report"] == "holds" and read["owed_count"] == 1


def test_a_derivation_binds_the_claim_that_says_what_serves_to_the_routes_that_serve(world):
    _ada, deployment, asset, _finding = world
    derive_claims(deployment)

    def standings():
        by_type = {str(one.uuid): one.claim_type for one in deployment.assurance_claims.current()}
        return {by_type[ref]: one["standing"] for ref, one in claim_footing.standings_of(deployment).items() if ref in by_type}

    assert set(standings().values()) == {"current"}
    asset.metadata = {**asset.metadata, "tokenizer": "t-2"}
    asset.save()
    assert standings() == {"ai_bom": "withdrawn", "data_boundary": "current", "effective_access": "current"}
    derive_claims(deployment)
    assert set(standings().values()) == {"current"}
