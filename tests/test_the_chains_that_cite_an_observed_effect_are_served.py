"""The chains that cite an observed effect can be read by the effect's own id.

An effect observed on a deployment is read at ``chain-outcomes/``, and the chains at
``authority-chains/``, newest hundred first. Which chains cite one effect could be answered
only by reading every chain, and past the hundredth not at all.
``GET .../chain-outcomes/<outcome_id>/citing-chains/`` answers it
(:func:`assurance.authority_chain_records.citing_chains`):

- each chain that cites that outcome as its effect, newest first, exactly as the chains
  read serves it, at most a hundred, with the whole counts beside them;
- ``effect_recorded``: whether the deployment holds that id as an observed effect. False
  is said, not taken for "nothing cites it": a chain can cite an id nobody recorded;
- an id that is not one, and any parameter, is refused by name, never read as "none";
- a read that fails says unknown, and never an empty list.

Who may read it, that it writes and locks nothing and that no Stop waits on it are held
with the reads beside it (test_what_a_deployment_could_reach_is_served_as_of_an_instant.py).

On master there is no such route, so every test here fails.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone as dt_timezone

import pytest
from django.db import DatabaseError
from rest_framework.test import APIClient

from assurance import authority_chain_records
from assurance.models import AuthorityChain, Deployment
from tests import signed_chains
from tests.test_spine_authority_chain import WF, _base, _chain_body, _post, _world

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("engine_keyring")]


def _now(minutes=1):
    return datetime.now(dt_timezone.utc) - timedelta(minutes=minutes)


def _citing(client, dep, outcome_id, query=""):
    return client.get(f"{_base(dep)}chain-outcomes/{outcome_id}/citing-chains/{query}")


def _record(client, dep, permit, *, cites="", effect=None):
    """One chain recorded through the route, citing ``cites`` as its effect's outcome."""
    body = _chain_body(client, dep, permit)
    if effect:
        body["hops"][-1]["to"]["ref"] = effect
    if cites:
        body["effect_outcome_id"] = cites
    answer = _post(client, dep, body)
    assert answer.status_code == 201, answer.content
    return answer.json()["chains"][0]["uuid"]


def _bare(dep, outcome_id, count):
    """``count`` chains citing ``outcome_id``, for ``effect-0``, ``effect-1`` and so on."""
    AuthorityChain.objects.bulk_create([
        AuthorityChain(
            deployment=dep, workflow=WF, effect=f"effect-{n}", digest="sha256:" + "0" * 64,
            effect_outcome_id=outcome_id,
            hops=[{"from": {"kind": "action", "ref": "customer:update"}, "relation": "produces",
                   "to": {"kind": "effect", "ref": f"effect-{n}"}}],
        )
        for n in range(count)
    ])


def test_the_chains_that_cite_an_effect_are_served_as_the_chains_read_serves_them():
    dep, client, permit, _ = _world()
    seen = signed_chains.record_observed_effect(dep, WF, permit.outcome_id, _now()).outcome_id
    older = _record(client, dep, permit, cites=seen)
    # The same gate decision, and no effect cited: beside them, and not one of them.
    _record(client, dep, permit, effect="beside")
    newer = _record(client, dep, permit, cites=seen)
    other = _record(client, dep, permit, cites=seen, effect="another-effect")

    answer = _citing(client, dep, seen)

    assert answer.status_code == 200, answer.content
    body = answer.json()
    served = {c["uuid"]: c for c in client.get(_base(dep) + "authority-chains/").json()["chains"]}
    assert body.pop("chains") == [served[other], served[newer], served[older]]
    # `older` was superseded by `newer`, for the same workflow and effect.
    assert [served[c]["standing"] for c in (other, newer, older)] == [True, True, False]
    assert body == {
        "effect_outcome_id": seen, "effect_recorded": True, "matching_count": 3, "standing_count": 2,
        "returned": 3, "truncated": False, "page_size": 100,
    }


def test_an_effect_no_chain_cites_is_answered_without_reading_the_others(monkeypatch):
    dep, client, permit, _ = _world()
    seen = signed_chains.record_observed_effect(dep, WF, permit.outcome_id, _now()).outcome_id
    _record(client, dep, permit)

    def never(*args, **kwargs):
        raise AssertionError("every chain was verified to answer that none cites it")

    monkeypatch.setattr(authority_chain_records, "read_chains", never)
    answer = _citing(client, dep, seen)
    assert answer.status_code == 200, answer.content
    assert answer.json() == {
        "effect_outcome_id": seen, "effect_recorded": True, "matching_count": 0, "standing_count": 0,
        "returned": 0, "truncated": False, "page_size": 100, "chains": [],
    }


def test_an_id_this_deployment_holds_no_effect_under_says_so_beside_the_chains_that_cite_it():
    dep, client, permit, _ = _world()
    unheard = uuid.uuid4().hex
    chain = _record(client, dep, permit, cites=unheard)
    body = _citing(client, dep, unheard).json()
    assert (body["effect_recorded"], body["matching_count"]) == (False, 1)
    assert [c["uuid"] for c in body["chains"]] == [chain]
    produces = next(h for h in body["chains"][0]["hops"] if h["relation"] == "produces")
    assert produces["verdict"] == "unproven"
    # A gate decision is recorded here, and is not an observed effect.
    gate = _citing(client, dep, permit.outcome_id).json()
    assert (gate["effect_recorded"], gate["matching_count"], gate["chains"]) == (False, 0, [])


def test_another_deployments_effect_is_not_told_from_an_unknown_one():
    dep, client, _permit, _ = _world()
    theirs, their_client, their_permit, _ = _world()
    seen = signed_chains.record_observed_effect(theirs, WF, their_permit.outcome_id, _now()).outcome_id
    _record(their_client, theirs, their_permit, cites=seen)
    unknown = uuid.uuid4().hex

    asked, never = _citing(client, dep, seen), _citing(client, dep, unknown)

    assert (asked.status_code, never.status_code) == (200, 200)
    assert asked.json() == {**never.json(), "effect_outcome_id": seen}
    assert (asked.json()["effect_recorded"], asked.json()["matching_count"]) == (False, 0)


def test_the_page_is_bounded_and_the_counts_are_whole():
    dep = Deployment.objects.create(name="many")
    client = _world()[1]
    cited, elsewhere = uuid.uuid4().hex, uuid.uuid4().hex
    _bare(dep, cited, 103)
    # Two later chains, for the first two effects: those two are superseded.
    _bare(dep, elsewhere, 2)
    body = _citing(client, dep, cited).json()
    assert (body["matching_count"], body["standing_count"]) == (103, 101)
    assert (body["returned"], len(body["chains"]), body["truncated"], body["page_size"]) == (100, 100, True, 100)
    newest = AuthorityChain.objects.filter(deployment=dep, effect_outcome_id=cited).order_by("-id")
    assert [c["uuid"] for c in body["chains"]] == [str(row.uuid) for row in newest[:100]]


@pytest.mark.parametrize("asked", ["not-an-id", "A" * 32, "0" * 31, "0" * 33, str(uuid.uuid4())])
def test_an_id_that_is_not_an_outcomes_is_refused_and_never_read_as_none(asked):
    dep, client, _permit, _ = _world()
    answer = _citing(client, dep, asked)
    assert (answer.status_code, answer.json()["code"]) == (400, "bad_outcome_id"), answer.content


def test_a_parameter_is_refused_by_name():
    """``?offset=100`` read as nothing would answer the first page, and be believed."""
    dep, client, _permit, _ = _world()
    answer = _citing(client, dep, uuid.uuid4().hex, "?offset=100&page=2")
    assert (answer.status_code, answer.json()["code"]) == (400, "unknown_parameter"), answer.content
    assert "'offset'" in answer.json()["error"] and "'page'" in answer.json()["error"]


@pytest.mark.parametrize("reader", ["read_chains", "_records_the_effect"])
def test_a_read_that_fails_says_unknown_and_never_an_empty_list(monkeypatch, reader):
    dep, client, permit, _ = _world()
    seen = signed_chains.record_observed_effect(dep, WF, permit.outcome_id, _now()).outcome_id
    _record(client, dep, permit, cites=seen)

    def fails(*args, **kwargs):
        raise DatabaseError("database is locked")

    monkeypatch.setattr(authority_chain_records, reader, fails)
    quiet = APIClient(raise_request_exception=False)
    quiet.force_authenticate(user=dep.owner)
    answer = _citing(quiet, dep, seen)
    assert answer.status_code >= 500, answer.content
    assert answer.json()["status"] == "unknown" and "not empty" in answer.json()["detail"]
    assert "chains" not in answer.json() and "matching_count" not in answer.json()
