"""A claim's standing is said wherever the decision or the revalidation plan lists or
counts it (bundle 4, piece 2 (iv)).

(iv) The release decision's ``contradicted``, ``stale`` and ``unknown`` claim lists
served each claim without its standing, so a count of them could include a claim the
decision leaves out as withdrawn. Each brief now carries ``standing`` where it is not
plain current (``withdrawn``, ``narrowed``, ``superseded``), as ``supporting`` marks
narrowed: present only then, so a deployment with none publishes what it always did. No
statement is added: the standings are the ones ``claim_decision_signal`` computes.
"""

from __future__ import annotations

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from assurance import claim_footing as cf
from assurance.decision import decision_support
from assurance.models import AssuranceClaim
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _claim, _deployment, _model, _move

pytestmark = pytest.mark.django_db

Status = AssuranceClaim.ClaimStatus
LISTS = ("contradicted", "stale", "unknown")


def _briefs(dep):
    claims = decision_support(dep)["claims"]
    return {name: {brief["uuid"]: brief for brief in claims[name]} for name in LISTS}


@pytest.mark.parametrize("status, listed", [
    (Status.CONTRADICTED, "contradicted"), (Status.STALE, "stale"), (Status.UNKNOWN, "unknown"),
])
def test_a_listed_claim_says_it_is_withdrawn(status, listed):
    dep = _deployment()
    asset = _model(dep)
    claim = _claim(dep, 1, status=status)
    cf.record_footing(claim)
    assert "standing" not in _briefs(dep)[listed][str(claim.uuid)]
    _move(asset, adapter="lora-b")
    assert _briefs(dep)[listed][str(claim.uuid)]["standing"] == cf.WITHDRAWN


def test_a_listed_claim_says_it_is_narrowed():
    dep = _deployment()
    one, two = _model(dep, "primary"), _model(dep, "secondary")
    claim = _claim(dep, 1, status=Status.STALE)
    cf.record_footing(claim)
    _move(two, adapter="lora-b")
    assert one is not None
    assert _briefs(dep)["stale"][str(claim.uuid)]["standing"] == cf.NARROWED


def test_a_deployment_with_no_footing_publishes_its_briefs_as_it_always_did():
    dep = _deployment()
    claims = [_claim(dep, n, status=status) for n, status in
              enumerate((Status.CONTRADICTED, Status.STALE, Status.UNKNOWN), start=1)]
    briefs = _briefs(dep)
    for name in LISTS:
        for brief in briefs[name].values():
            assert set(brief) == {"uuid", "claim_type", "status", "statement"}, brief
    assert sum(len(v) for v in briefs.values()) == len(claims)


def test_the_standings_add_no_statement_to_the_decision():
    """The same statements with and without a withdrawn claim on a listed list."""
    counts = []
    for move in (False, True):
        dep = _deployment()
        asset = _model(dep)
        claim = _claim(dep, 1, status=Status.CONTRADICTED)
        cf.record_footing(claim)
        if move:
            _move(asset, adapter="lora-b")
        with CaptureQueriesContext(connection) as queries:
            decision_support(dep)
        counts.append(len(queries))
    assert counts[0] == counts[1], counts
