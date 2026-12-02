"""The revalidation plan never counts a withdrawn claim version as still current (bundle
4, piece 2 (v)).

``still_current`` counted a supported claim whose footing withdraws it. It is left out and
the plan says how many (``withdrawn_not_counted``, as ``legal_posture`` does), only where
there are any. A superseded version never was in it: the plan reads ``current()`` versions
only (``assurance/revalidation.py``, ``deployment.assurance_claims.current()``).
"""

from __future__ import annotations

import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from assurance import claim_footing as cf
from assurance.models import AssuranceClaim
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _claim, _deployment, _model, _move

pytestmark = pytest.mark.django_db

Status = AssuranceClaim.ClaimStatus


def _plan(dep):
    client = APIClient()
    client.force_authenticate(user=dep.owner)
    answer = client.get(f"/api/assurance/deployments/{dep.uuid}/revalidation-plan/")
    assert answer.status_code == 200, answer.content
    return answer.json()


def test_a_withdrawn_claim_is_not_still_current_and_the_plan_says_how_many():
    dep = _deployment()
    asset = _model(dep)
    kept = _claim(dep, 1)
    moved = _claim(dep, 2)
    cf.record_footing(moved)
    before = _plan(dep)
    assert before["summary"]["still_current"] == 2
    assert "withdrawn_not_counted" not in before["summary"]
    _move(asset, adapter="lora-b")
    plan = _plan(dep)
    assert [entry["claim_uuid"] for entry in plan["still_current"]] == [str(kept.uuid)]
    assert plan["summary"]["still_current"] == 1
    assert plan["summary"]["withdrawn_not_counted"] == 1
    assert "1 claim version(s) supported or verified on their rows are left out of still current as withdrawn" in (
        plan["note"]
    )


def test_a_superseded_version_was_never_still_current():
    dep = _deployment()
    old = _claim(dep, 1)
    new = _claim(dep, 2)
    AssuranceClaim.objects.filter(pk=old.pk).update(
        status=Status.SUPERSEDED, valid_to=timezone.now(), superseded_by=new,
    )
    plan = _plan(dep)
    assert [entry["claim_uuid"] for entry in plan["still_current"]] == [str(new.uuid)]
    assert "withdrawn_not_counted" not in plan["summary"]
