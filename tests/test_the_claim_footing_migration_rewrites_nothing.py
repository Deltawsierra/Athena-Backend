"""The claim footing record (item 48) is a new table: it rewrites no claim.

Migration 0091 creates :class:`~assurance.models.ClaimFooting` and does nothing else,
so every claim version reads as it did. A footing is append-only, and what it says a
claim rests on is the core's (``mythos_core.provenance.check_rests_on``).
"""

from __future__ import annotations

import importlib
import uuid

import pytest
from django.db import IntegrityError, transaction

from assurance import claim_footing as cf
from assurance.models import AssuranceClaim, ClaimFooting, Deployment

pytestmark = pytest.mark.django_db

ASSET = str(uuid.uuid4())
ROUTE = "ab" * 32


def _claim(dep=None, n=1):
    dep = dep or Deployment.objects.create(name=f"footing-{Deployment.objects.count()}")
    return AssuranceClaim.objects.create(
        deployment=dep, claim_type="ai_bom", statement="the BOM names every component", fingerprint=f"{n:064x}",
        system_fingerprint="ab" * 32, policy_version="p1", environment="production",
    )


def _footing(claim, **kwargs):
    return ClaimFooting.objects.create(
        claim=claim, deployment=claim.deployment, **{"ran_on": {ASSET: ROUTE}, "rests_on": [], **kwargs}
    )


def test_the_migration_creates_one_table_and_nothing_else():
    migration = importlib.import_module("assurance.migrations.0091_claim_footing").Migration
    assert [type(op).__name__ for op in migration.operations] == ["CreateModel"]
    assert migration.operations[0].name == "ClaimFooting"
    assert ("assurance", "0090_repair_verification") in migration.dependencies


def test_a_claim_reads_as_before_whatever_footing_is_recorded_for_it():
    claim = _claim()
    before = AssuranceClaim.objects.filter(pk=claim.pk).values().get()
    _footing(claim)
    assert AssuranceClaim.objects.filter(pk=claim.pk).values().get() == before


def test_a_recorded_footing_is_never_rewritten_or_deleted():
    claim = _claim()
    row = _footing(claim)
    row.rests_on = [str(uuid.uuid4())]
    with pytest.raises(cf.FootingIsAppendOnly):
        row.save()
    with pytest.raises(cf.FootingIsAppendOnly):
        row.delete()
    with pytest.raises(cf.FootingIsAppendOnly):
        ClaimFooting.objects.filter(pk=row.pk).update(rests_on=[])
    with pytest.raises(cf.FootingIsAppendOnly):
        ClaimFooting.objects.filter(pk=row.pk).delete()
    with pytest.raises(IntegrityError), transaction.atomic():
        ClaimFooting(pk=row.pk, claim=claim, deployment=claim.deployment).save()
    assert ClaimFooting._base_manager.get(pk=row.pk).rests_on == []


def test_what_a_claim_rests_on_is_the_cores_rule():
    claim = _claim()
    other = str(uuid.uuid4())
    for rests_on, code in (([str(claim.uuid)], "itself"), ([other, other], "duplicate")):
        with pytest.raises(cf.FootingRefused) as refused:
            _footing(claim, rests_on=rests_on)
        assert refused.value.errors == {"rests_on": code}
    for bad in ("not-a-list", ["not a uuid"], [1]):
        with pytest.raises(cf.FootingRefused) as refused:
            _footing(claim, rests_on=bad)
        assert "rests_on" in refused.value.errors
    for bad in ({ASSET: "short"}, {"not-a-uuid": ROUTE}, ["a list"]):
        with pytest.raises(cf.FootingRefused) as refused:
            _footing(claim, ran_on=bad)
        assert "ran_on" in refused.value.errors
    assert not ClaimFooting._base_manager.exists()
