"""The repair verification record (item 49) is a new table: it rewrites no history row.

Migration 0090 creates :class:`~assurance.models.RepairVerification` and does nothing
else: no existing table, column or row is touched, so every finding, closure record and
retest check reads exactly as it did. The record itself is append-only, and a property
recorded ``not_applicable`` names its reason.
"""

from __future__ import annotations

import importlib

import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.utils import timezone

from assurance import repair_states as rs
from assurance.models import Deployment, Finding, RepairVerification, RetestCheck
from assurance.retest_closure import closure_standing

pytestmark = pytest.mark.django_db

User = get_user_model()


def _finding(**kwargs):
    dep = Deployment.objects.create(name="verified")
    return Finding.objects.create(
        deployment=dep, fingerprint="fp-verified", finding_type="sql_injection", title="SQLi", severity="high", **kwargs
    )


def test_the_migration_creates_one_table_and_nothing_else():
    migration = importlib.import_module("assurance.migrations.0090_repair_verification").Migration
    assert [type(op).__name__ for op in migration.operations] == ["CreateModel"]
    (create,) = migration.operations
    assert create.name == "RepairVerification"
    assert migration.dependencies[0] == ("assurance", "0089_the_backend_issues_recovery_receipts")


def test_a_finding_reads_as_before_whatever_is_recorded_beside_it():
    """The closure gate's verdict and every stored column of the finding are what they
    were before any verification was recorded, and stay so after one is."""
    finding = _finding(retest_required=True)
    before = (closure_standing(finding), Finding.objects.filter(pk=finding.pk).values().get())
    RepairVerification.objects.create(
        finding=finding, property="confidentiality", kind=rs.ROOT_FIX, attack_retest=rs.ATTACK_FAILED,
        legitimate_control=rs.CONTROL_SUCCEEDED,
    )
    finding.refresh_from_db()
    assert (closure_standing(finding), Finding.objects.filter(pk=finding.pk).values().get()) == before
    assert RetestCheck.objects.count() == 0


def test_a_recorded_verification_is_never_rewritten_or_deleted():
    finding = _finding()
    row = RepairVerification.objects.create(finding=finding, property="integrity", kind=rs.COMPENSATING_CONTROL)
    row.attack_retest = rs.ATTACK_FAILED
    with pytest.raises(rs.VerificationIsAppendOnly):
        row.save()
    with pytest.raises(rs.VerificationIsAppendOnly):
        row.delete()
    with pytest.raises(rs.VerificationIsAppendOnly):
        RepairVerification.objects.filter(pk=row.pk).update(kind=rs.ROOT_FIX)
    with pytest.raises(rs.VerificationIsAppendOnly):
        RepairVerification.objects.filter(pk=row.pk).delete()
    with pytest.raises(IntegrityError), transaction.atomic():
        RepairVerification(pk=row.pk, finding=finding, property="integrity", kind=rs.ROOT_FIX).save()
    stored = RepairVerification._base_manager.get(pk=row.pk)
    assert (stored.kind, stored.attack_retest) == (rs.COMPENSATING_CONTROL, rs.NOT_RUN)


@pytest.mark.parametrize("reason", ["", "   ", "\n\t"])
def test_not_applicable_needs_a_recorded_reason(reason):
    finding = _finding()
    with pytest.raises(rs.VerificationRefused) as refused:
        RepairVerification.objects.create(finding=finding, property="availability", kind=rs.NOT_APPLICABLE, reason=reason)
    assert refused.value.errors == {"reason": "not applicable needs a recorded reason"}
    assert not RepairVerification._base_manager.exists()
    RepairVerification.objects.create(
        finding=finding, property="availability", kind=rs.NOT_APPLICABLE, reason="the service has no availability SLO",
    )


@pytest.mark.parametrize(("fields", "named"), [
    ({"property": "Two Words"}, "property"),
    ({"property": ""}, "property"),
    ({"kind": "fixed"}, "kind"),
    ({"attack_retest": "passed"}, "attack_retest"),
    ({"legitimate_control": "ok"}, "legitimate_control"),
    ({"reason": "x\x00y"}, "reason"),
    ({"kind": rs.NOT_APPLICABLE, "reason": "no such path", "attack_retest": rs.ATTACK_FAILED}, "kind"),
])
def test_what_is_not_a_verification_is_refused_and_named(fields, named):
    finding = _finding()
    row = {"property": "integrity", "kind": rs.ROOT_FIX, **fields}
    with pytest.raises(rs.VerificationRefused) as refused:
        RepairVerification.objects.create(finding=finding, recorded_at=timezone.now(), **row)
    assert named in refused.value.errors
    assert not RepairVerification._base_manager.exists()
