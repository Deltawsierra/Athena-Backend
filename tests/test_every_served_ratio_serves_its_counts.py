"""Every ratio the assurance summaries serve is served with the counts behind it
(bundle 4, piece 2 (i); the console's "needs the backend" list).

Beside each ratio of the executive summary and the operational roll-up, a
``<ratio>_basis``: ``{numerator, denominator, unknown, why}``. ``unknown`` is how many of
the denominator's items could not be read; ``why`` names why a ratio is null (no
denominator). The ratio itself is exactly what it was: these tests compute it from the
basis the way it was always computed, and the existing tests of both summaries pass
unedited. An old client reads the same fields with the same values.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.models import Asset, Deployment, Finding

pytestmark = pytest.mark.django_db

User = get_user_model()


def _deployment():
    owner = User.objects.create_user(username=f"r{User.objects.count()}", password="x", role=User.Roles.ANALYST)
    return Deployment.objects.create(name=f"ratios-{Deployment.objects.count()}", owner=owner)


def _asset(dep, name, classification):
    return Asset.objects.create(
        deployment=dep, kind=Asset.Kind.MODEL, name=name, identifier=name, classification=classification,
    )


def _finding(dep, n, **fields):
    finding = Finding.objects.create(
        deployment=dep, fingerprint=f"fp-{n}", finding_type=f"t{n}", title=f"t{n}", severity="high",
    )
    if fields:
        Finding.objects.filter(pk=finding.pk).update(**fields)
    return finding


def _read(dep, route):
    client = APIClient()
    client.force_authenticate(user=dep.owner)
    answer = client.get(f"/api/assurance/deployments/{dep.uuid}/{route}/")
    assert answer.status_code == 200, answer.content
    return answer.json()


def _ratios(payload, path=""):
    """Every (path, holder, key) of a ratio in ``payload``: a key ending ``_ratio``."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key.endswith("_ratio"):
                yield f"{path}.{key}", payload, key
            yield from _ratios(value, f"{path}.{key}")
    elif isinstance(payload, list):
        for i, value in enumerate(payload):
            yield from _ratios(value, f"{path}[{i}]")


def _as_computed(basis):
    """The ratio as the summaries have always computed it from these two counts."""
    if basis["denominator"] <= 0:
        return None
    return round(basis["numerator"] / basis["denominator"], 4)


ROUTES = ["executive-summary", "operational-assurance"]


def _mixed():
    """A deployment with every kind of item each ratio counts, unreadable ones among them."""
    dep = _deployment()
    _asset(dep, "known", Asset.Classification.KNOWN)
    _asset(dep, "approved", Asset.Classification.APPROVED)
    _asset(dep, "unknown", Asset.Classification.UNKNOWN)
    _asset(dep, "shadow", Asset.Classification.UNMANAGED)
    garbled = _asset(dep, "garbled", Asset.Classification.KNOWN)
    Asset.objects.filter(pk=garbled.pk).update(classification="no-such-classification")
    now = timezone.now()
    _finding(dep, 1)
    _finding(dep, 2, remediation_state=Finding.RemediationState.RESOLVED)
    _finding(dep, 3, last_seen=now - timedelta(days=400), first_seen=now - timedelta(days=500))
    _finding(dep, 4, remediation_state="no-such-state")
    _finding(dep, 5, last_seen=now + timedelta(days=30), first_seen=now + timedelta(days=60))
    return dep


@pytest.mark.parametrize("route", ROUTES)
def test_every_served_ratio_has_its_basis_beside_it_and_is_what_the_basis_computes(route):
    payload = _read(_mixed(), route)
    found = list(_ratios(payload))
    assert found, "no ratio served"
    for path, holder, key in found:
        basis = holder.get(f"{key}_basis")
        assert basis is not None, f"{path} is served without its counts"
        assert set(basis) == {"numerator", "denominator", "unknown", "why"}, (path, basis)
        assert holder[key] == _as_computed(basis), (path, holder[key], basis)
        assert 0 <= basis["unknown"] <= basis["denominator"], (path, basis)
        assert basis["why"] is None, (path, basis)


def test_the_executive_summary_counts_what_could_not_be_read():
    payload = _read(_mixed(), "executive-summary")
    coverage = payload["asset_coverage"]
    # Five assets; the garbled one is counted classified, as it always was, and said.
    assert coverage["coverage_ratio_basis"] == {"numerator": 3, "denominator": 5, "unknown": 1, "why": None}
    assert coverage["coverage_ratio"] == 0.6
    assert coverage["managed_ratio_basis"]["denominator"] == 5
    assert coverage["managed_ratio_basis"]["unknown"] == 1
    assert payload["summary"]["coverage_ratio_basis"] == coverage["coverage_ratio_basis"]
    remediation = payload["remediation"]
    assert remediation["resolution_ratio_basis"] == {"numerator": 1, "denominator": 5, "unknown": 1, "why": None}
    assert remediation["resolution_ratio"] == 0.2


def test_the_operational_roll_up_counts_what_could_not_be_read():
    payload = _read(_mixed(), "operational-assurance")
    freshness = payload["evidence_freshness"]
    # One finding observed after this read's clock: its age cannot be read. It is
    # counted current, as it always was, and said.
    assert freshness["unknown"] == 1
    assert freshness["freshness_ratio_basis"] == {"numerator": 4, "denominator": 5, "unknown": 1, "why": None}
    assert freshness["freshness_ratio"] == 0.8
    backlog = payload["change_backlog"]
    # The same finding was seen last before it was seen first: its change cannot be read.
    assert backlog["needs_reassessment_ratio_basis"]["unknown"] == 1
    assert backlog["needs_reassessment_ratio_basis"]["denominator"] == 5
    assert payload["summary"]["freshness_ratio_basis"] == freshness["freshness_ratio_basis"]
    assert payload["summary"]["needs_reassessment_ratio_basis"] == backlog["needs_reassessment_ratio_basis"]
    assert payload["remediation"]["resolution_ratio_basis"]["unknown"] == 1


@pytest.mark.parametrize("route", ROUTES)
def test_a_ratio_with_no_denominator_is_null_and_its_counts_say_why(route):
    payload = _read(_deployment(), route)
    found = list(_ratios(payload))
    assert found
    for path, holder, key in found:
        basis = holder[f"{key}_basis"]
        assert holder[key] is None, (path, holder[key])
        assert basis["denominator"] == 0 and basis["numerator"] == 0 and basis["unknown"] == 0, (path, basis)
        assert basis["why"] and basis["why"].startswith(("no_assets", "no_findings")), (path, basis)
