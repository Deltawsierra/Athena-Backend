"""A claim is narrowed or withdrawn when the route or an adapter it ran on changes, and a
correction reaches every claim derived from it (item 48).

The base is the route-change reopening (``tests/test_a_route_change_reopens_what_ran_on_it.py``):
a chain outcome is bound to the route it ran on, and a ``held`` on another route counts
as not exercised. A claim's footing (``assurance.claim_footing``) binds a claim version the
same way, per serving component, and to the claims it was derived from:

- the route (the model, the adapter) of every component it ran on changed: withdrawn;
  of some: narrowed to the others; a component it never ran on serves now: narrowed;
- a claim resting, directly or through others, on a superseded or withdrawn claim is
  withdrawn until it is corrected in turn (the core's ``rests_on_superseded``), two
  levels deep and more, and so is one whose correction lands while it is written;
- a superseded claim is kept and readable, marked superseded, never deleted;
- a withdrawn claim counts in no figure;
- a claim's stop route reads no footing.
"""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from assurance import claim_footing as cf
from assurance.legal import legal_posture
from assurance.models import Asset, AssuranceClaim, ClaimFooting, Deployment

pytestmark = pytest.mark.django_db

User = get_user_model()
Status = AssuranceClaim.ClaimStatus


def _deployment():
    owner = User.objects.create_user(username=f"u{User.objects.count()}", password="x", role=User.Roles.ADMIN)
    return Deployment.objects.create(name=f"footing-{Deployment.objects.count()}", owner=owner)


def _model(dep, name="assistant", **route):
    return Asset.objects.create(
        deployment=dep, kind=Asset.Kind.MODEL, name=name, identifier=name,
        metadata={"model": "gpt-x", "adapter": "lora-a", **route},
    )


def _move(asset, **route):
    asset.metadata = {**asset.metadata, **route}
    asset.save(update_fields=["metadata"])


def _claim(dep, n, status=Status.SUPPORTED):
    return AssuranceClaim.objects.create(
        deployment=dep, claim_type="ai_bom", statement=f"claim {n}", fingerprint=f"{n:064x}",
        system_fingerprint="ab" * 32, policy_version="p1", environment="production", status=status,
    )


def _correct(claim, n):
    """Supersede ``claim`` with a new version, as a re-derive does: the old one is kept."""
    new = _claim(claim.deployment, n)
    AssuranceClaim.objects.filter(pk=claim.pk).update(
        status=Status.SUPERSEDED, valid_to=timezone.now(), superseded_by=new,
    )
    return new


def _standing(dep, claim):
    return cf.standings_of(dep)[str(claim.uuid)]


# ------------------------------------------------------------ the route and the adapter


def test_a_claim_on_an_unchanged_route_stands():
    dep = _deployment()
    _model(dep)
    claim = _claim(dep, 1)
    cf.record_footing(claim)
    assert _standing(dep, claim)["standing"] == cf.CURRENT


@pytest.mark.parametrize("change", [{"adapter": "lora-b"}, {"model": "gpt-y"}, {"tokenizer": "tok-2"}])
def test_a_claim_is_withdrawn_when_the_route_or_adapter_it_ran_on_changes(change):
    dep = _deployment()
    asset = _model(dep)
    claim = _claim(dep, 1)
    cf.record_footing(claim)
    _move(asset, **change)
    read = _standing(dep, claim)
    assert read["standing"] == cf.WITHDRAWN
    assert read["reasons"] == [f"route_changed:{asset.uuid}"]
    # The claim row is not written for it.
    assert AssuranceClaim.objects.get(pk=claim.pk).status == Status.SUPPORTED


def test_a_claim_is_narrowed_to_the_components_that_still_serve_as_it_ran():
    dep = _deployment()
    one, two = _model(dep, "primary"), _model(dep, "secondary")
    claim = _claim(dep, 1)
    cf.record_footing(claim)
    _move(two, adapter="lora-b")
    read = _standing(dep, claim)
    assert (read["standing"], read["narrowed_to"]) == (cf.NARROWED, [str(one.uuid)])


def test_a_component_the_claim_never_ran_on_narrows_it():
    dep = _deployment()
    one = _model(dep, "primary")
    claim = _claim(dep, 1)
    cf.record_footing(claim)
    added = _model(dep, "fallback")
    read = _standing(dep, claim)
    assert (read["standing"], read["narrowed_to"], read["reasons"]) == (
        cf.NARROWED, [str(one.uuid)], [f"not_run_on:{added.uuid}"],
    )


def test_a_claim_with_no_footing_reads_as_it_always_did():
    dep = _deployment()
    asset = _model(dep)
    claim = _claim(dep, 1)
    _move(asset, adapter="lora-b")
    assert _standing(dep, claim)["standing"] == cf.CURRENT


# ------------------------------------------------------- a correction reaches what rests on it


def _chain(dep):
    """A, B derived from A, C derived from B."""
    _model(dep)
    a, b, c = _claim(dep, 1), _claim(dep, 2), _claim(dep, 3)
    cf.record_footing(a)
    cf.record_footing(b, rests_on=[a])
    cf.record_footing(c, rests_on=[b])
    return a, b, c


def test_a_correction_reaches_claims_derived_from_it_two_levels_deep():
    dep = _deployment()
    a, b, c = _chain(dep)
    assert [_standing(dep, x)["standing"] for x in (a, b, c)] == [cf.CURRENT] * 3
    a2 = _correct(a, 4)
    reads = cf.standings_of(dep)
    assert reads[str(a.uuid)]["standing"] == cf.SUPERSEDED
    assert reads[str(b.uuid)]["standing"] == cf.WITHDRAWN and f"rests_on:{a.uuid}" in reads[str(b.uuid)]["reasons"]
    assert reads[str(c.uuid)]["standing"] == cf.WITHDRAWN and f"rests_on:{a.uuid}" in reads[str(c.uuid)]["reasons"]
    # Until each is corrected in turn: B rests on A's new version, and C on B, again.
    cf.record_footing(b, rests_on=[a2])
    assert [_standing(dep, x)["standing"] for x in (a2, b, c)] == [cf.CURRENT] * 3


def test_a_route_change_under_a_claim_reaches_every_claim_derived_from_it():
    dep = _deployment()
    a, b, c = _chain(dep)
    _move(Asset.objects.get(deployment=dep), adapter="lora-b")
    reads = cf.standings_of(dep)
    assert [reads[str(x.uuid)]["standing"] for x in (a, b, c)] == [cf.WITHDRAWN] * 3


def test_a_narrowed_claim_narrows_what_rests_on_it():
    dep = _deployment()
    _model(dep, "primary")
    second = _model(dep, "secondary")
    a, b = _claim(dep, 1), _claim(dep, 2)
    cf.record_footing(a)
    cf.record_footing(b, rests_on=[a], ran_on={})
    _move(second, adapter="lora-b")
    assert _standing(dep, b)["standing"] == cf.NARROWED


def test_a_person_revoking_a_claim_withdraws_what_rests_on_it():
    dep = _deployment()
    a, b, c = _chain(dep)
    AssuranceClaim.objects.filter(pk=a.pk).update(status=Status.REVOKED)
    assert [_standing(dep, x)["standing"] for x in (a, b, c)] == [cf.WITHDRAWN] * 3


def test_a_correction_that_lands_while_a_derived_claim_is_written_reaches_it(monkeypatch):
    """B's footing read A as a claim of the deployment; A is corrected before B's footing
    is written. Every read after both reads B withdrawn: the standing is read from the
    record, never from what the write saw."""
    dep = _deployment()
    _model(dep)
    a, b, c = _claim(dep, 1), _claim(dep, 2), _claim(dep, 3)
    cf.record_footing(a)
    monkeypatch.setattr(cf, "_before_write", lambda: _correct(a, 9))
    cf.record_footing(b, rests_on=[a])
    monkeypatch.undo()
    cf.record_footing(c, rests_on=[b])
    reads = cf.standings_of(dep)
    assert reads[str(a.uuid)]["standing"] == cf.SUPERSEDED
    assert reads[str(b.uuid)]["standing"] == reads[str(c.uuid)]["standing"] == cf.WITHDRAWN


def test_a_correction_written_first_reaches_a_claim_derived_after_it():
    dep = _deployment()
    _model(dep)
    a, b = _claim(dep, 1), _claim(dep, 2)
    cf.record_footing(a)
    _correct(a, 9)
    cf.record_footing(b, rests_on=[a])
    assert _standing(dep, b)["standing"] == cf.WITHDRAWN


def test_a_claim_resting_on_another_deployments_claim_is_refused_and_a_cycle_is_withdrawn():
    dep, other = _deployment(), _deployment()
    _model(dep)
    a, b, theirs = _claim(dep, 1), _claim(dep, 2), _claim(other, 3)
    with pytest.raises(cf.FootingRefused):
        cf.record_footing(a, rests_on=[theirs])
    assert not ClaimFooting._base_manager.filter(claim=a).exists()
    cf.record_footing(a, rests_on=[b])
    cf.record_footing(b, rests_on=[a])
    reads = cf.standings_of(dep)
    assert {reads[str(x.uuid)]["standing"] for x in (a, b)} == {cf.WITHDRAWN}
    assert "rests_on_cycle" in reads[str(a.uuid)]["reasons"]


# ------------------------------------------------- kept and readable; counted nowhere


def test_a_superseded_claim_is_kept_readable_and_marked_superseded():
    dep = _deployment()
    a, _, _ = _chain(dep)
    a2 = _correct(a, 4)
    client = APIClient()
    client.force_authenticate(user=dep.owner)
    read = client.get(f"/api/assurance/claims/{a.uuid}/")
    assert read.status_code == 200, read.content
    assert (read.data["status"], str(read.data["superseded_by"])) == (Status.SUPERSEDED, str(a2.uuid))
    assert AssuranceClaim.objects.filter(pk=a.pk).exists()
    assert _standing(dep, a)["standing"] == cf.SUPERSEDED


def test_a_withdrawn_claim_counts_in_no_figure():
    dep = _deployment()
    a, b, c = _chain(dep)
    before = legal_posture(dep)
    assert (before["claim_count"], before["withdrawn_not_counted"]) == (3, 0)
    _move(Asset.objects.get(deployment=dep), adapter="lora-b")
    after = legal_posture(dep)
    assert (after["claim_count"], after["withdrawn_not_counted"]) == (0, 3)
    assert sum(after["by_legal_status"].values()) == 0
    assert after["summary"].startswith("0 current claim(s)")
    assert cf.counted([a, b, c], cf.standings_of(dep)) == []
    # A claim with no reading is not counted either: unknown is never current.
    assert cf.counted([a], {}) == []


def test_the_claims_read_serves_each_claims_standing_additively():
    dep = _deployment()
    a, b, c = _chain(dep)
    _move(Asset.objects.get(deployment=dep), adapter="lora-b")
    client = APIClient()
    client.force_authenticate(user=dep.owner)
    read = client.get(f"/api/assurance/deployments/{dep.uuid}/assurance-claims/")
    assert read.status_code == 200, read.content
    assert {row["uuid"]: row["standing"]["standing"] for row in read.data} == {
        str(x.uuid): cf.WITHDRAWN for x in (a, b, c)
    }
    assert all(row["status"] == Status.SUPPORTED for row in read.data)


def test_a_claims_stop_route_reads_no_footing_and_serves_no_standing():
    dep = _deployment()
    a, _, _ = _chain(dep)
    client = APIClient()
    client.force_authenticate(user=dep.owner)
    with CaptureQueriesContext(connection) as queries:
        stopped = client.post(f"/api/assurance/claims/{a.uuid}/transition/", {"to_status": Status.REVOKED}, format="json")
    assert stopped.status_code == 200, stopped.content
    assert not [q["sql"] for q in queries if "claimfooting" in q["sql"].lower()]
    assert AssuranceClaim.objects.get(pk=a.pk).status == Status.REVOKED
