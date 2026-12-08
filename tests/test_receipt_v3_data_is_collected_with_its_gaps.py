"""Recovery receipt v3's data: collected where this backend records it, a named gap where not.

Owner, 1 Dec: "receipt v3 ships with gaps AND build the provider-job and
credential-history collection for AI-provider keys first". The format is the core's and
does not change here. :mod:`assurance.recovery_collection` collects, for one finding's
deployment:

- pending provider jobs from the observed effects this backend holds (every one an action
  a provider acknowledged and nobody observed completing), each entry saying where it came
  from and when it was read; a record that cannot be read is a gap naming it, never left
  out;
- what no record here holds -- the key a dispatch ran under, a job started outside the
  gate, and any AI-provider key's history -- as gaps with the owner's reasons, so an empty
  list never reads as "nothing pending" or "no history".

It never reads a key's value, and it writes nothing.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance import observed_outcomes
from assurance import recovery_collection as rc
from assurance.models import Finding, WorkflowChainOutcome
from tests import signed_chains
from tests.test_spine_authority_chain import WF, _world

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("engine_keyring")]

User = get_user_model()


def _finding(dep):
    return Finding.objects.create(
        deployment=dep, fingerprint=f"fp{Finding.objects.count()}", finding_type="tool_misuse", title="Tool misuse",
        severity="high",
    )


def _effect(dep, permit, **kw):
    return signed_chains.record_observed_effect(dep, WF, permit.outcome_id, timezone.now() - timedelta(seconds=5), **kw)


def _reasons(part):
    return {(gap["source"], gap["reason"]) for gap in part["gaps"]}


def test_each_observed_effect_is_a_pending_provider_job_saying_where_it_came_from_and_when():
    dep, _client, permit, _ = _world()
    row = _effect(dep, permit)
    finding = _finding(dep)
    now = timezone.now()

    collected = rc.collect(finding, now=now)

    jobs = collected["pending_provider_jobs"]
    assert collected["read_at"] == jobs["read_at"] == now.isoformat()
    [entry] = jobs["entries"]
    assert entry["source"] == f"workflow-chain-outcome:{row.uuid}"
    assert entry["outcome_id"] == row.outcome_id
    assert entry["dispatch_id"] == row.effect_dispatch_id
    assert entry["tool"] == {"kind": "mcp_server", "identifier": "crm-mcp"}
    assert entry["pending"] is True
    assert entry["execution"]["state"] == "accepted", "acknowledged, never observed committed"
    assert entry["read_at"] == now.isoformat()
    assert entry["basis"] == "demonstrated", "its signature verifies under the keyring"


def test_no_effect_recorded_is_never_an_empty_answer():
    dep, _client, _permit, _ = _world()
    finding = _finding(dep)

    jobs = rc.collect(finding)["pending_provider_jobs"]

    assert jobs["entries"] == []
    assert _reasons(jobs) == {("observed_effects", "not_collected"), ("observed_effects", "out_of_scope")}
    assert any("key" in gap["detail"] for gap in jobs["gaps"])


def test_a_record_that_cannot_be_read_is_a_gap_naming_it_never_left_out():
    dep, _client, permit, _ = _world()
    row = _effect(dep, permit)
    document = dict(row.effect_evidence, action="customer:delete")  # no longer what the signed digest names
    WorkflowChainOutcome.objects.filter(pk=row.pk).update(effect_evidence=document)

    jobs = rc.collect(_finding(dep))["pending_provider_jobs"]

    assert jobs["entries"] == []
    assert (f"workflow-chain-outcome:{row.uuid}", "unreadable") in _reasons(jobs)


def test_with_no_keyring_every_entry_reads_attested_and_says_so(monkeypatch):
    dep, _client, permit, _ = _world()
    _effect(dep, permit)
    monkeypatch.delenv(observed_outcomes.KEYRING_ENV, raising=False)

    jobs = rc.collect(_finding(dep))["pending_provider_jobs"]

    assert [entry["basis"] for entry in jobs["entries"]] == ["attested"]
    assert ("observed_effects", "unreadable") in _reasons(jobs)


def test_credential_history_for_ai_provider_keys_is_one_named_gap_and_nothing_is_built():
    dep, _client, _permit, _ = _world()

    history = rc.collect(_finding(dep))["credential_history"]

    assert history["entries"] == []
    assert history["gaps"] == [{"source": "ai_provider_keys", "reason": "not_collected", "detail": rc.NO_CREDENTIAL_HISTORY}]


def test_every_gap_reason_is_one_of_the_owner_s():
    dep, _client, permit, _ = _world()
    _effect(dep, permit)
    collected = rc.collect(_finding(dep))

    for part in ("pending_provider_jobs", "credential_history"):
        for gap in collected[part]["gaps"]:
            assert gap["reason"] in rc.GAP_REASONS
            assert gap["detail"]
    with pytest.raises(ValueError):
        rc._gap("x", "fine", "a reason nobody defined")


def test_no_key_value_is_read():
    """Nothing in the collection decrypts or reads a credential: ids, times and states only."""
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(rc))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update(alias.name for alias in node.names)
            names.add(getattr(node, "module", None) or "")
    for touch in ("get_secret", "decrypt_secret", "secret_ciphertext", "crypto", "ConnectorBinding", "PostureBinding"):
        assert touch not in names, touch


def test_the_collection_is_served_to_an_operator_who_can_see_the_finding_and_writes_nothing():
    dep, _client, permit, _ = _world()
    _effect(dep, permit)
    finding = _finding(dep)
    before = WorkflowChainOutcome.objects.count()

    owner = APIClient()
    owner.force_authenticate(user=dep.owner)
    answer = owner.get(f"/api/assurance/findings/{finding.uuid}/recovery-collection/")

    assert answer.status_code == 200, answer.content
    body = answer.json()
    assert len(body["pending_provider_jobs"]["entries"]) == 1
    assert body["credential_history"]["gaps"][0]["reason"] == "not_collected"
    assert WorkflowChainOutcome.objects.count() == before

    stranger = APIClient()
    stranger.force_authenticate(user=User.objects.create_user(username="someone", password="x", role="viewer"))
    assert stranger.get(f"/api/assurance/findings/{finding.uuid}/recovery-collection/").status_code == 404


def test_the_collection_route_is_not_a_stop():
    from safety.stops import STOP_ROUTES

    assert "finding-recovery-collection" not in STOP_ROUTES
