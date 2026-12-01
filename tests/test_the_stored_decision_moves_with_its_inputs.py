"""The stored decision moves with its inputs, in the same transaction as they do.

The receipt, the bundle, the deployment detail and the dispatch fence publish the
STORED decision; decision-support computes it live. Round seven found write routes
that never refreshed the stored decision and write routes that refreshed it in a
second transaction after the write had committed. Every route is held to both by
tests/test_every_write_route_keeps_the_decision_current.py; this file holds the
consequences one at a time -- the dispatch fence, a signed outcome's retry, a
reader in between -- and the pause decision-support publishes beside its revision.
"""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone as dt_timezone

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.utils import timezone
from mythos_core import outcome as oc
from rest_framework.test import APIClient

from assurance.decision import compute_decision, decision_support, recompute_decision
from assurance.models import (
    ApprovedWorkflow,
    AssuranceClaim,
    Deployment,
    Finding,
    WorkflowChainOutcome,
)
from tests.decision_surfaces import one_decision
from tests.signed_chains import ENGINE_KEYS, record_signed

pytestmark = pytest.mark.django_db

User = get_user_model()


def _admin():
    return User.objects.create_user(
        username=f"admin{User.objects.count()}", password="x", role=User.Roles.ADMIN
    )


def _client():
    client = APIClient()
    client.force_authenticate(user=_admin())
    return client


def _base(dep):
    return f"/api/assurance/deployments/{dep.uuid}/"


def _scanned(name="d"):
    dep = Deployment.objects.create(name=f"{name}{Deployment.objects.count()}", owner=_admin())
    Deployment.objects.filter(pk=dep.pk).update(last_complete_scan_at=timezone.now())
    dep.refresh_from_db()
    recompute_decision(dep)
    return dep


def _finding(dep, severity="critical", status=Finding.Status.OPEN, n="1"):
    return Finding.objects.create(
        deployment=dep, fingerprint=f"fp-{severity}-{n}", finding_type="t", title="T",
        severity=severity, status=status,
    )


# ------------------------------------------------ the routes, one consequence at a time


def test_closing_the_last_critical_finding_reaches_every_surface():
    """The PATCH wrote the status and left the stored decision alone, in both
    directions: re-opening a critical left the receipt READY (the meta-test holds
    that one), and closing it left a NOT_RECOMMENDED nothing supported."""
    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    client = _client()
    assert one_decision(dep, client) == Deployment.Decision.NOT_RECOMMENDED
    response = client.patch(f"/api/assurance/findings/{finding.uuid}/", {"status": "closed"}, format="json")
    assert response.status_code == 200, response.content
    assert one_decision(dep, client) == Deployment.Decision.READY


def test_a_dispatch_retry_is_fenced_once_a_declaration_moves_the_decision(settings):
    """The push was authorized under a READY_RESTRICTED decision and lost. The
    declared architecture then held the deployment at AUDIT_INCOMPLETE -- live. The
    stored decision, and so the retry's fence, still said READY_RESTRICTED, and the
    retry pushed under an authority decision-support had already withdrawn."""
    import requests.exceptions as rex
    from cryptography.fernet import Fernet

    from assurance.dispatch import dispatch_finding, reconcile_attempt
    from assurance.models import ConnectorBinding, DispatchAttempt

    settings.ASSURANCE_CREDENTIAL_KEY = Fernet.generate_key().decode()
    pushes = []

    class _Timeout:
        def post(self, url, *, headers, json):
            raise rex.ReadTimeout("the answer never came back")

    class _Accepting:
        def post(self, url, *, headers, json):
            pushes.append(url)

            class _Response:
                status_code = 201
                text = '{"key": "SEC-1"}'

                @staticmethod
                def json():
                    return {"key": "SEC-1", "id": "1"}

                @staticmethod
                def raise_for_status():
                    return None

            return _Response()

    dep = _scanned()
    finding = _finding(dep, severity="low")
    recompute_decision(dep)
    binding = ConnectorBinding(
        deployment=dep, connector="jira", enabled=True,
        endpoint={"base_url": "https://jira.example", "project_key": "SEC"},
    )
    binding.set_secret("jira-tok")
    binding.save()
    first = dispatch_finding(finding, trigger=DispatchAttempt.Trigger.MANUAL, transport_factory=_Timeout)[0]
    assert first.policy_epoch == Deployment.Decision.READY_RESTRICTED
    reconcile_attempt(first, readback=lambda _op: False)

    client = _client()
    response = client.put(
        _base(dep) + "declared-architecture/", {"components": [{"kind": "model", "name": "never-observed"}]},
        format="json",
    )
    assert response.status_code == 200
    assert one_decision(dep, client) == Deployment.Decision.AUDIT_INCOMPLETE

    retry = dispatch_finding(
        Finding.objects.select_related("deployment").get(pk=finding.pk),
        trigger=DispatchAttempt.Trigger.SEVERITY,
        transport_factory=_Accepting,
    )[0]
    assert pushes == [], "a push went out under an authority decision-support had withdrawn"
    assert retry.outcome == DispatchAttempt.Outcome.SKIPPED_EPOCH_MOVED


def _signed_violation(dep):
    outcome = oc.build_outcome(
        deployment=str(dep.uuid), workflow="refund-over-limit", status=oc.VIOLATED, engine="achilles",
        engine_version="1.0.0", run_id="run-retry", evidence_digest="sha256:" + "ab" * 32,
        observed_at=datetime.now(dt_timezone.utc) - timedelta(minutes=1),
        reason="the gate refused the dispatch",
    )
    return oc.sign_outcome(outcome, ENGINE_KEYS["achilles"])


def test_a_signed_outcome_whose_refresh_failed_can_be_posted_again(engine_keyring, monkeypatch):
    """`ingest` committed the rows and the refresh ran after. A refresh that failed
    there (a lock timeout) left the violation recorded under a stored READY, and the
    engine's retry of the same envelope was refused as a replay -- so nothing could
    ever bring the two together. The rows now go with the refresh that failed, and
    the retry is simply the first successful post."""
    from django.db import OperationalError

    from assurance import views

    dep = Deployment.objects.create(name="obs", owner=_admin())
    ApprovedWorkflow.objects.create(deployment=dep, slug="refund-over-limit", name="refund")
    record_signed(dep, "refund-over-limit", oc.HELD, datetime.now(dt_timezone.utc) - timedelta(minutes=10))
    recompute_decision(dep)
    client = _client()
    # An Achilles held: a permit check, so ready with restrictions at best.
    assert one_decision(dep, client) == Deployment.Decision.READY_RESTRICTED

    real = views.recompute_decision
    failures = [OperationalError("database is locked")]

    def fails_once(deployment, **kwargs):
        if failures:
            raise failures.pop()
        return real(deployment, **kwargs)

    monkeypatch.setattr(views, "recompute_decision", fails_once)
    client.raise_request_exception = False
    url = _base(dep) + "chain-outcomes/observed/"
    violated = _signed_violation(dep)
    assert client.post(url, violated, format="json").status_code == 500
    assert not WorkflowChainOutcome.objects.filter(deployment=dep, status=oc.VIOLATED).exists()
    assert one_decision(dep, client) == Deployment.Decision.READY_RESTRICTED

    retry = client.post(url, violated, format="json")
    assert retry.status_code == 201, retry.content
    assert one_decision(dep, client) == Deployment.Decision.NOT_RECOMMENDED


@pytest.mark.django_db(transaction=True)
def test_a_reader_while_a_claim_moves_sees_one_decision(monkeypatch):
    """The claim committed, then the refresh ran in a transaction of its own. A
    reader on another connection in between saw decision-support compute the capped
    decision live under the revision the stored READY still held.

    Bundle 4 (a take-down commits before the decision it moved is recomputed) states the
    invariant in the stop's order, read by a reader on another connection in three
    windows: (1) before the take-down commits, the old state, live and stored agreeing;
    (2) after it commits and before the recompute, the claim taken down and the stored
    decision HELD -- marked pending recompute, never READY, never its earlier value and
    never more permissive than the live one; (3) after the recompute, one decision, live
    and stored agreeing. In no window a taken-down claim beside a READY stored decision."""
    from assurance import views
    from assurance.claims import derive_claims
    from assurance.decision import UNRECOMPUTED_PREFIX, _worse

    dep = _scanned()
    derive_claims(dep)
    AssuranceClaim.objects.filter(deployment=dep, valid_to__isnull=True).update(
        status=AssuranceClaim.ClaimStatus.SUPPORTED
    )
    recompute_decision(dep)
    claim = AssuranceClaim.objects.filter(deployment=dep, valid_to__isnull=True).first()
    client = _client()
    seen = {}

    def read(window):
        # Another thread is another connection: it sees only what has committed.
        # It reads without opening a transaction of its own. The test database
        # runs every transaction as BEGIN IMMEDIATE, as the deployed SQLite does,
        # so a reader that opened one would wait for this writer -- which is
        # waiting for the reader.
        def reader():
            try:
                row = Deployment.objects.values("decision", "decision_policy").get(pk=dep.pk)
                seen[window] = {
                    "live": compute_decision(Deployment.objects.get(pk=dep.pk)),
                    "stored": row["decision"],
                    "policy": row["decision_policy"] or "",
                    "claim": AssuranceClaim.objects.values_list("status", flat=True).get(pk=claim.pk),
                }
            finally:
                connection.close()

        thread = threading.Thread(target=reader)
        thread.start()
        thread.join()

    real_move, real_recompute = views.apply_claim_transition, views.recompute_decision_read_first

    def a_reader_before_the_take_down(*args, **kwargs):
        read("before")
        return real_move(*args, **kwargs)

    def a_reader_before_the_recompute(deployment, **kwargs):
        read("between")
        return real_recompute(deployment, **kwargs)

    monkeypatch.setattr(views, "apply_claim_transition", a_reader_before_the_take_down)
    monkeypatch.setattr(views, "recompute_decision_read_first", a_reader_before_the_recompute)
    response = client.post(
        f"/api/assurance/claims/{claim.uuid}/transition/", {"to_status": "contradicted"}, format="json"
    )
    assert response.status_code == 200, response.content
    for thread in [t for t in threading.enumerate() if t.name == views.TAKE_DOWN_RECOMPUTE_THREAD]:
        thread.join(30)
    read("after")
    ready = (Deployment.Decision.READY, Deployment.Decision.READY_RESTRICTED)
    contradicted = AssuranceClaim.ClaimStatus.CONTRADICTED
    # (1) Before the take-down commits: the old state, one decision.
    before = seen["before"]
    assert before["claim"] != contradicted, before
    assert before["live"] == before["stored"] == Deployment.Decision.READY, before
    # (2) Committed, not yet recomputed: the stop visible, the decision held.
    between = seen["between"]
    assert between["claim"] == contradicted, between
    assert between["policy"].startswith(UNRECOMPUTED_PREFIX), between
    assert between["stored"] not in ready and between["stored"] != before["stored"], between
    assert _worse(between["stored"], between["live"]) == between["stored"], between
    # (3) Recomputed: one decision again.
    after = seen["after"]
    assert after["claim"] == contradicted, after
    assert after["live"] == after["stored"] == Deployment.Decision.NEEDS_REMEDIATION, after
    assert not after["policy"].startswith(UNRECOMPUTED_PREFIX), after
    # Never a taken-down claim beside a READY stored decision.
    for window, read_ in seen.items():
        assert not (read_["claim"] == contradicted and read_["stored"] in ready), (window, read_)
    assert one_decision(dep, client) == Deployment.Decision.NEEDS_REMEDIATION


# ------------------------------------------------ the pause decision-support publishes


def test_decision_support_reads_the_pause_from_the_row_it_reads_the_revision_from():
    """An instance loaded before the operator paused still says READY. The revision
    in the payload is the pause's, so the decision beside it must be the pause."""
    dep = _scanned()
    loaded = Deployment.objects.get(pk=dep.pk)
    assert recompute_decision(Deployment.objects.get(pk=dep.pk), paused=True) == Deployment.Decision.PAUSED
    assert loaded.decision == Deployment.Decision.READY
    support = decision_support(loaded)
    row = Deployment.objects.values("decision", "decision_revision").get(pk=dep.pk)
    assert support["paused"] is True
    assert (support["decision"], support["revision"]) == (row["decision"], row["decision_revision"])


def test_a_pause_landing_before_the_decision_support_read_is_published_as_the_pause(monkeypatch):
    """The route read `paused` from the instance it loaded, before the transaction
    that read the revision. An operator's pause committed in between was published
    as a live READY under the revision that records the pause."""
    from assurance import views

    dep = _scanned()
    real = views.current_decision

    def then_an_operator_pauses(deployment):
        answer = real(deployment)
        # Another instance, as another request would hold: the route's own copy
        # keeps the READY it loaded.
        recompute_decision(Deployment.objects.get(pk=dep.pk), paused=True)
        return answer

    monkeypatch.setattr(views, "current_decision", then_an_operator_pauses)
    support = _client().get(_base(dep) + "decision-support/").json()
    row = Deployment.objects.values("decision", "decision_revision").get(pk=dep.pk)
    assert row["decision"] == Deployment.Decision.PAUSED
    assert (support["decision"], support["revision"]) == (row["decision"], row["decision_revision"])


# ------------------------------------- a claim's footing, and a withdrawn claim (item 48)


def _supported(dep, n=1):
    return AssuranceClaim.objects.create(
        deployment=dep, claim_type="ai_bom", statement=f"supported {n}", fingerprint=f"{n:064x}",
        system_fingerprint="ab" * 32, policy_version="p1", environment="production",
        status=AssuranceClaim.ClaimStatus.SUPPORTED,
    )


def _model(dep):
    from assurance.models import Asset

    return Asset.objects.create(
        deployment=dep, kind=Asset.Kind.MODEL, name="assistant", identifier="assistant",
        metadata={"model": "gpt-x", "adapter": "lora-a"},
    )


def test_a_recorded_footing_schedules_the_stored_decisions_refresh(monkeypatch):
    from assurance import claim_footing
    from assurance import signals

    dep = _scanned("footing")
    claim = _supported(dep)
    scheduled = []
    monkeypatch.setattr(signals, "schedule_decision_refresh", lambda pk, using=None: scheduled.append(pk))
    claim_footing.record_footing(claim)
    assert scheduled == [dep.pk]


def test_a_withdrawn_claim_that_was_the_only_support_is_counted_nowhere_and_the_decision_stands():
    """The value never moves (claims only cap the decision); the note and the
    supporting list do. Live and stored agree before and after."""
    from assurance import claim_footing

    dep = _scanned("withdrawn")
    model = _model(dep)
    claim = _supported(dep)
    claim_footing.record_footing(claim)
    recompute_decision(dep)
    before = decision_support(dep)
    assert before["decision"] == Deployment.Decision.READY
    assert [c["uuid"] for c in before["claims"]["supporting"]] == [str(claim.uuid)]
    assert "withdrawn_not_counted" not in before["claims"]  # none withdrawn: published as before
    assert before["note"] == "Ready, and supported by 1 current assurance claim(s) with no open retest."

    model.metadata = {**model.metadata, "adapter": "lora-b"}
    model.save(update_fields=["metadata"])  # a route change: the backstop refreshes the stored decision
    dep.refresh_from_db()
    after = decision_support(dep)
    assert after["decision"] == before["decision"] == dep.decision == compute_decision(dep)
    assert after["claims"]["supporting"] == []
    assert after["claims"]["withdrawn_not_counted"] == 1
    assert after["note"] == (
        "Ready, and supported by no current assurance claim: "
        "1 current claim version(s) left out as withdrawn, none counted."
    )


def test_a_narrowed_supporting_claim_is_counted_and_marked_narrowed():
    from assurance import claim_footing

    dep = _scanned("narrowed")
    _model(dep)
    claim = _supported(dep)
    claim_footing.record_footing(claim)
    from assurance.models import Asset

    Asset.objects.create(deployment=dep, kind=Asset.Kind.MODEL, name="fallback", identifier="fallback",
                         metadata={"model": "gpt-y"})
    read = decision_support(dep)
    assert read["claims"]["supporting"] == [{
        "uuid": str(claim.uuid), "claim_type": "ai_bom", "status": "supported", "statement": "supported 1",
        "standing": "narrowed",
    }]
    assert "withdrawn_not_counted" not in read["claims"]
