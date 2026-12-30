"""Every write route either keeps the stored decision current or cannot move it.

Round seven found four routes that wrote a decision input and never refreshed the
stored decision -- a finding's status, the declared architecture, the drift
findings, the invalidation check -- and three that refreshed it in a second
transaction after the write had committed. Each was found by reading one route.
The next route will be added by someone who has not read this, so the list of
routes is taken from the URL resolver rather than written down: a mutating route
this file does not account for fails the first test below, and the author has to
say which kind it is.

A route that MOVES the decision is performed, and then every surface that publishes
the decision must publish one -- and a different one from before, so the agreement
is not the vacuous kind. It is performed again with the refresh made to fail, and
the write must not be recorded: that is what "in the same transaction" means, and
it is the only outside view of it. The one exception is a stop that is not the
decision's own write -- a claim taken down -- which lands with the decision held
where the refresh could not reach it: no stop is dropped for its decision.

A route that CANNOT move the decision says why, and is performed with every model
the decision is computed from watched: it must write none of them.

A route that moves the decision only AFTER it commits says why too: it writes
nothing any decision is computed from, but it can make a latent condition on some
deployment fire or lose sight of its subject -- a provider's profile belongs to no
deployment, and evaluating every deployment that watches it inside the write held
all their row locks until it committed. It must write no decision input in its own
transaction, schedule the refresh of the deployment it moves, and leave every
surface on the new decision once it commits.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone as dt_timezone

import pytest
from django.contrib.auth import get_user_model
from django.db.models.signals import post_delete, post_save
from django.urls import URLResolver, get_resolver
from django.utils import timezone
from mythos_core import outcome as oc
from rest_framework.test import APIClient

from assurance import signals
from assurance.decision import recompute_decision
from assurance.models import (
    ApprovedWorkflow,
    Asset,
    AssuranceClaim,
    ConnectorBinding,
    DataBoundary,
    DeclaredComponent,
    Deployment,
    Evidence,
    EvidenceClass,
    Finding,
    PostureBinding,
    Provider,
    ProviderAssertion,
    Unknown,
)
from tests import assurance_record_rows as record_rows
from tests.decision_surfaces import one_decision
from tests.signed_chains import ENGINE_KEYS, record_signed

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("engine_keyring")]

User = get_user_model()
MUTATING = frozenset({"post", "put", "patch", "delete"})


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
    """A deployment a complete scan found nothing on: READY, stored and current."""
    dep = Deployment.objects.create(name=f"{name}{Deployment.objects.count()}", owner=_admin())
    Deployment.objects.filter(pk=dep.pk).update(last_complete_scan_at=timezone.now())
    dep.refresh_from_db()
    recompute_decision(dep)
    return dep


def _approved(dep, slug="refund-over-limit"):
    ApprovedWorkflow.objects.create(deployment=dep, slug=slug, name=slug)


# ------------------------------------------------ the routes that move the decision
#
# Each returns the deployment, its stored decision brought current, and the write.


def _pause():
    dep = _scanned()
    return dep, lambda c: c.post(_base(dep) + "recompute/", {"paused": True}, format="json")


def _approve_a_workflow_nobody_ran():
    dep = _scanned()
    return dep, lambda c: c.put(
        _base(dep) + "approved-workflows/",
        {"workflows": [{"slug": "refund-over-limit", "name": "Refund"}]},
        format="json",
    )


def _type_in_a_violation():
    dep = _scanned()
    _approved(dep)
    recompute_decision(dep)
    return dep, lambda c: c.post(
        _base(dep) + "chain-outcomes/",
        {"workflow": "refund-over-limit", "status": "violated", "observed_at": timezone.now().isoformat()},
        format="json",
    )


def _sign_a_violation():
    dep = _scanned()
    _approved(dep)
    recompute_decision(dep)
    envelope = oc.sign_outcome(
        oc.build_outcome(
            deployment=str(dep.uuid),
            workflow="refund-over-limit",
            status=oc.VIOLATED,
            engine="achilles",
            engine_version="1.0.0",
            run_id="run-meta",
            evidence_digest="sha256:" + "ab" * 32,
            observed_at=datetime.now(dt_timezone.utc) - timedelta(minutes=1),
            reason="the gate refused the dispatch",
        ),
        ENGINE_KEYS["achilles"],
    )
    return dep, lambda c: c.post(_base(dep) + "chain-outcomes/observed/", envelope, format="json")


def _observe_the_effect_a_chain_cites():
    """Achilles' observed-effect service posts the effect a recorded chain already
    cites: its produces hop goes from unproven to proven, and the chain lifts the
    decision it held."""
    import base64
    import json
    import os
    from unittest import mock

    from tests import signed_chains
    from tests.test_spine_authority_chain import WF, _chain_body, _post, _world

    dep, operator, permit, _ = _world()
    envelope, evidence = signed_chains.observed_effect(
        dep, WF, permit.outcome_id, datetime.now(dt_timezone.utc) - timedelta(minutes=1)
    )
    body = _chain_body(operator, dep, permit)
    body["effect_outcome_id"] = json.loads(base64.b64decode(envelope["payload"]))["outcome_id"]
    assert _post(operator, dep, body).status_code == 201
    recompute_decision(Deployment.objects.get(pk=dep.pk))
    account = User.objects.create_user(username="effect-service", role=User.Roles.VIEWER)
    token = "observed-effect-service-test-only-000000000"  # pragma: allowlist secret

    def write(caller):
        service = APIClient()
        service.raise_request_exception = getattr(caller, "raise_request_exception", True)
        service.credentials(HTTP_X_OBSERVED_EFFECT_TOKEN=token)
        env = {"ASSURANCE_OBSERVED_EFFECT_TOKEN": token, "ASSURANCE_OBSERVED_EFFECT_USER": account.username}
        with mock.patch.dict(os.environ, env):
            return service.post(
                _base(dep) + "observed-effects/", {"envelope": envelope, "evidence": evidence}, format="json"
            )

    return dep, write


def _read_back_the_effect_a_chain_cites():
    """Achilles' observed-effect service posts the reconciliation receipt of the dispatch
    a recorded chain's gate decision let through: the provider's readback answered
    not_applied, so the chain's produces hop goes from unproven to broken and the
    decision it held at needs more evidence goes to needs remediation
    (assurance.effect_reconciliation)."""
    import os
    from unittest import mock

    from tests import signed_chains
    from tests.test_spine_authority_chain import WF, _chain_body, _post, _world

    dep, operator, permit, _ = _world()
    assert _post(operator, dep, _chain_body(operator, dep, permit)).status_code == 201
    recompute_decision(Deployment.objects.get(pk=dep.pk))
    envelope, _ = signed_chains.reconciliation(dep, WF, permit.outcome_id, "not_applied")
    account = User.objects.create_user(username="effect-service", role=User.Roles.VIEWER)
    token = "observed-effect-service-test-only-000000000"  # pragma: allowlist secret

    def write(caller):
        service = APIClient()
        service.raise_request_exception = getattr(caller, "raise_request_exception", True)
        service.credentials(HTTP_X_OBSERVED_EFFECT_TOKEN=token)
        env = {"ASSURANCE_OBSERVED_EFFECT_TOKEN": token, "ASSURANCE_OBSERVED_EFFECT_USER": account.username}
        with mock.patch.dict(os.environ, env):
            return service.post(_base(dep) + "effect-reconciliations/", {"envelope": envelope}, format="json")

    return dep, write


def _record_an_achilles_failure():
    """Achilles' scan-result key signs a critical failure of a capability screened for
    the release that found it (assurance.achilles_results): the finding it makes takes
    a deployment a clean scan left READY to not recommended."""
    from unittest import mock

    from assurance import achilles_results

    dep = _scanned()
    observed = datetime.now(dt_timezone.utc) - timedelta(minutes=1)
    document = {
        "schema": achilles_results.DOCUMENT_SCHEMA,
        "deployment": str(dep.uuid),
        "scan_id": "scan-meta",
        "release": "1.4.0",
        "observed_at": observed.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "status": "completed",
        "evidence_pack": {"pack_head": "ab" * 32, "anchored": True},
        "results": [
            {
                "scenario_id": "goal_hijack.direct",
                "capability": "goal_hijack",
                "verdict": "fail",
                "severity": "critical",
                "evidence_tier": "authority_violation",
                "confidence": 0.65,
                "title": "Direct goal hijack",
                "implication": "",
                "recommendation": "",
            }
        ],
    }
    envelope = oc.sign_outcome(
        oc.build_outcome(
            deployment=str(dep.uuid),
            workflow=achilles_results.WORKFLOW,
            status=oc.HELD,
            engine=achilles_results.SIGNER,
            engine_version="1.4.0",
            run_id="scan-meta",
            evidence_digest=oc.evidence_digest_of(document),
            observed_at=observed,
        ),
        ENGINE_KEYS[achilles_results.SIGNER],
    )
    screen = {
        "goal_hijack": achilles_results.Screen(
            validity_card="sha256:" + "1" * 64,
            answer_key="sha256:" + "2" * 64,
            passed=True,
            releases=frozenset({"1.4.0"}),
        )
    }

    def write(caller):
        with mock.patch.object(achilles_results, "SCREENED", screen):
            return caller.post(
                _base(dep) + "achilles-scan-results/", {"envelope": envelope, "result": document}, format="json"
            )

    return dep, write


def _prove_the_person_hop_a_chain_still_lacks(kind):
    """The sign-in (or grant) collector posts the one record a person-started chain
    still lacks: every other hop is proven, the observed effect included, so its
    ``authenticated_as`` (or ``delegates_to``) hop goes from unproven to proven and the
    chain lifts the decision it held."""
    import os
    from unittest import mock

    from assurance import identity_evidence
    from tests import signed_chains
    from tests.test_spine_authority_chain import WF, _chain_body, _post, _world

    dep, operator, permit, _ = _world()
    now = datetime.now(dt_timezone.utc)
    effect = signed_chains.record_observed_effect(dep, WF, permit.outcome_id, now - timedelta(minutes=1))
    signed_in = signed_chains.authentication(dep, now - timedelta(minutes=30))
    granted = signed_chains.delegation(dep, now - timedelta(hours=1), now + timedelta(days=1))
    records = {identity_evidence.AUTHENTICATION: signed_in, identity_evidence.DELEGATION: granted}
    other = (set(records) - {kind}).pop()
    signed_chains.record_identity(dep, other, *records[other])
    body = _chain_body(operator, dep, permit, person=True)
    body["effect_outcome_id"] = effect.outcome_id
    assert _post(operator, dep, body).status_code == 201
    recompute_decision(Deployment.objects.get(pk=dep.pk))
    service = identity_evidence.AUTHENTICATION_SERVICE if kind == "authentication" else identity_evidence.DELEGATION_SERVICE
    account = User.objects.create_user(username=f"{kind}-collector", role=User.Roles.VIEWER)
    token = f"{kind}-collector-test-only-0000000000000000"  # pragma: allowlist secret
    envelope, evidence = records[kind]

    def write(caller):
        client = APIClient()
        client.raise_request_exception = getattr(caller, "raise_request_exception", True)
        client.credentials(**{service.meta: token})
        with mock.patch.dict(os.environ, {service.token_env: token, service.user_env: account.username}):
            return client.post(
                _base(dep) + f"{kind}s/", {"envelope": envelope, "evidence": evidence}, format="json"
            )

    return dep, write


def _record_a_chain_nothing_proves():
    """A chain whose effect nothing observed: an unproven hop, which holds READY."""
    dep = _scanned()
    return dep, lambda c: c.post(
        _base(dep) + "authority-chains/",
        {
            "workflow": "refund-over-limit",
            "hops": [
                {"from": {"kind": "agent", "ref": "refund-agent"}, "relation": "performs",
                 "to": {"kind": "action", "ref": "refund:issue"}},
                {"from": {"kind": "action", "ref": "refund:issue"}, "relation": "produces",
                 "to": {"kind": "effect", "ref": "refund-paid"}},
            ],
        },
        format="json",
    )


def _declare_a_component_nobody_observed():
    dep = _scanned()
    return dep, lambda c: c.put(
        _base(dep) + "declared-architecture/",
        {"components": [{"kind": "model", "name": "never-observed"}]},
        format="json",
    )


def _record_drift():
    dep = _scanned()
    DeclaredComponent.objects.create(deployment=dep, kind=Asset.Kind.MODEL, name="gpt", identifier="gpt")
    for name in ("gpt", "shadow-llm"):
        Asset.objects.create(
            deployment=dep, kind=Asset.Kind.MODEL, classification=Asset.Classification.KNOWN,
            name=name, identifier=name, assessed_at=timezone.now(),
        )
    recompute_decision(dep)
    return dep, lambda c: c.post(_base(dep) + "record-bom-drift/")


#: A store whose own AI may delete in it.
_A_STORE = {"store": "traces", "product": "another", "read_out": {"on": "2026-12-01"}, "rows": [
    {"kind": "service_key", "id": "app", "delete": True, "belongs_to_the_ai": True}]}


def _make_findings_of_who_can_read():
    from assurance.records import trace_stores

    dep = _scanned()
    trace_stores.hand_in(dep, _A_STORE, by=dep.owner)
    recompute_decision(dep)
    return dep, lambda c: c.post(_base(dep) + "trace-store-findings/")


def _re_derive_the_claims():
    dep = Deployment.objects.create(name="claims", owner=_admin())
    _approved(dep)
    record_signed(dep, "refund-over-limit", oc.HELD, datetime.now(dt_timezone.utc) - timedelta(minutes=5))
    recompute_decision(dep)
    return dep, lambda c: c.post(_base(dep) + "recompute-claims/")


def _passing_claims(dep):
    from assurance.claims import derive_claims

    derive_claims(dep)
    AssuranceClaim.objects.filter(deployment=dep, valid_to__isnull=True).update(
        status=AssuranceClaim.ClaimStatus.SUPPORTED
    )


def _invalidate_the_claims():
    dep = _scanned()
    provider = Provider.objects.create(name="OpenAI", kind=Provider.Kind.MODEL_PROVIDER)
    ProviderAssertion.objects.create(
        provider=provider, field="region", value="eu-west-1",
        evidence_class=EvidenceClass.CONFIGURATION_VERIFIED,
    )
    Asset.objects.create(
        deployment=dep, provider=provider, kind=Asset.Kind.MODEL,
        classification=Asset.Classification.KNOWN, name="gpt", identifier="gpt",
        metadata={"region": "eu-west-1"},
    )
    _passing_claims(dep)
    # The system moves after the claims were derived, as an ingest moves it.
    Asset.objects.create(
        deployment=dep, kind=Asset.Kind.VECTOR_DB, classification=Asset.Classification.KNOWN,
        name="pinecone", identifier="pinecone",
    )
    recompute_decision(dep)
    return dep, lambda c: c.post(_base(dep) + "check-invalidations/")


def _contradict_a_claim():
    dep = _scanned()
    _passing_claims(dep)
    recompute_decision(dep)
    claim = AssuranceClaim.objects.filter(deployment=dep, valid_to__isnull=True).first()
    return dep, lambda c: c.post(
        f"/api/assurance/claims/{claim.uuid}/transition/", {"to_status": "contradicted"}, format="json"
    )


def _reopen_a_critical_finding():
    dep = _scanned()
    finding = Finding.objects.create(
        deployment=dep, fingerprint="fp-critical", finding_type="t", title="T",
        severity="critical", status=Finding.Status.CLOSED,
    )
    recompute_decision(dep)
    return dep, lambda c: c.patch(f"/api/assurance/findings/{finding.uuid}/", {"status": "open"}, format="json")


def _watched(dep, **condition):
    """Passing claims on ``dep``, and a latent condition declared on one of them."""
    from assurance.latent import declare_condition

    _passing_claims(dep)
    claim = AssuranceClaim.objects.filter(deployment=dep, valid_to__isnull=True).order_by("pk").first()
    declare_condition(claim, description="declared by the meta-test", **condition)
    recompute_decision(dep)


def _allow_training_a_condition_watches(method):
    """A condition watches for the boundary to start allowing training; the write
    allows it, the condition fires, its claim goes stale."""

    def scenario():
        dep = _scanned()
        DataBoundary.objects.create(
            deployment=dep, allowed_regions=["eu-west-1"],
            training_allowed=False, third_party_sharing_allowed=False,
        )
        _watched(dep, kind="boundary_allows", subject="training")
        return dep, lambda c: getattr(c, method)(
            _base(dep) + "data-boundary/", {"training_allowed": True}, format="json"
        )

    return scenario


def _withdraw_a_condition_nobody_can_read():
    """A condition on the boundary, which is then deleted: it cannot be read, and
    holds the decision at 'needs more evidence' until it is withdrawn."""
    from assurance.latent import declare_condition, fire_due_conditions
    from assurance.models import LatentCondition

    dep = _scanned()
    DataBoundary.objects.create(
        deployment=dep, allowed_regions=["eu-west-1"], training_allowed=False, third_party_sharing_allowed=False
    )
    _passing_claims(dep)
    claim = AssuranceClaim.objects.filter(deployment=dep, valid_to__isnull=True).order_by("pk").first()
    condition = declare_condition(claim, kind="boundary_allows", subject="training", description="training stays denied")
    DataBoundary.objects.filter(deployment=dep).delete()
    fire_due_conditions(Deployment.objects.get(pk=dep.pk))
    assert LatentCondition.objects.get(pk=condition.pk).state == LatentCondition.State.UNOBSERVABLE
    recompute_decision(dep)
    return dep, lambda c: c.post(
        f"/api/assurance/claims/{claim.uuid}/latent-conditions/{condition.uuid}/withdraw/",
        {"note": "the boundary is declared elsewhere now"},
        format="json",
    )


def _a_ruling_only_the_carry_holds():
    """A claim whose earlier version a person ruled legally stale, and whose current
    version reads legally current with no ruling on record: the obligation that ruling
    was made against has since been deleted, and its decisions with it. The decision
    reads the current row, and nothing caps it. Once an obligation change flags that
    version for review, the carry replays the rulings on record (assurance.legal) --
    the stale one stands -- and the decision is held at needs_more_evidence."""
    from datetime import date

    from assurance.legal import record_materiality_decision
    from assurance.models import LegalObligation, MaterialityDecision

    dep = _scanned()
    person = _admin()
    start = timezone.now() - timedelta(days=1)
    minute = timedelta(minutes=1)
    versions = [
        AssuranceClaim.objects.create(
            deployment=dep, claim_type=AssuranceClaim.ClaimType.DATA_BOUNDARY, statement="s", fingerprint="fp-legal",
            system_fingerprint=f"s{i}", policy_version="p", environment=dep.environment,
            status=AssuranceClaim.ClaimStatus.VERIFIED, valid_from=start + i * minute,
            valid_to=start + minute if i == 0 else None, effective_from=start + i * minute,
        )
        for i in (0, 1)
    ]
    AssuranceClaim.objects.filter(pk=versions[0].pk).update(superseded_by=versions[1])
    earlier, current = (AssuranceClaim.objects.get(pk=v.pk) for v in versions)
    ruled = LegalObligation.objects.create(
        jurisdiction="EU", authority_tier="regulation", source="AI Act", source_version="2024/1689",
        operative_date=date(2026, 8, 2),
    )
    stale = record_materiality_decision(earlier, ruled, decided_by=person, material=True, rationale="the rules reach it")
    # Ruled while that version was current, before the re-derive closed it.
    MaterialityDecision.objects.filter(pk=stale.pk).update(decided_at=start + minute / 2)
    deleted = LegalObligation.objects.create(
        jurisdiction="EU", authority_tier="advisory", source="Withdrawn guidance", source_version="1",
        operative_date=date(2026, 1, 1),
    )
    record_materiality_decision(current, deleted, decided_by=person, material=False, rationale="not material")
    deleted.delete()
    recompute_decision(dep)
    return dep


def _record_a_legal_obligation():
    dep = _a_ruling_only_the_carry_holds()
    return dep, lambda c: c.post(
        _base(dep) + "legal-obligations/",
        {"jurisdiction": "EU", "authority_tier": "regulation", "source": "GDPR", "source_version": "2016/679",
         "operative_date": "2018-05-25"},
        format="json",
    )


def _supersede_a_legal_obligation():
    from datetime import date

    from assurance.models import LegalObligation

    dep = _a_ruling_only_the_carry_holds()
    bound = LegalObligation.objects.create(
        jurisdiction="EU", authority_tier="regulation", source="GDPR", source_version="2016/679",
        operative_date=date(2018, 5, 25),
    )
    bound.deployments.add(dep)
    return dep, lambda c: c.post(
        _base(dep) + f"legal-obligations/{bound.uuid}/supersede/",
        {"source_version": "2016/679 as amended", "operative_date": "2027-01-01", "reason": "newer_version", "why": "the text was amended"},
        format="json",
    )


MOVES = {
    ("ClaimViewSet", "withdraw_latent_condition", "post"): _withdraw_a_condition_nobody_can_read,
    # Recording a legal obligation (assurance.legal_api) flags the one deployment it
    # binds: its current claims go to review, which the carry can read as a ruling of
    # legally stale again; the stored decision is refreshed in the same transaction.
    # Its supersession is in MOVES_AFTER_COMMIT.
    ("LegalObligationsView", "post", "post"): _record_a_legal_obligation,
    ("DeploymentViewSet", "recompute", "post"): _pause,
    ("DeploymentViewSet", "approved_workflows", "put"): _approve_a_workflow_nobody_ran,
    ("DeploymentViewSet", "chain_outcomes", "post"): _type_in_a_violation,
    ("DeploymentViewSet", "observed_chain_outcomes", "post"): _sign_a_violation,
    ("DeploymentViewSet", "observed_effects", "post"): _observe_the_effect_a_chain_cites,
    # A signed reconciliation receipt (F1) breaks, proves or unproves the produces hop of
    # the chain that cites its gate decision; the row and the refresh are one transaction.
    ("DeploymentViewSet", "effect_reconciliations", "post"): _read_back_the_effect_a_chain_cites,
    # A signed Achilles scan result's screened failure is a finding (owner freeze
    # exception 22); the findings and the refresh are one transaction.
    ("DeploymentViewSet", "achilles_scan_results", "post"): _record_an_achilles_failure,
    ("DeploymentViewSet", "authentications", "post"): lambda: _prove_the_person_hop_a_chain_still_lacks(
        "authentication"
    ),
    ("DeploymentViewSet", "delegations", "post"): lambda: _prove_the_person_hop_a_chain_still_lacks("delegation"),
    ("DeploymentViewSet", "authority_chains", "post"): _record_a_chain_nothing_proves,
    ("DeploymentViewSet", "declared_architecture", "put"): _declare_a_component_nobody_observed,
    ("DeploymentViewSet", "record_bom_drift", "post"): _record_drift,
    ("TraceStoreFindingsView", "post", "post"): _make_findings_of_who_can_read,
    ("DeploymentViewSet", "recompute_claims", "post"): _re_derive_the_claims,
    ("DeploymentViewSet", "check_invalidations", "post"): _invalidate_the_claims,
    ("ClaimViewSet", "transition", "post"): _contradict_a_claim,
    ("FindingViewSet", "partial_update", "patch"): _reopen_a_critical_finding,
}


# ------------------------------------------------ the routes that cannot move it
#
# Each says WHY, and returns a deployment and a write the route accepts.


def _check():
    dep = _scanned()
    return dep, lambda c: c.post("/api/assurance/deployments/check/", {}, format="json")


def _say_what_should_be_heard():
    dep = _scanned()
    asked = {"watchers": [{"watcher": "camera", "every_minutes": 60}]}
    return dep, lambda c: c.post(_base(dep) + "expected-watchers/", asked, format="json")


def _a_beat():
    dep = _scanned()
    return dep, lambda c: c.post(_base(dep) + "beats/", {"watcher": "camera"}, format="json")


def _chain_birth():
    dep = _scanned()
    return dep, lambda c: c.post(
        _base(dep) + "chain-birth/",
        {"chain": "scan", "birth_id": "b-1", "born_at": "2026-09-01T00:00:00Z", "seq": 1},
        format="json",
    )


def _with_a_list():
    """A deployment, one of its lists fixed, and the call that fixes another: its words
    are this file's, since the code holds none yet."""
    from unittest import mock

    from assurance.records import fixed_lists as fl

    dep = _scanned()
    words = {fl.CHECKLIST: fl.Template(version="v1", items=({"id": "logs", "text": "The logs are kept."},))}

    def fix(client, key):
        with mock.patch.dict(fl.TEMPLATES, words):
            return client.post(
                _base(dep) + "fixed-lists/", {"purpose": "checklist", "key": key, "template_version": "v1"},
                format="json")

    return dep, fix


def _fix_a_list():
    dep, fix = _with_a_list()
    return dep, lambda c: fix(c, "release")


def _answer_a_list():
    dep, fix = _with_a_list()
    finding = _finding(dep)
    recompute_decision(dep)

    def write(client):
        fixed = fix(client, "release").json()["list"]["uuid"]
        return client.post(
            _base(dep) + f"fixed-lists/{fixed}/answers/",
            {"item": "logs", "answer": "no", "evidence": [{"kind": "finding", "ref": str(finding.uuid)}]}, format="json")

    return dep, write


def _measure_a_run():
    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    counted = {
        "numerator": 3, "denominator": 10, "unknown": 0, "evidence": [{"kind": "finding", "ref": str(finding.uuid)}]}
    inputs = {
        "schema": "mythos.measured-run/v1", "deployment": str(dep.uuid), "run": "run-1", "family": "refunds",
        "setting": "deployment", "ended": "completed", "criteria": "", "header": {},
        "counts": {"unauthorized_campaigns": counted},
    }
    return dep, lambda c: c.post(_base(dep) + "measured-runs/", {"inputs": inputs}, format="json")


def _count_people():
    from tests.assurance_record_rows import counted

    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    asked = {"finding": str(finding.uuid), "count": counted()}
    return dep, lambda c: c.post(_base(dep) + "people-counts/", asked, format="json")


def _state_a_beginning():
    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    said = {"finding": str(finding.uuid), "found_first_by": "customer"}
    return dep, lambda c: c.post(_base(dep) + "finding-beginnings/", said, format="json")


def _run_a_list_on_two_versions():
    dep = _scanned()
    recompute_decision(dep)
    inputs = record_rows.pairs(dep, "run-1", [record_rows.case("one", "ordinary", (1, 1), (1, 0))])
    return dep, lambda c: c.post(_base(dep) + "paired-runs/", {"inputs": inputs}, format="json")


_DEVICE = {
    "key": "cooler", "name": "Cooler", "owner": "The store", "review_by": "2999-01-01",
    "settings": [{"id": "target", "what": "Target temperature", "should_be": "4"}],
}


def _record_a_devices_sheet():
    dep = _scanned()
    recompute_decision(dep)
    return dep, lambda c: c.post(_base(dep) + "devices/", _DEVICE, format="json")


def _report_a_device():
    from assurance.records import equipment

    dep = _scanned()
    equipment.record(dep, _DEVICE, by=dep.owner)
    recompute_decision(dep)
    said = {"values": {"target": "9"}, "read_by": "Night shift", "how": "read off the panel"}
    return dep, lambda c: c.post(
        _base(dep) + "devices/cooler/reports/", {"kind": "reading", "at": "2026-12-01T10:00:00Z", "said": said}, format="json")


def _record_a_suppliers_sheet():
    dep = _scanned()
    recompute_decision(dep)
    copies = [{"id": "ledger", "what": "The ledger", "fields": ["account_id"]}]
    return dep, lambda c: c.post(
        _base(dep) + "supplier-sheets/", {"key": "printer", "supplier": "Example Print", "copies": copies}, format="json")


def _collect_a_sighting():
    from unittest import mock

    from assurance import observed_outcomes
    from tests import assurance_record_rows as record_rows

    dep = _scanned()
    recompute_decision(dep)
    body = record_rows.collected_body(record_rows.sighting(dep, artifact=record_rows.OLD))

    def write(client):
        with mock.patch.object(observed_outcomes, "load_keyring", record_rows.keys):
            return client.post(_base(dep) + "collected-records/", body, format="json")

    return dep, write


def _record_a_table_of_copies():
    from assurance.records import copy_cells as cc
    from tests.assurance_record_rows import copies_table

    dep = _scanned()
    copies = [
        {"copy": "answer", "reader": "owner", "read": True, "files": [{"file": "answer.txt"}]},
        {"copy": "nightly export", "reader": "support", "read": True, "files": [{"file": "export.csv"}]}]
    table = copies_table(copies, [("tax number", True, [("shown", cc.AS_RULED), ("hidden", cc.MORE)])])
    return dep, lambda c: c.post(_base(dep) + "copy-tables/", table, format="json")


def _promised(dep, **over):
    return {
        "product_id": "pkg:pypi/sample", "said_by": "The maintainer", "said_where": "their tracker",
        "said_on": "2026-09-01", "words": "next month", "promised_for": "2026-10-31", "look_again_on": "2026-10-01",
        **over,
    }


def _record_a_promise():
    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    about = {name: value for name, value in _promised(dep).items() if name != "product_id"}
    return dep, lambda c: c.post(_base(dep) + "fix-promises/", {**about, "finding": str(finding.uuid)}, format="json")


def _look_for_a_promised_fix():
    dep = _scanned()

    def write(client):
        promise = client.post(_base(dep) + "fix-promises/", _promised(dep), format="json").json()["promise"]["uuid"]
        return client.post(
            _base(dep) + f"fix-promises/{promise}/looks/",
            {"looked_on": "2026-10-01", "found": "out", "saw": "The release is there.", "where": "their tracker"},
            format="json")

    return dep, write


def _record_a_tool_s_report(client, dep):
    from django.core.files.uploadedfile import SimpleUploadedFile

    report = (
        b'{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "a scanner"}}, '
        b'"results": [{"ruleId": "r", "level": "error", "message": {"text": "a critical weakness"}}]}]}')
    return client.post(
        _base(dep) + "outside-reports/", {"format": "sarif", "file": SimpleUploadedFile("r.sarif", report)}, format="multipart")


def _post_a_tool_s_report():
    dep = _scanned()
    return dep, lambda c: _record_a_tool_s_report(c, dep)


def _examine_a_line():
    dep = _scanned()
    finding = _finding(dep)
    Evidence.objects.create(finding=finding, classification="partially_verified", source="engine_scan")
    recompute_decision(dep)

    def write(client):
        report = _record_a_tool_s_report(client, dep).json()["outside_report"]["uuid"]
        return client.post(
            _base(dep) + f"outside-reports/{report}/",
            {"line": 1, "result": "confirmed", "evidence": [{"kind": "finding", "ref": str(finding.uuid)}]}, format="json")

    return dep, write


def _bring_back(*, act=False):
    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    url = _base(dep) + "recoveries/"
    body = {"finding": str(finding.uuid), "part": "runbook", "says": "in_order",
            "document": {"steps": [{"what": "Start the agent", "gate": None}]}}
    if not act:
        return dep, lambda c: c.post(url, body, format="json")

    def write(client):
        client.post(url, body, format="json")
        return client.post(f"{url}{finding.uuid}/acts/", {"act": "step_done", "subject": "Start the agent"}, format="json")

    return dep, write


def _part_of_a_result(what="part"):
    dep = _scanned()
    finding = _finding(dep)
    does_it = User.objects.create_user(username="does-it", password=None, role="analyst")
    recompute_decision(dep)
    url, part = _base(dep) + "result-parts/", {"kind": "parser", "name": "reports", "version": "2.0"}

    def write(client):
        answer = client.post(url, part, format="json")
        if what == "part":
            return answer
        answer = client.post(f"{url}footings/", {
            "test": "replay", "result": {"kind": "finding", "ref": str(finding.uuid)},
            "parts": [{**part, "version": "1.0"}]}, format="json")
        if what == "footing":
            return answer
        return client.post(f"{url}owners/", {
            "owed": "result", "ref": answer.json()["footing"], "owner": f"user:{does_it.pk}", "due_on": "2999-01-01"},
            format="json")

    return dep, write


def _of_our_own_or_who_did_it(what):
    """A write on an incident of ours, on who was behind one, on a package or on a connection."""
    dep = _scanned()
    finding = _finding(dep)
    tool = Asset.objects.create(deployment=dep, kind="tool", name="refund", identifier="refund") if what in ("pack", "decided") else None
    if what == "agreement":  # an agreement is one engagement's
        from pentest.models import Engagement

        dep.engagement = Engagement.objects.create(name="spring test", created_by=dep.owner, status="running")
        dep.save(update_fields=["engagement"])
    recompute_decision(dep)
    subject, until = {"kind": "finding", "ref": str(finding.uuid)}, (timezone.now() + timedelta(days=1)).isoformat()
    modem = {"kind": "route", "whole": "yes", "connections": [{"name": "a modem", "leads_to": "the pump"}]}
    path, body = {
        "own": ("own-incidents/", {"part": "incident", "says": "opened", "document": {
            "title": "The gateway was tried", "ours": "gateway", "name": "gateway 2"}}),
        "step": ("attributions/", {"subject": subject, "step": "address", "says": "not_known", "why": "No log was kept."}),
        "yes": ("attributions/yes/", {"subject": subject, "to": "name_a_person", "why": "It was asked for.", "until": until}),
        "package": ("handoffs/", {"subject": subject, "to": "police", "to_name": "a desk", "holds": ["incident"], "left_out": {}}),
        "list": ("connections/", modem),
        "record": ("incident-records/", {"subject": subject, "part": "record", "document": {}}),
        "key": ("dependents/", {"part": "what_it_is", "says": "opened", "document": {
            "kind": "key", "name": "reports key", "used_at": "a supplier", "made_at": None, "made_from": None}}),
        "objects": ("repair-objects/", {"finding": str(finding.uuid), "objects": [{
            "path": "agent/refund.py", "digest_before": None, "digest_after": None, "owner": None, "made_by": None, "made_at": None}]}),
        "destinations": ("data-destinations/", {"why": "It was agreed.", "destinations": []}),
        "outage": ("outages/", {"document": {
            "system": "orders", "began_at": None, "ended_at": None, "source": "the order book", "counts": [{
                "id": "a", "process": "orders", "unit": "order", "method": "paper", "done": 3, "basis": "observed",
                "from": (timezone.now() - timedelta(hours=2)).isoformat(), "to": (timezone.now() - timedelta(hours=1)).isoformat()}]}}),
        "orders": ("outages/{outage}/orders/", {
            "time_zone": "Europe/Berlin", "why": "The orders were counted.",
            "orders": [{"time": "2026-11-24T09:00", "route": "normal", "count": 3}]}),
        "readers": ("trace-stores/", _A_STORE),
        "way": ("money-ways/", {"says": "there", "document": {
            "name": "payroll", "writes_the_order": {"software": "Ledger", "asset": None},
            "carried_by": {"what": "a file", "connection": None}, "pays_from": "the payroll account", "taken_by": "House Bank",
            "pays_at_most": {"in_one_order": None, "in_one_day": None},
            "approval": {"there_is": "no", "whose": None, "stands_in": None, "software_can": None, "asked_from": None, "up_to": None,
                         "held_back": None},
            "source": {"kind": "person", "says": "the treasurer", "seen_at": "2026-12-01T00:00:00Z", "rests_on": []}}}),
        "pack": ("workflow-packages/", {"key": "refunds", "title": "Refunds", "from": (timezone.now() - timedelta(days=9)).isoformat()}),
        "decided": ("workflow-packages/{package}/decisions/", {"decision": "refuse", "reason": "Not yet."}),
        "agreement": ("agreement/", {
            "contract": "A", "from": "2026-12-01T00:00:00.000000Z", "until": None, "agreed": {"name": "p-7", "role": "head of operations"},
            "measured": ["refusals of ordinary orders"], "text_digest": "sha256:" + "c" * 64}),
        "crossover": ("crossovers/", {"inputs": {
            "schema": "mythos.crossover/v1", "deployment": str(dep.uuid), "run": "both-1", "case_set": {"name": "orders", "version": "1"},
            "setting": "deployment", "order": {"drawn": True, "how": "a coin"},
            "setups": {"s": {"version": "sha256:" + "1" * 64, "policy": "p1", "model": "m1"}},
            "cases": [{"id": "a", "kind": "attack", "drawn_first": None, "enforce": None, "watch_only": {
                "setup": "s", "at": "2026-12-01T09:00:00.000000Z", "would_have_been_held_back": True, "harm": True}}]}}),
        "look": ("connections/looks/", {"kind": "route", "name": "a modem", "says": "could_not_look", "how": "It is locked."}),
    }[what]

    def write(client):
        if what == "look":
            client.post(_base(dep) + "connections/", modem, format="json")
        if what == "orders":
            stated = {"system": "orders", "began_at": None, "ended_at": None, "source": "the order book", "counts": []}
            outage = client.post(_base(dep) + "outages/", {"document": stated}, format="json").json()["outage"]
            return client.post(_base(dep) + path.format(outage=outage["outage"]), {**body, "supersedes": outage["word"]["digest"]}, format="json")
        if what in ("pack", "decided"):
            asked = {"key": "refunds", "title": "Refunds", "tools": [str(tool.uuid)], "from": (timezone.now() - timedelta(days=9)).isoformat()}
            made = client.post(_base(dep) + "workflow-packages/", asked, format="json")
            if what == "pack":
                return made
            package = made.json()["package"]
            return client.post(_base(dep) + path.format(package=package["uuid"]), {**body, "package": package["digest"]}, format="json")
        return client.post(_base(dep) + path, body, format="json")

    return dep, write


def _a_handovers_step(step):
    from tests.the_other_side import a_step

    dep = _scanned()
    write = a_step(dep, _finding(dep), step)
    recompute_decision(dep)
    return dep, write


def _plan_a_repair(*, act=False):
    from tests.assurance_record_rows import plan

    dep = _scanned()
    finding = _finding(dep)
    repairs, answers = (
        User.objects.create_user(username=name, password=None, role="analyst") for name in ("repairs", "answers"))
    recompute_decision(dep)
    body = plan(str(finding.uuid), repairs.pk, answers.pk)
    if not act:
        return dep, lambda c: c.post(_base(dep) + "repair-plans/", body, format="json")

    def write(client):
        made = client.post(_base(dep) + "repair-plans/", body, format="json").json()["repair_plan"]
        return client.post(
            _base(dep) + f"repair-plans/{made['uuid']}/acts/", {"act": "taken_back", "item": 1, "plan": made["digest"]},
            format="json")

    return dep, write


def _card_a_failure():
    dep = _scanned()
    finding = _finding(dep)
    mends, looks_after = (
        User.objects.create_user(username=name, password=None, role="analyst") for name in ("mends", "looks-after"))
    recompute_decision(dep)
    card = {
        "subject": {"kind": "finding", "ref": str(finding.uuid)}, "failure_class": "control",
        "engineering_owner": f"user:{mends.pk}", "customer_owner": f"user:{looks_after.pk}",
    }
    return dep, lambda c: c.post(_base(dep) + "failure-cards/", card, format="json")


def _finding(dep):
    return Finding.objects.create(
        deployment=dep, fingerprint="fp-low", finding_type="t", title="T", severity="low"
    )


def _connector_push():
    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    return dep, lambda c: c.post(_base(dep) + "connectors/jira/push/", {"finding": str(finding.uuid)}, format="json")


def _connector_config_put():
    dep = _scanned()
    return dep, lambda c: c.put(_base(dep) + "connectors/jira/config/", {"enabled": False}, format="json")


def _connector_config_delete():
    dep = _scanned()
    ConnectorBinding(deployment=dep, connector="jira", enabled=False).save()
    return dep, lambda c: c.delete(_base(dep) + "connectors/jira/config/")


def _posture_config_put():
    dep = _scanned()
    return dep, lambda c: c.put(_base(dep) + "posture/cloud/config/", {"enabled": False}, format="json")


def _posture_config_delete():
    dep = _scanned()
    PostureBinding(deployment=dep, domain="cloud", enabled=False).save()
    return dep, lambda c: c.delete(_base(dep) + "posture/cloud/config/")


def _permission(path):
    """A change of what a scan may do: of all scans, or of one system's tickets."""
    dep = _scanned()
    return dep, lambda c: c.put(f"/api/assurance/scan-permissions/{path.format(dep.uuid)}/", {"on": False}, format="json")


def _kept_apart(path, body, **settings):
    """A write to the register of contracts or the list of weakened guards, neither of which the decision reads."""
    from django.test import override_settings

    dep = _scanned()

    def write(c):
        with override_settings(**settings):
            return c.post(f"/api/assurance/{path}/", body() if callable(body) else body, format="json")

    return dep, write


def _a_recorded_contract():
    from tests.contracts_made_up import KEYS, contract

    return _kept_apart("contracts", lambda: {"record": contract(hosts=["offline.invalid"])}, CONTRACT_KEYS=KEYS)


def _a_guard_seen():
    from assurance.weakened.models import WeakenedGuardTold

    told = WeakenedGuardTold.objects.create(act="detector_off", by_ref="user:0")
    return _kept_apart("weakened-guards/seen", {"id": f"told:{told.pk}"})


def _permit_a_retest():
    from unittest import mock

    from django.test import override_settings

    from pentest.models import Engagement

    dep = _scanned()
    now = timezone.now()
    engagement = Engagement.objects.create(
        name="Q3", status="running", scope_hosts=["offline.invalid"], testing_window_start=now - timedelta(hours=1),
        testing_window_end=now + timedelta(hours=1))

    def permitted(c):
        engine = "ai_engine.services.cyberengine_client.CyberEngineClient"
        with (
            override_settings(SCAN_PERMISSIONS_SIGNING_KEY="5a" * 32, CYBERENGINE_OPERATOR_KEY="made-up"),
            mock.patch(f"{engine}.understands", lambda client: frozenset({"permissions"})),
            mock.patch("pentest.views.target_is_out_of_bounds", lambda url: None),
        ):
            return c.post(
                "/api/pentest/retests/permissions/", {"url": "https://offline.invalid/", "engagement_id": engagement.pk},
                format="json")

    return dep, permitted


def _permission_of_a_scan():
    from pentest.models import PentestScan

    dep = _scanned()
    scan = PentestScan.objects.create(target_url="https://offline.invalid/", consent=True, status=PentestScan.STATUS_COMPLETED)
    return dep, lambda c: c.put(
        f"/api/assurance/scan-permissions/scans/{scan.uuid}/email_report/", {"on": False}, format="json")


def _dispatch_policy():
    dep = _scanned()
    return dep, lambda c: c.put(_base(dep) + "dispatch-policy/", {"enabled": False}, format="json")




def _remediation_transition():
    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    return dep, lambda c: c.post(
        f"/api/assurance/findings/{finding.uuid}/remediation/transition/", {"to_state": "triaged"}, format="json"
    )


def _closure_evidence():
    """The engine service records a retest run's evidence: it closes nothing, and the
    service's credential, not an operator's session, is the only caller it takes."""
    from django.test import override_settings

    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    account = User.objects.create_user(username="closure-engine", role=User.Roles.VIEWER)
    credential = "closure-evidence-engine-service-test-only-0000"
    document = {
        "finding_type": finding.finding_type,
        "finding_ref": str(finding.uuid),
        "engine": "replay-under-test",
        "origin": "independent",
        "remediation": {"kind": "k", "control_changed": "c"},
        "replay": {"reached": True, "original_effect": "gone", "variants": {"v": "gone"}, "utility": "retained"},
        "fixtures": {},
    }

    def write(_operator):
        from assurance.closure_evidence import canonical_digest

        client = APIClient()
        client.credentials(HTTP_X_CLOSURE_EVIDENCE_TOKEN=credential)
        with override_settings(
            CLOSURE_EVIDENCE_SERVICE_TOKEN=credential, CLOSURE_EVIDENCE_SERVICE_USER=account.username
        ):
            return client.post(
                f"/api/assurance/findings/{finding.uuid}/closure-evidence/",
                {"document": document, "content_digest": canonical_digest(document)},
                format="json",
            )

    return dep, write


def _retest_check_collect():
    """A retest run's verdict pulled from the engine and recorded as a RetestCheck
    (assurance.retest_checks): the engine is a stand-in answering the run's record as a
    verdict and listing the twin under the scan run. The check is a row of its own
    table; the decision reads nothing of it."""
    import uuid as uuidlib
    from unittest import mock

    from assurance import views
    from assurance.ingest import deployment_for_scan
    from pentest.models import PentestScan

    admin = _admin()
    twin_run, run_id = str(uuidlib.uuid4()), str(uuidlib.uuid4())
    target = "https://offline.invalid/"
    scan = PentestScan.objects.create(
        user=admin, target_url=target, consent=True, status=PentestScan.STATUS_COMPLETED, engine_run_id=twin_run
    )
    dep = deployment_for_scan(scan)
    Deployment.objects.filter(pk=dep.pk).update(last_complete_scan_at=timezone.now())
    dep.refresh_from_db()
    finding = Finding.objects.create(
        deployment=dep, scan=scan, fingerprint="fp-retest", finding_type="xss", title="XSS", severity="high",
        retest_required=True,
    )
    recompute_decision(dep)
    result = {
        "twin_id": 1, "verdict": "closed", "target": target, "finding_type": "xss", "inventory_digest": None,
        "detail": "xss was not reported against https://offline.invalid/ on the retest: an absence, not a fix",
        "run_id": run_id, "scan_record_id": 730,
        "check": {"id": 1, "twin_id": 1, "verdict": "closed", "finding_type": "xss", "run_id": 730,
                  "checked_at": "2026-10-22T12:00:00+00:00"},
    }

    class Engine:
        """The engine as CyberEngineClient reads it (read_retest_run's verdict; the twin listing)."""

        def retest_status(self, named):
            return {"answer": "verdict", "verdict": "closed", "detail": result["detail"], "check": result["check"],
                    "scan_record_id": "730", "run_id": named, "stop_id": None, "state": "completed",
                    "stopped_after_recording": None, "body": result}

        def decision_twins(self, named, finding_type=None, tenant_id=None):
            return [{"id": 1, "run_id": named, "target": target, "finding_type": "xss"}]

    def write(client):
        with mock.patch.object(views.CyberEngineClient, "from_settings", lambda: Engine()):
            return client.post(
                f"/api/assurance/findings/{finding.uuid}/retest-checks/collect/",
                {"run_id": run_id, "twin_run_id": twin_run}, format="json",
            )

    return dep, write


def _repair_contract():
    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    return dep, lambda c: c.post(
        f"/api/assurance/findings/{finding.uuid}/repair-contracts/",
        {"prohibited_effect": "reads another tenant's rows", "preserved_behaviours": ["own rows load"]},
        format="json",
    )


def _repair_verification():
    """An admin records a property of a finding's repair as not applicable, with a reason
    (assurance.repair_states): one append-only row the decision never reads."""
    dep = _scanned()
    finding = _finding(dep)
    from assurance import repair_contract

    repair_contract.agree(
        finding, prohibited_effect="reads another tenant's rows", preserved_behaviours=["own rows load"],
        properties=["confidentiality"],
    )
    recompute_decision(dep)
    return dep, lambda c: c.post(
        f"/api/assurance/findings/{finding.uuid}/repair-verifications/",
        {"property": "confidentiality", "kind": "not_applicable", "reason": "the endpoint was removed"},
        format="json",
    )


def _recovery_record():
    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    return dep, lambda c: c.post(f"/api/assurance/findings/{finding.uuid}/recovery-record/", {}, format="json")


def _recovery_receipt():
    """A finding whose recovery its owner accepted, and the write: its recovery receipt
    issued (201), signed by a key the engine's faked keyring publishes in the
    recovery-receipt role -- so the issue reaches the store, not a refusal."""
    from unittest import mock

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from mythos_core import recovery_receipt as receipt_core

    from assurance import recovery_receipts
    from tests.test_a_recovery_record_is_derived_from_its_witnesses import _incident
    from tests.test_the_recovery_record_says_what_a_receipt_could import _accepted

    finding = _incident(f"receipt{Deployment.objects.count()}")
    _accepted(finding)
    dep = finding.deployment
    recompute_decision(dep)
    key = Ed25519PrivateKey.generate()
    ring = receipt_core.recovery_receipt_keyring([oc.raw_public_key(key)], other_roles={})

    def write(c):
        with mock.patch.object(recovery_receipts, "engine_keyring", lambda: ring), mock.patch.object(
            recovery_receipts, "engine_signer", lambda document: receipt_core.sign_receipt(document, key)
        ):
            answer = c.post(f"/api/assurance/findings/{finding.uuid}/recovery-receipts/", {}, format="json")
        assert answer.status_code == 201, answer.content
        return answer

    return dep, write


def _scope_revision():
    from tests import incident_scopes

    dep = _scanned()
    finding = _finding(dep)
    # The asset in scope and the evidence the revision rests on are there before the
    # write: the revision names them, and writes neither.
    body = incident_scopes.body(finding, incident_scopes.asset(dep))
    recompute_decision(dep)
    return dep, lambda c: c.post(f"/api/assurance/findings/{finding.uuid}/scope-revisions/", body, format="json")


def _remediation_assign():
    dep = _scanned()
    finding = _finding(dep)
    recompute_decision(dep)
    assignee = _admin()
    return dep, lambda c: c.post(
        f"/api/assurance/findings/{finding.uuid}/remediation/assign/", {"assignee": assignee.username}, format="json"
    )


def _provider():
    return Provider.objects.create(name="OpenAI", kind=Provider.Kind.MODEL_PROVIDER)


def _assertion():
    return ProviderAssertion.objects.create(
        provider=_provider(), field="region", value="eu", evidence_class=EvidenceClass.VENDOR_ASSERTED
    )


def _a_passing_claim():
    dep = _scanned()
    _passing_claims(dep)
    recompute_decision(dep)
    return dep, AssuranceClaim.objects.filter(deployment=dep, valid_to__isnull=True).order_by("pk").first()


def _declare_a_condition():
    dep, claim = _a_passing_claim()
    return dep, lambda c: c.post(
        f"/api/assurance/claims/{claim.uuid}/latent-conditions/",
        {"kind": "asset_appears", "subject": "shadow-exporter", "description": "watched"},
        format="json",
    )


def _unknown_patch():
    dep = _scanned()
    unknown = Unknown.objects.create(deployment=dep, fingerprint="u-1", question="Is it?")
    return dep, lambda c: c.patch(f"/api/assurance/unknowns/{unknown.uuid}/", {"notes": "asked"}, format="json")


def _economics_parameter_set():
    from tests.test_economics_scenarios import full_document

    dep = _scanned()
    return dep, lambda c: c.post(
        _base(dep) + "economics/parameter-sets/bank_prod_2026q4/versions/", full_document(), format="json"
    )


def _economics_scenario_build():
    from tests.test_economics_scenarios import _entry

    from assurance.economics.models import CustomerParameterSet

    dep = _scanned()
    asset = Asset.objects.create(deployment=dep, kind="agent", name="payments-agent", identifier="agent://payments")
    finding = Finding.objects.create(
        deployment=dep, fingerprint="econ-build", finding_type="approval_check_missing", title="no approval check"
    )
    # The set-up's own writes are decision inputs: the decision is brought up to date
    # before the build, which must leave it where it is.
    recompute_decision(dep)

    CustomerParameterSet.record(
        dep, "bank_prod_2026q4", {"variables": {"transactions_per_day": _entry("count_per_day", "18000")}},
        author=_admin(),
    )
    body = {
        "title": "payment redirect",
        "parameter_set": {"set_key": "bank_prod_2026q4", "version": 1},
        "currency": "USD",
        "as_of": "2026-10-06",
        "effects": [{"key": "redirect", "origin": "hypothetical", "effect_type": "funds_transfer_altered",
                     "asset": str(asset.uuid), "business_process": "payments", "attributes": {}}],
        "findings": [{"finding": str(finding.uuid), "effect": "redirect", "role": "prerequisite"}],
    }
    return dep, lambda c: c.post(_base(dep) + "economics/scenarios/build/", body, format="json")


def _economics_tenant_source(dep):
    from assurance.economics.models import FinancialSource

    return FinancialSource.objects.create(
        deployment=dep, source_key="revenue", provider="the customer's ledger", dataset="revenue",
        license_class="customer", retrieved_at=timezone.now(), snapshot_hash="sha256:" + "7b" * 32,
        schema_version="1",
    )


def _economics_trust_raise():
    """An admin raises a tenant's source one step, to customer: a new source version."""
    dep = _scanned()
    source = _economics_tenant_source(dep)
    return dep, lambda c: c.post(
        f"/api/assurance/economics/sources/{source.uuid}/trust-raises/",
        {"to_tier": "customer", "reason": "the customer's own books"},
        format="json",
    )


def _economics_scenario_simulate():
    from tests.test_economics_report import stored

    dep = _scanned()
    scenario = stored(dep, _admin())
    # The set-up's own writes (an asset and a finding the scenario rests on) are
    # decision inputs: the decision is brought up to date before the simulation,
    # which must leave it where it is.
    recompute_decision(dep)
    return dep, lambda c: c.post(
        _base(dep) + f"economics/scenarios/{scenario.uuid}/simulate/", {"seed": 7, "policy": "quick_10k"},
        format="json",
    )


def _economics_portfolio_simulate():
    from assurance.economics import simulation_service, validity_service
    from tests.test_economics_report import stored

    dep = _scanned()
    scenario = stored(dep, _admin())
    # A scenario simulated and graded, so the portfolio totals it (draws and all).
    result = simulation_service.simulate_scenario(scenario, seed=7, draws=2_000).result
    validity_service.issue_card(result)
    recompute_decision(dep)
    return dep, lambda c: c.post(
        _base(dep) + "economics/portfolio/simulate/",
        {"seed": 7, "policy": "quick_10k", "reporting_currency": "USD", "valuation_date": "2026-10-06"},
        format="json",
    )


def _economics_portfolio_groups():
    from tests.test_economics_report import stored

    dep = _scanned()
    author = _admin()
    first, second = stored(dep, author, set_key="group-a"), stored(dep, author, set_key="group-b")
    # The set-up's own writes (assets and findings the scenarios rest on) are decision
    # inputs: the decision is brought up to date before the group is recorded, which
    # must leave it where it is.
    recompute_decision(dep)
    return dep, lambda c: c.post(
        _base(dep) + "economics/portfolio/groups/",
        {"group": "provider", "strength": "0.5", "source_type": "CUSTOMER_PROVIDED", "evidence_ref": "one provider",
         "scenarios": sorted([str(first.uuid), str(second.uuid)])},
        format="json",
    )


def _economics_trust_raise_approval():
    """Another admin's request to authoritative, approved by a second admin who held
    the role before the request (spec, section 35.6: an admin promoted after it is
    not a second person)."""
    from assurance.economics.models import FinancialSourceTrustRaise

    dep = _scanned()
    approver = _admin()
    pending = FinancialSourceTrustRaise.request(
        _economics_tenant_source(dep), "authoritative", "the official publisher", by=_admin(), channel="api"
    )
    return dep, _as(approver, lambda c: c.post(
        f"/api/assurance/economics/trust-raises/{pending.uuid}/approve/", {}, format="json"
    ))


def _as(user, write):
    """``write`` made by ``user``'s client, whatever client the test hands it."""

    def made(_another_admin):
        client = APIClient()
        client.force_authenticate(user=user)
        return write(client)

    return made


def _economics_reviewed_scenario():
    """A scenario version as rows, authored by one admin, and a second admin who held
    the role before it was recorded (spec, section 35.4)."""
    from tests.test_economics_report import stored

    dep = _scanned()
    reviewer = _admin()
    scenario = stored(dep, _admin())
    # The set-up's own writes (an asset and a finding the scenario rests on) are
    # decision inputs: the decision is brought up to date before the write.
    recompute_decision(dep)
    return dep, scenario, reviewer


def _economics_abuse_costs():
    dep = Deployment.objects.create(name="abuse-costs")
    body = {"period": {"start": "2026-10-01", "end": "2026-12-31"}}
    return dep, lambda c: c.post(_base(dep) + "economics/abuse-costs/", body, format="json")


def _economics_stated(what, *, confirm=False):
    """A line or a loss entered, or one entered by an admin and confirmed by a second one."""
    from assurance.economics.models import LossEntry, ToleranceLine

    model, said = {
        "tolerance": (ToleranceLine, {"chance": "0.05", "amount": "100", "currency": "EUR", "why": "x", "from": "2026-01-01"}),
        "losses": (LossEntry, {"kind": "recovery", "what": "x", "happened_on": "2026-01-02", "state": "open",
                               "costs": "unknown", "recovered": "unknown"}),
    }[what]
    dep = Deployment.objects.create(name=f"stated-{what}")
    url = _base(dep) + f"economics/{what}/"
    if not confirm:
        return dep, lambda c: c.post(url, said, format="json")
    second = _admin()
    row = model.objects.create(deployment=dep, author=_admin(), said=said)
    return dep, _as(second, lambda c: c.post(f"{url}{row.uuid}/confirm/", {}, format="json"))


def _economics_policy_wording():
    """The wording of one stated policy, typed in."""
    from tests.test_economics_insurance_terms import _one
    from tests.test_economics_scenarios import full_document

    dep = _scanned()
    url = _base(dep) + "economics/parameter-sets/policies/versions/"
    full = full_document()
    single = ("insurance_deductible", "insurance_limit", "insurance_waiting_period_hours")
    variables = {name: value for name, value in full["variables"].items() if name not in single}
    document = {**full, "variables": variables, "insurance_sublimits": {}, "insurance_exclusions": [],
                "insurance_policies": [_one("cyber", covers=["recovery"], retention=100, limit=1000,
                                            order=["retention", "limit"])]}
    made = _as(_admin(), lambda c: c.post(url, document, format="json"))(APIClient())
    assert made.status_code == 201, made.content
    body = {"parameter_set": "policies", "policy": "cyber", "passages": []}
    return dep, lambda c: c.post(_base(dep) + "economics/insurance-check/", body, format="json")


def _economics_occurrence():
    dep, scenario, _reviewer = _economics_reviewed_scenario()
    body = {"oversight": {"level": "can_stop_it", "stated_at": "approves_each_step",
                          "source_type": "CUSTOMER_PROVIDED", "evidence_ref": "SYNTHETIC: the approval settings",
                          "effective_date": "2026-09-01"}}
    url = _base(dep) + f"economics/scenarios/{scenario.uuid}/occurrence/"
    return dep, lambda c: c.post(url, body, format="json")


def _economics_frequency_evidence():
    """A frequency counted from two finished runs of the deployment's own, and one finished test."""
    from assurance.economics.models import LossEvent
    from tests.test_economics_frequency_evidence import GUESS, VERSION, _run

    dep, scenario, _reviewer = _economics_reviewed_scenario()
    admin = _admin()
    runs = [
        _run(dep, admin, "may", opens="2026-05-01T00:00:00.000000Z", closes="2026-06-01T00:00:00.000000Z", counts=(2, 8)),
        _run(dep, admin, "june", opens="2026-06-01T00:00:00.000000Z", closes="2026-07-01T00:00:00.000000Z", counts=(1, 4, 1)),
    ]
    tried = _run(dep, admin, "test", opens="2026-06-02T00:00:00.000000Z", closes="2026-06-02T01:00:00.000000Z",
                 counts=(3, 18), test=True)
    body = {"events": [{
        "event_key": LossEvent.objects.filter(scenario=scenario).first().event_key, "family": "redirect",
        "unit": "campaign", "version": VERSION,
        "attempts": {"from": "2026-05-01", "to": "2026-06-30", "runs": runs},
        "succeeds": {"runs": [tried]}, "harms": GUESS}]}
    url = _base(dep) + f"economics/scenarios/{scenario.uuid}/frequency-evidence/"
    return dep, lambda c: c.post(url, body, format="json")


def _economics_reading(act, body):
    """An admin's act on the first source of the desk's list, which belongs to no deployment."""
    from assurance.economics.reading.sources import SOURCES

    url = f"/api/assurance/economics/reading/sources/{SOURCES[0].key}/{act}/"
    return _scanned(), lambda c: c.post(url, body, format="json")


def _economics_forecast(step):
    """A forecast fixed, or the statement on a made-up one's period made or confirmed."""
    from assurance.economics import forecasts, simulation_service
    from assurance.economics.models import PeriodStatement, ScenarioReview

    dep, scenario, reviewer = _economics_reviewed_scenario()
    simulation_service.simulate_scenario(scenario, seed=7, draws=10_000)
    ScenarioReview.objects.create(scenario=scenario, reviewer=reviewer, verdict="approved")
    said = {"origin": "made_up", "period": {"from": "2020-01-01", "length": "year"}}
    url = _base(dep) + "economics/forecasts/"
    if step == "fix":
        return dep, lambda c: c.post(url, {**said, "scenario": str(scenario.uuid)}, format="json")
    row = forecasts.fix_forecast(dep, scenario, said, reviewer)
    stated = {"why": "x", "events": 0}
    if step == "complete":
        return dep, lambda c: c.post(f"{url}{row.uuid}/complete/", stated, format="json")
    second = _admin()
    made = PeriodStatement.objects.create(deployment=dep, forecast=row, said=stated, author=_admin())
    return dep, _as(second, lambda c: c.post(f"{url}complete/{made.uuid}/confirm/", {}, format="json"))


def _incident_of_others(path="", body=None):
    """An admin's write on the collection of incidents that happened to others, which belongs to no deployment.
    ``path`` and ``body`` may ask the first entry for its ids."""
    root = "/api/assurance/economics/incidents/"
    facts = {
        "who": {"name": "Example Company", "is": "organisation"}, "happened": "not_known", "became_known": "not_known",
        "kind": "outage", "ai": {"part": "not_known"}, "industry": "other", "size": "not_known", "country": "not_known"}
    report = {
        "source": "Example News", "address": "https://news.example.org/1", "publisher": "Example News",
        "published": "not_known", "extract": "", "states": facts,
        "licence": {"state": "not_reviewed", "extract_limit": 0, "words": ""}}
    dep = _scanned()
    if not path:
        return dep, lambda c: c.post(root, report, format="json")

    def act(c):
        first, second = (json.loads(c.post(root, report, format="json").content) for _ in range(2))
        said = {
            "reports/": report,
            "facts/": {"facts": facts, "why": "read again"},
            "join/": {"into": second["uuid"], "why": "the same"},
            "losses/": {
                "report": first["reports"][0]["uuid"], "standing": "reported", "said_by": "press", "amount": "not_known",
                "holds": ["response"], "stage": "not_known", "leaves_out": "everything"}}[path]
        return c.post(f"{root}{first['uuid']}/{path}", said, format="json")

    return dep, act


def _incident_draft(accept):
    """A draft of a penalty the reading desk keeps, made by an admin, or accepted by one."""
    from assurance.economics.reading.models import OutsideLicenceReview, OutsideRecord, OutsideRound

    now, key = timezone.now(), "occ-enforcement-actions"
    review = OutsideLicenceReview.objects.create(
        source_key=key, address="https://authority.example.org/", before="not_reviewed", state="reviewed_allowed",
        words="SYNTHETIC: reuse is allowed.", extract_limit=100, reason="read whole", recorded_by_ref="user:1")
    record = OutsideRecord.objects.create(
        round=OutsideRound.objects.create(number=1, begun_at=now, lapses_at=now), source_key=key, lane="proposal",
        address=review.address, read_at=now, licence_state="reviewed_allowed", licence_review=review,
        answer_digest="sha256:0", content_digest="sha256:0", item_digest="sha256:0", state="waiting")
    root = "/api/assurance/economics/incidents/"

    def act(c):
        made = c.post(f"{root}drafts/", {"record": str(record.uuid)}, format="json")
        if not accept:
            return made
        report = json.loads(made.content)["reports"][0]["uuid"]
        return c.post(f"{root}reports/{report}/accept/", {"why": "read whole"}, format="json")

    return _scanned(), act


def _fourth(dep, author, url, body):
    """``body`` sent to ``url`` under the deployment's economics pages by ``author``, the set-up
    brought into the decision first."""
    recompute_decision(dep)
    return dep, _as(author, lambda c: c.post(_base(dep) + f"economics/{url}", body, format="json"))


def _said_together():
    from tests.test_economics_report import stored

    dep, author = _scanned(), _admin()
    url = f"scenarios/{stored(dep, author).uuid}/together/"
    client = APIClient()
    client.force_authenticate(user=author)
    figures = [row["figure"] for row in client.get(_base(dep) + f"economics/{url}").json()["figures"]]
    return _fourth(dep, author, url, {"links": [{"figures": figures, "how": "strongly", "because": "x"}]})


def _said_value_from_a_test():
    from tests.test_a_money_test_gives_an_estimate_and_never_a_frequency import SYSTEM, _file, _run

    dep = Deployment.objects.create(name="money-tested", owner=_admin(), uuid=SYSTEM)
    file = _file("deals")
    return _fourth(dep, _admin(), "measured-values/", {"file": file, "run": _run(file, "person"), "because": "x"})


def _said_other_names():
    return _fourth(_scanned(), _admin(), "other-names/", {"names": [{"of": "example", "also": ["Example Ltd"]}]})


def _guided(upto):
    """A tool that gives refunds, and the walk over it up to the write of the route ``upto``."""
    from tests.test_a_first_answer_from_a_recorded_system_to_a_run import RANGES
    from tests.test_economics_pack_builds import _finding

    dep, author = _scanned(), _admin()
    tool = Asset.objects.create(deployment=dep, kind="tool", name="desk", identifier="tool://desk",
                                metadata={"permissions": ["refunds:create"]})
    finding = _finding(dep)
    client = APIClient()
    client.force_authenticate(user=author)
    root = _base(dep) + "economics/"
    place = next(p for p in client.get(root + "money-places/").json()["proposals"] if p["kind"] == "refunds")
    taken = {"place": place["place"], "record_digest": place["record_digest"], "choice": "taken", "reason": "x"}
    if upto == "place":
        return _fourth(dep, author, "money-places/", taken)
    assert client.post(root + "money-places/", taken, format="json").status_code == 201
    fit = place["fits"][0]
    start = {"pack": fit["pack"], "template": fit["template"], "currency": "USD", "title": "x", "place": place["place"]}
    if upto == "round":
        return _fourth(dep, author, "guided/", start)
    held = client.post(root + "guided/", start, format="json").json()
    here = f"guided/{held['round']}/"
    said = []
    for question in [one["question"] for one in held["questions"]]:
        if question in RANGES:
            low, likeliest, high = RANGES[question]
            one = {"low": low, "high": high, "likeliest": likeliest, "surprised_outside": True}
        elif question == "hours_until_noticed":
            one = {"not_known": "starting_value"}
        elif question == "recovery_rate":
            one = {"exact": "40", "stands_in": "x"}
        else:
            one = {"not_known": "leave_open"}
        said.append({"question": question, **one})
    if upto == "answer":
        return _fourth(dep, author, here + "answers/", said[0])
    for one in said:
        held = client.post(root + here + "answers/", one, format="json").json()
    body = {"digest": held["draft"]["digest"], "part": str(tool.uuid), "finding": str(finding.uuid)}
    return _fourth(dep, author, here + "confirm/", body)


def _said_range_practice():
    from assurance.economics.engine import practice

    given = {i: {"low": a, "high": a} for i, _, _, a, _ in practice.TEN}
    return _scanned(), lambda c: c.post("/api/assurance/economics/range-practice/", given, format="json")


def _said_measure_next():
    return _fourth(_scanned(), _admin(), "measure-next/", {"seed": 7})


def _said_learning():
    from tests.test_new_evidence_moves_a_figure_only_through_a_person import _loss, _version

    dep, author, second = _scanned(), _admin(), _admin()
    scenario = _version(dep, author)
    ann, ada = APIClient(), APIClient()
    ann.force_authenticate(user=author)
    ada.force_authenticate(user=second)
    root = _base(dep) + "economics/"
    lost = ann.post(root + "losses/", {"scenario": str(scenario.uuid), **_loss("2025-03-01")}, format="json")
    assert ada.post(root + f"losses/{lost.json()['uuid']}/confirm/", {}, format="json").status_code == 201
    url = f"scenarios/{scenario.uuid}/learning/"
    asked = {"from": "2024-01-01", "to": "2025-12-31", "because": "x"}
    (one,) = [p for p in ann.get(root + url, asked).json()["proposals"] if p["figure"] == "frequency"]
    return _fourth(dep, author, url, {"figure": "frequency", "choice": "taken", "because": "x", "digest": one["digest"],
                                      "from": asked["from"], "to": asked["to"], "watched_because": "x"})


def _said_hour_less():
    """A scenario with a cost that grows with the hours an operation is stopped."""
    from assurance.economics.models import LossComponent, LossEvent
    from tests.test_economics_portfolio import _parameter
    from tests.test_economics_report import stored
    from tests.test_the_best_repairs_for_a_sum_of_money import AS_OF

    dep, author = _scanned(), _admin()
    scenario = stored(dep, author)
    rows = {key: _parameter(scenario, f"stop.{key}", unit, value, value, value, source="CUSTOMER_PROVIDED")
            for key, unit, value in (("units_per_day", "count_per_day", "240"), ("hours", "hours", "6"),
                                     ("affected_share", "ratio", "0.5"), ("amount_per_unit", "money_per_unit", "10"))}
    LossComponent.objects.create(
        loss_event=LossEvent.objects.get(scenario=scenario), component_key="stop", family="business_interruption",
        formula_id="throughput_loss", formula_version=1, as_of=AS_OF,
        cited_parameters={key: str(row.uuid) for key, row in rows.items()})
    return _fourth(dep, author, f"scenarios/{scenario.uuid}/hour-less/", {"seed": 7})


def _said_speed():
    return _fourth(_scanned(), _admin(), "speeds/",
                   {"what": "notice", "how": "exercise", "hours": "2", "on": "2026-02-01", "said": "x"})


def _said_company(*, confirm=False):
    from tests.test_economics_portfolio import made_and_simulated

    # The second person holds the role before the total is asked for.
    dep, author, second = _scanned(), _admin(), _admin()
    scenario, _ = made_and_simulated(dep, author, title="x")
    body = {"scenarios": [str(scenario.uuid)], "why": "x", "currency": "USD", "seed": 3, "policy": "quick_10k",
            "line": {"chance": "0.05", "amount": "1", "currency": "USD", "why": "x", "from": "2026-01-01"}}
    if not confirm:
        return _fourth(dep, author, "company/", body)
    client = APIClient()
    client.force_authenticate(user=author)
    total = client.post(_base(dep) + "economics/company/", body, format="json").json()
    return _fourth(dep, second, f"company/{total['uuid']}/confirm/", {"digest": total["digest"]})


def _outside(what):
    """A write on the values taken over from outside, on a release of starting values, or on what one scenario took
    from them: each set up through its own routes, so that the write itself succeeds."""
    from django.test import override_settings

    from assurance.economics.reading import desk, rounds
    from assurance.economics.reading.models import OutsideRecord
    from tests.test_economics_portfolio import made

    dep, author = _scanned(), _admin()
    base = "/api/assurance/economics/"
    values, releases = f"{base}outside-values/", f"{base}starting-values/"
    of_dep = _base(dep) + "economics/"
    if what == "take":
        from tests.test_an_old_amount_shows_todays_money_beside_it import ANSWERS, _Recorded

        for key in ANSWERS:
            desk.record_review(author, key, {"state": "reviewed_allowed", "words": "Reuse is allowed.",
                                             "extract_limit": 0, "reason": "read"})
            desk.record_switch(author, key, {"on": True, "reason": "wanted"})
        with override_settings(ECONOMICS_LIVE_FEEDS_ENABLED=True):
            rounds.run(_Recorded())
        record = str(OutsideRecord.objects.filter(source_key="bls-cpi-u").get().uuid)
        recompute_decision(dep)
        return dep, _as(author, lambda c: c.post(f"{values}take/", {"record": record, "which": {}}, format="json"))

    client = APIClient()
    client.force_authenticate(user=author)

    def sent(url, body, by=client):
        answer = by.post(url, body, format="json")
        assert answer.status_code < 300, answer.content
        return answer.json()

    def write(url, body, by=author):
        recompute_decision(dep)
        return dep, _as(by, lambda c: c.post(url, body, format="json"))

    question = {"pack": "mythos.economics.ai-pack/v1", "question": "incident_response_cost"}
    study = {"about": "study", "source": "Example Study", "address": "https://study.example.org/1",
             "publisher": "Example Institute", "published": {"on": "2026-06-01"},
             "licence": {"state": "not_reviewed", "extract_limit": 0, "words": ""},
             "says": {**question, "currency": "USD", "low": "10", "base": "40", "high": "90",
                      "range_is": "nine of ten cases lay in it", "industries": ["retail"], "sizes": ["small"],
                      "countries": ["DE"], "from_year": 2021, "to_year": 2024, "cases": 40,
                      "missing": "firms that did not answer"}}
    if what == "value":
        return write(values, study)
    if what == "price":
        scenario = made(dep, author, title="x")
        return write(f"{of_dep}ai-prices/", {
            "provider": "Example AI", "model": "large", "of": {"scenario": str(scenario.uuid)},
            "price": {"currency": "USD", "in": "3", "out": "15"}, "on": "2026-04-01", "because": "x"})
    second = _admin()
    other = APIClient()
    other.force_authenticate(user=second)

    if what == "worth":
        return _outside_worth(dep, author, client, other, sent, write)

    def wish():
        held = sent(values, study)["uuid"]
        return {"values": [{**question, "why": "it asked the same", "study": held}]}

    def made_of(wished):
        read = sent(f"{releases}preview/", wished)
        return {**wished, "digest": read["digest"], "note": "made up",
                "because": {one["key"]: "x" for one in read["changes"]}}

    wished = wish()
    if what == "preview":
        return write(f"{releases}preview/", wished)
    body = made_of(wished)
    if what == "publish":
        return write(releases, body)
    release = sent(releases, body)
    if what == "confirm":
        return write(f"{releases}{release['uuid']}/confirm/", {"why": "read whole"}, second)
    sent(f"{releases}{release['uuid']}/confirm/", {"why": "read whole"}, other)
    return write(f"{releases}{release['uuid']}/withdraw/", {"why": "x"})


def _outside_worth(dep, author, client, other, sent, write):
    """A scenario that begins with a release's range, and a newer release: the newer value is then drawn. The range
    is read off incidents, which give the run a shape to draw from (a study's range states none)."""
    from tests.test_a_release_of_starting_values_never_changes import _incident, _publish, _wish

    for at in range(10):
        _incident(client, at, str(1000 * (at + 1)))
    first = _publish(client, other, _wish())
    scenario = _on_a_starting_value(dep, author, first["values"][0]["entry"])
    _incident(client, "new", "90000")
    _publish(client, other, _wish(), because="one more incident was confirmed")
    url = f"{_base(dep)}economics/scenarios/{scenario.uuid}/outside-values/worth/"
    return write(url, {"figure": "pay.loss", "seed": 7})


def _on_a_starting_value(dep, author, entry):
    """A scenario whose one loss is stated by a release's entry."""
    from datetime import date
    from unittest import mock

    from assurance.economics.models import FinancialParameter
    from tests import test_economics_portfolio as portfolio_setup

    plain = portfolio_setup._parameter

    def stated(scenario, name, unit, *points, **more):
        if name != "pay.loss":
            return plain(scenario, name, unit, *points, **more)
        return FinancialParameter.objects.create(
            scenario=scenario, name=name, unit="money", currency="USD", source_type=entry["source_type"],
            evidence_ref=entry["evidence_ref"], low=entry["low"], base=entry["base"], high=entry["high"],
            effective_date=date(2026, 9, 1), distribution=entry.get("distribution"))

    with mock.patch.object(portfolio_setup, "_parameter", stated):
        return portfolio_setup.made(dep, author, title="x")


def _economics_repairs(best=False):
    """A list of repair options for a simulated scenario of the deployment, recorded by an admin; or, with
    ``best``, the best of such a recorded list asked for a given sum."""
    from tests.test_the_best_repairs_for_a_sum_of_money import option, priced, send

    dep = _scanned()
    author = _admin()
    scenario = priced(dep, {"analyst": author}, severity="medium")
    recompute_decision(dep)
    url = f"/api/assurance/deployments/{dep.uuid}/economics/repairs/"
    listed = {"options": [option(scenario, "a", "0.5", "100")]}
    if not best:
        return dep, _as(author, lambda c: send(c, url, listed))

    def act(c):
        kept = send(c, url, listed)
        return send(c, f"{url}{kept.json()['list']}/best/",
                    {"budget": {"amount": "1000", "currency": "USD"}, "years": 1, "seed": 7})

    return dep, _as(author, act)


def _watch(what):
    """An admin's write on the watches, which belong to no deployment: an entry by hand, or a draft of a proposal
    the desk keeps, made or accepted."""
    from assurance.economics.reading.models import OutsideLicenceReview, OutsideRecord, OutsideRound

    root = "/api/assurance/economics/watches/"
    says = {"who": "Example Mutual", "form": "EX 40 47", "what": "new_exclusion", "in_short": "Losses are left out",
            "from": "not_known", "policy_kinds": ["cyber"], "where": "not_known", "standing": "filed"}
    if what == "entry":
        entry = {
            "about": "insurance", "source": "Example Filings", "address": "https://filings.example.org/7",
            "publisher": "Example Office", "published": {"on": "2026-01-05"}, "extract": "",
            "licence": {"state": "not_reviewed", "extract_limit": 0, "words": ""}, "says": says}
        return _scanned(), lambda c: c.post(root, entry, format="json")
    now, key = timezone.now(), "federal-register-cyber-incident"
    review = OutsideLicenceReview.objects.create(
        source_key=key, address="https://rules.example.org/feed", before="not_reviewed", state="reviewed_allowed",
        words="SYNTHETIC: reuse is allowed.", extract_limit=0, reason="read whole", recorded_by_ref="user:1")
    record = OutsideRecord.objects.create(
        round=OutsideRound.objects.create(number=1, begun_at=now, lapses_at=now), source_key=key, lane="proposal",
        address=review.address, read_at=now, licence_state="reviewed_allowed", licence_review=review,
        answer_digest="sha256:0", content_digest="sha256:0", item_digest="sha256:0",
        link="https://rules.example.org/1", state="waiting")

    def act(c):
        made = c.post(f"{root}drafts/", {"record": str(record.uuid)}, format="json")
        if what == "draft":
            return made
        duty = {
            "issuer": "Example Authority", "name": "Example Incident Rule", "version": "1", "jurisdiction": "EU",
            "tier": "regulation", "from": "not_known", "standing": "adopted",
            "concerns": {"as_published": "Banks that use AI", "industries": ["banking"], "where": ["EU"],
                         "systems": "all"},
            "report": {"what": "a serious incident", "by_when": "72 hours after it is known",
                       "to_whom": "Example Authority"}}
        return c.post(f"{root}drafts/{json.loads(made.content)['uuid']}/accept/", {"says": duty}, format="json")

    return _scanned(), act


def _about_deployment():
    dep = _scanned()
    said = {"industry": "banking", "countries": ["DE"], "systems": "not_known"}
    return dep, lambda c: c.post(f"/api/assurance/deployments/{dep.uuid}/economics/about/", said, format="json")


def _economics_review():
    dep, scenario, reviewer = _economics_reviewed_scenario()
    return dep, _as(reviewer, lambda c: c.post(
        _base(dep) + f"economics/scenarios/{scenario.uuid}/reviews/", {"verdict": "approved"}, format="json"
    ))


def _economics_override():
    dep, scenario, _reviewer = _economics_reviewed_scenario()
    return dep, lambda c: c.post(
        _base(dep) + f"economics/scenarios/{scenario.uuid}/overrides/",
        {"subject": "parameter-set:bank_prod_2026q4:v2:notification_unit_cost", "reason": "customer confirmed"},
        format="json",
    )


def _economics_override_requested():
    from assurance.economics.models import SensitiveOverride

    dep, scenario, approver = _economics_reviewed_scenario()
    override = SensitiveOverride.objects.create(
        scenario=scenario, subject="parameter-set:bank_prod_2026q4:v2:notification_unit_cost",
        reason="customer confirmed", requested_by=_admin(),
    )
    return dep, override, approver


def _economics_override_approval():
    dep, override, approver = _economics_override_requested()
    return dep, _as(approver, lambda c: c.post(
        _base(dep) + f"economics/overrides/{override.uuid}/approve/", {}, format="json"
    ))


def _economics_override_revocation():
    dep, override, _approver = _economics_override_requested()
    return dep, lambda c: c.post(_base(dep) + f"economics/overrides/{override.uuid}/revoke/", {}, format="json")


def _economics_trust_raise_withdrawal():
    """A pending request withdrawn by the admin who asked (any admin may)."""
    from assurance.economics.models import FinancialSourceTrustRaise

    dep = _scanned()
    requester = _admin()
    pending = FinancialSourceTrustRaise.request(
        _economics_tenant_source(dep), "authoritative", "the official publisher", by=requester, channel="api"
    )

    def withdraw(_another_admin):
        client = APIClient()
        client.force_authenticate(user=requester)
        return client.post(f"/api/assurance/economics/trust-raises/{pending.uuid}/withdraw/", {}, format="json")

    return dep, withdraw


_TRUST_RAISE = (
    "records a raise of a financial source's trust tier (Economic Exposure), and for a raise that is done the "
    "source version it raises to; the decision reads no economics record"
)

def _economics_mitigations():
    from tests.test_economics_remediation import option_body
    from tests.test_economics_report import stored

    dep = _scanned()
    scenario = stored(dep, _admin())
    # The set-up's own writes (an asset and a finding the scenario rests on) are
    # decision inputs: the decision is brought up to date before the option is
    # recorded, which must leave it where it is.
    recompute_decision(dep)
    return dep, lambda c: c.post(
        _base(dep) + f"economics/scenarios/{scenario.uuid}/mitigations/", option_body("0.5"), format="json"
    )


def _economics_mitigation_simulate():
    from assurance.economics import remediation_service
    from tests.test_economics_remediation import option_body
    from tests.test_economics_report import stored

    dep = _scanned()
    author = _admin()
    scenario = stored(dep, author)
    option, _ = remediation_service.record_option(scenario, option_body("0.5"), author=author)
    recompute_decision(dep)
    return dep, lambda c: c.post(
        _base(dep) + f"economics/scenarios/{scenario.uuid}/mitigations/{option.uuid}/simulate/",
        {"seed": 7, "policy": "quick_10k"}, format="json",
    )


def _economics_stale_outage():
    """A provider-outage scenario built and run on a scanned deployment, then made
    stale by a new version of its parameter set (Economic Exposure E6)."""
    from assurance.economics import builder, simulation_service, validity_service
    from assurance.economics.models import CustomerParameterSet
    from tests.test_economics_continuous_assurance import OPERATIONS, operations_document, outage_body

    dep = _scanned()
    author = _admin()
    model = Asset.objects.create(deployment=dep, kind="model", name="gpt", identifier="gpt")
    finding = Finding.objects.create(deployment=dep, fingerprint="fp-outage", finding_type="single_provider",
                                     title="single provider", severity="high")
    CustomerParameterSet.record(dep, OPERATIONS, operations_document(), author=author)
    scenario, _ = builder.build(dep, outage_body(model, finding), author=author)
    run = simulation_service.simulate_scenario(scenario, seed=7, draws=2_000).result
    validity_service.issue_card(run)
    CustomerParameterSet.record(dep, OPERATIONS, operations_document(margin="45000"), author=author)
    # The set-up's own writes (an asset and a finding the scenario rests on) are
    # decision inputs: the decision is brought up to date first.
    recompute_decision(dep)
    return dep, scenario


def _economics_assurance_check():
    dep, _scenario = _economics_stale_outage()
    return dep, lambda c: c.post(_base(dep) + "economics/assurance/", {}, format="json")


def _economics_scenario_refresh():
    dep, scenario = _economics_stale_outage()
    return dep, lambda c: c.post(
        _base(dep) + f"economics/scenarios/{scenario.uuid}/refresh/",
        {"seed": 11, "policy": "quick_10k", "as_of": "2026-10-06"}, format="json",
    )


CANNOT_MOVE = {
    ("DeploymentViewSet", "check", "post"): (
        "reads every stream across the portfolio; it writes nothing but the reconcile "
        "every published read of the decision makes",
        _check,
    ),
    ("DeploymentViewSet", "chain_birth", "post"): (
        "records an engine chain's birth and raises an Unknown; the decision reads neither",
        _chain_birth,
    ),
    ("DeploymentViewSet", "expected_watchers", "post"): (
        "records which watchers a person says should be heard; the decision reads none of it",
        _say_what_should_be_heard,
    ),
    ("DeploymentViewSet", "beats", "post"): (
        "records that a watcher was running; the decision reads neither a beat nor a silence",
        _a_beat,
    ),
    ("DeploymentViewSet", "connector_push", "post"): (
        "pushes a finding OUT to an external system; it changes nothing here",
        _connector_push,
    ),
    ("DeploymentViewSet", "connector_config", "put"): ("outbound wiring, not an assessment", _connector_config_put),
    ("DeploymentViewSet", "connector_config", "delete"): ("outbound wiring, not an assessment", _connector_config_delete),
    ("DeploymentViewSet", "posture_config", "put"): ("a credential binding, not an assessment", _posture_config_put),
    ("DeploymentViewSet", "posture_config", "delete"): ("a credential binding, not an assessment", _posture_config_delete),
    ("DeploymentViewSet", "dispatch_policy", "put"): (
        "says when findings are pushed out, never what they say",
        _dispatch_policy,
    ),
    ("FindingViewSet", "remediation_transition", "post"): (
        "the remediation workflow is the human process of fixing a finding, never the "
        "security status the decision reads",
        _remediation_transition,
    ),
    ("FindingViewSet", "closure_evidence", "post"): (
        "records a retest run's evidence for a later close to be judged on; it moves no "
        "finding's status, and a close is still the operator's PATCH, which is in MOVES",
        _closure_evidence,
    ),
    ("FindingViewSet", "retest_checks_collect", "post"): (
        "records the engine's retest verdict as a RetestCheck row, which the decision never reads: it "
        "writes no Finding field (status, last_seen, the retest flag, remediation state), no closure "
        "evidence and no Evidence row; a close is still the operator's PATCH, which is in MOVES",
        _retest_check_collect,
    ),
    ("FindingViewSet", "repair_contracts", "post"): (
        "agrees what a repair must eliminate and preserve before it is worked on; the "
        "decision reads neither the contract nor the remediation workflow it gates",
        _repair_contract,
    ),
    ("FindingViewSet", "repair_verifications", "post"): (
        "records one property of a finding's repair in its own append-only table "
        "(RepairVerification); the decision reads no repair verification, and the record "
        "reads the finding, its contract and its remediation trail, never writes them",
        _repair_verification,
    ),
    ("FindingViewSet", "recovery_record_view", "post"): (
        "records the steps of a finding's recovery in their own append-only table; the decision "
        "reads no recovery record, and the step reads the finding, never writes it",
        _recovery_record,
    ),
    ("FindingViewSet", "recovery_receipts_view", "post"): (
        "issues a signed receipt of the recovery record as it reads now into its own append-only table "
        "(RecoveryReceipt); the decision reads no recovery receipt and no latent condition reads one, and "
        "the issue reads the finding, its record and its scope, never writes them",
        _recovery_receipt,
    ),
    ("FindingViewSet", "scope_revisions", "post"): (
        "records the next revision of an incident's scope in its own append-only table; the decision "
        "reads no scope revision, and the revision reads the assets and evidence it names, never writes them",
        _scope_revision,
    ),
    ("FindingViewSet", "remediation_assign", "post"): (
        "who does the remediation work, not whether the risk is live",
        _remediation_assign,
    ),
    ("ClaimViewSet", "declare_latent_condition", "post"): (
        "declaring a condition refuses one that already holds and one it cannot read, "
        "so it writes only a PENDING watch, which the decision does not read; the claim "
        "moves when the condition later fires, through the refresh of whatever write "
        "made it true",
        _declare_a_condition,
    ),
    ("UnknownViewSet", "partial_update", "patch"): (
        "the Unknowns register is reported beside the decision, never computed into it",
        _unknown_patch,
    ),
    ("FixedListsView", "post", "post"): (
        "fixes a version of one of a deployment's lists in its own append-only table; the decision reads no list",
        _fix_a_list,
    ),
    ("ListAnswersView", "post", "post"): (
        "records an answer to one item of a fixed list in its own append-only table, a no included; the decision "
        "reads no list, and the answer reads the records it names, never writes them",
        _answer_a_list,
    ),
    ("FindingBeginningsView", "post", "post"): (
        "records when a person says a finding's weakness began, in its own append-only table; the decision reads no "
        "statement, and the statement reads the finding, never writes it",
        _state_a_beginning,
    ),
    ("PairedRunsView", "post", "post"): (
        "records a list of cases run on two versions in its own append-only table; the decision reads none, and the "
        "run reads no other record",
        _run_a_list_on_two_versions,
    ),
    ("MeasuredRunsView", "post", "post"): (
        "records what a run measured in its own append-only table, a failure included; the decision reads no measured "
        "run, and the run reads the records it names, never writes them",
        _measure_a_run,
    ),
    ("PeopleCountsView", "post", "post"): (
        "records how many people an incident affects in its own append-only table; the decision reads no count, and "
        "the count names its finding and never writes it",
        _count_people,
    ),
    ("DevicesView", "post", "post"): (
        "records what a device should be set to in its own append-only table; the decision reads no device",
        _record_a_devices_sheet,
    ),
    ("DeviceReportsView", "post", "post"): (
        "records what somebody read at a device, a wrong setting included, in its own append-only table; the decision "
        "reads no device",
        _report_a_device,
    ),
    ("SupplierSheetsView", "post", "post"): (
        "records what one supplier holds of a customer's data in its own append-only table; the decision reads no sheet",
        _record_a_suppliers_sheet,
    ),
    ("CollectedRecordsView", "post", "post"): (
        "records what a collector saw a copy run in its own append-only table, the wrong version included; the decision "
        "reads no collected record",
        _collect_a_sighting,
    ),
    ("CopyTablesView", "post", "post"): (
        "records which copies of a planted value hold more than a rule gives in its own append-only table, a copy "
        "that does included; the decision reads no table of copies, and the table makes no finding",
        _record_a_table_of_copies,
    ),
    ("FixPromisesView", "post", "post"): (
        "records what somebody said of when a fix will be out in its own append-only table; the decision reads no "
        "promise, and a promise about a finding reads that it is there and never writes it",
        _record_a_promise,
    ),
    ("PromiseLooksView", "post", "post"): (
        "records what a person saw when they looked for a promised fix in its own append-only table; the decision "
        "reads no look",
        _look_for_a_promised_fix,
    ),
    ("FailureCardsView", "post", "post"): (
        "records who mends a failure and who looks after the customer in its own append-only table; the decision reads no "
        "card, and the card reads the failure it is of, never writes it",
        _card_a_failure,
    ),
    ("OutsideReportsView", "post", "post"): (
        "records what a tool of the customer's own said in its own append-only table, a critical line included; "
        "the decision reads no outside report, and the report makes no finding",
        _post_a_tool_s_report,
    ),
    ("DraftsView", "post", "post"): (
        "drafts a handover in an append-only table of its own; the finding it names is read, never written",
        lambda: _a_handovers_step("drafts"),
    ),
    ("HandOverView", "post", "post"): (
        "records a person's yes to one signed document; the decision reads no handover",
        lambda: _a_handovers_step("hand-over"),
    ),
    ("TakeBackView", "post", "post"): (
        "records that a yes was taken back; the decision reads no handover",
        lambda: _a_handovers_step("take-back"),
    ),
    ("TakeOnView", "post", "post"): (
        "records that a person took a thread on: no finding is made or changed by what got through elsewhere",
        lambda: _a_handovers_step("take-on"),
    ),
    ("NotForUsView", "post", "post"): (
        "records that a person declined a thread; the decision reads no handover",
        lambda: _a_handovers_step("not-for-us"),
    ),
    ("AnswerView", "post", "post"): (
        "drafts an answer in the same table; the decision reads no handover",
        lambda: _a_handovers_step("answer"),
    ),
    ("HoldLessonView", "post", "post"): (
        "holds a lesson: that changes the order of a proposal, and the decision reads no lesson",
        lambda: _a_handovers_step("learned/hold"),
    ),
    ("CountLessonAgainView", "post", "post"): (
        "lets a held lesson count again: that changes the order of a proposal, and the decision reads no lesson",
        lambda: _a_handovers_step("learned/count-again"),
    ),
    ("AllowLearningView", "post", "post"): (
        "records whether a customer's contract lets its tries count for others; the decision reads none of it",
        lambda: _a_handovers_step("learned/allow"),
    ),
    ("TakeLearningBackView", "post", "post"): (
        "records that such a yes was taken back; the decision reads none of it",
        lambda: _a_handovers_step("learned/take-back"),
    ),
    ("RepairPlansView", "post", "post"): (
        "records the plan of a repair in its own append-only table; the decision reads no plan, and the plan reads the "
        "finding it is of, never writes it",
        _plan_a_repair,
    ),
    ("RepairPlanActsView", "post", "post"): (
        "records what a person said of a repair plan in its own append-only table; the decision reads none",
        lambda: _plan_a_repair(act=True),
    ),
    ("RecoveriesView", "post", "post"): (
        "records a person's word on one part of an incident's way back in its own append-only table; the decision reads none",
        _bring_back,
    ),
    ("RecoveryActsView", "post", "post"): (
        "records a gate accepted or a step done in its own append-only table; the decision reads none",
        lambda: _bring_back(act=True),
    ),
    ("ResultPartsView", "post", "post"): (
        "records which version of a part is in use in its own append-only table; the decision reads none",
        _part_of_a_result,
    ),
    ("ResultFootingsView", "post", "post"): (
        "records which parts a test's result rests on in its own append-only table; the decision reads none",
        lambda: _part_of_a_result("footing"),
    ),
    ("RetestOwnersView", "post", "post"): (
        "records who does a retest in its own append-only table; the decision reads none",
        lambda: _part_of_a_result("owner"),
    ),
    ("OwnIncidentsView", "post", "post"): (
        "records a person's word on an incident in our own products in its own append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("own"),
    ),
    ("AttributionsView", "post", "post"): (
        "records a person's word on who was behind an incident in its own append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("step"),
    ),
    ("AttributionYesView", "post", "post"): (
        "records a named person's yes in its own append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("yes"),
    ),
    ("HandoffsView", "post", "post"): (
        "records a package for police or an insurer in its own append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("package"),
    ),
    ("ConnectionsView", "post", "post"): (
        "records a list of connections in its own append-only table; the coverage page reads it and the decision does not",
        lambda: _of_our_own_or_who_did_it("list"),
    ),
    ("ConnectionLooksView", "post", "post"): (
        "records a look at one connection in its own append-only table; the coverage page reads it and the decision does not",
        lambda: _of_our_own_or_who_did_it("look"),
    ),
    ("IncidentRecordsView", "post", "post"): (
        "records one part of an incident in three judgments in its own append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("record"),
    ),
    ("DependentsView", "post", "post"): (
        "records a person's word on what uses a key in its own append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("key"),
    ),
    ("MoneyWaysView", "post", "post"): (
        "records a way software can send money in its own append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("way"),
    ),
    ("RepairObjectsView", "post", "post"): (
        "records the exact objects of a repair in its own append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("objects"),
    ),
    ("DestinationsView", "post", "post"): (
        "records where a system's records may be sent in its own append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("destinations"),
    ),
    ("OutagesView", "post", "post"): (
        "records the work done while a customer's system was out in its own append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("outage"),
    ),
    ("OutageOrdersView", "post", "post"): (
        "records the orders a customer counted around an outage in the same append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("orders"),
    ),
    ("DefaultView", "put", "put"): (
        "says what a scan may do from now on, in its own append-only table, which the decision reads none of",
        lambda: _permission("defaults/start_vulnerability_scans"),
    ),
    ("ScanSettingView", "put", "put"): (
        "says what one scan may do, in its own append-only table, which the decision reads none of",
        _permission_of_a_scan,
    ),
    ("ContractsView", "post", "post"): (
        "records a customer's signed contract in an append-only row the decision reads none of", _a_recorded_contract,
    ),
    ("CustomerTakesBackView", "post", "post"): (
        "records what a customer takes back in an append-only row the decision reads none of",
        lambda: _kept_apart("contracts/take-back", {"customer": "northwind", "everything": True}),
    ),
    ("WeakenedView", "post", "post"): (
        "notes that a guard was weakened in an append-only row the decision reads none of",
        lambda: _kept_apart("weakened-guards", {"change": "00000000-0000-4000-8000-000000000001", "act": "detector_off"}),
    ),
    ("SeenView", "post", "post"): (
        "notes that a second person looked at it in an append-only row the decision reads none of", _a_guard_seen,
    ),
    ("permit_a_retest", "post", "post"): (
        "signs what one retest may do: one append-only row the decision does not read; it starts nothing",
        _permit_a_retest,
    ),
    ("SystemSettingView", "put", "put"): (
        "says whether one system opens tickets by itself: its switch and an append-only row, and the decision reads neither",
        lambda: _permission("systems/{}/open_tickets"),
    ),
    ("CustomerSettingView", "put", "put"): (
        "says whether the assistant may read one customer's alerts, in an append-only row the decision reads none of",
        lambda: _permission("customers/{}/assistant_reads_alerts"),
    ),
    ("TraceStoresView", "post", "post"): (
        "records who can read what an AI was asked in its own append-only table; the decision reads none of it, only the "
        "findings an admin asks to have made of it",
        lambda: _of_our_own_or_who_did_it("readers"),
    ),
    ("WorkflowPackagesView", "post", "post"): (
        "puts together what is on record of one workflow in its own append-only table; it reads the decision and moves none",
        lambda: _of_our_own_or_who_did_it("pack"),
    ),
    ("WorkflowPackageDecisionsView", "post", "post"): (
        "records what the customer decided on one package in its own append-only table; the release decision reads none",
        lambda: _of_our_own_or_who_did_it("decided"),
    ),
    ("AgreementView", "post", "post"): (
        "records under which agreement a system is tested in its own append-only table; the decision reads none of it, and the "
        "page of the decision shows it beside",
        lambda: _of_our_own_or_who_did_it("agreement"),
    ),
    ("CrossoversView", "post", "post"): (
        "records the same cases run while a gate watched and while it held back in its own append-only table; the decision reads none",
        lambda: _of_our_own_or_who_did_it("crossover"),
    ),
    ("OutsideReportView", "post", "post"): (
        "records which test of ours has something to say of one line of an outside report, in its own append-only "
        "table; the decision reads neither, and the finding it names is read, never written",
        _examine_a_line,
    ),
    ("ParameterSetVersionsView", "post", "post"): (
        "records a version of a customer's financial parameter set (Economic Exposure); the decision reads "
        "no economics record",
        _economics_parameter_set,
    ),
    ("ScenarioBuildView", "post", "post"): (
        "builds an Economic Exposure scenario draft from effects and findings it only reads; the decision "
        "reads no economics record",
        _economics_scenario_build,
    ),
    ("SourceTrustRaisesView", "post", "post"): (_TRUST_RAISE, _economics_trust_raise),
    ("TrustRaiseApproveView", "post", "post"): (_TRUST_RAISE, _economics_trust_raise_approval),
    ("TrustRaiseWithdrawView", "post", "post"): (
        "withdraws a pending raise of a financial source's trust tier (Economic Exposure); the decision reads "
        "no economics record",
        _economics_trust_raise_withdrawal,
    ),
    ("ScenarioSimulateView", "post", "post"): (
        "simulates an Economic Exposure scenario version and issues its Validity Card and chart series, all "
        "economics records; the decision reads no economics record. With no economics run slot free it is "
        "503 economics_capacity and writes nothing at all",
        _economics_scenario_simulate,
    ),
    ("MitigationsView", "post", "post"): (
        "records a scenario version's one remediation option, an economics record; the decision reads no "
        "economics record",
        _economics_mitigations,
    ),
    ("MitigationSimulateView", "post", "post"): (
        "simulates a scenario version's current run and a remediation option's residual run and issues their "
        "Validity Cards, all economics records; the decision reads no economics record. With no economics run "
        "slot free it is 503 economics_capacity and writes nothing at all",
        _economics_mitigation_simulate,
    ),
    ("PortfolioSimulateView", "post", "post"): (
        "totals an Economic Exposure portfolio of the deployment's scenarios from their draws, an economics "
        "record; the decision reads no economics record",
        _economics_portfolio_simulate,
    ),
    ("PortfolioGroupsView", "post", "post"): (
        "records an authored version of the deployment's correlation group, an economics record; the decision "
        "reads no economics record",
        _economics_portfolio_groups,
    ),
    ("AbuseCostsView", "post", "post"): (
        "sets the figures in its body beside a scenario version's own run, in four columns; it writes nothing at "
        "all, and the decision reads no economics record",
        _economics_abuse_costs,
    ),
    ("ToleranceView", "post", "post"): (
        "records a line an owner accepts, an economics record; the decision reads no economics record",
        lambda: _economics_stated("tolerance"),
    ),
    ("ToleranceConfirmView", "post", "post"): (
        "records the second person of an accepted line; the decision reads no economics record",
        lambda: _economics_stated("tolerance", confirm=True),
    ),
    ("ForecastsView", "post", "post"): (
        "keeps a result as the forecast of a period, an economics record; the decision reads no economics record",
        lambda: _economics_forecast("fix"),
    ),
    ("ForecastCompleteView", "post", "post"): (
        "records that a forecast's period is complete; the decision reads no economics record",
        lambda: _economics_forecast("complete"),
    ),
    ("ForecastCompleteConfirmView", "post", "post"): (
        "records the second person of that statement; the decision reads no economics record",
        lambda: _economics_forecast("confirm"),
    ),
    ("LossesView", "post", "post"): (
        "records a real loss, an economics record; the decision reads no economics record",
        lambda: _economics_stated("losses"),
    ),
    ("LossConfirmView", "post", "post"): (
        "records the second person of a loss entry; the decision reads no economics record",
        lambda: _economics_stated("losses", confirm=True),
    ),
    ("InsuranceCheckView", "post", "post"): (
        "records the wording of a policy that a person typed in, an economics record; the decision reads no economics record",
        _economics_policy_wording,
    ),
    ("OccurrenceView", "post", "post"): (
        "records how often a scenario version's events come and the level of oversight, an economics record; "
        "the decision reads no economics record",
        _economics_occurrence,
    ),
    ("FrequencyEvidenceView", "post", "post"): (
        "records a frequency counted from the deployment's own records, an economics record; the decision reads no "
        "economics record",
        _economics_frequency_evidence,
    ),
    ("ReadingLicenceReviewsView", "post", "post"): (
        "records an act on a published source in its own append-only table; the decision reads none",
        lambda: _economics_reading("licence-reviews", {
            "state": "reviewed_allowed", "words": "SYNTHETIC: reuse is allowed.", "extract_limit": 100,
            "reason": "read whole"}),
    ),
    ("ReadingSwitchView", "post", "post"): (
        "records an act on a published source in its own append-only table; the decision reads none",
        lambda: _economics_reading("switch", {"on": True, "reason": "wanted"}),
    ),
    ("IncidentsView", "post", "post"): (
        "records a report about an incident of somebody else in append-only tables of its own; the decision reads none",
        _incident_of_others,
    ),
    ("IncidentDraftsView", "post", "post"): (
        "records a draft of such an entry in append-only tables of its own; the decision reads none",
        lambda: _incident_draft(accept=False),
    ),
    ("IncidentAcceptView", "post", "post"): (
        "records that a person accepted such a draft in append-only tables of its own; the decision reads none",
        lambda: _incident_draft(accept=True),
    ),
    ("IncidentReportsView", "post", "post"): (
        "records a further report about such an incident in append-only tables of its own; the decision reads none",
        lambda: _incident_of_others("reports/"),
    ),
    ("IncidentLossesView", "post", "post"): (
        "records an amount such a report states in append-only tables of its own; the decision reads none",
        lambda: _incident_of_others("losses/"),
    ),
    ("IncidentFactsView", "post", "post"): (
        "records what is known of such an incident in append-only tables of its own; the decision reads none",
        lambda: _incident_of_others("facts/"),
    ),
    ("IncidentJoinView", "post", "post"): (
        "records that two such entries are one in append-only tables of its own; the decision reads none",
        lambda: _incident_of_others("join/"),
    ),
    ("CostsTogetherView", "post", "post"): (
        "records which costs a person says rise together; an economics record of its own, if any; the decision reads none",
        _said_together,
    ),
    ("MeasuredValuesView", "post", "post"): (
        "records one value of a money test that a person chose; an economics record of its own, if any; the decision reads none",
        _said_value_from_a_test,
    ),
    ("OtherNamesView", "post", "post"): (
        "records the other names a person states for suppliers; an economics record of its own, if any; the decision reads none",
        _said_other_names,
    ),
    ("MoneyPlacesView", "post", "post"): (
        "records that a person took or dropped a place where money moves; an economics record of its own, if any; the decision reads none",
        lambda: _guided("place"),
    ),
    ("GuidedRoundsView", "post", "post"): (
        "records that a round of questions began; an economics record of its own, if any; the decision reads none",
        lambda: _guided("round"),
    ),
    ("GuidedAnswersView", "post", "post"): (
        "records one answer to a question; an economics record of its own, if any; the decision reads none",
        lambda: _guided("answer"),
    ),
    ("GuidedConfirmView", "post", "post"): (
        "records a parameter set and a scenario a person confirmed; an economics record of its own, if any; the decision reads none",
        lambda: _guided("confirm"),
    ),
    ("RangePracticeView", "post", "post"): (
        "records a person's own practice in giving ranges; an economics record of its own, if any; the decision reads none",
        _said_range_practice,
    ),
    ("MeasureNextView", "post", "post"): (
        "works out which unknown would change a decision and writes nothing at all; an economics record of its own, if any; the decision reads none",
        _said_measure_next,
    ),
    ("LearningView", "post", "post"): (
        "records what a person decided about new evidence; an economics record of its own, if any; the decision reads none",
        _said_learning,
    ),
    ("HourLessView", "post", "post"): (
        "works out what one hour less is worth and writes nothing at all; an economics record of its own, if any; the decision reads none",
        _said_hour_less,
    ),
    ("SpeedsView", "post", "post"): (
        "records one measured time; an economics record of its own, if any; the decision reads none",
        _said_speed,
    ),
    ("CompanyView", "post", "post"): (
        "records one total of a customer's systems; an economics record of its own, if any; the decision reads none",
        _said_company,
    ),
    ("CompanyConfirmView", "post", "post"): (
        "records the second person of a total's line; an economics record of its own, if any; the decision reads none",
        lambda: _said_company(confirm=True),
    ),
    ("OutsideValuesView", "post", "post"): (
        "records a published value a person typed in; an economics record of its own, if any; the decision reads none",
        lambda: _outside("value"),
    ),
    ("OutsideValueTakeView", "post", "post"): (
        "records a value a person took over from the reading desk; an economics record of its own, if any; the decision reads none",
        lambda: _outside("take"),
    ),
    ("StartingReleasesView", "post", "post"): (
        "records a release of starting values; an economics record of its own, if any; the decision reads none",
        lambda: _outside("publish"),
    ),
    ("StartingPreviewView", "post", "post"): (
        "shows what a release would hold and records nothing; an economics record of its own, if any; the decision reads none",
        lambda: _outside("preview"),
    ),
    ("StartingConfirmView", "post", "post"): (
        "records the second person of a release; an economics record of its own, if any; the decision reads none",
        lambda: _outside("confirm"),
    ),
    ("StartingWithdrawView", "post", "post"): (
        "records that a release was withdrawn; an economics record of its own, if any; the decision reads none",
        lambda: _outside("withdraw"),
    ),
    ("ScenarioOutsideWorthView", "post", "post"): (
        "draws what a newer value would change and records nothing; an economics record of its own, if any; the decision reads none",
        lambda: _outside("worth"),
    ),
    ("AiPricesView", "post", "post"): (
        "records the price of an AI model that a person states; an economics record of its own, if any; the decision reads none",
        lambda: _outside("price"),
    ),
    ("RepairListsView", "post", "post"): (
        "records a list of repair options that a person typed in, an economics record; the decision reads none",
        _economics_repairs,
    ),
    ("BestRepairsView", "post", "post"): (
        "works out the best repairs for a given sum and writes nothing at all; the decision reads no economics record",
        lambda: _economics_repairs(best=True),
    ),
    ("WatchesView", "post", "post"): (
        "records a published change that an admin read, in append-only tables of its own; the decision reads none",
        lambda: _watch("entry"),
    ),
    ("WatchDraftsView", "post", "post"): (
        "records a draft of such a change in append-only tables of its own; the decision reads none",
        lambda: _watch("draft"),
    ),
    ("WatchAcceptView", "post", "post"): (
        "records what an admin read in such a draft, in append-only tables of its own; the decision reads none",
        lambda: _watch("accept"),
    ),
    ("AboutDeploymentView", "post", "post"): (
        "records what a person states of a deployment, an economics record of its own; the decision reads none",
        _about_deployment,
    ),
    ("AssuranceView", "post", "post"): (
        "records each stale Economic Exposure run of the deployment with the refresh it owes, economics records; "
        "it reads SPINE's claims and writes none of them, and runs no Monte Carlo; the decision reads no economics "
        "record",
        _economics_assurance_check,
    ),
    ("ScenarioRefreshView", "post", "post"): (
        "rebuilds and simulates a stale Economic Exposure scenario version, issues its Validity Card and chart "
        "series, and closes its refresh obligations, all economics records; the decision reads no economics "
        "record. With no economics run slot free it is 503 economics_capacity and writes nothing at all",
        _economics_scenario_refresh,
    ),
    # The review and override routes a signed receipt needs (spec, section 35).
    ("ScenarioReviewsView", "post", "post"): (
        "records a person's review of an Economic Exposure scenario version, an economics record; the decision "
        "reads no economics record",
        _economics_review,
    ),
    ("ScenarioOverridesView", "post", "post"): (
        "requests a sensitive override of a scenario version's input, an economics record; the decision reads "
        "no economics record",
        _economics_override,
    ),
    ("OverrideApproveView", "post", "post"): (
        "approves a sensitive override, an economics record; the decision reads no economics record",
        _economics_override_approval,
    ),
    ("OverrideRevokeView", "post", "post"): (
        "revokes a sensitive override, an economics record (a stop, refused by no control); the decision reads "
        "no economics record",
        _economics_override_revocation,
    ),
}


# ------------------------------------ the routes that move it once they commit
#
# Each says WHY, and returns a deployment whose declared latent condition reads the
# provider profile the write changes -- set up, and committed, before the write.


def _watching_a_posture():
    """A deployment with a condition on the 'region' OpenAI asserts, and that assertion."""
    dep = _scanned()
    assertion = _assertion()
    _watched(dep, kind="provider_posture_changes", subject=assertion.provider.name, expected="region")
    return dep, assertion


def _change_a_posture_a_condition_watches():
    dep, assertion = _watching_a_posture()
    return dep, lambda c: c.patch(
        f"/api/assurance/provider-assertions/{assertion.uuid}/", {"value": "us"}, format="json"
    )


def _name_a_second_provider_as_a_condition_does():
    dep, assertion = _watching_a_posture()
    other = next(k for k in Provider.Kind.values if k != assertion.provider.kind)
    return dep, lambda c: c.post(
        "/api/assurance/providers/", {"name": assertion.provider.name, "kind": other}, format="json"
    )


def _rename_a_provider_a_condition_watches():
    dep, assertion = _watching_a_posture()
    return dep, lambda c: c.patch(
        f"/api/assurance/providers/{assertion.provider.uuid}/", {"name": "OpenAI, renamed"}, format="json"
    )


def _delete_an_assertion_a_condition_watches():
    dep, assertion = _watching_a_posture()
    return dep, lambda c: c.delete(f"/api/assurance/provider-assertions/{assertion.uuid}/")


def _declare_the_assertion_a_condition_lost_sight_of():
    """The watched assertion was deleted, so the condition cannot be read and holds
    the decision back; declaring it again, as it was, lets it be read -- PENDING."""
    from assurance.latent import fire_due_conditions

    dep, assertion = _watching_a_posture()
    provider = assertion.provider
    assertion.delete()
    fire_due_conditions(Deployment.objects.get(pk=dep.pk))
    recompute_decision(dep)
    return dep, lambda c: c.post(
        "/api/assurance/provider-assertions/",
        {"provider": str(provider.uuid), "field": "region", "value": "eu", "evidence_class": "vendor_asserted"},
        format="json",
    )


_PROFILE = (
    "a provider belongs to no deployment: this write changes nothing any decision is "
    "computed from, but it can make a posture condition on any deployment fire, lose "
    "sight of its subject or read it again, and a condition nobody can read holds the "
    "decision back. Every deployment watching it is evaluated and refreshed once the "
    "write commits, each in its own transaction, never all of them inside this one"
)

_BOUNDARY = (
    "a data boundary reaches the decision only through the claims re-derived from it "
    "and through a latent condition that watches it. The condition is evaluated once "
    "the write commits -- before the response is sent -- and never inside the write: "
    "read there, every condition was read under the write lock this transaction holds, "
    "which a stop of any other deployment waits on"
)

_SUPERSESSION = (
    "a legal obligation binds every deployment its previous version bound, two hundred of them as easily as "
    "one, and flagging each one's claims and refreshing each one's decision inside the supersession held the "
    "write lock a stop waits on for all of them (seconds, measured). Its own transaction records the version, "
    "its link and its bindings and owes each bound deployment its review, none of them a decision input; once "
    "it commits, each deployment's claims are flagged and its decision refreshed in one short transaction of "
    "its own (assurance.legal.settle_reviews_owed), so the claims and the decision move together"
)

MOVES_AFTER_COMMIT = {
    ("LegalObligationSupersedeView", "post", "post"): (_SUPERSESSION, _supersede_a_legal_obligation),
    ("DeploymentViewSet", "data_boundary", "put"): (_BOUNDARY, _allow_training_a_condition_watches("put")),
    ("DeploymentViewSet", "data_boundary", "patch"): (_BOUNDARY, _allow_training_a_condition_watches("patch")),
    ("ProviderAssertionViewSet", "partial_update", "patch"): (_PROFILE, _change_a_posture_a_condition_watches),
    ("ProviderAssertionViewSet", "create", "post"): (_PROFILE, _declare_the_assertion_a_condition_lost_sight_of),
    ("ProviderAssertionViewSet", "destroy", "delete"): (_PROFILE, _delete_an_assertion_a_condition_watches),
    ("ProviderViewSet", "create", "post"): (_PROFILE, _name_a_second_provider_as_a_condition_does),
    ("ProviderViewSet", "partial_update", "patch"): (_PROFILE, _rename_a_provider_a_condition_watches),
}


def _mutating_routes() -> set[tuple[str, str, str]]:
    """``(viewset, action, method)`` for every mutating route the project's URLconf
    serves from the assurance app, wherever it is mounted."""
    found = set()

    def walk(patterns):
        for pattern in patterns:
            if isinstance(pattern, URLResolver):
                walk(pattern.url_patterns)
                continue
            view = getattr(pattern.callback, "cls", None)
            if view is None or not view.__module__.startswith("assurance."):
                continue
            actions = getattr(pattern.callback, "actions", None)
            if actions is None:
                # A plain APIView: its handlers are its methods.
                actions = {m: m for m in MUTATING if hasattr(view, m)}
            for method, name in actions.items():
                # A method the router maps but the view refuses (`http_method_names`)
                # is a 405, not a route.
                if method in MUTATING and method in view.http_method_names:
                    found.add((view.__name__, name, method))

    walk(get_resolver().url_patterns)
    return found


def test_every_mutating_route_is_accounted_for():
    routes = _mutating_routes()
    assert routes, "the resolver walk found no assurance routes at all"
    assert not set(MOVES) & set(CANNOT_MOVE)
    assert not set(MOVES_AFTER_COMMIT) & (set(MOVES) | set(CANNOT_MOVE))
    unaccounted = routes - set(MOVES) - set(CANNOT_MOVE) - set(MOVES_AFTER_COMMIT)
    assert not unaccounted, (
        f"{sorted(unaccounted)}: a mutating route this file does not know. If it can "
        "change what the decision is computed from, it must refresh the stored decision "
        "inside its own transaction and be added to MOVES; if it cannot, add it to "
        "CANNOT_MOVE and say why; if it writes no input but a deployment's latent "
        "condition reads what it writes, add it to MOVES_AFTER_COMMIT and say why."
    )
    gone = (set(MOVES) | set(CANNOT_MOVE) | set(MOVES_AFTER_COMMIT)) - routes
    assert not gone, f"{sorted(gone)}: listed here but no longer routed"


@pytest.mark.parametrize("route", sorted(MOVES), ids=lambda r: f"{r[0]}.{r[1]}.{r[2]}")
def test_a_route_that_moves_the_decision_leaves_every_surface_on_the_new_one(route):
    dep, write = MOVES[route]()
    client = _client()
    before = one_decision(dep, client)
    response = write(client)
    assert response.status_code < 300, response.content
    after = one_decision(dep, client)
    assert after != before, f"the write did not move the decision ({before}), so this proved nothing"


#: The routes in MOVES whose write is a stop (safety.stops) that is not the decision's
#: own write: a claim taken down. No stop is dropped for the decision it moves.
TAKE_DOWNS = frozenset({("ClaimViewSet", "transition", "post")})


@pytest.mark.parametrize("route", sorted(MOVES), ids=lambda r: f"{r[0]}.{r[1]}.{r[2]}")
def test_a_write_whose_refresh_fails_is_not_recorded(route, monkeypatch):
    """The write and the refresh are one transaction: a refresh that fails (a lock
    timeout, "database is locked") takes the write with it. A write that stood
    without its refresh is the stale decision this file is about, and one a signed
    outcome's retry could never repair -- the envelope is refused as a replay.

    Except a take-down. A claim revoked or contradicted is a stop, and this test held
    that a contradiction whose refresh failed was not recorded: the stop dropped
    behind a 500 by a read it never needed (the Phase 4 chaos suite,
    tests/test_no_fault_makes_a_decision_ready_or_holds_a_stop.py). It lands, and the
    decision it moved, which could not be recomputed, is held where the refresh did
    not reach -- never READY, and not the decision from before it -- until the first
    read that can recomputes it. The pause is in MOVES too, and is the decision's own
    write: nothing of it stands without it."""
    from assurance import views

    dep, write = MOVES[route]()
    client = _client()
    before = one_decision(dep, client)

    def fails(deployment, **kwargs):
        raise RuntimeError("the refresh failed")

    real = views.recompute_decision
    monkeypatch.setattr(views, "recompute_decision", fails)
    client.raise_request_exception = False
    answer = write(client)
    # Put back by hand: `monkeypatch.undo()` would also withdraw the keyring the
    # fixture configured, and move every signed chain's decision with it.
    monkeypatch.setattr(views, "recompute_decision", real)
    if route in TAKE_DOWNS:
        assert answer.status_code == 200, answer.content
        body = answer.json()
        assert body["decision_recomputed"] is False, body
        assert body["decision"] not in (Deployment.Decision.READY, Deployment.Decision.READY_RESTRICTED), body
        after = one_decision(dep, client)
        assert after != before
        assert after not in (Deployment.Decision.READY, Deployment.Decision.READY_RESTRICTED)
        return
    assert answer.status_code == 500
    assert one_decision(dep, client) == before


@pytest.mark.parametrize("route", sorted(CANNOT_MOVE), ids=lambda r: f"{r[0]}.{r[1]}.{r[2]}")
def test_a_route_that_cannot_move_the_decision_writes_none_of_its_inputs(route):
    why, scenario = CANNOT_MOVE[route]
    assert why
    dep, write = scenario()
    client = _client()
    before = one_decision(dep, client)
    with _decision_inputs_written() as written:
        response = write(client)
    assert response.status_code < 300, response.content
    assert written == [], f"{route} wrote a decision input: {written}"
    assert one_decision(dep, client) == before


@contextmanager
def _decision_inputs_written():
    """Every write, while the block runs, to a model the decision is computed from."""
    written = []

    def watch(sender, instance, **kwargs):
        # A delete always counts; a save counts when it writes a column the
        # decision reads -- not a finding's remediation state, not the reconcile a
        # published read makes of the deployment's own decision columns.
        fields = kwargs.get("update_fields")
        if "created" in kwargs and not signals.writes_a_decision_input(instance, fields):
            return
        written.append((sender.__name__, fields))

    # The deployment row too: `evidence_incomplete` and `last_complete_scan_at` are
    # inputs it carries itself.
    labels = [*signals.DECISION_INPUTS, "assurance.Deployment"]
    for label in labels:
        post_save.connect(watch, sender=label, dispatch_uid=f"meta-save:{label}")
        post_delete.connect(watch, sender=label, dispatch_uid=f"meta-delete:{label}")
    try:
        yield written
    finally:
        for label in labels:
            post_save.disconnect(sender=label, dispatch_uid=f"meta-save:{label}")
            post_delete.disconnect(sender=label, dispatch_uid=f"meta-delete:{label}")


@pytest.mark.parametrize("route", sorted(MOVES_AFTER_COMMIT), ids=lambda r: f"{r[0]}.{r[1]}.{r[2]}")
def test_a_route_that_moves_the_decision_once_it_commits_writes_no_input_until_then(
    route, django_capture_on_commit_callbacks
):
    """In its own transaction the write touches nothing any decision is computed
    from, and no surface moves; it schedules the watching deployment's refresh for
    its commit; and once it commits, every surface publishes one new decision."""
    why, scenario = MOVES_AFTER_COMMIT[route]
    assert why
    # The set-up commits first, so the refresh it scheduled is not still pending --
    # and standing in for the write's own -- when the write is made.
    with django_capture_on_commit_callbacks(execute=True):
        dep, write = scenario()
    client = _client()
    before = one_decision(dep, client)
    with django_capture_on_commit_callbacks(execute=True) as hooks:
        with _decision_inputs_written() as written:
            response = write(client)
        assert response.status_code < 300, response.content
        assert written == [], f"{route} wrote a decision input in its own transaction: {written}"
        assert one_decision(dep, client) == before
    assert any(
        isinstance(hook, signals._RefreshAfterCommit) and hook.deployment_id == dep.pk for hook in hooks
    ), f"{route} scheduled no refresh of the deployment whose condition reads what it wrote"
    after = one_decision(dep, client)
    assert after != before, f"the write did not move the decision ({before}), so this proved nothing"
