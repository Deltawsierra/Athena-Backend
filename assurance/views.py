"""Read-focused API over the assurance system of record.

Findings, deployments, assets, and providers are exposed for the dashboard to
query. Findings are read-only except for the human workflow fields (status,
owner, business_impact) — the engine owns the rest and ingestion keeps it
current. Admins and analysts read everything (:func:`_is_privileged`). Anyone else
reads the deployments they own and what hangs off them; a finding from a scan they
launched, with the unknowns derived from it; and the provider registry, which is
global. Writes are restricted separately, most of them to admins
(:func:`_require_admin`).
"""

from __future__ import annotations

import logging
import re
import uuid as uuidlib

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db.models import Case, Count, Exists, IntegerField, OuterRef, Prefetch, Value, When
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import mixins, permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ParseError, PermissionDenied, ValidationError
from rest_framework.response import Response
from rest_framework.settings import api_settings

from django.db import DatabaseError, OperationalError, connection, transaction

from config.parsers import SafeJSONParser
from safety.limit import NOT_IN_FORCE_HEADERS, lock_refused, not_in_force_body, say_owed
from safety.stops import STOP_ROUTES, view_name

from .access import assess_effective_access
from .bom import build_ai_bom
from .bom_drift import assess_bom_drift, record_bom_drift_findings
from .boundary import assess_boundary
from . import gate_approval, history_reads, identity_evidence, observability, observed_effects, observed_outcomes
from .approval_history import declaring, note_approvals
from .bundle import assurance_bundle
from .claims import ClaimChanged, ClaimsKeptMoving, IllegalClaimTransition, apply_claim_transition, derive_claims
from .invalidation import check_invalidations as run_invalidation_check
from .latent import (
    LatentConditionDuplicate,
    LatentConditionRefused,
    condition_view,
    declare_condition,
    deployments_watching_boundary,
    deployments_watching_provider,
    fire_due_conditions,
    latent_posture,
    withdraw_condition,
)
from .signals import refresh_deferred, schedule_decision_refresh
from .business_impact import build_business_impact
from .capability import assess_capabilities
from .compliance import build_compliance_map
from .data_lifecycle import assess_data_lifecycle
from .coverage import connections_section, copies_section, coverage_manifest, with_connections
from .decision import (
    CLAIM_CAPS,
    TransactionLostInHook,
    current_decision,
    decision_support,
    hold_unrecomputed,
    recompute_decision,
    recompute_decision_read_first,
)
from .dispatch import OwedRecorder, log_later, schedule_blocking_decision_dispatch
from .revalidation import plan_revalidation
from .revision import HELD_FOR_RECOMPUTE, HOLD_TOKEN_MARK, logged_head, published_decision
from .tool_contract import TOOL_KINDS, ToolApprovalRefused, approve_workflow_tools
from .tool_contract import current_digests as current_tool_digests
from .incident import assemble_incident_pack
from .metadata_logging import assess_metadata_logging
from .operational import assess_operational
from .operational_risk import assess_operational_risk
from .personal_context import assess_personal_context
from .training_reuse import assess_training_reuse
from .packs import UnknownPack, apply_pack, list_packs
from .roi import build_executive_summary
from .route import build_route_map
from .served_route import routes_for_outcomes
from .models import (
    ApprovedWorkflow,
    Asset,
    AssuranceClaim,
    ConnectorBinding,
    DataBoundary,
    DecisionDispatchDue,
    DeclaredComponent,
    Deployment,
    DispatchAttempt,
    DispatchPolicy,
    Finding,
    LatentCondition,
    PostureBinding,
    Provider,
    ProviderAssertion,
    RepairVerification,
    RetestRequirement,
    ToolContractBinding,
    Unknown,
    WorkflowChainOutcome,
)
from .chain_registry import ChainBirthRefused, register_birth, registry_posture
from .finding_history import changed_by
from ai_engine.services.cyberengine_client import CyberEngineClient, EngineError
from idempotency.layer import idempotent

from .receipt import (
    NOT_SIGNED_OVER,
    NOT_SIGNED_OVER_REASON,
    NotAnEnvelope,
    build_assurance_receipt,
    deployment_receipt,
    envelope_over,
    signable_receipt,
    unsigned_reason_for,
)
from .vendor_packet import build_vendor_packet, packet_candidates
from .workflow_chains import (
    composition_decision_signal,
    composition_for,
    composition_payload,
    read_chain_provenance,
)
from .ripple import assess_ripple
from .remediation import ContractRequired, IllegalTransition, apply_transition, assign
from . import incident_scope, recovery_collection, recovery_receipts, recovery_record, repair_contract, repair_states
from . import authority_chain_records
from . import outcome_pages
from . import closure_evidence as evidence_route
from . import closure_forward
from .retest_checks import NotRecorded as CheckNotRecorded
from .retest_checks import collect as collect_retest_check
from .retest_checks import is_run_id as is_engine_run_id
from .retest_closure import ClosureRefused, classify, closure_standing, record_closure_evidence
from .vendor import assess_vendors
from .serializers import (
    ApprovedWorkflowSerializer,
    AssetSerializer,
    AssuranceClaimSerializer,
    AuthorityChainSerializer,
    ClaimEventSerializer,
    ClaimEvidenceSerializer,
    DataBoundarySerializer,
    DeclaredComponentSerializer,
    DeploymentSerializer,
    FindingSerializer,
    FindingStatusChangeSerializer,
    ProviderAssertionSerializer,
    ProviderSerializer,
    RemediationEventSerializer,
    RetestCheckSerializer,
    RetestRequirementSerializer,
    UnknownSerializer,
    WorkflowChainOutcomeSerializer,
)
from accounts.permissions import IsAdminOrAnalyst

User = get_user_model()

#: A query parameter that is a count: ASCII digits and nothing else. ``int()`` also
#: takes a sign, surrounding spaces, ``_`` separators and non-ASCII digits.
_PLAIN_DIGITS = re.compile(r"[0-9]+")


def _is_privileged(user) -> bool:
    """Who may *read* the whole assurance graph: admins and analysts. Other
    authenticated users see only their own (the read model is intentionally
    broad; writes are separately restricted to admins by ``_require_admin``)."""
    return bool(
        getattr(user, "is_superuser", False)
        or getattr(user, "is_admin", False)
        or getattr(user, "is_analyst", False)
    )


def _is_admin(user) -> bool:
    """Who may *write* to the assurance system of record. ``is_admin`` already
    includes superusers; analysts and below may read but not mutate."""
    return bool(getattr(user, "is_superuser", False) or getattr(user, "is_admin", False))


def _require_admin(request) -> None:
    """Gate a mutating action to admins. A write changes the shared system of
    record (a decision, a disposition), so it is admin-only even though reads are
    open — a non-admin gets a clean 403, not a silent success."""
    if not _is_admin(request.user):
        raise PermissionDenied("Changing the assurance record requires an admin role.")


#: The answer to each recovery-step refusal that is not the body's fault (400): a step
#: that moves nothing or may not follow the last is a conflict with the record as it
#: stands; an acceptance by someone who may not give it is forbidden.
_RECOVERY_REFUSED = {
    **dict.fromkeys(
        ("nothing_moved", "terminal", "raced", "transition_not_allowed", "reopen_must_name_earlier", "same_record",
         "follow_through_open"),
        status.HTTP_409_CONFLICT,
    ),
    **dict.fromkeys(("not_the_owner", "no_owner"), status.HTTP_403_FORBIDDEN),
}

#: The answer to each scope-revision refusal that is not the body's fault (400): a
#: revision that changes nothing, or does not supersede the current one, is a conflict
#: with the record as it stands.
_SCOPE_REFUSED = dict.fromkeys(("nothing_changed", "not_current", "raced"), status.HTTP_409_CONFLICT)


def _acceptance_end(value):
    """When an owner's acceptance of a recovery ends: ``{"until": <ISO 8601 instant with
    its offset>}`` and nothing else. In particular it names no person."""
    from django.utils.dateparse import parse_datetime

    refused = ValidationError(
        {"accept": 'is {"until": <an ISO 8601 instant with its offset>} and names no one: the acceptance is the '
                   "signed-in person's"}
    )
    if not isinstance(value, dict) or set(value) != {"until"} or not isinstance(value["until"], str):
        raise refused
    try:
        until = parse_datetime(value["until"])
    except ValueError:
        raise refused from None
    if until is None or until.tzinfo is None:
        raise refused
    return until


def _rows_from_body(data, *, key: str, single_allowed: bool):
    """The rows a request body carries, as ``(rows, was_a_single_object)``.

    A body is a list of rows, or an object with ``key`` holding that list, or --
    when ``single_allowed`` -- one row on its own. Anything else is a 400 from
    here, and the alternative is not hypothetical: nine body shapes used to
    return 500.

    ``request.data.get(key, [])`` is an ``AttributeError`` on ``null``, a number,
    a bool or a string. And ``key not in request.data`` on a string is a
    SUBSTRING test, so the body ``"outcomes"`` routed as a batch and died on
    ``request.data["outcomes"]`` two frames later while ``"hello"`` routed as a
    single object and 400'd correctly -- two JSON strings, two code paths, one of
    them a 500.
    """
    if isinstance(data, list):
        return data, False
    if isinstance(data, dict):
        if key in data:
            rows = data[key]
            if not isinstance(rows, list):
                # `{"workflows": {...}}` and `{"workflows": null}` already reach
                # the serializer and 400 honestly; keep that, rather than
                # inventing a second error message for the same mistake.
                return rows, False
            return rows, False
        if single_allowed:
            return [data], True
        # Not "no rows": an object that does not carry the list is a body this
        # route cannot read, and a true-replace reading it as empty cleared the
        # whole set -- `PUT {"a": 1}` lifted every approved workflow's floor. An
        # empty set is said on purpose, as `[]` or `{key: []}`.
    raise ValidationError(
        {
            key: (
                f"Send a list of rows, or an object with a {key!r} list"
                + (", or one row on its own" if single_allowed else "")
                + f". Got {type(data).__name__}."
            )
        }
    )


def _refresh_stored_decision(deployment) -> None:
    """Recompute and persist the deployment's decision after an input to it moved:
    its findings, its claims, its declared architecture or its chains.

    The receipt and the bundle read the STORED decision, and only scan ingest and
    the recompute route refreshed it. So a workflow set or a chain outcome written
    over HTTP changed what decision-support computed live while the receipt kept
    reporting the decision from before -- a signed violation left a stored READY
    in place, read by every surface that trusts the record. Keeps an operator's
    failsafe pause as the LOCKED row holds it, not as this request first read it.

    Call it INSIDE the transaction that made the write, after the write. Called
    after that transaction committed, it left a window in which another reader saw
    the new input beside the old decision under one revision, and a refresh that
    failed there (a lock timeout) left the write standing and the decision stale
    for good -- a signed outcome cannot be posted twice to try again. Inside, the
    two commit together or neither does.

    The deployment's declared latent conditions are NOT evaluated here, nor inside
    any write's transaction. They are evaluated once the write commits, by the
    backstop (`signals.schedule_decision_refresh`, which evaluates them and refreshes
    the decision again). Evaluated here, they ran inside every write that refreshes
    the decision -- a claim revoke among them -- before it could commit: 2.3 seconds
    on a deployment with a hundred conditions over three hundred tools, spent holding
    back a revoke. And evaluated after the commit in one transaction, they held the
    database-wide write lock SQLite takes at BEGIN IMMEDIATE for the whole
    evaluation: a pause of any other deployment waited 1.5 seconds on a hundred
    conditions, and past the twenty-second busy timeout failed. So the evaluation
    holds no transaction while it reads a condition, and writes each outcome in its
    own short one (`latent.evaluate_conditions`): a stop waits on it for at most one
    condition's write -- milliseconds -- and never for a reading
    (tests/test_nothing_that_watches_holds_back_a_stop.py measures it). The
    invalidation check evaluates the conditions it reports outside its transaction.
    A claim revoke schedules no backstop at all (the transition route defers it): a
    stop's response must not wait on one, and a revoke changes nothing a watch reads.

    The served route is NOT noted here. This runs inside writes a stop must not wait
    on -- a revoke among them -- and the note reads the whole asset graph. Every
    write that can move the route reaches the after-commit backstop
    (:func:`assurance.decision.refresh_stored_decisions`), which notes it, and an
    outcome's binding notes it first in any case.
    """
    # Inside the write's own transaction, by design: the input and the decision it moves
    # commit together. On PostgreSQL the inputs are read before the deployment's row is
    # locked, so a stop of this deployment waits for the write alone. On SQLite there is
    # no lock to keep a read out of inside an open transaction: a stop, of any
    # deployment, waits on the write's whole transaction, this read with it.
    recompute_decision(deployment)
    schedule_decision_refresh(deployment.pk)


def _pause_owed(deployment):
    """The answer to a pause the database did not let in (:mod:`safety.limit`): nothing was
    saved, and it is owed. Every stop's one shape, with what a pause's caller reads as
    well. Reads the decision in force with no lock, so the operator is told what stands
    meanwhile. A write of the deployment's own row is its transaction's last, so past two
    seconds somebody holds it, or the whole database: a longer wait would hang with them."""
    say_owed(f"a pause of deployment {deployment.pk}")
    in_force = published_decision(deployment.pk)
    return Response(
        not_in_force_body(
            code="pause_owed", paused=False, decision=None if in_force is None else in_force[0]
        ),
        status=503,
        headers=NOT_IN_FORCE_HEADERS,
    )


def _route_recompute(deployment, *, paused, also_in_transaction=None):
    """The recompute route's write of the decision. A pause asked for reads nothing
    and is the one short write under the lock it always was. Any other recompute --
    none asked for, or a lift -- reads every input first with NO write transaction
    open, the decision left where it stands while it reads, and writes once, only if
    the row is still as read (:func:`assurance.decision.recompute_decision_read_first`,
    ``hold=False``): read under the write lock, it held back every stop made
    meanwhile. Inside an open transaction there is no lock to keep the read out of,
    and it is the recompute under the lock it always was.

    A pause waits for that lock a bounded time, as every stop's request does
    (:mod:`safety.limit`)."""
    if paused is True or connection.in_atomic_block:
        return recompute_decision(deployment, paused=paused, also_in_transaction=also_in_transaction)
    decision, _why = recompute_decision_read_first(
        deployment, hold=False, paused=paused, also_in_transaction=also_in_transaction
    )
    return decision


def _recompute_recording_what_is_owed(deployment, *, paused):
    """The recompute route's write, and the record of the dispatch it owes:
    ``(decision, recorder)``, ``recorder`` None where the record could not be kept with it."""
    recorder = OwedRecorder()
    try:
        return _route_recompute(deployment, paused=paused, also_in_transaction=recorder), recorder
    except TransactionLostInHook:
        # Writing the record ended the stop's transaction, so nothing committed.
        # The stop lands anyway, without it: the background run records what is
        # owed, and says so at ERROR if it cannot either.
        # Logged from another thread: a stop never waits on a log sink.
        log_later(
            logging.ERROR,
            "deployment %s: recording its blocking-decision dispatch ended the stop's transaction; "
            "the stop is committed again without the record, and the background run writes it",
            deployment.pk,
            logger_name=__name__,
        )
        return _route_recompute(deployment, paused=paused), None


class _TakeDownLost(Exception):
    """The database ended a take-down's transaction while the decision it moved was
    written -- SQLite rolls a whole transaction back on some I/O, full-disk and busy
    errors, and the savepoint the write was in went with it -- so nothing of the
    take-down committed. ``why`` names what the decision's write met first."""

    def __init__(self, why: str) -> None:
        super().__init__(why)
        self.why = why


#: What the policy column of a decision a take-down held names until its first
#: publishing read recomputes it (``unrecomputed:pending_recompute#<token>``).
PENDING_RECOMPUTE = HELD_FOR_RECOMPUTE


def _take_down(claim, to_status, *, actor, note):
    """Revoke or contradict ``claim`` -- a stop (safety.stops) -- and hold the decision
    the move takes down. Returns ``(event, what the answer says of the decision)``.

    The take-down and the stored decision HELD are ONE write, and it commits
    (:func:`assurance.decision.hold_unrecomputed`: never READY, never better than it
    stood, never left where it stood). The hold reads no input and applies no rule.
    Then it answers, and that is all: nothing runs after the commit -- no thread, no
    scheduled recompute, no wait. The decision is recomputed by its first publishing
    read (:func:`assurance.decision.current_decision`, which recomputes a row whose
    policy column is not a stamp, reading the inputs with no write transaction open:
    :func:`assurance.decision.recompute_decision_read_first`).

    Recomputed inside the take-down's own transaction, the read of every input held the
    take-down's commit and answer for as long as it ran, unbounded
    (tests/test_a_hung_recompute_never_holds_a_take_down.py). Recomputed after the
    commit on a thread of the request's process, it ran while the next stop was made:
    under the write lock, that stop waited in its BEGIN for the whole read; outside the
    lock, it still took the interpreter from the stop lane (the supersession stop test,
    Windows, 0.265 s against the 0.25 s bound). A take-down puts no work on the stop
    lane.

    Made inside a caller's own transaction, nothing commits before the caller does: the
    take-down and the hold are written in it, and nothing else is done. The transition
    route is marked so no request transaction wraps it
    (``assurance.urls.NON_ATOMIC_STOP_ROUTES``)."""
    if connection.in_atomic_block:
        with refresh_deferred(claim.deployment_id), transaction.atomic():
            event = apply_claim_transition(claim, to_status, actor=actor, note=note)
            held = _hold_with_the_take_down(claim.deployment, to_status)
        return event, _said_of_the_hold(held)
    event, held = _commit_the_take_down_held(claim, to_status, actor=actor, note=note)
    if held[0] is None:
        # The take-down committed bare (the database refused its hold): held now, in a
        # transaction of its own, so a taken-down claim never stands beside the decision
        # from before it for longer than this one short write. Never fails the answer.
        try:
            with transaction.atomic():
                held = (
                    hold_unrecomputed(claim.deployment, reason=_pending_recompute(), at_least=CLAIM_CAPS.get(to_status)),
                    None,
                )
        except Exception as exc:  # noqa: BLE001 - the take-down stands; the answer says the decision was not held
            log_later(
                logging.ERROR,
                "deployment %s: the decision a committed claim take-down moved could not be held (%s)",
                claim.deployment_id,
                type(exc).__name__,
                exc=True,
                logger_name=__name__,
            )
    return event, _said_of_the_hold(held)


def _pending_recompute() -> str:
    """The reason a take-down holds its decision for: pending its recompute, with a
    token of this hold's own, which no other write of the row leaves behind
    (:func:`assurance.decision.recompute_decision_read_first` writes only if the row
    still names it)."""
    return f"{PENDING_RECOMPUTE}{HOLD_TOKEN_MARK}{uuidlib.uuid4().hex[:16]}"


def _commit_the_take_down_held(claim, to_status, *, actor, note):
    """The take-down and the stored decision held, in ONE transaction, committed.
    Returns ``(event, held)``: ``held`` is ``(decision held, None)``, or ``(None, why
    it could not be held)``.

    The hold is written in a savepoint: one the database refuses is rolled back alone
    and the take-down commits without it. Where the database ended the whole
    transaction instead (:class:`_TakeDownLost`), the take-down is made again in a
    transaction of its own, without the hold: a take-down is never refused for its
    decision, and an answer never reports one that was rolled back."""
    why = None
    for attempt in ("hold", "bare"):
        try:
            with refresh_deferred(claim.deployment_id), transaction.atomic():
                event = apply_claim_transition(claim, to_status, actor=actor, note=note)
                if attempt == "bare":
                    return event, (None, why)
                return event, _hold_with_the_take_down(claim.deployment, to_status)
        except _TakeDownLost as lost:
            why = lost.why
    raise AssertionError("unreachable: the bare attempt returns or raises")


def _hold_with_the_take_down(deployment, to_status):
    """Hold ``deployment``'s decision in a savepoint of the take-down's transaction:
    ``(decision held, None)``, or ``(None, why)`` when the database refused it.
    Raises :class:`_TakeDownLost` when that refusal took the transaction with it.

    Held at least where the stop itself caps the decision, read from the rules and no
    input: a contradiction caps it at ``CLAIM_CAPS["contradicted"]`` whatever else
    the recompute reads, so the held decision is never more permissive than the one
    the recompute will compute. A revoke removes a claim, which only ever lifts a cap,
    so the hold's own floor (``needs_more_evidence``, or where it stood if worse) is
    already at least as cautious."""
    try:
        with transaction.atomic():
            return (
                hold_unrecomputed(deployment, reason=_pending_recompute(), at_least=CLAIM_CAPS.get(to_status)),
                None,
            )
    except Exception as exc:  # noqa: BLE001 - a hold the database refused leaves the take-down standing
        why = type(exc).__name__
        log_later(
            logging.ERROR,
            "deployment %s: the decision a claim take-down moved could not be held with it (%s); the "
            "take-down commits without the hold",
            deployment.pk,
            why,
            exc=True,
            logger_name=__name__,
        )
        if transaction.get_rollback():
            raise _TakeDownLost(why) from exc
        return None, why


def _said_of_the_hold(held) -> dict:
    """What a take-down's answer says of the decision it moved: held pending its
    recompute, which its first publishing read makes -- or, where the database refused
    the hold, that it could not be held."""
    held_at, unheld = held
    if held_at is None:
        return {
            "decision_recomputed": False,
            "decision_pending_recompute": True,
            "decision": None,
            "decision_unrecomputed": (
                f"The take-down is committed; the decision could not be held with it ({unheld}). The stored "
                "decision stands as it was until the deployment's next refresh."
            ),
        }
    return {
        "decision_recomputed": False,
        "decision_pending_recompute": True,
        "decision": held_at,
        "decision_unrecomputed": (
            f"The take-down is committed and the decision is held at {held_at} -- never ready, never better "
            "than it stood -- pending its recompute, which the first read that publishes it makes."
        ),
    }


def _fire_conditions(deployment_ids) -> None:
    """Bring current the deployments whose declared latent conditions read something
    a write just changed that the decision does not read itself -- the data boundary,
    a provider's profile: each is scheduled for after the write commits, through the
    backstop, which evaluates its conditions and refreshes its decision.

    None of them is evaluated inside the write's transaction. They were each
    evaluated and refreshed here, in turn, each under its row lock -- a provider
    twenty deployments watch held all twenty locks until its PATCH committed -- and
    the data boundary's own deployment was, until this round: every condition read
    under the write lock the boundary write held, which a stop of any other
    deployment waited on (see `_refresh_stored_decision`).
    """
    for deployment_id in sorted(set(deployment_ids)):
        schedule_decision_refresh(deployment_id)


def _composition_payload(deployment) -> dict:
    """The deployment's live composition, in the shape the decision route publishes.

    The ingest routes below return this beside every read and every write, so an
    operator who declares an approved set or records an outcome is told in the same
    response what it did to the compositional assurance graph -- rather than
    writing, getting a 200, and having to go and ask a second endpoint whether
    anything changed. A write that reports only itself is how a set that fails to
    close scope looks exactly like one that closes it.

    The shape comes from :func:`assurance.workflow_chains.composition_payload`,
    which :func:`assurance.decision.decision_support` also uses. That keeps the two
    payloads the same SHAPE; it is the transaction below, not the shared builder,
    that keeps them the same ANSWER. An earlier version of this docstring claimed
    the builder alone meant "the two answers cannot drift", and that was false: the
    builder cannot drift, the answers demonstrably did, and only in the reassuring
    direction. Both halves are needed and both are here.

    ``signal`` is what the chains currently carry: these routes make no decision,
    so they have no failsafe to null it under. Whether the deployment is paused,
    and therefore whether that signal reached the decision at all, is the decision
    route's answer to give.
    """
    # ONE TRANSACTION, because `composition_for` takes TWO reads -- the outcomes,
    # then the approved set -- and an unfenced pair can describe a state the
    # database was never in. Measured on the unfenced version, against a writer
    # looping a cycle in which EVERY committed state was `not_recommended` or
    # `needs_more_evidence` and none was ever ready: 18 of 187 reads (9.6%)
    # published `signal: "ready"`, explanation and all. The fabricated answer is
    # the reassuring one, which is how this defect always presents.
    #
    # `decision.decision_support` has had this fence from the start, for the same
    # reason, and reading through it 372 times against the same writer fabricated
    # nothing. One line is the difference.
    #
    # The provenance census joins them inside the same fence. It is a THIRD read,
    # and leaving it outside would publish a census of one moment beside a
    # composition of another -- the same tear this comment is about, in the field
    # whose whole job is to say what the composition rests on.
    with transaction.atomic():
        composition = composition_for(deployment)
        provenance = read_chain_provenance(deployment)
    return composition_payload(
        composition,
        signal=composition_decision_signal(composition),
        provenance=provenance,
    )


# Form-encoded bodies send booleans as strings, and ``bool("false")`` is ``True``.
# These map a declared paused flag honestly so a request to LIFT a failsafe pause
# is never misread as a request to hold it.
_TRUE_STRINGS = frozenset({"true", "1", "yes", "on"})
_FALSE_STRINGS = frozenset({"false", "0", "no", "off", ""})


def _parse_paused(raw, default: bool) -> bool:
    """Parse the failsafe ``paused`` flag from a request body. Absent → ``default``
    (preserve current state). A real bool → itself. A string → mapped
    case-insensitively (``true/1/yes/on`` → True, ``false/0/no/off/""`` → False).
    Anything else raises ``ValidationError`` (HTTP 400) — a safety-relevant control
    on the failsafe path must never be guessed."""
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        token = raw.strip().lower()
        if token in _TRUE_STRINGS:
            return True
        if token in _FALSE_STRINGS:
            return False
    raise ValidationError(
        {"paused": "Must be a boolean (true/false, 1/0, yes/no, on/off)."}
    )


def _valid_uuid(value: str) -> str | None:
    """A well-formed UUID string, or None. A malformed ``?deployment=`` filter
    must not reach the ORM as a raw string — that raises a Django ValidationError
    DRF does not catch, surfacing as a 500 instead of an empty result set."""
    try:
        return str(uuidlib.UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        return None


# Keys that must never be accepted into a binding's plaintext ``endpoint`` — the
# credential rides only in the encrypted column, set via the ``secret`` field.
_SECRETISH_ENDPOINT_KEYS = frozenset(
    {"token", "secret", "password", "secret_ciphertext", "credential", "api_key", "apikey"}
)


def _parse_bool_field(raw):
    """Parse a boolean from JSON/form input; returns ``(ok, value)``."""
    if isinstance(raw, bool):
        return True, raw
    if isinstance(raw, str):
        token = raw.strip().lower()
        if token in _TRUE_STRINGS:
            return True, True
        if token in _FALSE_STRINGS:
            return True, False
    return False, None


def _apply_credential_binding_write(binding, data):
    """Apply a per-tenant credential-binding write (connector or posture) from
    request data onto ``binding``, in place. Returns an error string on bad input,
    or ``None`` on success. The secret is WRITE-ONLY: it is accepted under
    ``secret``, encrypted immediately, and refused outright when no encryption key
    is configured (so a binding never silently persists an unusable/plaintext
    credential). A secret is never accepted inside ``endpoint``."""
    from .crypto import encryption_available

    if "endpoint" in data:
        endpoint = data.get("endpoint")
        if endpoint in (None, ""):
            endpoint = {}
        if not isinstance(endpoint, dict):
            return "endpoint must be an object of non-secret config fields."
        leaked = _SECRETISH_ENDPOINT_KEYS.intersection(k.lower() for k in endpoint)
        if leaked:
            return (
                "endpoint must not carry a credential "
                f"({', '.join(sorted(leaked))}); send it as write-only 'secret'."
            )
        binding.endpoint = dict(endpoint)
    if "enabled" in data:
        ok, value = _parse_bool_field(data.get("enabled"))
        if not ok:
            return "enabled must be a boolean."
        binding.enabled = value
    if "secret" in data:
        secret = data.get("secret")
        if secret:
            if not isinstance(secret, str):
                return "secret must be a string."
            if not encryption_available():
                return (
                    "No encryption key is configured (ASSURANCE_CREDENTIAL_KEY), so "
                    "a credential cannot be stored and the binding would be inert. "
                    "Configure a key before setting a secret."
                )
            binding.set_secret(secret)
        else:
            # An explicit empty secret clears the stored credential.
            binding.set_secret(None)
    return None


def _credential_binding_state(binding) -> dict:
    """The safe, JSON view of a credential binding — never the secret VALUE, only
    whether one is on file (``has_secret``) and whether the binding is operational.
    Used for both connector and posture bindings."""
    target_field = binding._target_field
    return {
        target_field: getattr(binding, target_field),
        "uuid": str(binding.uuid),
        "bound": True,
        "enabled": binding.enabled,
        "endpoint": binding.endpoint or {},
        "has_secret": binding.has_secret,
        "operational": binding.is_operational(),
        "updated_at": binding.updated_at.isoformat() if binding.updated_at else None,
    }


def _dispatch_policy_state(policy, deployment, *, ask: bool = True) -> dict:
    """The JSON view of a deployment's dispatch policy. ``None`` → the honest
    default: no policy. Whether tickets open by themselves is a permission
    (``assurance.scan_permissions``) and stands in ``automatic_tickets`` as it holds now;
    ``enabled`` is the system's own setting of it. ``ask`` is false in the answer of a switch to
    off, which is a stop and reads no permission."""
    from .scan_permissions import asking, rule

    answer = asking.ask(rule.TICKETS, deployment=deployment) if ask else rule.Decision(False, rule.SYSTEM)
    automatic = {"on": answer.on, "said": rule.said(answer), "level": answer.level}
    if policy is None:
        return {
            "automatic_tickets": automatic,
            "configured": False,
            "enabled": False,
            "min_severity": None,
            "on_blocking_decision": False,
            "detail": "no dispatch policy configured; tickets open by themselves for high findings, as for every system"
            if answer.on else "no dispatch policy configured; auto-dispatch is off for this deployment",
        }
    return {
        "automatic_tickets": automatic,
        "configured": True,
        "enabled": policy.enabled,
        "min_severity": policy.min_severity,
        "on_blocking_decision": policy.on_blocking_decision,
        "updated_at": policy.updated_at.isoformat() if policy.updated_at else None,
    }


def _dispatch_attempt_state(attempt) -> dict:
    """The JSON view of a dispatch attempt — the auditable record of what was and
    was not sent. Carries no secret; ``detail`` is a human-readable line only."""
    return {
        "uuid": str(attempt.uuid),
        "finding": str(attempt.finding.uuid),
        "connector": attempt.connector,
        "outcome": attempt.outcome,
        "trigger": attempt.trigger,
        "detail": attempt.detail,
        "external_ref": attempt.external_ref or None,
        "attempts": attempt.attempts,
        "created_at": attempt.created_at.isoformat() if attempt.created_at else None,
        "updated_at": attempt.updated_at.isoformat() if attempt.updated_at else None,
    }


class DeploymentViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    serializer_class = DeploymentSerializer
    permission_classes = [permissions.IsAuthenticated]
    lookup_field = "uuid"

    #: How many eligible findings `vendor_packet_candidates` returns at most.
    #: Matches REST_FRAMEWORK PAGE_SIZE, because a custom @action returning a bare
    #: Response does not pass through DEFAULT_PAGINATION_CLASS and so silently
    #: opts out of the bound the rest of the API keeps.
    CANDIDATE_PAGE_SIZE = 50

    def get_queryset(self):
        if view_name(self.request) in STOP_ROUTES:
            # A route a stop is made on (safety.stops: the pause, the dispatch kill
            # switch) loads its deployment with nothing the stop does not need. The
            # annotations below are for what a read publishes, and each is a read of
            # another table: the finding count and the chain lookup were in the
            # pause's own query, so a findings or chain-outcome table that could not
            # be read -- a corrupt page, a statement timeout on a count over a
            # million findings -- dropped the pause behind a 500, and the kill switch
            # with it. Nothing added for a read may add a way for a stop to fail.
            qs = Deployment.objects.all()
        else:
            qs = Deployment.objects.all().annotate(
                finding_count=Count("findings"),
                # Lets the serializer reconcile the decision it publishes without a
                # query per row for a deployment whose stamp is current.
                has_chain_outcomes=Exists(WorkflowChainOutcome.objects.filter(deployment=OuterRef("pk"))),
                # The head of each row's transition log, read with the row: what the
                # serializer holds a row behind its log to (`current_decision`),
                # without a query per row.
                **logged_head(),
            )
        user = self.request.user
        if _is_privileged(user):
            return qs
        # The deployments they own, and no other: a finding from a scan they launched
        # on someone else's deployment shows them that finding, not the deployment.
        return qs.filter(owner=user).distinct()

    @action(detail=False, methods=["post"], url_path="check")
    def check(self, request):
        """Every assurance stream, across every deployment the caller can see.

        The per-deployment routes are the right shape for a dashboard, which asks
        one question at a time. They are the wrong shape for anything assessing
        the engine as a whole — a benchmark scoring recall across a portfolio, an
        export, an auditor's snapshot — which needs the verdicts Athena currently
        stands behind, consistently, in one read. Assembling that from the
        separate routes is not just slow: an ingest between two of them yields a
        bundle where a claim has been invalidated by drift the drift stream does
        not carry, and the inconsistency is indistinguishable from an engine that
        failed to invalidate. This reads them in one request, which narrows that
        window and does not close it: the queries run one after another, in no
        transaction of their own (:mod:`assurance.bundle`).

        Read-only and computed: it creates nothing, recomputes nothing, and
        reports only what the owning modules already decided. Scoped exactly like
        the deployment list, so it can never widen what a caller may see.

        An optional ``deployments`` list of names narrows the portfolio; a name
        the caller cannot see is simply absent from the result rather than
        refused, because the request says nothing about whether such a deployment
        exists. ``deployments_assessed`` names what was actually read, so an
        empty portfolio is distinguishable from a portfolio of clean deployments
        — five empty streams otherwise read as "nothing failed".

        Any other key in the body is ignored. Callers driving this from a harness
        send their own bookkeeping (a scenario profile, a run id); that is theirs
        to track and nothing Athena should pretend to interpret.
        """
        queryset = self.get_queryset()
        names = request.data.get("deployments") if isinstance(request.data, dict) else None
        if names is not None:
            if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                raise ValidationError({"deployments": "must be a list of deployment names"})
            queryset = queryset.filter(name__in=names)
        return Response(assurance_bundle(queryset))

    @action(detail=False, methods=["get"], url_path="latency")
    def latency(self, request):
        """The p50/p95 latency table this worker process has accumulated.

        The rule is to measure before optimising, and the measurement has to be
        reachable: the recorder lives in this process, while the thing that drives
        a realistic workload -- a Minotaur campaign against the live stack -- is on
        the other side of HTTP. Without this route the only baseline available
        would be one taken from a test, which measures fixtures.

        Admin-only. The component names are the internal derivation steps in the
        order they run -- a map of the assessment pipeline -- which is the same
        reason the other structural reads are privileged. No deployment, no
        finding, no claim, no verdict: only step names and durations.

        The table is **per worker process**, and the response says so. Under a
        multi-worker WSGI server two consecutive requests can land on different
        workers and report different tables; that is the honest answer, because a
        p95 averaged across workers would hide a single slow one. A reader taking a
        baseline should hold the worker count in mind, which they cannot do if the
        response implies a single global table.

        ``samples`` travels with every row: a p95 over three observations is not a
        p95, and a reader has to be able to see that rather than be told it. An
        unmeasured table is an empty list, never zeroes -- a zero in a latency
        column reads as "instant" when it means "never measured".
        """
        _require_admin(request)
        rows = observability.latency_table()
        return Response(
            {
                "engine": observability.ENGINE,
                "tracing": observability.status(),
                "components": rows,
                "measured": bool(rows),
                "scope": "worker_process",
            }
        )

    @action(detail=True, methods=["post"])
    def recompute(self, request, uuid=None):
        """Recompute the deployment's six-state decision from its live findings.
        Accepts an optional ``paused`` flag (the operator failsafe state), which
        overrides to "Deployment paused". Admin-only: it mutates the record.

        A routine recompute must NOT silently clear an operator's failsafe pause:
        ``paused`` defaults to the deployment's *current* paused state, so a
        recompute preserves an existing "Deployment paused" unless the caller
        explicitly passes ``paused=false`` to lift it. (The ingest path guards
        this the same way; the manual path used to default to False and clear it.)"""
        _require_admin(request)
        deployment = self.get_object()
        # Absent -> None: keep whatever the LOCKED row says. Reading "currently
        # paused" here, before the lock, let a pause committed meanwhile be lifted.
        if not isinstance(request.data, dict):
            raise ValidationError({"paused": "Send an object, optionally with a boolean 'paused'."})
        raw_paused = request.data.get("paused")
        paused = None if raw_paused is None else _parse_paused(raw_paused, False)
        # Commercial spine: if the decision has entered a blocking state and this
        # deployment's policy opts into it, auto-dispatch its qualifying findings.
        #
        # A pause is a stop, and this answer used to wait for that dispatch: the
        # hook ran "on commit", which in autocommit is at once, in the request --
        # every qualifying finding pushed to every connector before the pause
        # answered, up to thirteen seconds a push against a hung one. Now the stop
        # only RECORDS it as owed, in its own transaction, and schedules it to run
        # in the background once this has committed (#303).
        #
        # A pause never hangs on a row somebody else holds: past a short wait it saves
        # nothing and answers that it is owed (`_pause_owed`), to be sent again.
        try:
            decision, recorder = _recompute_recording_what_is_owed(deployment, paused=paused)
        except OperationalError as exc:
            if paused is not True or not lock_refused(exc):
                raise
            return _pause_owed(deployment)
        # The answer is the decision as committed, not as computed: recompute_decision
        # read the row back after its transaction (a read, which under WAL waits on no
        # writer), and that is what goes out. A 200 "paused" over a decision that is
        # not paused is the failure this read exists to make impossible.
        stored = deployment.decision
        if stored != decision:
            log_later(
                logging.ERROR,
                "deployment %s: the recompute computed %r but the stored decision is %r; answering what is stored",
                deployment.pk,
                decision,
                stored,
                logger_name=__name__,
            )
        if recorder is None or recorder.owed is not False:
            # Not recorded (the record failed, or took the transaction down): then
            # nothing but this run will ever know it is owed, so it is started even
            # past the bound on waiting runs, and it records the dispatch first.
            unrecorded = recorder is None or recorder.owed is None
            schedule_blocking_decision_dispatch(deployment.pk, unrecorded=unrecorded)
        return Response({"decision": stored, "decision_label": deployment.get_decision_display()})

    @action(detail=True, methods=["get"])
    def receipt(self, request, uuid=None):
        """The deployment's assurance receipt (spine, EXPOSE): a single
        recomputable digest over its findings' evidence hashes. A read — open to
        any authenticated operator, like the rest of the assurance reads — that
        lets an auditor verify the evidence is unaltered without trusting this
        server. It attests integrity, not that the conclusions are true."""
        deployment = Deployment.objects.prefetch_related("findings__evidence").get(pk=self.get_object().pk)
        return Response(deployment_receipt(deployment))

    @action(detail=True, methods=["get"], url_path="assurance-receipt")
    def assurance_receipt(self, request, uuid=None):
        """The deployment's full, versioned **Assurance Receipt** (commercial
        spine): the roadmap tuple — system, receipt version, policy, evidence
        root, result, per-assessment digests — as one deterministic, portable,
        signable payload (see :func:`assurance.receipt.build_assurance_receipt`
        and its ``RECEIPT_SCHEMA``).

        A read — open to any authenticated operator, like the rest of the
        assurance reads — and computed, never stored. It is the standardised,
        machine-readable superset of the bare ``receipt`` action, which stays as
        it was for existing callers.

        It attests integrity and provenance — that this is the assurance state
        that was recorded, unaltered — never that the conclusions are true or the
        system is secure. The dict is the canonical payload the engine signs; this
        backend does not sign."""
        deployment = (
            Deployment.objects.prefetch_related(
                "findings__evidence", "assets__provider__assertions"
            )
            .select_related("data_boundary")
            .get(pk=self.get_object().pk)
        )
        return Response(build_assurance_receipt(deployment))

    @action(detail=True, methods=["get"], url_path="signed-assurance-receipt")
    def signed_assurance_receipt(self, request, uuid=None):
        """The Assurance Receipt in a **signed DSSE envelope**, or an honest
        statement of why it is not signed.

        ``assurance-receipt`` returns the canonical payload and stays exactly as it
        was for existing callers; this is the signed surface beside it.

        WHAT COMES BACK IS CHECKED against what went out, before anything is
        called signed. Not the signature -- that needs the keyring and is the
        auditor's job -- but the weaker question this route can answer and was not
        asking: is the thing the engine returned an envelope at all, does it carry a
        signature, and does it contain the bytes we sent? ``signed: true`` used to
        mean only "the call did not raise", so ``{}``, a signature list of length
        zero, and an envelope attesting a different decision were all served as
        signed, beside a receipt that said otherwise. See
        :func:`assurance.receipt.envelope_over`.

        That includes how deeply the payload nests. The client bounds the depth of
        the engine's answer, but the payload is a string inside it, so
        ``envelope_over`` applies the same bound to it before anything is parsed: a
        payload nested past it reads unsigned, with the limit as the reason in this
        service's words -- where it used to read unsigned with the parser's own
        RecursionError sentence.

        WHAT IS SIGNED is the receipt's signable projection
        (:func:`assurance.receipt.signable_receipt`), not the payload
        ``assurance-receipt`` serves. The full payload carries a ``computed_at``
        wall clock and its own ``signed: false`` self-report, and signing those
        would produce an envelope whose signed bytes deny their own signature and
        that differs on every read of an unchanged deployment. Both groups are
        already outside ``digest``, so the signed copy and the unsigned one carry
        the SAME digest and are checkably the same assurance state. ``receipt`` in
        this response is exactly the bytes that were signed -- serving a different
        document beside an envelope is the mismatch this route exists to prevent --
        and ``not_signed_over`` names what was left out and why.

        Signed on read, not stored. The projection is deterministic over stable
        content, so signing at read time yields the same envelope for the same
        state and there is nothing to go stale. Storing it would buy offline
        retention and introduce a class of bug this project has spent the quarter
        removing: a stored signature over an older assurance state, served beside a
        current receipt, is a signature that vouches for something other than what
        the reader is looking at.

        FAILS OPEN ABOUT ITS OWN FAILURE, never about the signature. When the
        engine cannot sign -- unreachable, no key, no keyring -- the response is
        200 with ``signed: false`` and the engine's own reason, and NO envelope.
        That is deliberate on both counts: a 500 would make an unsigned receipt
        indistinguishable from a broken server, and an envelope with an empty
        signature list would be a receipt that looks signed, which is worse than
        one that says it is not.

        What a verified signature establishes: this is the assurance state
        athena-backend recorded, unaltered since the engine signed it. Not that the
        assessment is correct or the system safe -- the receipt carries a
        ``needs_more_evidence`` result or a ``vendor_asserted`` claim at its true
        strength, and a valid signature over a weak claim is a valid signature over
        a weak claim.

        Verification is the auditor's job and is done OFFLINE, against the keyring
        the engine publishes, with ``tools/verify_receipt.py``. This route does not
        verify what it just asked to be signed; a checker that trusted the signer's
        own report would establish only that the engine agrees with itself.
        """
        deployment = (
            Deployment.objects.prefetch_related(
                "findings__evidence", "assets__provider__assertions"
            )
            .select_related("data_boundary")
            .get(pk=self.get_object().pk)
        )
        payload = signable_receipt(build_assurance_receipt(deployment))
        # One dict, spread into both branches, so the two answers can never drift
        # into different shapes. `signed` here is the OUTER, authoritative answer:
        # the projection deliberately drops the receipt's own `signed` field, and
        # a reader must have exactly one place to look.
        base = {
            "receipt": payload,
            # Derived from the constant, never restated. A literal that happened
            # to agree would hide a later divergence for exactly as long as it
            # kept agreeing, and the constant exists so "the route, the tests and
            # any future second signer cannot disagree about what was signed".
            "not_signed_over": {
                "fields": [field for field in NOT_SIGNED_OVER],
                "why": NOT_SIGNED_OVER_REASON,
            },
        }

        try:
            client = CyberEngineClient.from_settings()
            envelope = envelope_over(payload, client.sign_assurance_receipt(payload))
        except (EngineError, RuntimeError, NotAnEnvelope) as exc:
            # RuntimeError is from_settings' own refusal when the engine is not
            # configured at all. Both are "this deployment cannot sign", and the
            # reader needs to know which -- a missing setting and an engine with no
            # key are different things to go and fix.
            #
            # NotAnEnvelope is the third: the engine answered, and what it answered
            # is not an envelope over what we sent. That reads as unsigned for the
            # same reason the other two do -- there is no signature on this receipt
            # -- and NOT as a 500, because the receipt itself is still correct and
            # still worth reading. `signed: true` used to be set on the sole
            # condition that the call did not raise, so an empty dict, a signature
            # list of length zero, and an envelope attesting a DIFFERENT decision
            # were all served as signed. See `envelope_over`.
            # `str(exc)` used to go straight into `reason`. An EngineError message
            # carries the engine's own words -- reproduced against an unresolvable
            # host, it read:
            #
            #     Engine unreachable: HTTPConnectionPool(host='cyberengine.internal',
            #     port=8443) ... Failed to resolve 'cyberengine.internal'
            #
            # and a 500 from the engine carried up to 500 characters of its body:
            # source paths, a key path, an upstream address. This route is
            # IsAuthenticated, so that went to every reader, and none of it was ever
            # on the signed route. The message belongs in the log; the reason is said
            # in our own words. See `unsigned_reason_for`.
            logging.getLogger(__name__).warning(
                "assurance receipt for deployment %s could not be signed (%s): %s",
                deployment.uuid,
                type(exc).__name__,
                exc,
            )
            return Response(
                {**base, "signed": False, "reason": unsigned_reason_for(exc), "envelope": None}
            )

        return Response(
            {
                **base,
                "signed": True,
                "reason": None,
                "envelope": envelope,
                "verify": (
                    "verify offline against the engine's published keyring "
                    "(GET /api/assurance/keyring) with tools/verify_receipt.py. "
                    "A keyring taken from the same place as the receipt proves "
                    "only that they agree with each other."
                ),
            }
        )

    @action(detail=True, methods=["get"], url_path="vendor-packet-candidates")
    def vendor_packet_candidates(self, request, uuid=None):
        """Which of this deployment's findings a **vendor-coordination packet** can
        be built for (Phase 2 item 10).

        The packet route lives on the finding, and it REFUSES a finding that
        implicates no third party. Without this list a caller has to discover that
        by trying, one finding at a time, and a 409 is a poor way to learn which
        door to knock on. So the eligible set is its own read.

        Membership is exactly :func:`assurance.vendor_packet.packet_candidates`:
        read off the asset -> provider edge, never inferred from a title or a
        finding type. One function, called by both routes, so the list and the
        refusal can never disagree about who is eligible.

        ``total`` is the deployment's whole finding count beside the eligible one,
        because "three of forty implicate a vendor" and "three of three" are
        different situations and a bare list of three cannot tell them apart.

        ``eligible`` is BOUNDED, at ``CANDIDATE_PAGE_SIZE``. This route returns a
        bare ``Response``, so it does not pass through
        ``DEFAULT_PAGINATION_CLASS`` -- and the project's own settings say that
        class exists because "List endpoints returned every row. A hundred and
        fifty scans came back in one response, and nothing bounded it." A new list
        endpoint reintroducing that is the same defect with a newer date on it.
        The counts stay whole: ``eligible_count`` is how many are eligible, not how
        many were returned, so a truncated page cannot read as the complete set --
        which is the only way bounding a list is honest."""
        deployment = self.get_object()
        candidates = packet_candidates(deployment)
        page = candidates[: self.CANDIDATE_PAGE_SIZE]
        return Response(
            {
                "eligible": [
                    {
                        "uuid": str(finding.uuid),
                        "title": finding.title,
                        "severity": finding.severity,
                        "provider": finding.asset.provider.name,
                        "provider_kind": finding.asset.provider.kind,
                        "component_kind": finding.asset.kind,
                    }
                    for finding in page
                ],
                # Returned vs eligible, stated separately and always. `len(eligible)`
                # is not the count and must not be usable as one.
                "eligible_returned": len(page),
                "eligible_truncated": len(page) < len(candidates),
                "page_size": self.CANDIDATE_PAGE_SIZE,
                "eligible_count": len(candidates),
                "total": deployment.findings.count(),
                "basis": (
                    "A finding is eligible when its asset names a provider. Read off "
                    "that edge, never inferred from the finding's title or type: a "
                    "packet sent to a vendor who is not involved is worse than no "
                    "packet."
                ),
            }
        )

    @action(detail=True, methods=["post", "get"], url_path="chain-birth")
    def chain_birth(self, request, uuid=None):
        """Register, or read, the birth of an engine's tamper-evident chain.

        POST is how an engine reports ``{"chain", "birth_id", "born_at", "seq"}``
        from ``mythos_core.db.verify_scan_chain``. The first report establishes
        the baseline; every one after it is compared. A different birth for a
        chain already on file keeps the ORIGINAL, records the event beside it and
        raises an Unknown.

        This is the only check the engine cannot run on itself. Its chain
        integrity is good and all of it reads the same SQLite file, so deleting
        the rows, the head and the watermark and restarting produces a fresh
        chain with a genuine mac that verifies perfectly. Holding the first birth
        somewhere else is what makes that visible.

        Admin-only on write: it is the system of record for whether an engine's
        history is the one we first saw, and a caller that could overwrite it
        could launder exactly the erasure it exists to catch. GET is a read like
        the other assurance reads.
        """
        deployment = self.get_object()
        if request.method.lower() == "get":
            return Response(registry_posture(deployment))

        _require_admin(request)
        payload = request.data if isinstance(request.data, dict) else {}
        raw_seq = payload.get("seq")
        try:
            seq = int(raw_seq) if raw_seq not in (None, "") else None
        except (TypeError, ValueError):
            # A sequence we cannot read is reported as absent rather than zero.
            # Zero is a real sequence -- a freshly seeded chain -- and coercing
            # an unreadable value to it would forge the one number that says a
            # chain went backwards.
            seq = None
        try:
            result = register_birth(
                deployment,
                chain=str(payload.get("chain") or ""),
                birth_id=str(payload.get("birth_id") or ""),
                born_at=str(payload.get("born_at") or ""),
                seq=seq,
            )
        except ChainBirthRefused as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        birth = result["birth"]
        return Response(
            {
                "status": result["status"],
                "matched": result["matched"],
                "chain": birth.chain,
                "birth_id": birth.birth_id,
                "first_registered_at": birth.first_registered_at.isoformat(),
                "rebirth_count": birth.rebirth_count,
                # Said on every answer, including the matching ones: a match is a
                # statement about identity, never about the chain's contents.
                "note": (
                    "A matching birth means this is the chain we first saw. It "
                    "says nothing about what is in it -- the engine's own walk "
                    "does that -- and a chain absent from this registry has not "
                    "been checked rather than passed."
                ),
            },
            status=(
                status.HTTP_201_CREATED
                if result["status"] == "registered"
                else status.HTTP_200_OK
            ),
        )

    @action(detail=True, methods=["get"], url_path="connectors")
    def connectors(self, request, uuid=None):
        """List the outbound connectors and whether each is configured for THIS
        deployment (commercial spine). A read: an operator can see which
        integrations exist, which are live for this tenant (an operational
        per-deployment binding), and which are inert, without triggering anything.

        A connector counts as ``configured`` when this deployment has an
        operational binding for it (enabled, a decryptable credential on file, and
        every endpoint field present) OR a process-wide settings/env config exists.
        With neither — the default in this repo — it is inert, exactly as before.
        No credential value is ever returned, only whether one is on file."""
        from .connectors import available_connectors, build_connector

        deployment = self.get_object()  # scope/permission check on the deployment
        bindings = {
            b.connector: b
            for b in ConnectorBinding.objects.filter(deployment=deployment)
        }
        rows = []
        for name in available_connectors():
            binding = bindings.get(name)
            settings_configured = build_connector(name).configured
            operational = bool(binding and binding.is_operational())
            rows.append(
                {
                    "name": name,
                    "configured": operational or settings_configured,
                    "bound": binding is not None,
                    "binding_operational": operational,
                    "has_secret": bool(binding and binding.has_secret),
                }
            )
        return Response({"connectors": rows})

    @action(detail=True, methods=["post"], url_path=r"connectors/(?P<connector>[\w-]+)/push")
    @idempotent("deployment-connector-push")
    def connector_push(self, request, uuid=None, connector=None):
        """Push one of the deployment's findings OUT into an external system as a
        ticket / issue / event (commercial spine). Admin-only: it is an outbound
        action against a customer's live GRC / CI-CD / SIEM.

        Body: ``{"finding": "<finding-uuid>"}``. The finding must belong to this
        deployment. The result is the connector's :class:`ConnectorResult` as a
        dict, always at HTTP 200 — read ``ok``, not the status code (the house
        idiom; cf. ``assurance_check``). With no credentials configured the
        connector is inert: it returns ``{"ok": false, "detail": "<name> not
        configured"}`` and makes no network call. The live wiring ships: a deployment's
        operational per-tenant ``ConnectorBinding`` (its endpoint and decrypted
        credential) pushes through a real transport (``RequestsTransport``); without
        one, the process-wide settings/env config applies, and a connector with
        neither reports not-configured. ``data_rule`` says what the deployment's rule on
        where data may go answered (:mod:`assurance.where_data_goes`); what it does not
        permit is not sent."""
        _require_admin(request)
        from . import where_data_goes
        from .connectors import RequestsTransport, UnknownConnector, build_connector
        from .connectors.base import without

        deployment = self.get_object()
        finding_uuid = _valid_uuid(request.data.get("finding"))
        if finding_uuid is None:
            return Response(
                {"detail": "A 'finding' UUID belonging to this deployment is required."},
                status=400,
            )
        try:
            finding = deployment.findings.get(uuid=finding_uuid)
        except Finding.DoesNotExist:
            return Response(
                {"detail": f"No such finding {finding_uuid!r} in this deployment."},
                status=404,
            )
        try:
            # Prefer this deployment's per-tenant binding when it is operational
            # (its endpoint + decrypted credential); otherwise fall back to the
            # process-wide settings/env config, which is inert in this repo.
            binding = ConnectorBinding.objects.filter(
                deployment=deployment, connector=connector
            ).first()
            if binding is not None and binding.is_operational():
                conn = binding.build_connector()
            else:
                conn = build_connector(connector)
        except UnknownConnector as exc:
            return Response({"detail": str(exc)}, status=400)
        # RequestsTransport is only ever *touched* when the connector is
        # configured; an inert connector short-circuits before any post.
        if not conn.configured:
            return Response(conn.push_finding(finding, transport=RequestsTransport()).as_dict())
        where = where_data_goes.ask(
            [deployment.pk], where_data_goes.named(connector, conn.address()), where_data_goes.FINDING)
        if not where.goes:
            return Response({"ok": False, "external_ref": None, "detail": where.said, "connector": connector,
                             "data_rule": where.as_dict()})
        result = conn.push_finding(without(finding, where.removed), transport=RequestsTransport())
        return Response({**result.as_dict(), "data_rule": where.as_dict()})

    @action(
        detail=True,
        methods=["get", "put", "delete"],
        url_path=r"connectors/(?P<connector>[\w-]+)/config",
    )
    def connector_config(self, request, uuid=None, connector=None):
        """Read or manage this deployment's per-tenant binding for one connector
        (commercial spine, admin-gated writes).

        GET (open read) returns the binding's non-secret state — endpoint config,
        whether a credential is on file (``has_secret``), and whether it is
        operational — or ``bound: false`` when there is none. The credential VALUE
        is never returned.

        PUT (admin) upserts the binding from ``{"enabled"?, "endpoint"?:{...},
        "secret"?}``. ``secret`` is write-only and encrypted at rest; it is refused
        with a clear 400 when no ``ASSURANCE_CREDENTIAL_KEY`` is configured, so a
        binding never persists an unusable/plaintext credential. An empty
        ``secret`` clears the stored one.

        DELETE (admin) removes the binding (the connector reverts to inert)."""
        from .connectors import UnknownConnector, get_connector_class

        deployment = self.get_object()
        try:
            get_connector_class(connector)
        except UnknownConnector as exc:
            return Response({"detail": str(exc)}, status=400)

        binding = ConnectorBinding.objects.filter(
            deployment=deployment, connector=connector
        ).first()

        if request.method == "GET":
            if binding is None:
                return Response({"connector": connector, "bound": False})
            return Response(_credential_binding_state(binding))

        _require_admin(request)

        if request.method == "DELETE":
            if binding is not None:
                binding.delete()
            return Response(status=204)

        # PUT — upsert.
        creating = binding is None
        if creating:
            binding = ConnectorBinding(
                deployment=deployment,
                connector=connector,
                created_by=request.user,
            )
        error = _apply_credential_binding_write(binding, request.data)
        if error:
            return Response({"detail": error}, status=400)
        try:
            binding.full_clean(exclude=["created_by"])
        except DjangoValidationError as exc:
            return Response(getattr(exc, "message_dict", {"detail": exc.messages}), status=400)
        binding.save()
        return Response(_credential_binding_state(binding), status=201 if creating else 200)

    @action(
        detail=True,
        methods=["get", "put", "delete"],
        url_path=r"posture/(?P<domain>[\w-]+)/config",
    )
    def posture_config(self, request, uuid=None, domain=None):
        """Read or manage this deployment's per-tenant binding for one posture
        domain (cloud / secrets / repo), admin-gated writes. Same discipline as
        :meth:`connector_config`: a write-only, encrypted-at-rest ``secret`` refused
        when no key is configured; the credential VALUE is never returned; DELETE
        reverts the domain to inert (``connected: false``, catalog only)."""
        from .posture import UnknownPostureDomain, get_assessment_class
        from .posture.reading import another_source

        deployment = self.get_object()
        try:
            get_assessment_class(domain)
        except UnknownPostureDomain as exc:
            return Response({"detail": str(exc)}, status=400)

        binding = PostureBinding.objects.filter(
            deployment=deployment, domain=domain
        ).first()

        if request.method == "GET":
            if binding is None:
                return Response({"domain": domain, "bound": False})
            return Response(_credential_binding_state(binding))

        _require_admin(request)

        if request.method == "DELETE":
            if binding is not None:
                binding.delete()
            return Response(status=204)

        creating = binding is None
        if creating:
            binding = PostureBinding(
                deployment=deployment,
                domain=domain,
                created_by=request.user,
            )
        pointed_at = (binding.endpoint, binding.secret_ciphertext)
        error = _apply_credential_binding_write(binding, request.data)
        if error:
            return Response({"detail": error}, status=400)
        try:
            binding.full_clean(exclude=["created_by"])
        except DjangoValidationError as exc:
            return Response(getattr(exc, "message_dict", {"detail": exc.messages}), status=400)
        if pointed_at != (binding.endpoint, binding.secret_ciphertext):
            # What was read before says nothing of another source or another account.
            binding.last_read = another_source(binding.last_read)
        binding.save()
        return Response(_credential_binding_state(binding), status=201 if creating else 200)

    @action(detail=True, methods=["get", "put"], url_path="dispatch-policy")
    def dispatch_policy(self, request, uuid=None):
        """Read or set this deployment's automated-dispatch policy (commercial
        spine).

        GET (open read) returns the policy, or the honest default (``configured:
        false`` — no policy, so auto-dispatch is off). PUT (admin) upserts it from
        ``{"enabled"?, "min_severity"?, "on_blocking_decision"?}``. A policy is OFF
        by default and per deployment: with none, or one left disabled, nothing
        auto-dispatches and the manual push stays the only outbound path."""
        from .models import SEVERITY_CHOICES

        deployment = self.get_object()
        policy = DispatchPolicy.objects.filter(deployment=deployment).first()

        if request.method == "GET":
            return Response(_dispatch_policy_state(policy, deployment))

        _require_admin(request)
        fresh = policy is None
        if fresh:
            policy = DispatchPolicy(deployment=deployment, created_by=request.user, follows_default=True)
        was = None if policy.follows_default else policy.enabled

        data = request.data
        if "enabled" in data:
            ok, value = _parse_bool_field(data.get("enabled"))
            if not ok:
                return Response({"detail": "enabled must be a boolean."}, status=400)
            policy.enabled, policy.follows_default = value, False
        if "on_blocking_decision" in data:
            ok, value = _parse_bool_field(data.get("on_blocking_decision"))
            if not ok:
                return Response(
                    {"detail": "on_blocking_decision must be a boolean."}, status=400
                )
            policy.on_blocking_decision = value
        if "min_severity" in data:
            sev = str(data.get("min_severity")).strip().lower()
            if sev not in {choice for choice, _ in SEVERITY_CHOICES}:
                return Response(
                    {"detail": "min_severity must be one of info/low/medium/high/critical."},
                    status=400,
                )
            policy.min_severity = sev

        # Switching them off is a stop: it is this one row, stored here, and it asks no permission
        # and waits for none. Switching them on is held to a lock (assurance.scan_permissions).
        switched_on = policy.enabled and was is not True
        if switched_on:
            from .scan_permissions.changing import refused_to_switch_on

            refused = refused_to_switch_on(request.user)
            if refused is not None:
                return Response({"code": refused.code, "detail": refused.reason}, status=refused.status)
        policy.save()
        # Who did it is kept beside it, once it is done.
        from .scan_permissions.changing import note_the_switch

        now = None if policy.follows_default else policy.enabled
        note_the_switch(request.user, deployment, was=was, on=now, why="Set on the system's own page")
        return Response(_dispatch_policy_state(policy, deployment, ask=now is not False))

    @action(detail=True, methods=["get"], url_path="dispatch-attempts")
    def dispatch_attempts(self, request, uuid=None):
        """The auditable record of every automated dispatch for this deployment —
        what was sent, failed, or skipped (and why), per finding and connector. An
        open read, so an operator can always see what did and did not leave the
        record. No credential value is ever surfaced."""
        deployment = self.get_object()
        attempts = DispatchAttempt.objects.filter(deployment=deployment).select_related(
            "finding"
        )
        # The blocking-decision dispatch runs after the stop that asked for it, so
        # one that has not finished cleanly is shown here rather than only logged.
        owed = DecisionDispatchDue.objects.filter(deployment=deployment).first()
        return Response(
            {
                "attempts": [_dispatch_attempt_state(a) for a in attempts],
                "blocking_decision_dispatch_owed": None
                if owed is None
                else {
                    "owed_since": owed.owed_since.isoformat(),
                    "runs": owed.runs,
                    "last_run_at": owed.last_run_at.isoformat() if owed.last_run_at else None,
                    "last_error": owed.last_error,
                },
            }
        )

    @action(detail=True, methods=["get", "put", "patch"], url_path="data-boundary")
    def data_boundary(self, request, uuid=None):
        """AI Data Boundary Assessment (Phase 1.4): reconcile the approved data
        boundary against the deployment's actual data destinations.

        GET returns the assessment (open read). PUT and PATCH declare/update the
        approved boundary (admin-only — they mutate the record) and return the
        fresh assessment. The assessment itself is always computed, never stored.

        PUT is a **true replace**: a field the body omits is reset to the model's
        declared default (regions cleared, training/sharing denied, notes emptied),
        so an unstated posture is never silently inherited from an earlier
        declaration — silence is not consent. PATCH is the **merge** path: only the
        fields supplied change, the rest stay as declared."""
        deployment = self.get_object()
        if request.method in ("PUT", "PATCH"):
            _require_admin(request)
            partial = request.method == "PATCH"
            serializer = DataBoundarySerializer(data=request.data, partial=partial)
            serializer.is_valid(raise_exception=True)
            fields = dict(serializer.validated_data)
            if not partial:
                # True replace: every field the body left out returns to its model
                # default rather than keeping whatever the previous PUT recorded.
                fields = {
                    name: DataBoundary._meta.get_field(name).get_default()
                    for name in DataBoundarySerializer.Meta.fields
                } | fields
            with transaction.atomic():
                DataBoundary.objects.update_or_create(
                    deployment=deployment,
                    defaults={**fields, "updated_by": request.user},
                )
                # A condition declared on this boundary -- "training stays denied",
                # "no region beyond these" -- that the write made true fires once
                # the write commits, before this response is sent, and the decision
                # is refreshed with it. The boundary otherwise reaches the decision
                # only through claims re-derived from it. Not inside this
                # transaction: every condition would be read under the write lock it
                # holds, which a stop of any other deployment waits on.
                _fire_conditions(deployments_watching_boundary(deployment.pk))
        assessed = (
            Deployment.objects.prefetch_related("assets__provider__assertions")
            .select_related("data_boundary")
            .get(pk=deployment.pk)
        )
        return Response(assess_boundary(assessed))

    @action(detail=True, methods=["get"], url_path="capabilities")
    def capabilities(self, request, uuid=None):
        """AI System Capability Map (Phase 1.3): the ground-truth inventory of
        what the deployment can *do*, derived from its asset graph and the
        declared tool permission map. A read — open to any authenticated
        operator, like the rest of the assurance reads — and computed, never
        stored. The prerequisite for the boundary and access assessments."""
        assessed = Deployment.objects.prefetch_related("assets").get(pk=self.get_object().pk)
        return Response(assess_capabilities(assessed))

    @action(detail=True, methods=["get"], url_path="route-map")
    def route_map(self, request, uuid=None):
        """System / Route Map (Phase 1.6): the layered data-flow graph
        (app → gateway → model → data → tools → logs) reconstructed from the
        asset graph and its declared edges. A read — open to any authenticated
        operator, like the rest of the assurance reads — and computed, never
        stored. It ties the asset, provider and capability views into one map."""
        assessed = Deployment.objects.prefetch_related("assets__provider").get(pk=self.get_object().pk)
        return Response(build_route_map(assessed))

    @action(detail=True, methods=["get"], url_path="effective-access")
    def effective_access(self, request, uuid=None):
        """Identity Assurance & Effective Access (Phase 3.1): the honest inventory
        of the deployment's principals (the identities that can act — service
        accounts, agents, and the app/model itself) and what each can effectively
        reach, by direct and transitive paths through the asset graph. A read —
        open to any authenticated operator, like the rest of the assurance reads —
        and computed, never stored. It is the input the blast-radius / Ripple
        Effect assessment (Phase 2.5) consumes.

        It never claims least privilege is satisfied or an identity is secure: it
        reports powers, transitive reach, and gaps only. A shadow (unmanaged)
        principal reads as shadow with its risk raised; a transitive path is
        reported only where a declared edge evidences every hop, never invented;
        and privileged, over-broad, orphaned and ungoverned-reach access are
        surfaced, not smoothed."""
        assessed = Deployment.objects.prefetch_related("assets__provider").get(
            pk=self.get_object().pk
        )
        return Response(assess_effective_access(assessed))

    @action(detail=True, methods=["get"], url_path="ripple-effect")
    def ripple_effect(self, request, uuid=None):
        """Ripple Effect / blast-radius (Phase 2.5): for each origin worth tracing
        — an active high/critical finding tied to a component, or a privileged /
        high-risk principal — a *few well-supported* downstream consequences a
        compromise of it could have, each tied to the evidenced path that supports
        it. A read — open to any authenticated operator, like the rest of the
        assurance reads — and computed, never stored.

        It reads only the effective-access reach graph (Phase 3.1) and the data
        boundary (Phase 1.4), so it re-derives no reachability and inherits their
        no-invented-reach guarantee. Every consequence is potential and
        evidence-based, never a realized harm, a fabricated cascade, or a monetary
        figure; the list is ranked and bounded to the well-supported core; and an
        origin with no evidenced downstream reach reads honestly as such, never as
        safe or contained."""
        assessed = Deployment.objects.prefetch_related(
            "assets__provider__assertions", "findings__asset"
        ).get(pk=self.get_object().pk)
        return Response(assess_ripple(assessed))

    @action(detail=True, methods=["get"], url_path="personal-context")
    def personal_context(self, request, uuid=None):
        """Personal Context Exposure (Phase 3.5): what personal / customer data the
        deployment holds, in which data-bearing components, and which principals can
        reach it. A read — open to any authenticated operator, like the rest of the
        assurance reads — and computed, never stored.

        It reuses the effective-access reach graph (Phase 3.1) for the
        who-can-reach parts and the data boundary (Phase 1.4) for boundary
        crossings, so it re-derives no reachability. An unclassified data store
        reads as unknown (personal-data exposure cannot be ruled out), never "no
        PII"; personal data reachable by a shadow / over-broad principal or crossing
        the approved boundary is surfaced as a gap; and no data value is emitted."""
        assessed = (
            Deployment.objects.prefetch_related("assets__provider__assertions")
            .select_related("data_boundary")
            .get(pk=self.get_object().pk)
        )
        return Response(assess_personal_context(assessed))

    @action(detail=True, methods=["get"], url_path="data-lifecycle")
    def data_lifecycle(self, request, uuid=None):
        """Data Lifecycle Review (Phase 3.5): the lifecycle stages evidenced in the
        graph — collected, transmitted, processed, logged, retained, reused, deleted
        — the components that evidence each (at their true evidence strength), and
        the gaps where a stage has no evidenced control. A read — open to any
        authenticated operator, computed, never stored.

        An unevidenced stage reads "not evidenced", never "compliant"; a control
        evidenced only weakly (vendor-asserted) is a weak control, still a gap; and
        the assessment never asserts data is deleted or retained correctly without
        evidence."""
        assessed = Deployment.objects.prefetch_related("assets__provider__assertions").get(
            pk=self.get_object().pk
        )
        return Response(assess_data_lifecycle(assessed))

    @action(detail=True, methods=["get"], url_path="training-reuse")
    def training_reuse(self, request, uuid=None):
        """Training / Reuse Review (Phase 3.5): whether customer / internal data is
        reused for training, sharing or retention — VERIFIED vs merely ASSERTED —
        per provider, each posture carried at its true evidence class. A read — open
        to any authenticated operator, computed, never stored.

        A vendor_asserted "we don't train on your data" reads as vendor-asserted,
        never verified; an unstated reuse policy is a gap (reuse cannot be ruled
        out), never "safe"; and nothing upgrades a vendor claim."""
        assessed = Deployment.objects.prefetch_related("assets__provider__assertions").get(
            pk=self.get_object().pk
        )
        return Response(assess_training_reuse(assessed))

    @action(detail=True, methods=["get"], url_path="metadata-logging")
    def metadata_logging(self, request, uuid=None):
        """Metadata & Logging Risk (Phase 3.5): where prompts / traces / embeddings
        / metadata get logged, what sensitive categories could reach those sinks,
        and the gaps where sensitive data is logged with no evidenced control. A
        read — open to any authenticated operator, computed, never stored.

        It reuses the personal-data reading from Phase 3.5's personal-context
        assessment for the PII category, never re-deriving it. Only logging the
        graph evidences is flagged; NO sensitive value is ever emitted (only the
        presence of a category and its lineage); an unknown reads unknown."""
        assessed = Deployment.objects.prefetch_related("assets__provider__assertions").get(
            pk=self.get_object().pk
        )
        return Response(assess_metadata_logging(assessed))

    @action(detail=True, methods=["get"], url_path="posture")
    def posture(self, request, uuid=None):
        """The credential-gated posture catalog (Phase 3.2–3.4): the three posture
        domains and whether each is configured. A read — open to any authenticated
        operator, like the rest of the assurance reads — that lets an operator see
        which posture assessments exist and which are configured for THIS
        deployment (an operational per-tenant binding) versus inert, without
        triggering anything. Mirrors the ``connectors`` list. No credential value
        is ever returned, only whether one is on file. ``reading`` says whether the last
        read of each domain was whole, or that it must be read anew and since when."""
        from .posture import available_domains, build_assessment
        from .posture.reading import standing_of

        deployment = self.get_object()  # scope/permission check on the deployment
        bindings = {
            b.domain: b for b in PostureBinding.objects.filter(deployment=deployment)
        }
        rows = []
        for name in available_domains():
            binding = bindings.get(name)
            settings_configured = build_assessment(name).configured
            operational = bool(binding and binding.is_operational())
            rows.append(
                {
                    "name": name,
                    "label": build_assessment(name).label,
                    "configured": operational or settings_configured,
                    "bound": binding is not None,
                    "binding_operational": operational,
                    "has_secret": bool(binding and binding.has_secret),
                    "reading": standing_of(
                        binding.last_read if binding else {}, build_assessment(name).resources()),
                }
            )
        return Response({"domains": rows})

    @action(detail=True, methods=["get"], url_path="cloud-posture")
    def cloud_posture(self, request, uuid=None):
        """3.2 Cloud Assurance posture (credential-gated): public exposure, IAM
        over-permissioning, storage exposure, network reachability, and drift as
        paths into the deployment. A read — open to any authenticated operator,
        computed, never stored (only how much was read is). Inert by default: with no cloud credentials
        configured the domain makes no fetch and returns ``{"connected": false,
        ...}`` with the catalog of checks it would run (the house verdict idiom —
        200, read ``connected``). The live wiring ships: a deployment's operational
        per-tenant ``PostureBinding`` has it assessed against the resource the
        binding points at, through a read-only ``RequestsFetcher``."""
        return Response(self._assess_posture("cloud"))

    @action(detail=True, methods=["get"], url_path="secrets-posture")
    def secrets_posture(self, request, uuid=None):
        """3.3 Secrets / Crypto posture (credential-gated): TLS/cert validity,
        KMS/key rotation, secret-store hygiene, committed-secret indicators, and
        encryption at rest. A read — open to any authenticated operator, computed,
        never stored (only how much was read is). Inert by default (``connected: false`` with no credentials).
        No secret VALUE is ever emitted — only presence/hygiene facts. The live
        wiring ships: a deployment's operational per-tenant ``PostureBinding`` has it
        assessed against the resource the binding points at, through a read-only
        ``RequestsFetcher``."""
        return Response(self._assess_posture("secrets"))

    @action(detail=True, methods=["get"], url_path="repo-posture")
    def repo_posture(self, request, uuid=None):
        """3.4 Repository / SDLC posture (credential-gated): branch protection,
        CI/CD runner exposure, dependency risk, IaC misconfig, embedded secrets,
        and pipeline drift. A read — open to any authenticated operator, computed,
        never stored (only how much was read is). Inert by default (``connected: false`` with no credentials).
        The live wiring ships: a deployment's operational per-tenant
        ``PostureBinding`` has it assessed against the resource the binding points
        at, through a read-only ``RequestsFetcher``."""
        return Response(self._assess_posture("repo"))

    def _assess_posture(self, domain: str) -> dict:
        """Build the posture domain for this deployment and assess it.

        When the deployment has an operational per-tenant binding for the domain,
        it is assessed against the live resource that binding points at, with a
        real :class:`RequestsFetcher` (built from the binding's endpoint + decrypted
        read-credential). Otherwise it falls back to the process-wide settings/env
        config, which is inert in this repo. Either way the domain's own guard holds
        the honesty invariant: an unconfigured domain short-circuits before the
        fetcher is ever touched, so ``connected: false`` and no fetch is made — a
        result that is never read as a pass."""
        from .posture import RequestsFetcher, build_assessment

        deployment = self.get_object()  # scope/permission check on the deployment
        binding = PostureBinding.objects.filter(
            deployment=deployment, domain=domain
        ).first()
        if binding is not None and binding.is_operational():
            assessment = binding.build_assessment()
            fetcher = self._posture_fetcher_for(binding)
            began = timezone.now()

            def kept(readings):
                try:
                    return binding.keep_reading(readings, began)
                except DatabaseError:
                    # The report still says how this read ended; only the record of it is
                    # missing, and the one before it stands.
                    logging.getLogger(__name__).exception("how much of a posture source was read could not be kept")
                    return {}

            return assessment.assess(fetcher=fetcher, kept=kept)
        assessment = build_assessment(domain)
        return assessment.assess(fetcher=RequestsFetcher())

    def _posture_fetcher_for(self, binding):
        """The read-only fetcher a configured posture binding fetches through. Built
        from the binding's endpoint base URL and decrypted read-credential (a Bearer
        header). Isolated as a seam so a test can inject a fake fetcher for a
        configured binding without any real network call ever being made."""
        from .posture import RequestsFetcher

        endpoint = binding.endpoint or {}
        base_url = endpoint.get("base_url")
        secret = binding.get_secret()
        headers = {"Authorization": f"Bearer {secret}"} if secret else {}
        return RequestsFetcher(base_url=base_url, headers=headers)

    #: How many approved workflows one declaration may carry, and how many the
    #: read returns. Deliberately the SAME number: a set you are allowed to
    #: declare is a set you must be able to read back whole, so `truncated` on
    #: that route can only ever be about rows predating this cap.
    #:
    #: There was no cap at all. `compose` is linear in the approved set and the
    #: route left its size to the caller: a 10 MiB body
    #: (`DATA_UPLOAD_MAX_MEMORY_SIZE`) holds ~300,000 minimal rows, and every
    #: later assurance read on that deployment -- including an unprivileged GET
    #: and the decision route -- pays for them. At 1,000 a composition costs
    #: about a millisecond.
    APPROVED_WORKFLOW_LIMIT = 1000

    #: How many chain outcomes one POST may append. Outcomes append forever, so
    #: the bound is on the request rather than on the total; a campaign with more
    #: than this many results posts twice and loses nothing.
    CHAIN_OUTCOME_BATCH_LIMIT = 1000

    #: How many chain outcomes `chain_outcomes` returns at most, newest first.
    #: Outcomes are append-only, so this list grows without bound over a
    #: deployment's life; a route that returned all of them would be the
    #: unbounded-list defect the project's own pagination default exists to
    #: prevent. The counts beside it stay whole.
    CHAIN_OUTCOME_PAGE_SIZE = 100

    @action(detail=True, methods=["get", "put"], url_path="approved-workflows")
    def approved_workflows(self, request, uuid=None):
        """The deployment's APPROVED BUSINESS WORKFLOWS — the set the compositional
        assurance graph is scoped to (:mod:`assurance.composition`).

        GET returns the set beside the live composition, so a reader sees what the
        declaration *does* in the same response rather than having to go and ask.
        PUT REPLACES the whole set (admin-only — it mutates the shared record).

        Replace, not merge, and for the same reason the declared-architecture route
        replaces: a set you can only add to is a set nobody can correct, and an
        approved workflow that was withdrawn has to be able to leave.

        REPLACING THE SET DOES NOT TOUCH RECORDED OUTCOMES. `WorkflowChainOutcome`
        names its workflow by slug rather than by foreign key, so withdrawing an
        approval cannot cascade-delete the measurements taken under it. The
        outcomes for a withdrawn workflow become `workflows_unapproved` -- visible,
        counted and named -- which is the honest result: exercising a workflow the
        customer has since un-approved is a fact worth keeping, not one to erase by
        editing the roster.
        """
        deployment = self.get_object()
        if request.method == "PUT":
            _require_admin(request)
            payload, _ = _rows_from_body(
                request.data, key="workflows", single_allowed=False
            )
            if isinstance(payload, list) and len(payload) > self.APPROVED_WORKFLOW_LIMIT:
                raise ValidationError(
                    {
                        "workflows": (
                            f"{len(payload)} workflows is more than the "
                            f"{self.APPROVED_WORKFLOW_LIMIT} this route accepts. The "
                            "approved set is read on every assurance answer for this "
                            "deployment, so its size is a cost every later request "
                            "pays, including an unprivileged read."
                        )
                    }
                )
            serializer = ApprovedWorkflowSerializer(data=payload, many=True)
            serializer.is_valid(raise_exception=True)
            rows = serializer.validated_data
            slugs = [row["slug"] for row in rows]
            if len(set(slugs)) != len(slugs):
                raise ValidationError(
                    {
                        "workflows": (
                            "Two entries name the same workflow slug. The slug is the "
                            "identity outcomes are matched on, so a duplicate would "
                            "silently drop one of the two declarations."
                        )
                    }
                )
            # A WORKFLOW THAT STAYS IS UPDATED IN PLACE, NOT DELETED AND MADE AGAIN.
            # Its tool approvals (`ToolContractBinding`, SPINE) cascade with the
            # row, so re-creating every row on every PUT shed every binding -- a
            # superseded one included -- and any roster edit, even a rename, lifted
            # the hold a changed tool contract put on the decision. A row that stays keeps its bindings; only an entry
            # that names `tools` re-approves them, and only those it names.
            # Withdrawn workflows still leave, taking their bindings with them:
            # an approval that is gone has nothing left to hold.
            now = timezone.now()
            # Every approval version this PUT writes names the person who made it:
            # the ones the signals note between its own writes (a workflow
            # withdrawn, a tool released, a tool bound) by `declaring`, and the one
            # its final note writes by `declared_by` (assurance.approval_history).
            with transaction.atomic(), declaring(request.user):
                # no_key: withdrawing one approval waits for no row being inserted under
                # another. What a kept row is known by does not change here, and a
                # withdrawn one is deleted under the lock its own DELETE takes.
                kept = {
                    w.slug: w
                    for w in deployment.approved_workflows.select_for_update(no_key=True)
                }
                deployment.approved_workflows.exclude(slug__in=slugs).delete()
                tools_for = {row["slug"]: row.pop("tools", None) for row in rows}
                stays = [row for row in rows if row["slug"] in kept]
                for row in stays:
                    workflow = kept[row["slug"]]
                    workflow.name = row["name"]
                    workflow.description = row.get("description", "")
                    # Declared again by this admin, now -- as a re-created row
                    # recorded it before. Its tool approvals keep their own
                    # `bound_at` and `bound_by`.
                    workflow.approved_by = request.user
                    workflow.created_at = now
                ApprovedWorkflow.objects.bulk_update(
                    [kept[row["slug"]] for row in stays],
                    ["name", "description", "approved_by", "created_at"],
                )
                ApprovedWorkflow.objects.bulk_create(
                    ApprovedWorkflow(
                        deployment=deployment, approved_by=request.user, **row
                    )
                    for row in rows
                    if row["slug"] not in kept
                )
                if any(tools is not None for tools in tools_for.values()):
                    by_slug = {
                        w.slug: w
                        for w in deployment.approved_workflows.filter(
                            slug__in=[s for s, t in tools_for.items() if t is not None]
                        )
                    }
                    for position, slug in enumerate(slugs):
                        if tools_for[slug] is None:
                            continue
                        try:
                            approve_workflow_tools(
                                by_slug[slug], tools_for[slug], actor=request.user, now=now
                            )
                        except ToolApprovalRefused as refused:
                            # Raised inside the transaction: nothing this PUT
                            # wrote -- roster or bindings -- is kept.
                            raise ValidationError(
                                {
                                    "workflows": {
                                        position: {
                                            "tools": {
                                                i: [why]
                                                for i, why in sorted(refused.errors.items())
                                            }
                                        }
                                    }
                                }
                            ) from refused
                # The roster's own writes are bulk, which no signal sees: the
                # approvals' versions are noted here, in this transaction, so the
                # history a chain is read against as of dispatch never lags this PUT
                # (assurance.approval_history).
                note_approvals(deployment, now=now, declared_by=request.user)
                _refresh_stored_decision(deployment)
        # `select_related` because `approved_by` is read per row: without it a
        # thousand-row set issues a thousand extra user queries. The live tool
        # bindings are prefetched, and the contracts in force read once, for the
        # same reason.
        recorded = deployment.approved_workflows.select_related(
            "approved_by"
        ).prefetch_related(
            Prefetch(
                "tool_contract_bindings",
                queryset=ToolContractBinding.objects.filter(
                    released_at__isnull=True
                ).order_by("tool_kind", "tool_identifier"),
                to_attr="live_tool_bindings",
            )
        )
        total = recorded.count()
        page = list(recorded[: self.APPROVED_WORKFLOW_LIMIT])
        return Response(
            {
                "approved": ApprovedWorkflowSerializer(
                    page,
                    many=True,
                    context={"tool_digests": current_tool_digests(deployment)},
                ).data,
                # Bounded, and saying so, exactly as the outcome route is. This
                # returned every row while its sibling's comment called an
                # unbounded list "the defect the project's own pagination default
                # exists to prevent" -- a rule written down twenty lines from a
                # route that broke it.
                "returned": len(page),
                "truncated": len(page) < total,
                "page_size": self.APPROVED_WORKFLOW_LIMIT,
                "approved_count": total,
                "composition": _composition_payload(deployment),
            }
        )

    @action(detail=True, methods=["get", "post"], url_path="chain-outcomes")
    def chain_outcomes(self, request, uuid=None):
        """What the deployment's per-workflow assurance chains established.

        GET returns the most recent outcomes beside the live composition, and every
        older one a page at a time (:mod:`assurance.outcome_pages`): ``next`` is the
        cursor for the page after this one, ``null`` on the last, and ``?before=`` reads
        it. ``?recorded_as=observed_effect`` reads only the rows recorded as observed
        effects; ``matching_count`` counts those, ``recorded_count`` every outcome. Any
        other parameter (``?offset=``, for one) is a ``400`` that names it. POST
        APPENDS one or more (admin-only — it writes the shared record) and answers the
        first page.

        APPEND, NOT REPLACE, and this is the load-bearing difference from the
        approved set above. An outcome is a REPORT at an instant.
        :mod:`assurance.composition` picks the newest verdict per workflow and
        counts what a re-run superseded; replacing on write would leave exactly one
        outcome per workflow, so supersession would become unreachable and the rule
        would keep its logic while losing its input. It would also let a later
        inconclusive run erase a recorded violation, which the rule refuses by
        design.

        The workflow slug is NOT checked against the approved set. An outcome for a
        workflow nobody approved is precisely what `workflows_unapproved` counts,
        and refusing it here would make that counter unreachable and this route the
        place the platform stopped noticing shadow workflows.
        """
        deployment = self.get_object()
        # WHICH PAGE, read only once the deployment is resolved: a person who cannot
        # see it is answered 404 about the deployment before anything is said about
        # a cursor. A cursor, a filter or a parameter this read does not know is a
        # 400 with a code, never a page that reads as "no more" and never the first
        # page again. Only a GET is asked: a POST answers the first page, as it
        # always has.
        asked = outcome_pages.FIRST_PAGE
        if request.method == "GET":
            try:
                asked = outcome_pages.requested(
                    request.query_params, deployment, also_read=outcome_pages.read_by_the_framework(request)
                )
            except outcome_pages.Refused as refused:
                return Response(refused.body, status=status.HTTP_400_BAD_REQUEST)
        if request.method == "POST":
            _require_admin(request)
            # One outcome or many. A campaign posts a batch; an operator recording
            # a single run posts an object, and gets its FIELDS back on a 400
            # rather than a list index it never sent -- `many=True` keys its errors
            # by position, which for a single object names something the caller
            # cannot see in its own request.
            payload, single = _rows_from_body(
                request.data, key="outcomes", single_allowed=True
            )
            if isinstance(payload, list) and len(payload) > self.CHAIN_OUTCOME_BATCH_LIMIT:
                raise ValidationError(
                    {
                        "outcomes": (
                            f"{len(payload)} outcomes is more than the "
                            f"{self.CHAIN_OUTCOME_BATCH_LIMIT} one request accepts. Post "
                            "again with the rest; outcomes append, so nothing is lost "
                            "by splitting a batch."
                        )
                    }
                )
            serializer = WorkflowChainOutcomeSerializer(data=payload, many=True)
            if not serializer.is_valid():
                raise ValidationError(
                    serializer.errors[0] if single else serializer.errors
                )
            with transaction.atomic():
                rows = list(serializer.validated_data)
                # Bound like a signed row, so the record says which route each
                # outcome was reported against whoever reported it. A typed-in held
                # floors on its basis either way; the binding is not what gates it.
                routes = routes_for_outcomes(
                    deployment, [row.get("observed_at") for row in rows], now=timezone.now()
                )
                WorkflowChainOutcome.objects.bulk_create(
                    WorkflowChainOutcome(deployment=deployment, route_fingerprint=route, **row)
                    for row, route in zip(rows, routes, strict=True)
                )
                _refresh_stored_decision(deployment)
        page = outcome_pages.read(deployment, asked, page_size=self.CHAIN_OUTCOME_PAGE_SIZE)
        return Response(
            {
                # One serializer and one context for every page, so a row reads the
                # same on whichever page it falls.
                "outcomes": WorkflowChainOutcomeSerializer(
                    page.rows, many=True, context={"deployment_uuid": str(deployment.uuid)}
                ).data,
                # Returned vs recorded, stated separately and always: `len(outcomes)`
                # is not the count and must not be usable as one.
                "returned": len(page.rows),
                # True exactly when a further page exists, which is exactly when
                # `next` is a cursor.
                "truncated": page.next is not None,
                "page_size": self.CHAIN_OUTCOME_PAGE_SIZE,
                # Every outcome of the deployment, whatever the filter and whichever
                # the page; `matching_count` is what the filter matched (the same
                # number with no filter).
                "recorded_count": page.recorded_count,
                "matching_count": page.matching_count,
                "next": page.next,
                "composition": _composition_payload(deployment),
            }
        )

    @action(
        detail=True,
        methods=["post"],
        url_path="chain-outcomes/observed",
        # JSON only. A signed outcome is a JSON document, and a form or multipart
        # body is not one: with the default parsers a multipart POST reached a 500,
        # because the audit middleware had already consumed the stream as a form.
        parser_classes=[SafeJSONParser],
    )
    def observed_chain_outcomes(self, request, uuid=None):
        """Record chain outcomes from the envelopes an engine SIGNED.

        "Observed" in the path means reported by an engine at an instant, not that
        an effect was seen: each recorded row is published with its
        ``evidence_kind``, and one Achilles signed is an ``authorization_check``: a
        held there means the gate authorized the action at dispatch, which shows the
        authority chain resolves and not that the effect happened.

        The only route that writes ``basis=demonstrated``. The body is one DSSE
        envelope or ``{"envelopes": [...]}``; each is verified against this
        deployment's outcome keyring and against what a signature does not prove
        (the deployment it names, replay, staleness, clock skew), and the batch is
        recorded whole or not at all -- a 400 names every refusal by position.
        Admin-only, like the operator route: it writes the shared record. What
        makes a row demonstrated is the engine's signature, not who posted it.
        """
        deployment = self.get_object()
        _require_admin(request)
        # The DECLARED length, read before the body is. Reading ``request.body`` to
        # measure it answered a body over Django's own upload cap with Django's
        # generic 400, and raised on a stream the middleware had already consumed;
        # the header answers every size with this route's own 413.
        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise ValidationError({"body": "Content-Length is not a number"}) from None
        if declared > observed_outcomes.MAX_BODY_BYTES:
            return Response(
                {"error": "the request is larger than a batch of signed outcomes can be"},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
        # Refused by name rather than left to the parser: once the audit middleware
        # has read a form body, DRF hands a non-JSON request back as empty data, and
        # that read as "one malformed envelope" -- a refusal about the wrong thing.
        if (request.content_type or "").split(";")[0].strip().lower() != "application/json":
            return Response(
                {"error": "signed outcomes are posted as application/json"},
                status=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            )
        data = request.data
        if isinstance(data, dict) and "envelopes" in data:
            envelopes = data["envelopes"]
        else:
            envelopes = [data]
        if not isinstance(envelopes, list) or not envelopes:
            raise ValidationError({"envelopes": "a non-empty list of signed outcomes"})
        if len(envelopes) > observed_outcomes.BATCH_LIMIT:
            raise ValidationError(
                {"envelopes": f"at most {observed_outcomes.BATCH_LIMIT} outcomes per request"}
            )
        try:
            # The rows and the decision they move commit together, as on the
            # operator route. `ingest` commits in its own block, and the refresh
            # used to run after it: a refresh that failed there left a signed
            # violation recorded under a stored READY, and the engine's retry of the
            # same envelope was refused as a replay -- nothing on this route could
            # bring the two back together.
            with transaction.atomic():
                rows, refusals = observed_outcomes.ingest(deployment, envelopes)
                if not refusals:
                    _refresh_stored_decision(deployment)
        except observed_outcomes.KeyringUnavailable as exc:
            return Response({"error": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        if refusals:
            return Response(
                {
                    "recorded": 0,
                    "refused": [{"index": r.index, "reason": r.reason} for r in refusals],
                },
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(
            {
                "recorded": len(rows),
                "outcomes": WorkflowChainOutcomeSerializer(
                    rows, many=True, context={"deployment_uuid": str(deployment.uuid)}
                ).data,
                "composition": _composition_payload(deployment),
            },
            status=status.HTTP_201_CREATED,
        )

    @action(
        detail=True, methods=["post"], url_path="beats", url_name="beats",
        # The collectors' credentials, each for the deployments it already writes records of;
        # an operator's session after them.
        authentication_classes=[
            observed_effects.ObservedEffectServiceAuthentication,
            identity_evidence.AuthenticationServiceAuthentication,
            identity_evidence.DelegationServiceAuthentication,
            *api_settings.DEFAULT_AUTHENTICATION_CLASSES,
        ],
        parser_classes=[SafeJSONParser],
    )
    def beats(self, request, uuid=None):
        """A watcher of this deployment says that it is running: ``{"watcher": "<its name>"}``.

        This service's clock decides when. A time in the body is refused, like every other
        field. Who may call is who may already write a record of the deployment, and for no
        deployment more: an admin, for a watcher of any name that is no kind of record; and
        each collector by its own credential, for its own kind of record alone. That is how a
        collector says that it runs on a day on which nobody signed in.

        It proves that the watcher ran, not that it saw everything. It moves no decision."""
        from .watching import expected, heard

        kind = heard.own_kind(request.auth)
        if kind is None:
            deployment = self.get_object()
            _require_admin(request)
        else:
            # Not ``get_object``: the service account sees no deployment, and needs none.
            valid = _valid_uuid(uuid)
            deployment = Deployment.objects.filter(uuid=valid).first() if valid else None
            if deployment is None:
                return Response({"error": "no such deployment"}, status=status.HTTP_404_NOT_FOUND)
        body = request.data
        if not isinstance(body, dict) or set(body) != {"watcher"} or not isinstance(body["watcher"], str):
            raise ValidationError({"watcher": "send this field alone; the time is this service's own"})
        watcher = body["watcher"]
        if kind is not None and watcher != kind:
            raise PermissionDenied(f"this credential speaks for {kind} alone")
        if kind is None and (watcher in heard.RECORD_KINDS or expected.CALLS.fullmatch(watcher) is None):
            raise ValidationError({"watcher": "small letters, digits, dots, hyphens and underscores, 60 at most, and no kind "
                                              "of record: those are heard from the records and from their own collectors"})
        try:
            at = heard.beat(deployment.pk, watcher)
        except heard.TooManyWatchers as exc:
            return Response({"error": str(exc)}, status=status.HTTP_409_CONFLICT)
        return Response({"deployment": str(deployment.uuid), "watcher": watcher, "heard_at": at.isoformat()})

    @action(
        detail=True,
        methods=["post"],
        url_path="effect-reconciliations",
        # The observed-effect service's credential: the same service, and the same
        # signer, as the observed effects. An operator's session after it, so an
        # operator is told 403 -- refused -- rather than 401.
        authentication_classes=[
            observed_effects.ObservedEffectServiceAuthentication,
            *api_settings.DEFAULT_AUTHENTICATION_CLASSES,
        ],
        permission_classes=[observed_effects.IsObservedEffectService],
        parser_classes=[SafeJSONParser],
    )
    def effect_reconciliations(self, request, uuid=None):
        """Record one reconciliation receipt: the ``mythos.effect-reconciliation``
        (version 1 or 2) answer a provider readback gave about a dispatch whose effect was unknown, signed
        by Achilles' observed-effect key under a payload type of its own
        (:mod:`assurance.effect_reconciliation`). The only writer of one.

        ``{"envelope": <DSSE envelope>}`` -- the ``reconciliation`` Achilles' reconcile
        answer carries. Refused with a 4xx naming why, nothing recorded: an envelope that
        is not a receipt (a chain outcome -- an observed effect or a gate decision --
        included), one that does not verify under the key filed under
        ``achilles-effect``, a document that is not a receipt, a receipt for another
        deployment or outside the clock window, and a receipt id already recorded with
        other bytes (409). The same envelope again is 200, recorded once. A receipt whose
        gate decision is not on record yet is recorded, and proves nothing until it
        binds. What it proves is read at read time: a chain's ``produces`` hop
        (:func:`assurance.authority_chain.readback`). Evidence: it stops nothing."""
        # Imported here, not with this module: the URLconf loads on whatever request
        # comes first, a stop included, and nothing of this route is loaded before it.
        from . import effect_reconciliation

        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise ValidationError({"body": "Content-Length is not a number"}) from None
        if declared > effect_reconciliation.MAX_BODY_BYTES:
            return Response(
                {"error": "the request is larger than one reconciliation receipt can be"},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
        if (request.content_type or "").split(";")[0].strip().lower() != "application/json":
            return Response(
                {"error": "a reconciliation receipt is posted as application/json"},
                status=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            )
        # Not ``get_object``: the service account sees no deployment, and needs none.
        valid = _valid_uuid(uuid)
        deployment = Deployment.objects.filter(uuid=valid).first() if valid else None
        if deployment is None:
            return Response({"error": "no such deployment"}, status=status.HTTP_404_NOT_FOUND)
        try:
            envelope = effect_reconciliation.read_body(request.data)
        except effect_reconciliation.BodyRefused as exc:
            raise ValidationError(exc.errors) from None
        try:
            # The row and the decision it moves commit together, as on the
            # observed-effect route.
            with transaction.atomic():
                result = effect_reconciliation.ingest(deployment, envelope)
                if isinstance(result, tuple) and result[1]:
                    _refresh_stored_decision(deployment)
        except observed_outcomes.KeyringUnavailable as exc:
            return Response({"error": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        if isinstance(result, effect_reconciliation.Refusal):
            return Response(
                {"recorded": 0, "refused": [{"index": 0, "reason": result.reason}]},
                status=result.status,
            )
        row, created = result
        return Response(
            {
                "recorded": 1 if created else 0,
                "already_recorded": not created,
                "receipt_id": row.receipt_id,
                "workflow": row.workflow,
                "dispatch_id": row.dispatch_id,
                "attempt": row.attempt,
                "gate_outcome_id": row.gate_outcome_id,
                "answer": row.answer,
                "conclusion": row.conclusion,
                "evidence_kind": effect_reconciliation.EVIDENCE_KIND,
                # Whether the gate decision it names is on record here yet. A receipt
                # binds a chain only once it is (assurance.authority_chain.readback).
                "gate_decision_recorded": WorkflowChainOutcome.objects.filter(
                    deployment=deployment, outcome_id=row.gate_outcome_id
                ).exists(),
            },
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )

    @action(
        detail=True,
        methods=["post"],
        url_path="observed-effects",
        # The observed-effect service's credential first; an operator's session after
        # it, so an operator is told 403 -- refused -- rather than 401.
        authentication_classes=[
            observed_effects.ObservedEffectServiceAuthentication,
            *api_settings.DEFAULT_AUTHENTICATION_CLASSES,
        ],
        permission_classes=[observed_effects.IsObservedEffectService],
        parser_classes=[SafeJSONParser],
    )
    def observed_effects(self, request, uuid=None):
        """Record one observed effect: the outcome Achilles signed with its
        observed-effect key, and the ``mythos.observed-effect`` document (v1 to v7) its digest
        names (:mod:`assurance.observed_effects`; the document's one definition is
        Mythos-Core's). The only writer of an ``observed_effect``, and the only route that
        takes one.

        The body is bounded before it is parsed: one envelope and one document of the
        largest size the core's rules allow any version of it
        (``observed_effects.MAX_BODY_BYTES``, both numbers read from the core), 413 for a
        byte more. Evidence: it stops nothing, and no stop waits on it.

        ``{"envelope": <DSSE envelope>, "evidence": <document>}``. Refused, with
        nothing recorded: a signature by any key not mapped to ``observed_effect``, an
        outcome id or a dispatch already recorded, evidence that is not the document
        the signature names, and everything a signed outcome is refused for. What it
        proves is read at read time: a chain's ``produces`` hop, when the document
        names that chain's tool and gate decision."""
        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise ValidationError({"body": "Content-Length is not a number"}) from None
        if declared > observed_effects.MAX_BODY_BYTES:
            return Response(
                {"error": "the request is larger than one observed effect can be"},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
        if (request.content_type or "").split(";")[0].strip().lower() != "application/json":
            return Response(
                {"error": "an observed effect is posted as application/json"},
                status=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            )
        # Not ``get_object``: the service account sees no deployment, and needs none.
        valid = _valid_uuid(uuid)
        deployment = Deployment.objects.filter(uuid=valid).first() if valid else None
        if deployment is None:
            return Response({"error": "no such deployment"}, status=status.HTTP_404_NOT_FOUND)
        try:
            envelope, evidence = observed_effects.read_body(request.data)
        except observed_effects.BodyRefused as exc:
            raise ValidationError(exc.errors) from None
        try:
            # The row and the decision it moves commit together, as on the
            # signed-outcome route.
            with transaction.atomic():
                rows, refusals = observed_outcomes.ingest(deployment, [envelope], evidence=[evidence])
                if not refusals:
                    _refresh_stored_decision(deployment)
        except observed_outcomes.KeyringUnavailable as exc:
            return Response({"error": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        if refusals:
            return Response(
                {"recorded": 0, "refused": [{"index": r.index, "reason": r.reason} for r in refusals]},
                status=status.HTTP_400_BAD_REQUEST,
            )
        from .composition import EVIDENCE_OBSERVED_EFFECT

        row = rows[0]
        return Response(
            {
                "recorded": 1,
                "outcome_id": row.outcome_id,
                "workflow": row.workflow,
                "dispatch_id": row.effect_dispatch_id,
                "evidence_digest": row.evidence_digest,
                "evidence_kind": EVIDENCE_OBSERVED_EFFECT,
            },
            status=status.HTTP_201_CREATED,
        )

    #: How many recorded results, and how many refusals, one read returns.
    ACHILLES_RESULT_PAGE_SIZE = 50

    @action(
        detail=True,
        methods=["get", "post"],
        url_path="achilles-scan-results",
        # JSON only, as on the signed-outcome route: a form body is no signed result.
        parser_classes=[SafeJSONParser],
    )
    def achilles_scan_results(self, request, uuid=None):
        """Take in one Achilles scan result as findings (:mod:`assurance.achilles_results`).

        ``{"envelope": <DSSE envelope>, "result": <mythos.achilles-scan-result/v1 or v2>}``.
        The envelope must be signed by Achilles' scan-result key for THIS deployment and
        name the result by its digest. Every refusal (unsigned, tampered, wrong signer,
        wrong tenant, replayed, malformed, no keyring) is recorded with why and answered
        400 (503 without a keyring), and nothing else of the result is recorded. A result
        of a capability Achilles has not been screened for is recorded as informational
        and makes no finding. The findings, the result row and the decision they move
        commit together. Admin-only, like the signed-outcome route: what makes a finding
        here is Achilles' signature, not who posted it. Evidence: it stops nothing.

        GET: the results recorded and the refusals, newest first, a page of each. Each
        result is read again against the keyring as it is now, and says how its signature
        stands, what it comes to, and what was not checked."""
        # Imported here, not with this module: the URLconf loads on whatever request
        # comes first, a stop included, and nothing of this route is loaded before it.
        from . import achilles_results

        deployment = self.get_object()
        if request.method == "GET":
            return Response(achilles_results.listing(deployment, page_size=self.ACHILLES_RESULT_PAGE_SIZE))
        _require_admin(request)
        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise ValidationError({"body": "Content-Length is not a number"}) from None
        if declared > achilles_results.MAX_BODY_BYTES:
            return Response(
                {"error": "the request is larger than one signed scan result can be"},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
        if (request.content_type or "").split(";")[0].strip().lower() != "application/json":
            return Response(
                {"error": "a signed scan result is posted as application/json"},
                status=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            )
        try:
            body = request.data
        except ParseError as exc:
            refusal = achilles_results.Refusal(achilles_results.Code.MALFORMED, f"the body is not JSON: {exc}")
            return self._achilles_refused(deployment, None, refusal, status.HTTP_400_BAD_REQUEST)
        try:
            keyring = observed_outcomes.load_keyring()
        except observed_outcomes.KeyringUnavailable as exc:
            refusal = achilles_results.Refusal(achilles_results.Code.KEYRING_UNAVAILABLE, str(exc))
            return self._achilles_refused(deployment, body, refusal, status.HTTP_503_SERVICE_UNAVAILABLE)
        now = timezone.now()
        # Every check that needs no row, before any transaction opens: the signature,
        # the signer, the deployment, the clock, the document and the screen.
        examined = achilles_results.examine(deployment, body, keyring=keyring, now=now)
        if isinstance(examined, achilles_results.Refusal):
            return self._achilles_refused(deployment, body, examined, status.HTTP_400_BAD_REQUEST)
        refusal = None
        try:
            # The findings, the result row and the decision they move commit together,
            # as on the signed-outcome route: a refresh that fails takes them with it,
            # and the engine's retry of the same envelope is then no replay.
            with transaction.atomic():
                recorded = achilles_results.record(deployment, examined, now=now)
                if isinstance(recorded, achilles_results.Refusal):
                    refusal = recorded
                else:
                    _refresh_stored_decision(deployment)
        except achilles_results.RecordRaced as exc:
            refusal = exc.refusal
        if refusal is not None:
            return self._achilles_refused(deployment, body, refusal, status.HTTP_400_BAD_REQUEST)
        row, findings = recorded
        return Response(
            {
                "recorded": 1,
                "outcome_id": row.outcome_id,
                "scan_id": row.scan_id,
                "release": row.release,
                "scan_status": row.scan_status,
                "evidence_digest": row.evidence_digest,
                "findings": [str(f.uuid) for f in findings],
                "informational": [
                    g for g in row.grading if g["disposition"] == achilles_results.DISPOSITION_INFORMATIONAL
                ],
                "grading": row.grading,
                **achilles_results.reading(row, keyring),
            },
            status=status.HTTP_201_CREATED,
        )

    @staticmethod
    def _achilles_refused(deployment, body, refusal, answer_status):
        """Record ``refusal`` and answer it. The record is written in its own short
        write, after the refused one: a refusal is never undone with the write it
        refused."""
        from . import achilles_results

        recorded = achilles_results.record_refusal(deployment, body, refusal)
        return Response(
            {
                "recorded": 0,
                "refused": {"code": str(refusal.code), "reason": refusal.reason},
                "refusal_recorded": recorded,
            },
            status=answer_status,
        )

    @action(
        detail=True,
        methods=["get"],
        url_path=r"workflows/(?P<workflow>[-a-zA-Z0-9_]{1,200})/approval-in-force",
        # The gate's read credential first; an operator's session after it, so an
        # operator is told 403 -- refused -- rather than 401.
        authentication_classes=[
            gate_approval.GateApprovalAuthentication,
            *api_settings.DEFAULT_AUTHENTICATION_CLASSES,
        ],
        permission_classes=[gate_approval.IsGateApprovalReader],
    )
    def approval_in_force(self, request, uuid=None, workflow=None):
        """The approval of ``workflow`` in force for this deployment, for Achilles' gate
        to read itself at decide time (:mod:`assurance.gate_approval`): the approval
        version's id -- its history row -- and the digest this backend computes for it.
        ``404`` for no approval in force, ``409`` while its history is not level with
        it. ``?include=tools`` adds the approval's tools, each with the contract digest
        it is bound under, sorted -- the set the digest was taken over, from the same
        read (G6); any other ``include`` is ``400`` (``unknown_include``). Without it the
        answer is what it always was. Reads only: nothing is written, and nothing stops
        or starts."""
        tools = gate_approval.include_tools(request.query_params.getlist("include"))
        if tools is None:
            return Response(gate_approval.unknown_include(), status=status.HTTP_400_BAD_REQUEST)
        # Not ``get_object``: the gate's account sees no deployment, and needs none.
        valid = _valid_uuid(uuid)
        deployment = Deployment.objects.filter(uuid=valid).first() if valid else None
        if deployment is None:
            return Response(
                {"error": "no such deployment", "code": gate_approval.NO_APPROVAL_IN_FORCE},
                status=status.HTTP_404_NOT_FOUND,
            )
        code, body = gate_approval.approval_in_force(deployment, workflow, tools=tools)
        return Response(body, status=code)

    def _identity_evidence(self, request, uuid, kind):
        """Record one signed sign-in or delegation record of ``kind``
        (:mod:`assurance.identity_evidence`): the envelope and the document its digest
        names, through :func:`assurance.identity_evidence.ingest`. The row and the
        decision it moves commit together; a refused record records nothing and moves
        nothing."""
        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise ValidationError({"body": "Content-Length is not a number"}) from None
        if declared > identity_evidence.MAX_BODY_BYTES:
            return Response(
                {"error": f"the request is larger than one {kind} record can be"},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
        if (request.content_type or "").split(";")[0].strip().lower() != "application/json":
            return Response(
                {"error": f"an {kind} record is posted as application/json"},
                status=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            )
        # Not ``get_object``: the service account sees no deployment, and needs none.
        valid = _valid_uuid(uuid)
        deployment = Deployment.objects.filter(uuid=valid).first() if valid else None
        if deployment is None:
            return Response({"error": "no such deployment"}, status=status.HTTP_404_NOT_FOUND)
        try:
            envelope, evidence = identity_evidence.read_body(kind, request.data)
        except identity_evidence.BodyRefused as exc:
            raise ValidationError(exc.errors) from None
        try:
            with transaction.atomic():
                row, refusal = identity_evidence.ingest(deployment, kind, envelope, evidence)
                if refusal is None:
                    _refresh_stored_decision(deployment)
        except observed_outcomes.KeyringUnavailable as exc:
            return Response({"error": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        if refusal is not None:
            return Response(
                {"recorded": 0, "refused": [{"index": 0, "reason": refusal.reason}]},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(
            {
                "recorded": 1,
                "kind": row.kind,
                "outcome_id": row.outcome_id,
                "principal": row.principal,
                "witness": row.witness,
                "evidence_digest": row.evidence_digest,
                "evidence_kind": row.kind,
            },
            status=status.HTTP_201_CREATED,
        )

    @action(
        detail=True,
        methods=["post"],
        url_path="authentications",
        # The sign-in collector's credential first; an operator's session after it, so
        # an operator is told 403 -- refused -- rather than 401.
        authentication_classes=[
            identity_evidence.AuthenticationServiceAuthentication,
            *api_settings.DEFAULT_AUTHENTICATION_CLASSES,
        ],
        permission_classes=[identity_evidence.IsAuthenticationService],
        parser_classes=[SafeJSONParser],
    )
    def authentications(self, request, uuid=None):
        """Record one signed sign-in: the outcome the sign-in collector signed, and the
        ``mythos.authentication/v1`` document its digest names -- a person signed in as
        a principal, at an instant, through an identity provider. It proves an
        authority chain's ``authenticated_as`` hop, read at read time.

        ``{"envelope": <DSSE envelope>, "evidence": <document>}``. Refused, with nothing
        recorded: a key not mapped to ``authentication``, an outcome id already
        recorded, an assertion already recorded, a document that is not the one the
        signature names, another deployment, and everything a signed outcome is
        refused for."""
        return self._identity_evidence(request, uuid, identity_evidence.AUTHENTICATION)

    @action(
        detail=True,
        methods=["post"],
        url_path="delegations",
        authentication_classes=[
            identity_evidence.DelegationServiceAuthentication,
            *api_settings.DEFAULT_AUTHENTICATION_CLASSES,
        ],
        permission_classes=[identity_evidence.IsDelegationService],
        parser_classes=[SafeJSONParser],
    )
    def delegations(self, request, uuid=None):
        """Record one signed delegation record: the outcome the grant collector signed,
        and the ``mythos.delegation/v1`` document its digest names -- a principal
        delegated an agent a scope for a window, and whether the grant is revoked. It
        proves an authority chain's ``delegates_to`` hop, read at read time.

        Refused as an authentication record is (a key not mapped to ``delegation``, a
        reused outcome id, a grant state already recorded, a tampered document, another
        deployment). A REVOCATION is never refused for its age or order, or because the
        grant was never recorded here: the revoke happens at the identity provider, and
        its evidence is never dropped for when it arrives."""
        return self._identity_evidence(request, uuid, identity_evidence.DELEGATION)

    #: How many authority chains one POST may append, and how many the read returns.
    #: Chains append forever; the bound is on the request and the page, and the
    #: counts beside the page stay whole.
    AUTHORITY_CHAIN_BATCH_LIMIT = 20
    AUTHORITY_CHAIN_PAGE_SIZE = 100

    @action(detail=True, methods=["get", "post"], url_path="authority-chains")
    def authority_chains(self, request, uuid=None):
        """This exact authority chain produced this effect (:mod:`assurance.authority_chain`).

        POST APPENDS one chain, or ``{"chains": [...]}`` (admin-only -- it writes the
        shared record, and the decision moves with it, in the same transaction). A
        chain is the ordered hops one consequential effect was produced through --
        ``{"workflow", "hops": [{"from": {kind, ref[, version]}, "relation", "to"}],
        "gate_outcome_id"?, "effect_outcome_id"?, "observed_at"?, "source"?, "note"?,
        "envelope"?}`` -- and it is refused only for not being a chain (the shape
        :class:`~assurance.serializers.AuthorityChainSerializer` checks), or for an
        ``envelope`` that does not sign exactly this chain. A hop that is unproven or
        broken is recorded: that is what the record is for. The batch is recorded
        whole or not at all.

        GET returns every recorded chain, newest first, each with every hop's verdict
        (``proven`` and by what, ``unproven`` and why, ``broken`` and why) and whether
        it is the chain in force for its effect; the approval digests in force,
        which is what a chain's policy node names as its ``version``; and every
        effect the approvals cover (:mod:`assurance.consequential`) with its class,
        its status -- covered by a chain in force, MISSING one, of an UNKNOWN class,
        or needing none -- its digest (what the receipt names it by), and what to
        record or declare.

        Beside ``chain-outcomes``, and not folded into it: an outcome is one status
        per workflow, and a chain is the path one effect took. The workflow slug is
        not checked against the approved set, for the reason the outcome route gives:
        a chain serving a workflow nobody approved is what the record must be able to
        hold -- its policy hops read unproven.
        """
        deployment = self.get_object()
        created = False
        if request.method == "POST":
            _require_admin(request)
            payload, single = _rows_from_body(request.data, key="chains", single_allowed=True)
            if isinstance(payload, list) and len(payload) > self.AUTHORITY_CHAIN_BATCH_LIMIT:
                raise ValidationError(
                    {
                        "chains": (
                            f"{len(payload)} chains is more than the {self.AUTHORITY_CHAIN_BATCH_LIMIT} one "
                            "request accepts. Post again with the rest; chains append, so nothing is lost."
                        )
                    }
                )
            serializer = AuthorityChainSerializer(data=payload, many=True)
            if not serializer.is_valid():
                raise ValidationError(serializer.errors[0] if single else serializer.errors)
            now = timezone.now()
            try:
                with transaction.atomic():
                    for position, data in enumerate(serializer.validated_data):
                        try:
                            authority_chain_records.record_chain(deployment, data, actor=request.user, now=now)
                        except authority_chain_records.ChainRefused as refused:
                            raise ValidationError(
                                {"envelope": [str(refused)]} if single else {"chains": {position: {"envelope": [str(refused)]}}}
                            ) from refused
                    _refresh_stored_decision(deployment)
            except observed_outcomes.KeyringUnavailable as exc:
                return Response({"error": str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
            created = True
        receipts: dict = {}
        read = authority_chain_records.read_chains(deployment, with_recorder=True, reconciliations=receipts)
        newest_first = list(reversed(read))
        page = newest_first[: self.AUTHORITY_CHAIN_PAGE_SIZE]
        approvals = {}
        for workflow in deployment.approved_workflows.prefetch_related(
            Prefetch(
                "tool_contract_bindings",
                queryset=ToolContractBinding.objects.filter(released_at__isnull=True),
                to_attr="live_tool_bindings",
            )
        ):
            approvals[workflow.slug] = authority_chain_records.approval_digest(workflow, workflow.live_tool_bindings)
        effects = authority_chain_records.approved_effects(deployment, [r for r in read if r.standing])
        return Response(
            {
                "chains": [authority_chain_records.chain_payload(r, receipts.get(r.row.pk, ())) for r in page],
                "returned": len(page),
                "truncated": len(page) < len(read),
                "page_size": self.AUTHORITY_CHAIN_PAGE_SIZE,
                **authority_chain_records.summary(read),
                "approvals_in_force": approvals,
                "effects": [authority_chain_records.effect_brief(e, str(deployment.uuid)) for e in effects],
                "effect_census": authority_chain_records.effects_summary(effects),
            },
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )

    @action(detail=True, methods=["get"], url_path="ai-bom")
    def ai_bom(self, request, uuid=None):
        """AI-BOM (Phase 1.7): the AI supply-chain bill of materials — every
        component and the providers behind it, each provider fact evidence-graded,
        with a tamper-evident digest. A read — open to any authenticated operator,
        like the rest of the assurance reads — and computed, never stored. An
        exportable artifact for procurement, audit, M&A and security
        questionnaires."""
        assessed = Deployment.objects.prefetch_related("assets__provider__assertions").get(
            pk=self.get_object().pk
        )
        return Response(build_ai_bom(assessed))

    @action(detail=True, methods=["get", "put"], url_path="declared-architecture")
    def declared_architecture(self, request, uuid=None):
        """The customer's DECLARED AI architecture (SPINE Stage 3): the components
        they assert the system is built from, and the live drift against what is
        observed.

        GET returns the declaration plus the drift assessment (open read). PUT
        REPLACES the whole declared set from a list of components, or an object with a
        ``components`` list (admin-only — it mutates the record), and returns the fresh
        declaration and drift. An object without that list is refused (400), never read
        as an empty set: clearing the declaration is said, as ``[]``. Declaring
        an architecture is a separate axis from the running system, so it does not
        move the system fingerprint.

        It does move the DECISION: the declared set is the baseline the coverage
        cap measures against, so a declared component nobody observed holds the
        deployment at AUDIT_INCOMPLETE. The stored decision is refreshed in the
        same transaction as the declaration."""
        deployment = self.get_object()
        if request.method == "PUT":
            _require_admin(request)
            payload, _ = _rows_from_body(request.data, key="components", single_allowed=False)
            serializer = DeclaredComponentSerializer(data=payload, many=True)
            serializer.is_valid(raise_exception=True)
            with transaction.atomic():
                deployment.declared_components.all().delete()
                DeclaredComponent.objects.bulk_create(
                    DeclaredComponent(deployment=deployment, declared_by=request.user, **row)
                    for row in serializer.validated_data
                )
                # Without this the receipt went on saying READY while
                # decision-support, computing live, said AUDIT_INCOMPLETE -- and a
                # dispatch retry fenced on the stored decision pushed under it.
                _refresh_stored_decision(deployment)
        components = deployment.declared_components.all()
        assessed = (
            Deployment.objects.prefetch_related("assets__provider", "declared_components").get(
                pk=deployment.pk
            )
        )
        return Response(
            {
                "declared": DeclaredComponentSerializer(components, many=True).data,
                "drift": assess_bom_drift(assessed),
            }
        )

    @action(detail=True, methods=["get"], url_path="bom-drift")
    def bom_drift(self, request, uuid=None):
        """Declared-vs-observed AI-BOM drift (SPINE Stage 3): where the observed
        supply chain diverges from the declared architecture — undeclared (shadow)
        components and providers, and declared components no longer observed. A
        read, open to any authenticated operator; computed, never stored. Without a
        declared baseline there is no drift to compute, and that is surfaced rather
        than read as a clean bill of materials."""
        assessed = Deployment.objects.prefetch_related("assets__provider", "declared_components").get(
            pk=self.get_object().pk
        )
        return Response(assess_bom_drift(assessed))

    @action(detail=True, methods=["post"], url_path="record-bom-drift")
    def record_bom_drift(self, request, uuid=None):
        """Turn the deployment's current BOM drift into managed findings (SPINE
        Stage 3). Admin-only: it mutates the shared record. Idempotent and
        non-destructive — a re-record opens no duplicate finding, auto-closes a
        finding whose drift has cleared, re-opens a machine-closed one whose drift
        returned, and never overrides a human's disposition. An undeclared component
        also contradicts the AI-BOM claim (recompute claims to reflect it). Returns
        ``{created, updated, reopened, resolved, drift_detected}``.

        The drift findings are findings like any other, so opening or closing one
        moves the decision; it is refreshed in the same transaction as they are."""
        _require_admin(request)
        deployment = self.get_object()
        with transaction.atomic():
            counts = record_bom_drift_findings(deployment)
            _refresh_stored_decision(deployment)
        return Response(counts)

    @action(detail=True, methods=["get"], url_path="compliance")
    def compliance(self, request, uuid=None):
        """Compliance mapping (Phase 2.1): where the deployment's findings land
        against the control frameworks (NIST 800-53, OWASP Top 10, OWASP LLM Top
        10, DoD Zero Trust). A read — open to any authenticated operator, like the
        rest of the assurance reads — and computed, never stored. It is evidence of
        *gaps* (a touched control has an open finding against it), never a
        certificate that a control passes."""
        assessed = Deployment.objects.prefetch_related("findings").get(pk=self.get_object().pk)
        return Response(build_compliance_map(assessed))

    @action(detail=True, methods=["get"], url_path="business-impact")
    def business_impact(self, request, uuid=None):
        """Business-impact map (Phase 2.4): which business-impact *dimensions*
        (financial, regulatory, customer-trust, operational, data-confidentiality,
        safety) the deployment's findings implicate, and how heavily. A read — open
        to any authenticated operator, like the rest of the assurance reads — and
        computed, never stored. It is inferred *potential* exposure from finding
        type and severity, never a realized loss, a dollar figure, or a claim the
        business was harmed. It also attributes exposure to the owner accountable
        for each finding ("whose impact"), grounded in the real ``owner`` FK — a
        finding with no owner rolls up to an explicit unassigned bucket, never a
        guess. It does not attribute to a business *process*: the record carries no
        business-process field."""
        assessed = Deployment.objects.prefetch_related("findings__owner").get(pk=self.get_object().pk)
        return Response(build_business_impact(assessed))

    @action(detail=True, methods=["get"], url_path="vendor-assurance")
    def vendor_assurance(self, request, uuid=None):
        """Third-Party Vendor Assurance: the posture of the vendors the deployment
        depends on — what each asserts, at what evidence strength, which components
        depend on it, an honest gap list, and an ordinal posture band. A read — open
        to any authenticated operator, like the rest of the assurance reads — and
        computed, never stored. It never presents a vendor as secure or compliant: a
        ``vendor_asserted`` claim reads as vendor-asserted, and the band is a concern
        signal derived from the weakest evidence, not a grade."""
        assessed = Deployment.objects.prefetch_related("assets__provider__assertions").get(
            pk=self.get_object().pk
        )
        return Response(assess_vendors(assessed))

    @action(detail=True, methods=["get"], url_path="executive-summary")
    def executive_summary(self, request, uuid=None):
        """Executive summary: the assurance graph rolled up for a leadership reader —
        asset coverage, evidence-strength distribution, finding posture by severity,
        remediation velocity, the standing six-state decision, an ordinal posture and
        assurance-maturity band, and a headline from each sibling assessment. A read —
        open to any authenticated operator, like the rest of the assurance reads — and
        computed, never stored. Every value is a real count, a true ratio of real
        counts, or an ordinal band: there is no dollar figure, ROI amount, or
        realized-loss number anywhere, and nothing claims the system is secure."""
        deployment = self.get_object()
        assessed = (
            Deployment.objects.annotate(**logged_head())
            .prefetch_related(
                "findings__evidence",
                "findings__remediation_events",
                "findings__owner",
                "assets__provider__assertions",
            )
            .select_related("data_boundary")
            .get(pk=deployment.pk)
        )
        # The summary publishes the standing decision: reconciled with its log and
        # the keyring in force first, as the receipt is, so the two cannot
        # disagree. The instance published is the one reconciled: where a row
        # behind its log cannot be written, only that instance holds the decision
        # the log records.
        current_decision(assessed)
        return Response(build_executive_summary(assessed))

    @action(detail=True, methods=["get"], url_path="operational-assurance")
    def operational_assurance(self, request, uuid=None):
        """Operational / continuous-assurance roll-up: the continuous-assurance
        signals tied into one operational-readiness view — evidence freshness vs.
        staleness, the change/drift backlog needing reassessment, remediation
        velocity, the standing six-state decision, and an ordinal readiness band. A
        read — open to any authenticated operator, like the rest of the assurance
        reads — and computed, never stored. It is a REUSE-ONLY roll-up: it reads the
        existing change-intelligence and evidence-expiration signals rather than
        re-deriving them. Every value is a real count, a true ratio of real counts
        (None when there is no basis, never a fake 0%), or an ordinal band: there is
        no dollar figure anywhere, and nothing reads "healthy"/"current"/"secure" as
        an unearned fact — an unassessed or stale deployment reads honestly."""
        deployment = self.get_object()
        assessed = (
            Deployment.objects.annotate(**logged_head())
            .prefetch_related("findings__evidence", "findings__remediation_events")
            .get(pk=deployment.pk)
        )
        current_decision(assessed)  # as the executive summary: see there
        return Response(assess_operational(assessed))

    @action(detail=True, methods=["get"], url_path="operational-risk")
    def operational_risk(self, request, uuid=None):
        """Operational-risk register (Phase 3.9): an honest read of four narrow
        operational-risk classes — unbounded-loop/retry-storm, denial-of-wallet/
        cost-runaway, token-storm, and provider-outage/no-fallback — each tied to a
        safety / cost / deployment-trust concern (the roadmap's narrow scope: not a
        generic metrics dashboard). A read — open to any authenticated operator, like
        the rest of the assurance reads — and computed, never stored. It is a
        REUSE-ONLY assessment: it reads the stored asset/provider graph and the
        deployment's ingested findings, deriving no runtime telemetry.

        It is an honest register, not a green dashboard. Provider-outage and
        retry-storm derive an ordinal risk band from a real structural signal (the
        model-provider dependency graph; the autonomous ``agent`` assets), and every
        class escalates on a direct finding the engine ingested. Where the graph has
        no basis — notably the budget/rate-limit/token-cap controls behind
        denial-of-wallet and token-storm, which live in the engine's execution layer
        — the class reads ``unmapped`` (``risk`` None, never a fabricated ``0``/
        ``0%``), never "no risk"/"safe"/"secure". The overall roll-up is
        weakest-honest: it reflects the worst observed risk and surfaces the unmapped
        classes as open gaps, never as a clean pass."""
        assessed = Deployment.objects.prefetch_related("assets__provider", "findings").get(
            pk=self.get_object().pk
        )
        return Response(assess_operational_risk(assessed))

    @action(detail=True, methods=["get"], url_path="assurance-packs")
    def assurance_packs(self, request, uuid=None):
        """Vertical Assurance Packs (catalog): the code-only catalog of industry
        packs — each naming the control frameworks it emphasizes (the identifiers the
        compliance map already defines), the regulatory regimes it targets, and the
        evidence a buyer in that vertical expects. A read — open to any authenticated
        operator — and static; it does not read the deployment. Apply one to this
        deployment via ``assurance-packs/<pack>``."""
        return Response(list_packs())

    @action(detail=True, methods=["get"], url_path="assurance-packs/(?P<pack>[\\w-]+)")
    def assurance_pack(self, request, uuid=None, pack=None):
        """Apply one vertical assurance pack to this deployment: its compliance
        coverage read through the lens of that pack, by reusing the compliance map and
        filtering to the pack's emphasized frameworks. A read — open to any
        authenticated operator — and computed, never stored. Coverage is honest — a
        touched control is an open gap, never "passed" or "compliant" — and the pack's
        regulatory regimes are carried as context, not computed coverage. An unknown
        pack key is a clean 400, never a guessed pack."""
        assessed = Deployment.objects.prefetch_related("findings").get(pk=self.get_object().pk)
        try:
            return Response(apply_pack(assessed, pack))
        except UnknownPack as exc:
            return Response({"detail": str(exc)}, status=400)

    @action(detail=True, methods=["get"], url_path="assurance-claims")
    def assurance_claims(self, request, uuid=None):
        """The deployment's CURRENT assurance claims (SPINE Phase 1): the
        version-bound, falsifiable statements derived from the assessments, each at
        its honest status and weakest-evidence strength. A read — open to any
        authenticated operator, like the rest of the assurance reads. Only the
        current version of each claim (``valid_to`` null) is returned; superseded
        history is reached through a claim's lifecycle events.

        Query-light: the claims are read in one scoped query with their subject
        asset and human owner joined, so the list is a fixed number of queries."""
        deployment = self.get_object()
        claims = (
            AssuranceClaim.objects.filter(deployment=deployment)
            .current()
            .select_related("deployment", "asset", "human_owner", "superseded_by")
            .order_by("claim_type", "-updated_at")
        )
        from .claim_footing import standings_of

        context = {"claim_standings": standings_of(deployment)}
        return Response(AssuranceClaimSerializer(claims, many=True, context=context).data)

    @action(detail=True, methods=["post"], url_path="recompute-claims")
    def recompute_claims(self, request, uuid=None):
        """Re-derive the deployment's assurance claims from its current state
        (SPINE Phase 1). Admin-only: it mutates the shared record. Idempotent and
        transactional — it creates missing claims, refreshes machine fields in
        place when the system state is unchanged, supersedes a version when the
        system fingerprint has changed, and marks expired claims stale, never
        overwriting a human REVOKED claim. Returns the reconciliation counts
        ``{created, updated, superseded, stale}``."""
        _require_admin(request)
        deployment = self.get_object()
        # The decision is capped by the claims, so a re-derivation that moves one
        # moves the decision -- and the stored one is what the receipt, the bundle
        # and decision-support's revision publish. One transaction: the claims
        # committed first and the refresh ran after, so a reader in between saw
        # the new claims beside the old decision under one revision. It is the
        # transaction that WRITES the claims (``then``): the re-derive is planned
        # outside any transaction, so a stop arriving during it never waits on the
        # evidence it reads (derive_claims).
        try:
            counts = derive_claims(deployment, then=lambda: _refresh_stored_decision(deployment))
        except ClaimsKeptMoving as exc:
            return Response({"detail": str(exc)}, status=409)
        return Response(counts)

    @action(detail=True, methods=["get"], url_path="retest-requirements")
    def retest_requirements(self, request, uuid=None):
        """The deployment's retest requirements (SPINE Phase 2): the durable,
        attributed obligations to re-test a claim whose bound system state has
        changed. A read — open to any authenticated operator, like the rest of the
        assurance reads. Only OPEN obligations by default; ``?all=true`` includes
        the resolved history.

        Query-light: read in one scoped query with the invalidated claim, the
        resolving claim and the actor joined, so the list is a fixed number of
        queries."""
        deployment = self.get_object()
        qs = (
            RetestRequirement.objects.filter(deployment=deployment)
            .select_related("deployment", "claim", "resolving_claim", "actor")
            .order_by("-opened_at")
        )
        if request.query_params.get("all") not in ("true", "1", "yes", "on"):
            qs = qs.filter(resolved_at__isnull=True)
        return Response(RetestRequirementSerializer(qs, many=True).data)

    @action(detail=True, methods=["get"], url_path="decision-support")
    def decision_support(self, request, uuid=None):
        """The deployment's six-state decision WITH why (SPINE Stage 1C): the final
        decision, the finding-based signal and the claim cap that combined into it,
        and exactly which current claims support or undermine it. This is how a READY
        decision is shown to stand only while its supporting claims stay current — a
        contradicted claim holds it at 'needs remediation', a stale/unknown claim or
        an open retest obligation at 'needs more evidence'. A read, open to any
        authenticated operator like the rest of the assurance reads; it computes,
        it does not persist."""
        deployment = self.get_object()
        # Reconciled first: it publishes the stored revision beside a decision it
        # computes live, and after a key rotation those were two different
        # decisions under one revision number -- a fence that fenced nothing.
        current_decision(deployment)
        # No `paused` argument: `decision_support` reads the pause from the row it
        # reads the revision from. Read here, from this instance, it came from
        # before that transaction, and an operator's pause landing in between was
        # published as a live READY under the revision that recorded the pause.
        #
        # Beside it, and no part of it: what the other side of a pair got through and is not
        # closed. It is read after the decision, and it moves nothing.
        #
        # First in the answer, and no part of the decision either: the agreement it is tested under.
        from . import tested_under
        from .handovers import beside

        read = decision_support(deployment)
        return Response({
            "tested_under": tested_under.of(deployment), **read, "got_through_elsewhere": beside.of(deployment)})

    # ---- The histories behind the current-state reads (field guide G10) ----------
    #
    # The approved-workflows, authority-chains and decision-support reads above serve
    # each record as it stands; these serve what it was (assurance.history_reads). The
    # same viewset, so the same authentication and permission classes, and each resolves
    # its deployment through `get_object()` -- the per-user queryset -- before anything
    # else, so a deployment the person cannot read is answered exactly as those reads
    # answer it. GET only: no write is routed here, and nothing here is on a stop path.

    #: How many rows a history read returns, newest first, the rest from ``?offset=``:
    #: the page the chain-outcome and authority-chain reads and a claim's evidence
    #: return.
    HISTORY_PAGE_SIZE = 100
    #: The approval history's page is half that: each version carries up to
    #: ``tool_contract.MAX_TOOLS_PER_WORKFLOW`` tools, each resolved to its binding.
    APPROVAL_HISTORY_PAGE_SIZE = 50
    #: The largest ``?offset=`` a history read takes: a claim's evidence read's bound,
    #: for its reason -- past it the value never reaches the database.
    HISTORY_MAX_OFFSET = 2**31 - 1
    #: The workflow slugs ``?workflow=`` names: the pattern the approval-in-force route
    #: takes a slug in.
    _HISTORY_WORKFLOW = re.compile(r"[-a-zA-Z0-9_]{1,200}")
    #: The longest ``?identifier=`` a tool read takes: the column's own length.
    _HISTORY_IDENTIFIER_MAX = 1024

    def _history_offset(self, request) -> int:
        """``?offset=`` as a history read takes it: plain ASCII digits (no sign, no
        spaces, no separators), at most :attr:`HISTORY_MAX_OFFSET`, default 0. Anything
        else is a 400, as a claim's evidence read answers it."""
        raw = request.query_params.get("offset", "0")
        offset = int(raw) if _PLAIN_DIGITS.fullmatch(raw or "") and len(raw) <= 12 else -1
        if not 0 <= offset <= self.HISTORY_MAX_OFFSET:
            raise ValidationError(
                {
                    "offset": (
                        f"must be a non-negative integer no greater than {self.HISTORY_MAX_OFFSET}, "
                        f"not {raw[:40]!r}."
                    )
                }
            )
        return offset

    def _history_tool_filter(self, request) -> tuple[str | None, str | None]:
        """``?kind=`` and ``?identifier=``, each optional: a registration kind that
        carries a tool contract, and an identifier of at most the column's length."""
        kind = request.query_params.get("kind")
        identifier = request.query_params.get("identifier")
        errors = {}
        if kind is not None and kind not in {str(k) for k in TOOL_KINDS}:
            errors["kind"] = f"must be one of {sorted(str(k) for k in TOOL_KINDS)}, not {kind[:40]!r}."
        if identifier is not None and not 0 < len(identifier) <= self._HISTORY_IDENTIFIER_MAX:
            errors["identifier"] = f"must be 1 to {self._HISTORY_IDENTIFIER_MAX} characters."
        if errors:
            raise ValidationError(errors)
        return kind, identifier

    @action(detail=True, methods=["get"], url_path="approval-history")
    def approval_history(self, request, uuid=None):
        """Every recorded version of the deployment's workflow approvals, newest first
        (:func:`assurance.history_reads.approval_history`): the workflow, its digest
        (``null`` once withdrawn), from when and until when it was in force, and every
        tool it bound with the contract digest each was bound under and the binding's
        ``bound_at``, ``bound_by``, ``released_at`` and invalidation where one is on
        record. ``?workflow=<slug>`` narrows it to one approval; ``?offset=`` pages it.

        The person's read of what the gate's approval-in-force route answers Achilles
        with one version of. That route is unchanged and is still the gate's alone.
        Who declared each version is served as recorded (``declared_by``; ``null`` where
        nobody is on record)."""
        deployment = self.get_object()
        offset = self._history_offset(request)
        workflow = request.query_params.get("workflow")
        if workflow is not None and not self._HISTORY_WORKFLOW.fullmatch(workflow):
            raise ValidationError({"workflow": "must be a workflow slug: letters, digits, '-' and '_', at most 200."})
        return Response(
            history_reads.approval_history(
                deployment, workflow=workflow, offset=offset, page_size=self.APPROVAL_HISTORY_PAGE_SIZE
            )
        )

    @action(detail=True, methods=["get"], url_path="tool-contracts")
    def tool_contracts(self, request, uuid=None):
        """Every tool contract recorded for the deployment, newest first
        (:func:`assurance.history_reads.tool_contract_history`): the registration, its
        digest and canonical descriptor, when it was recorded and superseded, the
        registration's contract in force now (``null`` for a tool no longer registered)
        and whether this is it -- for every tool, whether or not an approval binds it.
        ``?kind=`` and ``?identifier=`` narrow it to one registration; ``?offset=``
        pages it."""
        deployment = self.get_object()
        offset = self._history_offset(request)
        kind, identifier = self._history_tool_filter(request)
        return Response(
            history_reads.tool_contract_history(
                deployment, kind=kind, identifier=identifier, offset=offset, page_size=self.HISTORY_PAGE_SIZE
            )
        )

    @action(detail=True, methods=["get"], url_path="tool-contract-bindings")
    def tool_contract_bindings(self, request, uuid=None):
        """Every binding of an approval or a claim to a tool contract on the deployment,
        live, released and invalidated alike, newest first
        (:func:`assurance.history_reads.tool_contract_bindings`): what it binds, the
        digest it was bound under and the one in force, whether it is live and
        superseded, who bound it and when, when it was released, and when and why the
        invalidation engine first found it superseded. ``?kind=`` and ``?identifier=``
        narrow it to one registration; ``?offset=`` pages it."""
        deployment = self.get_object()
        offset = self._history_offset(request)
        kind, identifier = self._history_tool_filter(request)
        return Response(
            history_reads.tool_contract_bindings(
                deployment, kind=kind, identifier=identifier, offset=offset, page_size=self.HISTORY_PAGE_SIZE
            )
        )

    @action(detail=True, methods=["get"], url_path="decision-history")
    def decision_history(self, request, uuid=None):
        """Every accepted change of the deployment's decision, newest first by revision
        (:func:`assurance.history_reads.decision_history`): from what, to what, on what
        basis, when, and whether a downstream consumer confirmed it. The transition log
        as it stands: it reconciles, recomputes and repairs nothing, and the decision in
        force stays decision-support's to publish. ``?offset=`` pages it."""
        deployment = self.get_object()
        offset = self._history_offset(request)
        return Response(history_reads.decision_history(deployment, offset=offset, page_size=self.HISTORY_PAGE_SIZE))

    # ---- The graph's edge history, and one chain with what it was read against ------
    #
    # What one deployment could reach as of an instant, every change of one edge, and
    # one recorded chain with the components and history rows its hops were read
    # against (assurance.edge_history_reads, assurance.authority_chain_records). GET
    # only, through `get_object()` first, like the histories above: same sign-in, same
    # scope, and a deployment or chain the person cannot read answers as an unknown one
    # does. Each module is imported in its read, so nothing of it loads for a stop.

    @action(detail=True, methods=["get"], url_path="edge-history", url_name="edge-history")
    def edge_history(self, request, uuid=None):
        """Every edge of the deployment's graph history in force at ``?at=`` (exactly
        one full ISO-8601 instant with an offset): the row each rests on, its kind,
        source and target, and the names its nodes had then, from the ``component``
        rows in force then only (``null`` where none was). ``begun`` says from when the
        history covers the deployment (``null``: never); an instant before it is
        ``covered: false`` with ``edges: null``. ``?offset=`` pages it."""
        from . import edge_history_reads

        deployment = self.get_object()
        try:
            instant = edge_history_reads.requested_instant(request.query_params)
        except edge_history_reads.Refused as refused:
            return Response(refused.body, status=status.HTTP_400_BAD_REQUEST)
        offset = self._history_offset(request)
        return Response(edge_history_reads.edges_at(deployment, instant, offset=offset))

    @action(detail=True, methods=["get"], url_path="edge-history/changes", url_name="edge-history-changes")
    def edge_history_changes(self, request, uuid=None):
        """Every recorded change of one edge (``?kind=``, ``?source=``, ``?target=``,
        each exactly once), oldest first: the row, whether it put the edge in force or
        took it out, and when the platform noticed. ``?offset=`` pages it."""
        from . import edge_history_reads

        deployment = self.get_object()
        try:
            kind, source, target = edge_history_reads.requested_edge(request.query_params)
        except edge_history_reads.Refused as refused:
            return Response(refused.body, status=status.HTTP_400_BAD_REQUEST)
        offset = self._history_offset(request)
        return Response(edge_history_reads.edge_changes(deployment, kind, source, target, offset=offset))

    @action(
        detail=True,
        methods=["get"],
        url_path=r"authority-chains/(?P<chain>[^/.]+)",
        url_name="authority-chain",
    )
    def authority_chain(self, request, uuid=None, chain=None):
        """One recorded chain, as the authority-chains read serves it, and what its hops
        were read against, as the rule read it: ``dispatch_at``, per hop ``resolved``
        (the uuid each end resolved to, ``null`` where none) and per reading the edge
        history rows it rests on (``record``, ``records``). A chain of another
        deployment, or none, is answered 404 alike."""
        from rest_framework.exceptions import NotFound

        from .models import AuthorityChain

        deployment = self.get_object()
        unknown = NotFound("No authority chain matches the given query.")
        try:
            wanted = uuidlib.UUID(chain)
        except (TypeError, ValueError):
            raise unknown from None
        if not AuthorityChain.objects.filter(deployment=deployment, uuid=wanted).exists():
            raise unknown
        receipts: dict = {}
        cited: dict = {}
        read = authority_chain_records.read_chains(
            deployment, with_recorder=True, reconciliations=receipts, read_against=cited
        )
        found = next((r for r in read if r.row.uuid == wanted), None)
        if found is None:
            raise unknown
        return Response(
            authority_chain_records.chain_detail_payload(found, cited[found.row.pk], receipts.get(found.row.pk, ()))
        )

    #: An outcome's id, as every signed outcome is given one.
    _OUTCOME_ID = re.compile(r"[0-9a-f]{32}")

    @action(
        detail=True,
        methods=["get"],
        url_path=r"chain-outcomes/(?P<outcome>[^/.]+)/citing-chains",
        url_name="citing-chains",
    )
    def citing_chains(self, request, uuid=None, outcome=None):
        """The recorded chains that cite one observed effect, by the effect's
        ``outcome_id``, newest first and at most ``AUTHORITY_CHAIN_PAGE_SIZE``
        (:func:`assurance.authority_chain_records.citing_chains`), with the whole counts.
        ``effect_recorded`` says whether this deployment holds that id as an observed
        effect: an unknown id and another deployment's are answered alike. An id that is
        not one, and any parameter, is a ``400`` with a ``code``: neither is read as
        "none". A path of its own, not a filter on the chains read, which ignores a
        parameter it does not know and would answer every chain."""
        deployment = self.get_object()
        unknown = sorted(set(request.query_params) - outcome_pages.read_by_the_framework(request))
        if unknown:
            names = [name[: outcome_pages.MAX_NAME_CHARS] for name in unknown[: outcome_pages.MAX_NAMES]]
            return Response(
                {
                    "error": "this read takes no parameters, and does not know " + ", ".join(map(repr, names)),
                    "code": outcome_pages.UNKNOWN_PARAMETER,
                    "parameters": names,
                    "unknown_count": len(unknown),
                },
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not self._OUTCOME_ID.fullmatch(outcome or ""):
            return Response(
                {"error": "an outcome's id is 32 lowercase hex digits", "code": "bad_outcome_id"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(
            authority_chain_records.citing_chains(deployment, outcome, page_size=self.AUTHORITY_CHAIN_PAGE_SIZE)
        )

    #: How many incidents one recovery-records read returns, the rest from ``?offset=``:
    #: each carries every step of its recovery record.
    RECOVERY_PAGE_SIZE = 50

    @action(detail=True, methods=["get"], url_path="recovery-records", url_name="recovery-records")
    def recovery_records_view(self, request, uuid=None):
        """The deployment's recovery records (SPINE SP-1, :mod:`assurance.recovery_record`):
        each incident -- a finding with a recovery record -- with every step oldest first,
        each step's conditions with their witnesses, its gaps, restrictions and release,
        its residual uncertainty with the sources of each item, and the scope revision it
        was derived under beside the incident's current one (SP-3); and the eight recovery
        gates (:mod:`assurance.recovery_gates`). The deployment is
        read through ``get_object()``, the per-user queryset, so a deployment the person
        cannot read is answered as every other deployment read answers it. ``?offset=``
        pages the incidents. A read: it records, derives and repairs nothing."""
        deployment = self.get_object()
        offset = self._history_offset(request)
        return Response(
            recovery_record.deployment_records(deployment, offset=offset, page_size=self.RECOVERY_PAGE_SIZE)
        )

    @action(detail=True, methods=["get"], url_path="coverage-manifest")
    def coverage_manifest_view(self, request, uuid=None):
        """What was assessed, and what was not (Phase 2 item 1).

        Three tallies -- Expected (declared) / Observed (discovered) / Assessed
        (actually tested) -- with the specific entities behind each gap named. The
        question a finding count cannot answer: every fact gathered can be genuine
        and the assessment still be short, and a decision computed only from what
        was inspected reads READY because everything inspected looked good.

        Three verdicts, not two: COMPLETE, INCOMPLETE, and UNDECLARED for a
        deployment with no declared baseline -- there is nothing to be short of, and
        calling that complete would turn a missing declaration into a clean bill.

        ``connections`` are the routes into the deployment and its suppliers' ways in. One
        that is known and not looked at makes the verdict served here incomplete;
        ``verdict_without_connections`` is what components and checks alone come to, which
        is what the decision is computed from.

        ``copies`` stands beside them and enters no verdict: which copies of a planted
        value were read, and which hold more than a rule gives.

        A read, like the other assurance reads; it computes and persists nothing."""
        deployment = self.get_object()
        manifest = with_connections(coverage_manifest(deployment), connections_section(deployment))
        return Response({**manifest, "copies": copies_section(deployment)})

    @action(detail=True, methods=["get"], url_path="watched")
    def watched(self, request, uuid=None):
        """Until when each kind of record about this deployment arrived
        (:mod:`assurance.watched`): gate decisions, carried-out actions, sign-ins, rights
        given, scans, assistant tests and retests, and for an admin or an analyst whether the
        engines still ask for their commands.

        It judges nothing: a kind that has gone quiet is shown with its last instant, and
        whether it should have arrived since is not known here. A read; it writes nothing."""
        from .watched import watched as until_when

        return Response(until_when(
            self.get_object(), engines=IsAdminOrAnalyst().has_permission(request, self)
        ))

    # ---- Who was watching (assurance.watching) --------------------------------------
    #
    # What a person said should be heard, what was heard, and the last hours of each
    # deployment. Nothing of it is on a stop's path, and no decision reads it. Each module
    # is imported in its action, so nothing of it loads for a stop.

    @action(
        detail=True, methods=["get", "post"], url_path="expected-watchers", url_name="expected-watchers",
        parser_classes=[SafeJSONParser],
    )
    def expected_watchers(self, request, uuid=None):
        """Which watchers of this deployment should be heard, and how often (:mod:`assurance.watching.expected`).

        POST ``{"watchers": [{"watcher": "sign_in", "every_minutes": 60}]}``: the whole list,
        from now on. Admin-only, as every change of a deployment is. Append-only: the newest
        counts, and who said it and when is kept. GET: the newest and those before it."""
        from .watching import expected

        deployment = self.get_object()
        if request.method == "GET":
            return Response(expected.listing(deployment))
        _require_admin(request)
        expected.say(deployment, request.data, by=request.user)
        return Response(expected.listing(deployment), status=status.HTTP_201_CREATED)

    @action(detail=True, methods=["get"], url_path="last-hours", url_name="last-hours")
    def last_hours(self, request, uuid=None):
        """The last hours of this one deployment, in the form of the route for all of them."""
        return self._last_hours(request, self.get_queryset().filter(pk=self.get_object().pk))

    @action(detail=False, methods=["get"], url_path="last-hours", url_name="all-last-hours")
    def all_last_hours(self, request):
        """The last hours of every deployment the caller may read (:mod:`assurance.watching.last_hours`):
        its state, since when, and its changes; each watcher as heard, not heard though
        expected, or not expected; and what waits for a person. ``?hours=`` 1 to 168, 24
        unless said. At most a hundred deployments, the paused ones first, and ``cut`` says
        whether more were left out."""
        return self._last_hours(request, self.get_queryset())

    def _last_hours(self, request, deployments):
        from .watching import last_hours

        said = request.query_params.get("hours", str(last_hours.HOURS))
        if len(said) > 3 or not _PLAIN_DIGITS.fullmatch(said) or not 1 <= int(said) <= last_hours.HOURS_AT_MOST:
            raise ValidationError({"hours": f"a whole number from 1 to {last_hours.HOURS_AT_MOST}"})
        return Response(last_hours.last_hours(deployments, int(said)))

    @action(detail=True, methods=["get"], url_path="revalidation-plan")
    def revalidation_plan(self, request, uuid=None):
        """The minimal revalidation plan (SPINE Stage 1D): for each current claim
        that a change invalidated (an open retest obligation), that expired (STALE),
        or that the state contradicts, the exact Athena reassessment and Achilles
        capability areas to re-run — and everything that stays current and need not
        be re-run. This is 'what must re-run because of this change', not 'run the
        whole assessment again'. A read, open to any authenticated operator; pure
        and deterministic."""
        deployment = (
            Deployment.objects.prefetch_related("assets__provider__assertions")
            .select_related("data_boundary")
            .get(pk=self.get_object().pk)
        )
        return Response(plan_revalidation(deployment))

    @action(detail=True, methods=["post"], url_path="check-invalidations")
    def check_invalidations(self, request, uuid=None):
        """Run the invalidation engine over the deployment (SPINE Phase 2).
        Admin-only: it mutates the shared record (opens/resolves obligations, marks
        drifted claims stale). Idempotent and transactional — a re-run opens no
        duplicate obligation.

        For each current claim whose bound system state has drifted it opens a
        retest obligation (attributed) and moves the claim away from a pass to
        stale, and it resolves any obligation a prior rebinding re-derivation has
        already satisfied — never inventing an "invalid but passing" state. Returns
        the counts ``{invalidated, retests_opened, retests_resolved}``.

        A stale claim and an open obligation each cap the decision, so the stored
        decision is refreshed in the same transaction as the check.

        And every declared latent condition, attributed to whoever asked: the named
        preconditions are the other half of "what invalidates a claim". Evaluated
        BEFORE that transaction and outside it -- each condition read with no lock
        held, each outcome written in its own short transaction -- so the check's
        own transaction reads what fired and no stop waits on the evaluation."""
        _require_admin(request)
        deployment = self.get_object()
        # The refresh the transaction below makes brings the decision current.
        fired = fire_due_conditions(deployment, actor=request.user, schedule_refresh=False)
        with transaction.atomic():
            counts = run_invalidation_check(deployment, actor=request.user)
            counts["conditions_fired"] = fired
            _refresh_stored_decision(deployment)
        return Response(counts)

    @action(detail=True, methods=["get"], url_path="latent-conditions")
    def latent_conditions(self, request, uuid=None):
        """What is watched for on this deployment (Phase 2 item 9): every declared
        latent condition, and three counts never blended -- watching, fired, and
        coverage lost -- plus the conditions on a claim nothing evaluates any more.
        A read; pending is not an all-clear, and the payload says so."""
        return Response(latent_posture(self.get_object()))


class ClaimViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    """Read access to the assurance claims system of record, scoped like findings:
    a privileged operator sees every claim; another authenticated user sees only
    claims on a deployment they own. Claims are never hand-created or hand-edited
    here — they are machine-derived and moved only through the attributed,
    evidence-gated transition action below, so an illegal or dishonest state can
    never slip in via a raw write."""

    serializer_class = AssuranceClaimSerializer
    permission_classes = [permissions.IsAuthenticated]
    lookup_field = "uuid"
    http_method_names = ["get", "post", "head", "options"]

    #: The most evidence objects one read of a claim's evidence returns. Anything
    #: may be recorded against a claim, so the read is bounded and says so -- as
    #: the chain-outcome and approved-workflow reads are -- with the whole count
    #: beside the page and ``?offset=`` for the rest.
    EVIDENCE_PAGE_SIZE = 100
    #: The largest ``?offset=`` the evidence read takes. Past it the value never
    #: reaches the database: an offset past 2**63 raised IntegrityError there (a 500).
    EVIDENCE_MAX_OFFSET = 2**31 - 1

    def _scoped_claims(self):
        qs = AssuranceClaim.objects.all()
        user = self.request.user
        if not _is_privileged(user):
            qs = qs.filter(deployment__owner=user)
        return qs

    def get_object(self):
        """Look a claim up by uuid within the caller's scope, across ALL versions —
        a detail read or a lifecycle event of a superseded version is still
        reachable, unlike the list which defaults to current versions only.

        A route a stop is made on (safety.stops: the transition, which revokes and
        contradicts) loads the claim alone. The joins are for what a read serializes,
        and each is a read of another table: the asset join was in the take-down's own
        query, so an asset table that could not be read dropped a revoke behind a 500.
        """
        qs = self._scoped_claims()
        if view_name(self.request) not in STOP_ROUTES:
            qs = qs.select_related("deployment", "asset", "human_owner", "superseded_by")
        obj = get_object_or_404(qs, uuid=self.kwargs["uuid"])
        self.check_object_permissions(self.request, obj)
        return obj

    def get_queryset(self):
        # The serializer reads deployment.uuid, asset.uuid/name, owner.username and
        # superseded_by.uuid; select_related them so the list is a fixed number of
        # queries, not O(n).
        qs = self._scoped_claims().select_related(
            "deployment", "asset", "human_owner", "superseded_by"
        )
        deployment = self.request.query_params.get("deployment")
        if deployment:
            valid = _valid_uuid(deployment)
            qs = qs.filter(deployment__uuid=valid) if valid else qs.none()
        claim_type = self.request.query_params.get("claim_type")
        if claim_type:
            qs = qs.filter(claim_type=claim_type)
        status_q = self.request.query_params.get("status")
        if status_q:
            qs = qs.filter(status=status_q)
        # Default to the current version of each claim; ?all=true includes history.
        # Current means believed now AND effective now, so a retroactive claim is
        # history here even though Mythos still believes it -- it is about a window
        # that has closed, and a caller asking for "the current claims" is asking
        # about now.
        if self.request.query_params.get("all") not in ("true", "1", "yes", "on"):
            qs = qs.current()
        return qs

    @action(detail=True, methods=["get"], url_path="events")
    def events(self, request, uuid=None):
        """The claim's attributed lifecycle history (SPINE): every status change,
        who made it, from where to where, and why. A read — open to any operator
        who can see the claim."""
        claim = self.get_object()
        events = claim.events.select_related("actor", "carried_from").all()
        return Response(ClaimEventSerializer(events, many=True).data)

    @action(detail=True, methods=["get"], url_path="evidence")
    def evidence(self, request, uuid=None):
        """The evidence objects recorded against this claim's identity (issue #333),
        each with its ten record areas, and the stored evidence audit of the version
        asked for: its verdict -- ``insufficient_evidence`` among them, as itself --
        and how each item was weighed. Recorded is not load-bearing. A read, open to
        any operator who can see the claim.

        Bounded: the newest ``EVIDENCE_PAGE_SIZE`` items from ``?offset=`` (default
        0), with ``evidence_count`` the whole count, ``returned``, ``truncated`` and
        ``page_size`` beside them. An offset that is not plain ASCII digits (no sign,
        no spaces, no separators) no greater than ``EVIDENCE_MAX_OFFSET`` is a 400.

        The stored audit is served marked ``audit_current`` (and, where False, why):
        a stop writes the claim's status without re-running it, and an audit taken
        while the claim read something else is never served as its verdict
        (:func:`assurance.evidence_audit.served_audit`)."""
        from .evidence_audit import current_verdict, evidence_for, served_audit, stored_weighing

        raw = request.query_params.get("offset", "0")
        offset = int(raw) if _PLAIN_DIGITS.fullmatch(raw or "") and len(raw) <= 12 else -1
        if not 0 <= offset <= self.EVIDENCE_MAX_OFFSET:
            return Response(
                {"detail": f"offset must be a non-negative integer no greater than "
                           f"{self.EVIDENCE_MAX_OFFSET}, not {raw[:40]!r}."},
                status=400,
            )
        claim = self.get_object()
        recorded = evidence_for(claim).order_by("-created_at", "-pk")
        total = recorded.count()
        page = list(
            recorded.select_related("superseded_by", "invalidated_by")[offset: offset + self.EVIDENCE_PAGE_SIZE]
        )
        audit = served_audit(claim)
        # How the stored audit weighed each item on this page, from the whole
        # weighing kept beside the bounded summary the claim serves.
        weighing = stored_weighing(claim)
        return Response(
            {
                "claim": str(claim.uuid),
                "evidence_verdict": current_verdict(claim),
                "evidence_audit": audit,
                "evidence": ClaimEvidenceSerializer(
                    page, many=True, context={"audit": audit, "weighing": weighing or {}}
                ).data,
                "evidence_count": total,
                "returned": len(page),
                "truncated": offset + len(page) < total,
                "page_size": self.EVIDENCE_PAGE_SIZE,
                "offset": offset,
            }
        )

    @action(detail=True, methods=["post"], url_path="transition")
    def transition(self, request, uuid=None):
        """Move the claim along its lifecycle. Admin-only — it mutates the shared
        record — and every move is attributed to the caller.

        Body: ``{"to_status": <status>, "note": <optional>}``. An unknown status, an
        illegal jump, a machine-only target (stale/superseded), or an attempt to
        verify a claim whose evidence is not configuration/technically verified (or
        that rests on vendor assertions) is rejected with a clean 400, never
        silently coerced. The move writes a ``ClaimEvent`` and changes only
        ``status`` (and ``verified_at`` on a move to verified)."""
        _require_admin(request)
        claim = self.get_object()
        to_status = request.data.get("to_status")
        if to_status not in AssuranceClaim.ClaimStatus.values:
            return Response({"detail": f"Unknown claim status: {to_status!r}."}, status=400)
        note = request.data.get("note", "")
        decided = {}
        try:
            # A claim an operator contradicts caps the decision. Without the
            # refresh, decision-support computed the capped decision live under the
            # SAME revision the receipt was still publishing READY under: one
            # revision, two decisions. And in the same transaction as the move, or
            # a reader between the two commits saw exactly that.
            #
            # A revoke is a stop, and its response waited on the after-commit
            # backstop the claim's write scheduled -- the carry, every watch on the
            # deployment evaluated (up to ten seconds), the route noted: 0.7 s with
            # 5,000 watches. It schedules none. A revoke changes nothing a watch
            # reads, the carry and the route are brought current by the next refresh
            # of any other write, and the decision the revoke moves is recomputed in
            # its own transaction here, so it is current when the revoke commits.
            # A contradiction takes a READY down as a revoke does, and waits on no hook
            # either. And neither waits on the recompute succeeding (`_take_down`).
            #
            # The claim is decided from its row as committed when the move is
            # written (apply_claim_transition re-reads it under the write lock), not
            # from the read above: a stop always lands -- on the current version when
            # it was addressed to a superseded one -- and a person's move read before
            # a stop or a supersession committed is a 409, never written over it.
            if to_status in (AssuranceClaim.ClaimStatus.REVOKED, AssuranceClaim.ClaimStatus.CONTRADICTED):
                event, decided = _take_down(claim, to_status, actor=request.user, note=note)
            else:
                # Every other move keeps the one transaction: a move that can lift the
                # decision does not commit without the decision recomputed, and one
                # that fails leaves nothing half-done for the person to retry.
                with transaction.atomic():
                    event = apply_claim_transition(claim, to_status, actor=request.user, note=note)
                    _refresh_stored_decision(claim.deployment)
        except ClaimChanged as exc:
            return Response({"detail": str(exc)}, status=409)
        except IllegalClaimTransition as exc:
            return Response({"detail": str(exc)}, status=400)
        moved = event.claim
        return Response(
            {
                "status": moved.status,
                "status_label": moved.get_status_display(),
                "event": ClaimEventSerializer(event).data,
                **decided,
            }
        )

    @action(detail=True, methods=["post"], url_path="latent-conditions")
    def declare_latent_condition(self, request, uuid=None):
        """Declare the exact future change that would falsify this claim (Phase 2
        item 9). Admin-only, attributed to the caller.

        Body: ``{"kind", "subject", "description", "expected"?}`` -- ``kind`` one of
        the closed vocabulary of :class:`LatentCondition.Kind`. Refused with a 400
        naming why (:func:`assurance.latent.declare_condition`): a condition that
        already holds is a present fact, not a latent one, and one nothing can read
        today cannot be called latent. Declared only on the claim's current,
        unrevoked version: nothing evaluates a condition on any other.

        From then on it is evaluated whenever the deployment's decision is brought
        current -- after every write to what the decision reads commits, scan
        ingest, the admin, the invalidation check -- and on every write to the data
        boundary or a provider profile it names. The instant it holds, the claim
        goes STALE and a retest opens whose reason names it.

        The same watch already live on this claim is refused with a 409 naming the
        one in force; one that was withdrawn can be declared again."""
        _require_admin(request)
        claim = self.get_object()
        if claim.valid_to is not None or claim.status == AssuranceClaim.ClaimStatus.REVOKED:
            return Response(
                {"detail": "Declare a latent condition on the claim's current, unrevoked version; "
                           "nothing evaluates a condition declared on any other."},
                status=400,
            )
        body = request.data if isinstance(request.data, dict) else {}
        try:
            condition = declare_condition(
                claim,
                kind=str(body.get("kind") or ""),
                subject=str(body.get("subject") or ""),
                description=str(body.get("description") or ""),
                expected=str(body.get("expected") or ""),
                declared_by=request.user,
            )
        except LatentConditionDuplicate as exc:
            existing = exc.existing
            return Response(
                {"detail": str(exc), "existing": condition_view(existing) if existing is not None else None},
                status=409,
            )
        except LatentConditionRefused as exc:
            return Response({"detail": str(exc)}, status=400)
        return Response(condition_view(condition), status=201)

    @action(
        detail=True,
        methods=["post"],
        url_path=r"latent-conditions/(?P<condition_uuid>[^/.]+)/withdraw",
    )
    def withdraw_latent_condition(self, request, uuid=None, condition_uuid=None):
        """Stop watching a declared condition, visibly: kept as WITHDRAWN with who
        withdrew it, when, and the caller's note, never deleted. Admin-only.

        A FIRED condition can be withdrawn: that is a person accepting the state it
        fired on, so it needs a ``note`` saying why (400 without one). It releases
        the hold the condition had on its claim, and the retest it opened is then
        resolved the ordinary way, by the next re-derivation. What was observed when
        it fired is kept. Only an already-withdrawn condition is refused (409).

        Withdrawing a condition nobody could read lifts the cap it put on the
        decision, so the stored decision is refreshed in the same transaction."""
        _require_admin(request)
        claim = self.get_object()
        valid = _valid_uuid(condition_uuid)
        condition = (
            LatentCondition.objects.filter(claim=claim, uuid=valid).first()
            if valid
            else None
        )
        if condition is None:
            return Response({"detail": "No such latent condition on this claim."}, status=404)
        if condition.state == LatentCondition.State.WITHDRAWN:
            return Response(
                {"detail": "This condition is already withdrawn; a withdrawal is recorded once."},
                status=409,
            )
        body = request.data if isinstance(request.data, dict) else {}
        note = str(body.get("note") or "").strip()
        if condition.state == LatentCondition.State.FIRED and not note:
            return Response(
                {"detail": "This condition fired: withdrawing it accepts the state it fired on "
                           f"({condition.fired_observation}). Say why in 'note'."},
                status=400,
            )
        with transaction.atomic():
            withdraw_condition(condition, note=note, withdrawn_by=request.user)
            _refresh_stored_decision(claim.deployment)
        return Response(condition_view(condition))


class RetestRequirementViewSet(
    mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet
):
    """Read access to the retest-obligation system of record (SPINE Phase 2),
    scoped like claims: a privileged operator sees every obligation; another
    authenticated user sees only obligations on a deployment they own.

    Obligations are never hand-created or hand-edited here — they are opened by the
    invalidation engine and resolved by a rebinding re-derivation, so a dishonest
    or unattributed state can never slip in via a raw write. Reads default to the
    OPEN obligations; ``?all=true`` includes resolved history, and ``?status=`` can
    ask for ``open`` / ``resolved`` explicitly."""

    serializer_class = RetestRequirementSerializer
    permission_classes = [permissions.IsAuthenticated]
    lookup_field = "uuid"

    def get_queryset(self):
        # The serializer reads deployment.uuid, claim.uuid/claim_type,
        # resolving_claim.uuid and actor.username; select_related them so the list
        # is a fixed number of queries, not O(n).
        qs = RetestRequirement.objects.select_related(
            "deployment", "claim", "resolving_claim", "actor"
        ).all()
        user = self.request.user
        if not _is_privileged(user):
            qs = qs.filter(deployment__owner=user)
        deployment = self.request.query_params.get("deployment")
        if deployment:
            valid = _valid_uuid(deployment)
            qs = qs.filter(deployment__uuid=valid) if valid else qs.none()
        claim = self.request.query_params.get("claim")
        if claim:
            valid = _valid_uuid(claim)
            qs = qs.filter(claim__uuid=valid) if valid else qs.none()
        status_q = self.request.query_params.get("status")
        if status_q == "open":
            qs = qs.filter(resolved_at__isnull=True)
        elif status_q == "resolved":
            qs = qs.filter(resolved_at__isnull=False)
        # Default to the OPEN obligations; ?all=true includes resolved history.
        elif self.request.query_params.get("all") not in ("true", "1", "yes", "on"):
            qs = qs.filter(resolved_at__isnull=True)
        return qs


class FindingViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.UpdateModelMixin,  # PATCH: status / owner / business_impact only
    viewsets.GenericViewSet,
):
    serializer_class = FindingSerializer
    permission_classes = [permissions.IsAuthenticated]
    lookup_field = "uuid"
    # POST is enabled only for the remediation @actions below; without a
    # CreateModelMixin there is no create route, so the collection still 405s.
    http_method_names = ["get", "post", "patch", "head", "options"]

    def update(self, request, *args, **kwargs):
        # PATCH (status/owner/business_impact) mutates the record → admin-only.
        # The remediation workflow (remediation_state / assignee) is NOT patchable
        # here: it moves only through the attributed, state-machine-checked actions
        # below, so an illegal jump or an unattributed change can never slip in via
        # a raw field write.
        _require_admin(request)
        return super().update(request, *args, **kwargs)

    def perform_update(self, serializer):
        # `status` is a decision input: re-opening a critical finding makes the
        # deployment NOT_RECOMMENDED, closing the last one lifts it. The PATCH
        # used to write the status and leave the stored decision alone, so the
        # receipt could read READY with a critical finding open while
        # decision-support, computing live, said otherwise. The finding and the
        # decision it moves commit together.
        # A close of a retest-required finding with no complete closure evidence is
        # refused by the save itself (assurance.retest_closure); the row is left as
        # it was and the caller is told which fixture class or pattern is missing.
        try:
            with transaction.atomic(), changed_by(self.request.user):
                finding = serializer.save()
                _refresh_stored_decision(finding.deployment)
        except ClosureRefused as exc:
            raise ValidationError({"status": exc.reasons}) from exc

    @action(
        detail=True,
        methods=["post"],
        url_path="closure-evidence",
        # The engine service's credential first; an operator's session after it, so
        # an operator is told 403 -- refused -- rather than 401.
        authentication_classes=[
            evidence_route.EngineServiceAuthentication,
            *api_settings.DEFAULT_AUTHENTICATION_CLASSES,
        ],
        permission_classes=[evidence_route.IsEngineService],
        parser_classes=[SafeJSONParser],
    )
    def closure_evidence(self, request, uuid=None):
        """Record one retest run's evidence document against this finding (Phase 6
        item 3, A1): the engine service's route, and the only caller of
        :func:`~assurance.retest_closure.record_closure_evidence`. See
        :mod:`assurance.closure_evidence` for who may call it and exactly what it
        takes.

        Closes nothing. The record is evidence a later close is judged on, by the
        gate, as every close is; the answer says what the replay came to
        (``result``: ``verified_closed`` only when everything the gate reads in the
        document carries a closure) and the finding's closure standing now. A
        document that cannot be read whole is refused, and nothing is stored."""
        # The DECLARED length, before the body is read (as the signed-outcome route
        # does): the route's own 413 for every size, never Django's generic 400.
        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise ValidationError({"body": "Content-Length is not a number"}) from None
        if declared > evidence_route.MAX_BODY_BYTES:
            return Response(
                {"error": f"the body is larger than this route reads ({evidence_route.MAX_BODY_BYTES} bytes)"},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
        if (request.content_type or "").split(";")[0].strip().lower() != "application/json":
            return Response(
                {"error": "closure evidence is posted as application/json"},
                status=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            )
        # Not ``get_object``: the service account sees no deployment's findings, and
        # needs none -- it names one finding by its uuid, and records against it.
        valid = _valid_uuid(uuid)
        finding = Finding.objects.filter(uuid=valid).first() if valid else None
        if finding is None:
            return Response({"error": "no such finding"}, status=status.HTTP_404_NOT_FOUND)
        try:
            document, digest = evidence_route.read_body(request.data, finding=finding)
            tried = evidence_route.read_tried(request.data, document)
        except evidence_route.DocumentRefused as exc:
            raise ValidationError(exc.errors) from None
        result, reasons = classify(document)
        with transaction.atomic():
            record = record_closure_evidence(
                finding,
                fixtures=document["fixtures"],
                origin=document["origin"],
                content_digest=digest,
                recorded_by=request.user,
                document=document,
            )
            if tried is not None:
                from .records import repair_tries

                repair_tries.record(record, tried, by=request.user)
            # Sent on to Minotaur's dataset only after this commits, off the request
            # (assurance.closure_forward): no answer from Minotaur delays or undoes it.
            queued = closure_forward.queue(record)
        return Response(
            {
                "uuid": str(record.uuid),
                "finding": str(finding.uuid),
                "content_digest": digest,
                "recorded_at": record.created_at.isoformat(),
                "result": result,
                "reasons": reasons,
                "tried": "recorded" if tried is not None else "not said",
                "dataset_forward": "queued" if queued else "off",
                "closure": closure_standing(Finding.objects.get(pk=finding.pk)),
            },
            status=status.HTTP_201_CREATED,
        )

    @action(detail=True, methods=["get"], url_path="retest-checks")
    def retest_checks(self, request, uuid=None):
        """Every retest check recorded against this finding (:mod:`assurance.retest_checks`),
        newest first, paginated as the API's lists are: the engine's retest verdicts this
        backend pulled and recorded. A read, open to whoever can see the finding, as the
        rest of the assurance reads are. Checks are not closure evidence: ``closure`` on
        the finding says what a closure stands on, and no check moves it."""
        finding = self.get_object()
        checks = finding.retest_checks.all()
        page = self.paginate_queryset(checks)
        if page is not None:
            return self.get_paginated_response(RetestCheckSerializer(page, many=True).data)
        return Response(RetestCheckSerializer(checks, many=True).data)

    @action(detail=True, methods=["get"], url_path="status-changes")
    def status_changes(self, request, uuid=None):
        """Every recorded change of this finding's status (:mod:`assurance.finding_history`),
        newest first, paginated as the API's lists are: from what, to what, when, and who or
        which machine rule made it, each empty where the change did not say. A read, open to
        whoever can see the finding. A change made before these were kept is not here."""
        changes = self.get_object().status_changes.order_by("-id")
        page = self.paginate_queryset(changes)
        if page is not None:
            return self.get_paginated_response(FindingStatusChangeSerializer(page, many=True).data)
        return Response(FindingStatusChangeSerializer(changes, many=True).data)

    @action(
        detail=True,
        methods=["post"],
        url_path="retest-checks/collect",
        permission_classes=[IsAdminOrAnalyst],
        parser_classes=[SafeJSONParser],
    )
    def retest_checks_collect(self, request, uuid=None):
        """Collect a finished retest run's verdict from the engine and record it against
        this finding as a :class:`~assurance.models.RetestCheck` (owner decision 8; the
        order and every refusal are :mod:`assurance.retest_checks`'). The body names
        ``run_id`` (the retest run's engine id) and ``twin_run_id`` (the scan run the
        retested twin was listed under), both required.

        An admin or analyst who can see the finding, as finding detail is scoped. Not a
        stop (``safety.stops``): one bounded read of the engine, before and outside any
        transaction, and one row written to the check's own table; it starts and stops
        nothing, and it never launches. Not closure evidence: the finding's ``status``,
        ``last_seen``, retest flag, remediation state and closure standing are what they
        were, and the answer carries that standing unchanged (``closure``).

        Answers: 201, the check recorded; 200, the existing row for a run already
        recorded, or the honest phase of a run that ended without a verdict (nothing
        recorded); 202, a run still going; 404, a run the engine does not have -- a
        tenant-bound key reads another tenant's run as no such run -- or a scan that is
        not in this record; 409 and 422, an identity that does not hold; 503, an engine
        that could not be read. Nothing is written for any answer but the 201."""
        finding = self.get_object()
        body = request.data
        if not isinstance(body, dict):
            raise ValidationError({"body": "a JSON object naming run_id and twin_run_id"})
        named = {}
        for field in ("run_id", "twin_run_id"):
            value = body.get(field)
            if not isinstance(value, str) or not value.strip():
                raise ValidationError({field: "required: the engine's run id, a non-empty string"})
            if not is_engine_run_id(value):
                raise ValidationError(
                    {field: "not a run id this backend names to the engine: letters, digits, '.', '_' and '-', "
                            "at most 64 of them"}
                )
            named[field] = value
        try:
            client = CyberEngineClient.from_settings()
        except RuntimeError:
            return Response(
                {"detail": "Not recorded: no engine is configured to read the run from.", "recorded": False},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        try:
            check, created = collect_retest_check(
                finding, named["run_id"], named["twin_run_id"], client=client, user=request.user
            )
        except CheckNotRecorded as refused:
            return Response(refused.body, status=refused.status)
        return Response(
            {
                "check": RetestCheckSerializer(check).data,
                "recorded": created,
                "closure": closure_standing(Finding.objects.get(pk=finding.pk)),
            },
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )

    @action(detail=True, methods=["get"], url_path="remediation")
    def remediation(self, request, uuid=None):
        """The finding's remediation workflow (Phase 2.3): its current process
        state, who the work is assigned to, and the full attributed history of
        moves. A read — open to any operator who can see the finding, like the
        rest of the assurance reads.

        The workflow is the *human process* of getting the finding fixed; it is
        NOT the security disposition (``status``), which alone says whether the
        risk is still live. ``remediation_state=resolved`` here means a human
        called the work done, never that the finding is securely closed."""
        finding = self.get_object()
        events = finding.remediation_events.select_related("actor").all()
        return Response(
            {
                "remediation_state": finding.remediation_state,
                "remediation_state_label": finding.get_remediation_state_display(),
                "assignee": finding.assignee.username if finding.assignee_id else None,
                "events": RemediationEventSerializer(events, many=True).data,
            }
        )

    @action(detail=True, methods=["get"], url_path="incident-pack")
    def incident_pack(self, request, uuid=None):
        """The finding's **AI Incident Evidence Pack** (Phase 3.7): a portable,
        verifiable pack that reconstructs the incident's identity, context, surface
        (tools/assets/route), evidence, receipt, ripple/blast-radius, and decision
        from the stored assurance graph, plus the reference to the engine's evidence
        pack Achilles replays against (see
        :func:`assurance.incident.assemble_incident_pack` and its
        ``INCIDENT_PACK_SCHEMA``). A finding IS the incident in this data model.

        A read — open to any operator who can see the finding, like the rest of the
        assurance reads — and computed, never stored. The dict is the canonical
        signable payload; this backend produces it, the engine signs it.

        It attests integrity and provenance — that this is the incident evidence
        that was recorded, unaltered — never that the incident conclusion is true or
        the system is secure or fixed. ``vendor_asserted`` evidence stays
        ``vendor_asserted``, and the runtime transcript (which lives in the engine's
        pack, not this graph) is stated as an explicit gap, never fabricated."""
        finding = (
            Finding.objects.select_related(
                "deployment", "deployment__owner", "asset__provider", "scan"
            )
            .prefetch_related("evidence")
            .get(pk=self.get_object().pk)
        )
        return Response(assemble_incident_pack(finding))

    @action(detail=True, methods=["get"], url_path="vendor-packet")
    def vendor_packet(self, request, uuid=None):
        """The finding's **vendor-coordination packet** (Phase 2 item 10): the
        narrow, mechanical artifact you hand the third party this finding
        implicates, built for a reader with no deployment context (see
        :func:`assurance.vendor_packet.build_vendor_packet`).

        It was a complete, tested module that no view, URL, admin action or export
        referenced, so the product could not hand it to anyone. A capability with
        no route is a decorative one.

        A read, like the receipt and the incident pack: computed, never stored,
        open to any operator who can see the finding.

        **Refused when the finding implicates no third party.** The module's own
        rule is that a packet sent to a vendor who is not involved is worse than no
        packet, and a packet naming NO vendor is the degenerate case of that: an
        artifact whose whole purpose is coordination with a specific party,
        addressed to nobody. ``implicated_component`` would be null and every
        section would still render, which reads as a finished packet.
        :func:`assurance.vendor_packet.packet_candidates`, exposed on the
        deployment, is how a caller finds the findings this can be asked for
        rather than guessing.

        The packet asks; it does not conclude. No PASS/FAIL on the vendor's code,
        no severity judgment of their product, and the customer's identifying
        material is redacted before it leaves — all of which the module enforces
        and its own tests pin. This route adds a door, not a claim."""
        finding = (
            Finding.objects.select_related(
                "deployment", "deployment__owner", "asset__provider", "scan"
            )
            .prefetch_related("evidence")
            .get(pk=self.get_object().pk)
        )
        if finding.asset is None or finding.asset.provider is None:
            return Response(
                {
                    "detail": (
                        "This finding implicates no third-party component, so there "
                        "is nobody to coordinate with. Membership is read off the "
                        "asset -> provider edge and is never inferred from a title "
                        "or a finding type. See the deployment's "
                        "vendor-packet-candidates route for the findings a packet "
                        "can be built for."
                    )
                },
                status=status.HTTP_409_CONFLICT,
            )
        return Response(build_vendor_packet(finding))

    @action(detail=True, methods=["post"], url_path="remediation/transition")
    def remediation_transition(self, request, uuid=None):
        """Move the finding along its remediation workflow. Admin-only — it
        mutates the shared record — and every move is attributed to the caller.

        Body: ``{"to_state": <state>, "note": <optional>}``. An unknown state or
        an illegal jump is rejected with a clean 400, never silently coerced. The
        move writes a ``RemediationEvent`` and changes only ``remediation_state``;
        it never touches the security ``status`` or the deployment decision — a
        finding is closed in the security sense only through ``status``."""
        _require_admin(request)
        finding = self.get_object()
        to_state = request.data.get("to_state")
        if to_state not in Finding.RemediationState.values:
            return Response(
                {"detail": f"Unknown remediation state: {to_state!r}."}, status=400
            )
        try:
            event = apply_transition(
                finding, to_state, actor=request.user, note=request.data.get("note", "")
            )
        except ContractRequired as exc:
            # A move into a working state with no agreed repair contract.
            return Response({"detail": str(exc), "reasons": exc.reasons}, status=400)
        except IllegalTransition as exc:
            return Response({"detail": str(exc)}, status=400)
        except ClosureRefused as exc:
            # A RESOLVED a retest-required finding's closure evidence does not carry.
            return Response({"detail": str(exc), "reasons": exc.reasons}, status=400)
        return Response(
            {
                "remediation_state": finding.remediation_state,
                "remediation_state_label": finding.get_remediation_state_display(),
                "event": RemediationEventSerializer(event).data,
            }
        )

    @action(detail=True, methods=["get", "post"], url_path="repair-contracts")
    def repair_contracts(self, request, uuid=None):
        """The finding's repair contract (Roadmap Phase 6, :mod:`assurance.repair_contract`):
        what the repair must eliminate and what it must preserve, agreed before any
        fix is worked on.

        ``GET`` lists every agreed version, oldest first, the latest marked
        ``current`` -- open to any operator who can see the finding, like the
        remediation read. ``POST`` agrees the next version -- admin-only, as every
        remediation write is, and attributed to the caller. Body:
        ``{"prohibited_effect": <text>, "preserved_behaviours": [<name>, ...]}``,
        both required, and optionally ``"properties": [<name>, ...]``, the properties a
        repair verification may be recorded for; anything else is refused by name. A contract is never edited
        or deleted: a change is a new version, which supersedes the last -- and a
        replay held to the old one can no longer close the finding."""
        finding = self.get_object()
        if request.method == "POST":
            _require_admin(request)
            data = request.data
            if not isinstance(data, dict):
                raise ValidationError({"body": "must be an object"})
            errors = {
                key: "unknown field"
                for key in sorted(str(k) for k in data)
                if key not in ("prohibited_effect", "preserved_behaviours", "properties")
            }
            for key in ("prohibited_effect", "preserved_behaviours"):
                if key not in data:
                    errors[key] = "required"
            if errors:
                raise ValidationError(errors)
            try:
                contract = repair_contract.agree(
                    finding,
                    prohibited_effect=data["prohibited_effect"],
                    preserved_behaviours=data["preserved_behaviours"],
                    properties=data.get("properties", []),
                    agreed_by=request.user,
                )
            except repair_contract.ContractRefused as exc:
                raise ValidationError(exc.errors) from None
            return Response(
                repair_contract.served(contract, current_version=contract.version),
                status=status.HTTP_201_CREATED,
            )
        contracts = list(finding.repair_contracts.select_related("agreed_by", "finding").order_by("version"))
        current = contracts[-1].version if contracts else None
        return Response(
            {
                "finding": str(finding.uuid),
                "current": current,
                "contracts": [repair_contract.served(c, current_version=current) for c in contracts],
            }
        )

    @action(
        detail=True,
        methods=["post"],
        url_path="repair-verifications",
        # The engine service's credential first (the one the closure-evidence route
        # takes); an operator's session after it, so an admin can record what an admin
        # may, and anyone else is told 403 rather than 401.
        authentication_classes=[
            evidence_route.EngineServiceAuthentication,
            *api_settings.DEFAULT_AUTHENTICATION_CLASSES,
        ],
        permission_classes=[permissions.IsAuthenticated],
        parser_classes=[SafeJSONParser],
    )
    def repair_verifications(self, request, uuid=None):
        """Record one property of this finding's repair (owner, 1 Dec;
        :func:`~assurance.repair_states.record_verification`, which had no route).

        - The engine's service, by its closure-evidence credential, records what its
          retest showed: ``{"property", "kind": "root_fix"|"compensating_control",
          "attack_retest", "legitimate_control", "reason"?}``. Both halves are carried
          and both checked: a root fix reads verified only when the attack retest
          ``failed`` AND the legitimate-work control ``succeeded``.
        - An admin records only ``not_applicable`` or ``compensating_control``, with a
          reason, and no retest result: never a root fix, so never verified.
        - Nobody verifies their own fix: the recorder is never the finding's assignee
          nor anyone the remediation trail records moving it to resolved
          (:func:`~assurance.repair_states.fixers_of`). When the trail cannot name the
          fixer, an admin's record is refused (``fixer_unknown``); the engine's service,
          which is no person and carries the retest itself, still records.
        - The property must be one the finding's CURRENT repair contract names.

        Every refusal answers ``{"code", "detail", "recorded": false}`` with its own code
        (:data:`~assurance.repair_states.REFUSALS`), and records nothing. Not a stop
        (``safety.stops``): one append-only row in its own table; the decision reads
        none of it, and nothing here starts, stops or holds back anything."""
        as_service = isinstance(getattr(request, "auth", None), evidence_route.EngineServiceCredential)
        if as_service:
            # Not ``get_object``: the service account sees no deployment's findings, and
            # needs none -- it names one finding by its uuid (as closure evidence does).
            valid = _valid_uuid(uuid)
            finding = Finding.objects.filter(uuid=valid).first() if valid else None
        elif not _is_admin(request.user):
            refused = repair_states.RecordingRefused("not_permitted")
            return Response(refused.body(), status=refused.status)
        else:
            finding = self._scoped_findings().filter(uuid=_valid_uuid(uuid) or None).first()
        if finding is None:
            refused = repair_states.RecordingRefused("no_such_finding")
            return Response(refused.body(), status=refused.status)
        try:
            arguments = repair_states.checked_request(
                finding, request.data, caller=request.user, as_service=as_service
            )
        except repair_states.RecordingRefused as refused:
            return Response(refused.body(), status=refused.status)
        row = repair_states.record_verification(finding, **arguments)
        return Response(
            {
                "recorded": True,
                "ref": str(row.uuid),
                "finding": str(finding.uuid),
                "property": row.property,
                "kind": row.kind,
                "attack_retest": row.attack_retest,
                "legitimate_control": row.legitimate_control,
                "recorded_as": repair_states.ENGINE_SERVICE if as_service else repair_states.ADMIN,
                "recorded_at": row.recorded_at.isoformat(),
                "repair": repair_states.repair_of(Finding.objects.get(pk=finding.pk)),
            },
            status=status.HTTP_201_CREATED,
        )

    @action(detail=True, methods=["get"], url_path="recovery-collection", url_name="recovery-collection")
    def recovery_collection(self, request, uuid=None):
        """What a recovery receipt v3 will need, collected for this finding's deployment
        from what this backend records (:func:`assurance.recovery_collection.collect`):
        the pending provider jobs, each saying where it came from and when it was read,
        and the credential history of AI-provider keys, which nothing here records -- each
        source that cannot be read a gap with its reason. A read, open to any operator who
        can see the finding; it writes nothing and reads no key's value."""
        return Response(recovery_collection.collect(self.get_object()))

    @action(detail=True, methods=["get", "post"], url_path="recovery-record", url_name="recovery-record")
    def recovery_record_view(self, request, uuid=None):
        """The finding's recovery record (SPINE SP-1, :mod:`assurance.recovery_record`).

        ``GET`` serves every step, oldest first, to any operator who can see the finding:
        each with the scope revision it was derived under (SP-3), and the incident's
        current one. A recovered step whose scope no longer stands is not served as
        recovered (:func:`assurance.recovery_record.served`). Beside the steps, the eight
        recovery gates as the last step and the scope show them now, worked out and never
        posted (:mod:`assurance.recovery_gates`).
        ``POST`` records the next steps -- admin-only, as every write to the assurance
        record is (:func:`_require_admin`), and attributed to the caller. Body: what the
        step rests on (``evidence``, ``permits``, ``receipts``, ``coverage``, ``gaps``,
        ``restrictions``, ``residual_uncertainty``; one left out is carried from the step
        before), and optionally ``accept: {"until": <instant>}``: the acceptance of the
        signed-in person, who must be the deployment's owner. It names no one: who
        accepts is the authenticated request user, never a field. The state, its
        conditions and its release are derived, and a body naming them is refused. A
        step that moves nothing -- links changed and no state with them -- is a 409. So
        is one that, after the incident's scope has widened, links nothing that names
        an item a revision added (SP-3): each stays an open gap until a link of this
        deployment names it -- evidence of a finding on that asset, a permit of that
        workflow, or the asset observed in a coverage manifest posted since."""
        finding = self.get_object()
        if request.method != "POST":
            return Response(recovery_record.finding_record(finding))
        _require_admin(request)
        data = request.data
        if not isinstance(data, dict):
            raise ValidationError({"body": "must be an object"})
        until = _acceptance_end(data["accept"]) if "accept" in data else None
        body = {key: value for key, value in data.items() if key != "accept"}
        try:
            steps = recovery_record.record(finding, by=request.user, body=body, accept_until=until)
        except recovery_record.RecoveryRefused as exc:
            return Response({"code": exc.code, "detail": str(exc)}, status=_RECOVERY_REFUSED.get(exc.code, 400))
        return Response(
            {"finding": str(finding.uuid), "steps": recovery_record.recorded_steps(finding, steps)},
            status=status.HTTP_201_CREATED,
        )

    @action(detail=True, methods=["get", "post"], url_path="recovery-receipts", url_name="recovery-receipts")
    def recovery_receipts_view(self, request, uuid=None):
        """The finding's signed recovery receipts (SPINE SP-4, :mod:`assurance.recovery_receipts`).

        ``GET`` serves every receipt issued, oldest first, to any operator who can see the
        finding: each verified again now against the engine's published recovery-receipt
        keys, with its standing (the core's word) against the head; one that cannot be
        verified reads ``unknown``. ``POST`` issues the next receipt -- admin-only, as
        every write to the assurance record is (:func:`_require_admin`), and attributed to
        the caller. It takes no body: what a receipt says is the record as it reads now,
        never a field. 201 with the receipt issued; 200 with the latest when the record
        has not moved since it; nothing is stored otherwise, and the answer says why
        (503 with ``Retry-After`` when the engine could not be reached or answered 503)."""
        finding = self.get_object()
        if request.method != "POST":
            return Response(recovery_receipts.receipts_of(finding))
        _require_admin(request)
        data = request.data
        if not isinstance(data, dict):
            raise ValidationError({"body": "must be an object"})
        if data:
            raise ValidationError({key: "unknown field" for key in sorted(str(k) for k in data)})
        outcome = recovery_receipts.issue(finding, by=request.user)
        if outcome.code is not None:
            headers = None
            if outcome.code in recovery_receipts.RETRY_LATER:
                headers = {"Retry-After": str(recovery_receipts.RETRY_AFTER_SECONDS)}
            return Response(recovery_receipts.refusal(outcome), status=outcome.status, headers=headers)
        return Response(recovery_receipts.issued(finding, outcome), status=outcome.status)

    @action(detail=True, methods=["get"], url_path="recovery-receipts/head", url_name="recovery-receipts-head")
    def recovery_receipts_head(self, request, uuid=None):
        """What a reader asks a recovery receipt's standing with
        (``mythos_core.recovery_receipt.receipt_standing``): the incident's current scope
        revision and its latest receipt's name, each None when there is none. A read of
        this backend's rows; the engine is not asked."""
        return Response(recovery_receipts.head_of(self.get_object()))

    @action(detail=True, methods=["get", "post"], url_path="scope-revisions", url_name="scope-revisions")
    def scope_revisions(self, request, uuid=None):
        """The finding's scope, versioned (SPINE SP-3, :mod:`assurance.incident_scope`).

        ``GET`` serves every revision, oldest first, to any operator who can see the
        finding: its items, what it added and removed, why, the evidence it rests on and
        who declared it; ``current`` is the number of the newest, null when none is
        declared. ``POST`` records the next revision -- admin-only, as every write to the
        assurance record is (:func:`_require_admin`), and attributed to the caller. Body:
        ``{"items": [{"kind": "asset" | "workflow", "ref": ...}], "reason": <why>,
        "evidence": [<uuid>]}`` and nothing else: the number, the revision it supersedes
        and who declared it are recorded, never posted. An item or a piece of evidence
        that is not this deployment's is refused (400) exactly as one that does not
        exist; a revision that changes nothing is a 409. Nothing is edited or deleted:
        the revision before stays as recorded. It records no recovery step and moves
        none; a recovery reads it (:mod:`assurance.recovery_record`)."""
        finding = self.get_object()
        if request.method != "POST":
            return Response(incident_scope.finding_scope(finding))
        _require_admin(request)
        if not isinstance(request.data, dict):
            raise ValidationError({"body": "must be an object"})
        try:
            incident_scope.declare(finding, by=request.user, body=request.data)
        except incident_scope.ScopeRefused as exc:
            return Response({"code": exc.code, "detail": str(exc)}, status=_SCOPE_REFUSED.get(exc.code, 400))
        scope = incident_scope.finding_scope(finding)
        return Response({**scope, "revisions": scope["revisions"][-1:]}, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=["post"], url_path="remediation/assign")
    def remediation_assign(self, request, uuid=None):
        """Assign (or unassign, with ``assignee=null``) the remediation work on a
        finding. Admin-only and attributed.

        Body: ``{"assignee": <username|null>, "note": <optional>}``. ``assignee``
        is who does the remediation *work* — distinct from ``owner``, who is
        accountable for the security disposition. Writes an attributed
        ``RemediationEvent``; it does not move the workflow state or the security
        ``status``.

        The assignable set is **active users only** (``is_active=True``). An
        unknown username and an inactive-or-otherwise-not-assignable one get the
        SAME uniform 400 — the response never distinguishes the two, so it leaks
        nothing about which usernames exist. The username is stripped of
        surrounding whitespace before lookup; it is NOT lowercased, because
        Django usernames are case-sensitive. Re-assigning the current assignee
        (or clearing an already-unassigned finding) is idempotent: it writes no
        duplicate event (see :func:`assurance.remediation.assign`)."""
        _require_admin(request)
        finding = self.get_object()
        username = request.data.get("assignee")
        if isinstance(username, str):
            username = username.strip()
        assignee = None
        if username not in (None, ""):
            assignee = User.objects.filter(username=username, is_active=True).first()
            if assignee is None:
                return Response(
                    {"detail": "assignee is not an assignable user"}, status=400
                )
        event = assign(
            finding, assignee, actor=request.user, note=request.data.get("note", "")
        )
        return Response(
            {
                "assignee": assignee.username if assignee else None,
                "event": (
                    RemediationEventSerializer(event).data if event is not None else None
                ),
            }
        )

    @action(detail=True, methods=["get"], url_path="assignable")
    def assignable(self, request, uuid=None):
        """The users a remediation assignment may target, for a picker UI instead
        of free-text entry. Admin-only — same guard as the assign action, since
        it enumerates operator accounts.

        Returns ``{"assignable": [{"username", "display"}], "current": <username|
        null>}``: every **active** user (``is_active=True``), ordered by username,
        with ``display`` the full name when set and the username otherwise, plus
        the finding's current assignee. This is the honest boundary — the app has
        no org/tenant model — and matches exactly the set the assign action will
        accept, so a picked user can never be rejected. A fixed number of queries
        (``get_object`` plus one user query); ``get_full_name`` touches no DB."""
        _require_admin(request)
        finding = self.get_object()
        users = User.objects.filter(is_active=True).order_by("username")
        assignable = [
            {"username": u.username, "display": u.get_full_name() or u.username}
            for u in users
        ]
        return Response(
            {
                "assignable": assignable,
                "current": finding.assignee.username if finding.assignee_id else None,
            }
        )

    def _scoped_findings(self):
        """Every finding the caller may see, BEFORE the severity/status/deployment
        query filters — this is *row visibility* only. The change-intelligence
        boundary (a deployment's latest scan) is NOT computed from this set: it is a
        fact about the deployment, independent of who is asking, so it is computed
        privilege-independently in ``get_serializer_context`` (see L2)."""
        qs = Finding.objects.all()
        user = self.request.user
        if _is_privileged(user):
            return qs
        return (qs.filter(scan__user=user) | qs.filter(deployment__owner=user)).distinct()

    def get_serializer_context(self):
        """Supply the change-intelligence inputs once per request: the latest-scan
        boundary per deployment (one aggregate query) and a single ``now``, so the
        serializer never issues a query per finding.

        The boundary is computed over **all** findings, not the caller's visible
        subset: a deployment's "latest scan" is a fact about the deployment, and
        computing it over only-visible findings would let a non-privileged user who
        sees a subset trail the true latest and mislabel ``change_status`` (audit
        L2). Row visibility stays scoped by ``_scoped_findings``/``get_queryset``;
        the serializer only ever reads the boundary for a deployment whose findings
        the caller can already see, so this leaks nothing."""
        from django.utils import timezone

        from .change import latest_seen_by_deployment

        ctx = super().get_serializer_context()
        ctx["latest_seen"] = latest_seen_by_deployment(Finding.objects.all())
        ctx["now"] = timezone.now()
        ctx["exploited"] = self._exploited()
        return ctx

    def _exploited(self):
        """The newest catalogue of exploited holes, read once per request, or None: with none
        on record, or one that cannot be read, no finding is marked and the order is as it was."""
        if not hasattr(self, "_catalogue"):
            self._catalogue = None
            if self.request is not None and self.request.method == "GET":
                try:
                    from .economics.outside_evidence import catalogue

                    self._catalogue = catalogue()
                except Exception:
                    logging.getLogger(__name__).exception("the catalogue of exploited holes could not be read; no finding is marked")
        return self._catalogue

    def filter_queryset(self, queryset):
        """In the list of ONE deployment the open findings the catalogue says are being
        exploited stand first, then the newest: an order for the person who reads, which no
        decision and no stop takes. Every other list keeps its order."""
        queryset = super().filter_queryset(queryset)
        if self.action != "list" or not self.request.query_params.get("deployment") or self._exploited() is None:
            return queryset
        try:
            from .economics.outside_evidence import exploited_first

            first = exploited_first(
                Finding.objects.filter(pk__in=queryset.order_by().values("pk")), self._exploited()
            )
        except Exception:
            # A fault in the economics part takes no finding from anybody: the list as it was.
            logging.getLogger(__name__).exception("the exploited findings could not be put first; the order is as it was")
            return queryset
        if not first:
            return queryset
        return queryset.annotate(
            _exploited_first=Case(When(pk__in=first, then=Value(0)), default=Value(1), output_field=IntegerField())
        ).order_by("_exploited_first", "-last_seen", "-pk")

    def get_queryset(self):
        # The serializer reads deployment.uuid, asset.uuid/name, and owner.username;
        # select_related them so the list is a fixed number of queries, not O(n).
        qs = (
            self._scoped_findings()
            .select_related("deployment", "asset", "owner", "assignee")
            # The closure standing reads each finding's latest closure evidence, and
            # holds it to the finding's current repair contract. The retest checks the
            # serializer carries (its latest few) are read with the page too, and so is
            # each property's repair verification with who recorded it (the repair state).
            .prefetch_related(
                "evidence", "closure_evidence", "repair_contracts", "retest_checks",
                Prefetch("repair_verifications", queryset=RepairVerification.objects.select_related("recorded_by")),
            )
        )
        severity = self.request.query_params.get("severity")
        if severity:
            qs = qs.filter(severity=severity)
        status_q = self.request.query_params.get("status")
        if status_q:
            qs = qs.filter(status=status_q)
        deployment = self.request.query_params.get("deployment")
        if deployment:
            # A malformed uuid matches nothing, rather than raising a 500.
            valid = _valid_uuid(deployment)
            qs = qs.filter(deployment__uuid=valid) if valid else qs.none()
        return qs


class AssetViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    serializer_class = AssetSerializer
    permission_classes = [permissions.IsAuthenticated]
    lookup_field = "uuid"

    def get_queryset(self):
        qs = (
            Asset.objects.select_related("deployment", "provider")
            .annotate(finding_count=Count("findings"))
            .order_by("deployment_id", "kind", "name")
        )
        user = self.request.user
        if not _is_privileged(user):
            qs = qs.filter(deployment__owner=user).distinct()
        kind = self.request.query_params.get("kind")
        if kind:
            qs = qs.filter(kind=kind)
        classification = self.request.query_params.get("classification")
        if classification:
            qs = qs.filter(classification=classification)
        deployment = self.request.query_params.get("deployment")
        if deployment:
            # A malformed uuid matches nothing, rather than raising a 500.
            valid = _valid_uuid(deployment)
            qs = qs.filter(deployment__uuid=valid) if valid else qs.none()
        return qs


class ProviderViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.CreateModelMixin,
    mixins.UpdateModelMixin,
    viewsets.GenericViewSet,
):
    """Providers are a global registry (an Asset points at one), so reads are
    open to any authenticated operator. An admin may declare a provider and edit
    its assurance profile; a non-admin may not (open reads, admin-only writes)."""

    serializer_class = ProviderSerializer
    permission_classes = [permissions.IsAuthenticated]
    lookup_field = "uuid"
    http_method_names = ["get", "post", "patch", "head", "options"]
    queryset = Provider.objects.all().prefetch_related("assertions")

    def create(self, request, *args, **kwargs):
        _require_admin(request)
        with transaction.atomic():
            return super().create(request, *args, **kwargs)

    def update(self, request, *args, **kwargs):
        _require_admin(request)
        with transaction.atomic():
            return super().update(request, *args, **kwargs)

    # A posture condition reads a provider's assertions, never its own fields, so a
    # write here fires none. It can leave one unable to read -- a rename away from
    # the name it watches, or a second provider by that name -- or let one that
    # could not read its subject read it again; the deployments whose conditions
    # name either name are brought current once this commits. A provider belongs to
    # no deployment, so none of them is evaluated inside this write.
    def perform_create(self, serializer):
        serializer.save()
        _fire_conditions(deployments_watching_provider(serializer.instance.name))

    def perform_update(self, serializer):
        before = serializer.instance.name
        serializer.save()
        _fire_conditions(deployments_watching_provider(before, serializer.instance.name))


class ProviderAssertionViewSet(viewsets.ModelViewSet):
    """The graded facts of a provider's assurance profile (Phase 1.5). Reads are
    open; creating/editing/deleting an assertion is admin-only and records who
    made the change."""

    serializer_class = ProviderAssertionSerializer
    permission_classes = [permissions.IsAuthenticated]
    lookup_field = "uuid"
    http_method_names = ["get", "post", "patch", "delete", "head", "options"]

    def get_queryset(self):
        qs = ProviderAssertion.objects.select_related("provider", "updated_by").all()
        provider = self.request.query_params.get("provider")
        if provider:
            valid = _valid_uuid(provider)
            qs = qs.filter(provider__uuid=valid) if valid else qs.none()
        field = self.request.query_params.get("field")
        if field:
            qs = qs.filter(field=field)
        return qs

    def create(self, request, *args, **kwargs):
        _require_admin(request)
        with transaction.atomic():
            return super().create(request, *args, **kwargs)

    def update(self, request, *args, **kwargs):
        _require_admin(request)
        with transaction.atomic():
            return super().update(request, *args, **kwargs)

    def destroy(self, request, *args, **kwargs):
        _require_admin(request)
        with transaction.atomic():
            return super().destroy(request, *args, **kwargs)

    # A provider-posture condition names a provider and a field; a write to one of
    # its assertions is the change it watches for, so the deployments whose
    # conditions name that provider -- before the write and after, if the assertion
    # moved -- are evaluated and refreshed once this commits, through the backstop,
    # each in its own transaction, never all of them inside this one.
    def perform_create(self, serializer):
        serializer.save(updated_by=self.request.user)
        _fire_conditions(deployments_watching_provider(serializer.instance.provider.name))

    def perform_update(self, serializer):
        before = serializer.instance.provider.name
        serializer.save(updated_by=self.request.user)
        _fire_conditions(deployments_watching_provider(before, serializer.instance.provider.name))

    def perform_destroy(self, instance):
        name = instance.provider.name
        instance.delete()
        _fire_conditions(deployments_watching_provider(name))


class UnknownViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.UpdateModelMixin,  # PATCH: disposition fields only (status/owner/notes/review_by/impact)
    viewsets.GenericViewSet,
):
    serializer_class = UnknownSerializer
    permission_classes = [permissions.IsAuthenticated]
    lookup_field = "uuid"
    http_method_names = ["get", "patch", "head", "options"]

    def update(self, request, *args, **kwargs):
        # PATCH (disposition fields) mutates the record → admin-only.
        _require_admin(request)
        return super().update(request, *args, **kwargs)

    def get_queryset(self):
        # `owner` is read per row (owner.username), so select_related it too.
        qs = Unknown.objects.all().select_related("deployment", "finding", "owner")
        user = self.request.user
        if not _is_privileged(user):
            # Unknowns on a deployment the user owns, or derived from a finding on
            # a scan they launched. Mirrors the finding scoping.
            qs = qs.filter(deployment__owner=user) | qs.filter(finding__scan__user=user)
            qs = qs.distinct()
        status_q = self.request.query_params.get("status")
        if status_q:
            qs = qs.filter(status=status_q)
        impact = self.request.query_params.get("impact")
        if impact:
            qs = qs.filter(deployment_impact=impact)
        deployment = self.request.query_params.get("deployment")
        if deployment:
            # A malformed uuid matches nothing, rather than raising a 500.
            valid = _valid_uuid(deployment)
            qs = qs.filter(deployment__uuid=valid) if valid else qs.none()
        return qs
