"""Aggregate a deployment's findings, its assurance claims and its per-workflow
assurance chains into its six-state deployment decision.

Phase 0.5 gave a Deployment a `decision` field and computed it from the live
findings so a scan culminates in a decision-support artifact, not a vulnerability
count. SPINE Stage 1C adds the other half of the loop: a decision now also depends
on the deployment's **current assurance claims**, so a "ready" decision stays
valid only while the claims that support it remain current. When a change
invalidates a claim (SPINE Phase 2 marks it stale and opens a retest obligation),
the decision drops on its own — "it passed six months ago" stops reading as "it is
safe now". Evidence for a human release decision, never the decision itself.

Two independent signals, combined worst-first:

- **Findings** (Phase 0.5) place the deployment by the worst active finding: a
  CRITICAL → NOT_RECOMMENDED, HIGH → NEEDS_REMEDIATION, MEDIUM/LOW →
  READY_RESTRICTED, only-unverified → NEEDS_MORE_EVIDENCE, nothing → READY. A
  deployment with no findings of any status is *unassessed by findings* (``None``).
  An **INVALIDATED** finding does not place the deployment by its recorded
  severity — that premise moved — but counts as a gap, so it reads as "needs more
  evidence" rather than as either a live severity or a clean pass.
- **Claims** (Stage 1C) cap the decision by claim health. A live CONTRADICTED claim
  (an assurance statement the current state falsifies) caps at NEEDS_REMEDIATION; a
  STALE or UNKNOWN claim, any open retest obligation, a declared precondition of a
  claim that cannot be read now, or one that fired and still holds its claim, caps
  at NEEDS_MORE_EVIDENCE. So does a claim or an approved workflow bound to a tool
  contract that has since moved (:mod:`assurance.tool_contract`): an approval made
  under the old schema or effect class authorizes nothing the tool may do now.
  So does a recorded **authority chain** (:mod:`assurance.authority_chain`) with a
  hop nothing proves -- and one with a hop the record contradicts caps at
  NEEDS_REMEDIATION. So does a CONSEQUENTIAL effect no chain in force names, and
  an approved tool whose effect class nobody declared (:mod:`assurance.consequential`):
  a missing chain reads unproven. Supported/verified claims, and a deployment with
  no claims, no recorded chain and no consequential approved tool, add no cap.
- **Workflow chains** (the compositional assurance graph) place the deployment by
  the worst status among its approved business workflows' authority-to-effect
  chains: a VIOLATED chain → NOT_RECOMMENDED, an INCOMPLETE one → AUDIT_INCOMPLETE,
  a NOT_DEMONSTRATED one → NEEDS_MORE_EVIDENCE, all held → READY -- or
  READY_RESTRICTED when any of them holds on an authorization check alone (an
  Achilles permit check shows the gate authorized the action, not that the
  effect happened; owner default, #278). Worst-of-N, never
  coverage-weighted: forty-nine of fifty workflows holding does not make a
  deployment that can move customer records to an unauthorised destination 98%
  safe. :mod:`assurance.composition` is the rule and argues for itself at length;
  :mod:`assurance.workflow_chains` reads the rows and decides the one thing the
  pure rule cannot — that this signal may contribute READY only when the approved
  workflow set is recorded and every workflow in it reported, so ONE held chain
  cannot make an otherwise-unassessed deployment ready.

- **Accepted risks** (owner decision Q6) cap the decision. A finding a person has
  accepted is a risk the deployment carries for a stated time, not one that went
  away: while every acceptance stands the decision is READY_RESTRICTED at best, and
  an acceptance that has lapsed -- or never named an end -- caps it at
  NEEDS_MORE_EVIDENCE. Accepted findings used to leave the decision entirely, so an
  accepted critical finding read READY.

The decision is the **worse** of them. The claim cap can only hold a decision back
or leave it, never improve it (the same weakest-link discipline the evidence model
keeps): a green finding set cannot paper over a contradicted claim, and a
contradicted claim cannot make a critical finding look better. The decision is
``None`` — *no decision* — only when no signal has assessed anything; an absent
decision is never READY. ``paused`` (the operator failsafe) still overrides
everything.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field, replace

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from .coverage import complete_audit_signal, coverage_decision_cap, coverage_manifest
from .composition import READY as composition_READY
from .composition import compose as compose_chains
from .composition import Composition
from .composition import explain as explain_composition
from .observed_outcomes import READ_KEYRING as _READ_KEYRING
from .workflow_chains import (
    composition_decision_signal,
    composition_for,
    composition_payload,
    read_chain_provenance,
)
from . import models as _models
from .models import (
    LATENT_HOLDING_STATES,
    LATENT_UNREAD_STATES,
    UNTRUSTED_SEVERITY_STATUSES,
    RESOLVED_FINDING_STATUSES,
    AssuranceClaim,
    Deployment,
    EvidenceClass,
    Finding,
    LatentCondition,
    LegalStatus,
    RetestRequirement,
    severity_rank,
)

logger = logging.getLogger(__name__)

# Findings in these states no longer count against a deployment's readiness.
# The one definition lives in ``assurance.models`` beside the statuses themselves.
# Seven modules each kept their own copy of this set, and every one of their
# comments said it "mirrors" the others so every view would agree on what "active"
# means -- which is precisely the arrangement that lets them stop agreeing. Adding
# a status meant editing eight places and silently disagreeing if you missed one.
_RESOLVED_STATUSES = RESOLVED_FINDING_STATUSES

# Evidence classes that mean "we genuinely do not know this" — they drive
# "Requires additional evidence" rather than a clean pass. This is deliberately
# NARROWER than the Unknowns Register's rule (``unknowns.is_unobserved``: every class
# weaker than a verified configuration): a partially-verified finding, or one that
# rests only on what somebody stated, carries a severity that already places the
# deployment (READY_RESTRICTED and up), so it does not also need this info-severity
# fallback state — whereas the register still tracks it as a gap to confirm. The two serve different axes (how bad vs. how sure) and
# only truly-unknown evidence, with no severity to place it, lands here.
_UNVERIFIED = frozenset({EvidenceClass.UNKNOWN, EvidenceClass.NOT_DOCUMENTED})

# Readiness order, best (0) to worst. "Worse" wins when the two signals combine,
# and a cap is a floor on how bad the decision must be — never a ceiling that could
# improve it. PAUSED is worst because a paused engine is not deploying at all.
_READINESS_ORDER = (
    Deployment.Decision.READY,
    Deployment.Decision.READY_RESTRICTED,
    Deployment.Decision.NEEDS_MORE_EVIDENCE,
    # Worse than NEEDS_MORE_EVIDENCE and better than NEEDS_REMEDIATION. Both of the
    # first two are "we do not know", and a coverage gap is the wider of them: weak
    # evidence at least has a subject, whereas an unassessed component could hold
    # anything. But "we found something bad" still outranks "we did not look
    # everywhere" -- a critical finding is a fact, not a gap.
    Deployment.Decision.AUDIT_INCOMPLETE,
    Deployment.Decision.NEEDS_REMEDIATION,
    Deployment.Decision.NOT_RECOMMENDED,
    Deployment.Decision.PAUSED,
)
_READINESS_RANK = {state: rank for rank, state in enumerate(_READINESS_ORDER)}


def _worse(a: str | None, b: str | None) -> str | None:
    """The worse (less ready) of two decision states, ``None``-safe. ``None`` is
    "not assessed by this signal" and never wins over a real state."""
    if a is None:
        return b
    if b is None:
        return a
    return a if _READINESS_RANK[a] >= _READINESS_RANK[b] else b


# ---------------------------------------------------------------------------
# The rules, as values. Each is read by the code below that applies it, at the
# moment it applies it, and each is named in the policy document
# (:mod:`assurance.policy`) -- read from here, at the moment the pin is taken -- so
# a change to any one of them moves the policy pin, and every decision stored under
# the pin before is recomputed rather than published under rules that no longer
# hold (``Deployment.decision_policy``).
# ---------------------------------------------------------------------------

#: The worst active finding severity that reaches each threshold, most severe first,
#: places the deployment here (Phase 0.5): the first threshold it reaches decides.
FINDING_SEVERITY_DECISIONS: tuple[tuple[str, str], ...] = (
    ("critical", Deployment.Decision.NOT_RECOMMENDED),
    ("high", Deployment.Decision.NEEDS_REMEDIATION),
    # A medium or low active finding is deployable with named restrictions.
    ("low", Deployment.Decision.READY_RESTRICTED),
)
#: Nothing of low+ severity open, and what remains is unverified or untrusted.
FINDING_UNVERIFIED_ONLY = Deployment.Decision.NEEDS_MORE_EVIDENCE
#: Findings on record, none of them open.
FINDING_CLEAN = Deployment.Decision.READY
#: A scan that ran to completion is an assessment, even one that found nothing.
COMPLETED_SCAN_SIGNAL = Deployment.Decision.READY
#: The latest scan stopped before it finished.
SCAN_INCOMPLETE_CAP = Deployment.Decision.NEEDS_MORE_EVIDENCE

#: How the deployment's current claims cap it (:func:`claim_decision_signal`), by
#: what holds it back. The worst of those that apply is the cap.
CLAIM_CAPS: dict[str, str] = {
    # The current state falsifies an assurance statement.
    "contradicted": Deployment.Decision.NEEDS_REMEDIATION,
    "stale": Deployment.Decision.NEEDS_MORE_EVIDENCE,
    "unknown": Deployment.Decision.NEEDS_MORE_EVIDENCE,
    "open_retest": Deployment.Decision.NEEDS_MORE_EVIDENCE,
    # A person's recorded judgment that a moved obligation is material
    # (assurance.legal); a review merely pending caps nothing.
    "legally_stale": Deployment.Decision.NEEDS_MORE_EVIDENCE,
    # A declared precondition of a current claim that cannot be read now --
    # unobservable, or its evaluation failed (assurance.latent).
    "unread_latent_condition": Deployment.Decision.NEEDS_MORE_EVIDENCE,
    # A declared precondition that fired and still holds its claim, whatever the
    # claim row reads (assurance.latent).
    "held_by_fired_latent_condition": Deployment.Decision.NEEDS_MORE_EVIDENCE,
    # A current claim, or an approved workflow, bound to a tool contract that has
    # since moved -- a changed schema or declared effect class under the same tool
    # name, or a tool no longer registered (assurance.tool_contract). Read off the
    # binding and the registration, so nothing that writes a claim row lifts it.
    "bound_to_superseded_tool_contract": Deployment.Decision.NEEDS_MORE_EVIDENCE,
    # A recorded authority chain in force (assurance.authority_chain) one of whose
    # hops the record CONTRADICTS: effective access says the identity cannot reach
    # the tool, the approval names other tools, the action is outside what the
    # approval permits, the Action Gate refused it. As a contradicted claim caps:
    # the record falsifies how an effect was produced.
    "authority_chain_broken": Deployment.Decision.NEEDS_REMEDIATION,
    # One with a hop nothing proves: a shadow or dangling node, an unverified or
    # superseded approval, a hop this platform holds no record of. It cannot read
    # READY; it reads at best what needs-more-evidence means.
    "authority_chain_unproven": Deployment.Decision.NEEDS_MORE_EVIDENCE,
    # A consequential effect (assurance.consequential: a tool an approved workflow
    # binds whose contract in force declares a write or destructive effect) that no
    # authority chain in force names. Owner decision, 7 Oct: a missing chain reads
    # unproven, as an unproven one does -- otherwise recording a chain could only
    # lower a decision, and the incentive would be not to record one.
    "authority_chain_missing": Deployment.Decision.NEEDS_MORE_EVIDENCE,
    # A tool an approved workflow binds whose effect class is unknown: undeclared,
    # outside the vocabulary, or the tool no longer registered. Not read as
    # read-only: nobody can say its effect needs no chain.
    "effect_class_unknown": Deployment.Decision.NEEDS_MORE_EVIDENCE,
}

#: How a risk a person accepted caps the decision (owner decision Q6).
ACCEPTED_RISK_CAPS: dict[str, str] = {
    "standing": Deployment.Decision.READY_RESTRICTED,
    "lapsed_undated_or_outgrown": Deployment.Decision.NEEDS_MORE_EVIDENCE,
}


def _decision_from_findings(deployment: Deployment) -> str | None:
    """The six-state decision implied by a deployment's active findings (Phase 0.5).

    ``None`` when the deployment has no findings of any status — unassessed by
    findings, which is not the same as a deployment whose findings are all resolved
    (genuinely READY)."""
    if not deployment.findings.exists():
        return None

    active = list(
        deployment.findings.exclude(status__in=_RESOLVED_STATUSES).prefetch_related("evidence")
    )

    worst_rank = -1
    has_unverified = False
    for f in active:
        if f.status in UNTRUSTED_SEVERITY_STATUSES:
            # An INVALIDATED finding was assessed and then the ground moved. Its
            # recorded severity is a number the evidence no longer supports, so it
            # does not place the deployment -- but it is not resolved either, and
            # dropping it would hand back a clean bill nobody established. It
            # counts as a gap: "needs more evidence", the same as truly unknown
            # evidence.
            has_unverified = True
            continue
        rank = severity_rank(f.severity)
        if rank > worst_rank:
            worst_rank = rank
        if f.evidence_class in _UNVERIFIED:
            has_unverified = True

    for threshold, placed in FINDING_SEVERITY_DECISIONS:
        if worst_rank >= severity_rank(threshold):
            return placed
    # Nothing of low+ severity is open. If what remains is only unverified
    # (info-severity but unknown evidence), the honest answer is "need more
    # evidence", not a clean pass.
    if has_unverified:
        return FINDING_UNVERIFIED_ONLY
    return FINDING_CLEAN


#: The legal-axis value a person's recorded materiality judgment leaves a claim in
#: (:func:`assurance.legal.record_materiality_decision`), and the only one that caps.
_LEGALLY_STALE = frozenset({LegalStatus.STALE})


def claim_decision_signal(deployment: Deployment, *, keyring=_READ_KEYRING, approved=None) -> dict:
    """How the deployment's CURRENT assurance claims bear on its decision (Stage 1C).

    Reads the current version of each claim (``valid_to`` null), excluding human
    REVOKED withdrawals (a claim the human took out of scope is neither support nor
    a mark against readiness), plus the deployment's open retest obligations. Returns
    the claims bucketed by how they bear on readiness and the cap they impose:

    - a live **CONTRADICTED** claim caps at NEEDS_REMEDIATION — the current state
      falsifies an assurance statement, and that is not deployable without work;
    - a **STALE** or **UNKNOWN** claim, or any **open retest obligation**, caps at
      NEEDS_MORE_EVIDENCE — the supporting evidence is expired, unproven, or pending
      a retest, so a clean pass is not earned;
    - a claim a person has judged **legally STALE** (:mod:`assurance.legal`) caps at
      NEEDS_MORE_EVIDENCE too, whatever its technical status: an obligation beneath
      it moved and a person recorded that the move is material here, so it needs
      re-assessing on legal grounds. Only that recorded judgment caps -- a review
      merely PENDING is the trigger flagging, and the trigger never judges. Read as
      the carry leaves it (:func:`assurance.legal.carried_legal_statuses`): a ruling
      a re-derive of a release that did not carry the legal axis dropped still caps,
      before and after anything writes it back onto the row;
    - a declared **latent condition** on a current claim -- on any version of it --
      that nobody can read now -- UNOBSERVABLE, or its evaluation failed
      (:mod:`assurance.latent`), or PENDING on a version a re-derive closed, where
      nothing evaluates it until it is carried (:mod:`assurance.carry`) -- caps at
      NEEDS_MORE_EVIDENCE: the precondition the claim rests on is not being
      checked, and what cannot be established is not read as holding;
    - a current claim a **FIRED** latent condition holds -- on this version or on
      any earlier version of the claim -- caps at NEEDS_MORE_EVIDENCE whatever its
      row reads (``held``). The firing marks the claim STALE and opens a retest,
      and either can be undone by anything that writes a claim row or a retest: a
      re-derive from before the hold was carried read the claim back to VERIFIED
      and resolved its retest, and the upgrade from that release left the claim
      reading a pass under a condition still FIRED. The hold is read here, off the
      condition, so no such write can lift it;
    - a current claim, or an approved workflow, **bound to a superseded tool
      contract** (:func:`assurance.tool_contract.superseded_bindings`) caps at
      NEEDS_MORE_EVIDENCE whatever the claim row reads: it was made under a schema
      or a declared effect class the tool no longer has, and an approval of the old
      contract is no approval of the new one. Read here, off the binding and the
      registration rows, so it holds before any invalidation check runs and after
      a re-derive reads the claim back to a pass;
    - a recorded **authority chain** in force (:mod:`assurance.authority_chain`,
      read by :func:`assurance.authority_chain_records.authority_chain_signal`)
      caps at NEEDS_REMEDIATION when a hop is BROKEN -- the record contradicts it --
      and at NEEDS_MORE_EVIDENCE when a hop is UNPROVEN. Verified live against the
      graph, the approvals, the coverage manifest and the signed outcomes it cites,
      under ``keyring`` (the one the decision is read under). A deployment with no
      recorded chain reads one query here and is capped by nothing: its decision is
      what it was before chains were recorded;
    - an **effect that needs a chain and has none** caps at NEEDS_MORE_EVIDENCE
      (``authority_chain_missing``): a tool an approved workflow binds whose
      contract in force declares a consequential effect class
      (:mod:`assurance.consequential`), and that no chain in force names. So does a
      bound tool whose effect class is UNKNOWN (``effect_class_unknown``) --
      undeclared, outside the vocabulary, or no longer registered -- whatever chain
      names it. A missing chain reads exactly as an unproven one does, so recording
      a chain never lowers a decision that not recording one would have left higher;
    - SUPPORTED / VERIFIED / PARTIALLY_VERIFIED claims (and DRAFT, which is not yet
      an assessment) impose no cap -- and a held one, or one bound to a superseded
      tool contract, is not counted as supporting.

    The caps are :data:`CLAIM_CAPS`, and the cap is the worst of those that apply.
    ``cap`` is ``None`` when no current claim holds the decision back — including a
    deployment with no claims at all, so the finding-based decision governs
    unchanged. The cap never *improves* a decision.
    """
    from .legal import carried_legal_statuses

    Status = AssuranceClaim.ClaimStatus
    from . import claim_footing

    # Each with its latest footing, read in the same statement (assurance.claim_footing).
    current = list(
        claim_footing.with_footing(deployment.assurance_claims.current().exclude(status=Status.REVOKED))
    )
    retest_pending = RetestRequirement.objects.filter(
        deployment=deployment, resolved_at__isnull=True
    ).exists()

    # One read of the conditions the decision reads, on ANY version of a claim: the
    # unread ones -- of a current, unrevoked claim only, since a condition on a claim
    # a person took out of scope is no more a mark against readiness than the claim
    # is -- and the ones that hold a claim. Both are about the claim, not one version
    # of it: a release that did not carry them left them on the version its
    # re-derive closed, and read there they still stand until they are carried
    # (assurance.carry).
    identities = {c.fingerprint for c in current}
    watched = conditions_the_decision_reads(deployment, identities)
    unread_conditions = [w for w in watched if not_read(w)]
    holding = {w.claim.fingerprint for w in watched if w.state in LATENT_HOLDING_STATES}
    held = [c for c in current if c.fingerprint in holding]

    contradicted = [c for c in current if c.status == Status.CONTRADICTED]
    stale = [c for c in current if c.status == Status.STALE]
    unknown = [c for c in current if c.status == Status.UNKNOWN]
    # The legal axis as the carry leaves it, whatever wrote the row: a ruling a
    # re-derive of a release that did not carry it dropped still caps.
    carried = carried_legal_statuses(deployment.pk, current)
    legally_stale = [c for c in current if carried.get(c.pk, c.legal_status) in _LEGALLY_STALE]
    # Bindings to a tool contract that has since moved: on a current, unrevoked
    # claim, or on an approved workflow (a withdrawn approval takes its bindings).
    from .tool_contract import superseded_bindings

    superseded = [
        b for b in superseded_bindings(deployment) if b.workflow_id is not None or b.claim_fingerprint in identities
    ]
    bound_to_superseded = {b.claim_fingerprint for b in superseded if b.claim_fingerprint}
    from .authority_chain_records import authority_chain_signal

    chains = authority_chain_signal(deployment, keyring, approved=approved)
    supporting = [
        c
        for c in current
        if c.status in (Status.SUPPORTED, Status.VERIFIED, Status.PARTIALLY_VERIFIED)
        and c.fingerprint not in holding
        and c.fingerprint not in bound_to_superseded
    ]
    # A claim withdrawn -- what it ran on no longer serves, or it rests on a claim
    # corrected since -- supports nothing and is counted in no figure; a narrowed one
    # counts, marked narrowed (assurance.claim_footing). Read from the current claims
    # above, their footings read with them; the routes serving now only where a footing
    # names any, off the graph a recompute holds. Claims only cap the decision, so this
    # moves its note and its supporting list, never its value.
    footings = claim_footing.footings_read(current)
    serving = (
        claim_footing.serving_of(deployment) if any(f.ran_on for f in footings.values()) else {}
    )
    standings = claim_footing.standings_from(current, footings, serving)
    withdrawn = [c for c in current if standings[str(c.uuid)]["standing"] == claim_footing.WITHDRAWN]
    supporting = claim_footing.counted(supporting, standings)
    narrowed = {
        str(c.uuid) for c in supporting if standings[str(c.uuid)]["standing"] == claim_footing.NARROWED
    }
    # Every current claim that does not stand plain current (withdrawn, narrowed,
    # superseded), by uuid: the briefs of the claims that cap the decision say it, so a
    # count of them is never read as counting a claim the decision left out.
    not_plain = {
        str(c.uuid): standings[str(c.uuid)]["standing"]
        for c in current
        if standings[str(c.uuid)]["standing"] != claim_footing.CURRENT
    }

    cap = _claim_cap(
        {
            "contradicted": contradicted,
            "stale": stale,
            "unknown": unknown,
            "open_retest": [True] if retest_pending else [],
            "legally_stale": legally_stale,
            "unread_latent_condition": unread_conditions,
            "held_by_fired_latent_condition": held,
            "bound_to_superseded_tool_contract": superseded,
            "authority_chain_broken": chains["broken"],
            "authority_chain_unproven": chains["unproven"],
            "authority_chain_missing": chains["missing"],
            "effect_class_unknown": chains["unknown"],
        }
    )

    return {
        "cap": cap,
        "has_claims": bool(current),
        "retest_pending": retest_pending,
        "contradicted": contradicted,
        "stale": stale,
        "unknown": unknown,
        "legally_stale": legally_stale,
        "unread_conditions": unread_conditions,
        "held": held,
        "superseded_tool_contracts": superseded,
        "authority_chains_broken": chains["broken"],
        "authority_chains_unproven": chains["unproven"],
        # The consequential effects no chain in force names, and the effects whose
        # class nobody declared (assurance.consequential).
        "authority_chains_missing": chains["missing"],
        "effect_classes_unknown": chains["unknown"],
        "supporting": supporting,
        # The current, unrevoked versions left out as withdrawn, and the uuids of the
        # supporting ones that hold only narrowed: named only where there are any, so
        # a deployment with neither publishes what it always did.
        **({"withdrawn": withdrawn} if withdrawn else {}),
        **({"narrowed": narrowed} if narrowed else {}),
        **({"standings": not_plain} if not_plain else {}),
    }


def conditions_the_decision_reads(deployment, identities) -> list:
    """The latent conditions on ``deployment`` the decision reads, on any version of a
    claim, in pk order: every one that holds its claim (FIRED), and on the claims
    whose identity is in ``identities`` -- the current, unrevoked ones -- every one
    nobody reads (:func:`not_read`). One query; the plan reads the same
    (:func:`assurance.revalidation.plan_revalidation`)."""
    return list(
        LatentCondition.objects.filter(deployment=deployment)
        .filter(
            Q(claim__fingerprint__in=identities, state__in=LATENT_UNREAD_STATES)
            # Left pending on a version a re-derive closed, by a release that did not
            # carry it, and not carried since (a carry refused): no evaluation reads a
            # closed version, so it is not watched -- counted as watched, the decision
            # published READY over a watch whose subject had come true.
            #
            # The closed versions are this deployment's (a condition's deployment is
            # its claim's: assurance.latent.declare_condition), read through its
            # index. It was `claim__in=AssuranceClaim.objects.closed()`: a list
            # SQLite built by scanning every claim version of every deployment, in
            # the decision a revoke or a contradiction recomputes before it answers
            # -- a stop whose work grew with the whole database rather than with
            # its own deployment.
            | Q(
                claim__fingerprint__in=identities,
                claim__in=AssuranceClaim.objects.filter(deployment=deployment).closed(),
                state=LatentCondition.State.PENDING,
            )
            | Q(state__in=LATENT_HOLDING_STATES)
        )
        .select_related("claim")
        .order_by("pk")
    )


def not_read(condition) -> bool:
    """Whether nobody can say, now, whether ``condition`` holds: its subject cannot be
    read, its evaluation failed, or it is pending where nothing evaluates it -- on a
    version a re-derive closed."""
    return condition.state in LATENT_UNREAD_STATES or (
        condition.state == LatentCondition.State.PENDING and condition.claim.valid_to is not None
    )


def _claim_cap(applying: dict) -> str | None:
    """The worst of :data:`CLAIM_CAPS` over the kinds in ``applying`` that have
    anything in them; ``None`` when none has. Pure."""
    cap = None
    for kind, members in applying.items():
        if members:
            cap = _worse(cap, CLAIM_CAPS[kind])
    return cap


def accepted_risk_signal(deployment: Deployment, *, now) -> dict:
    """How the risks a person has accepted bear on the decision (owner decision Q6).

    An accepted finding is resolved for every deriver -- nobody re-opens a risk a
    person chose to carry -- but it is not resolved for the decision. It used to
    be: acceptance took the finding out of the decision altogether, so accepting a
    critical finding read READY, the same answer as fixing it.

    - An acceptance that STANDS (its ``risk_accepted_until`` is after ``now``)
      caps the decision at READY_RESTRICTED: deployable, with a named risk
      carried, never a clean READY.
    - An acceptance that has LAPSED, or never named an end, caps it at
      NEEDS_MORE_EVIDENCE: the decision to carry the risk no longer stands, and
      until a person decides again nobody has.
    - So does an acceptance OUTGROWN: the finding is now more severe than the
      severity it was accepted at (``risk_accepted_severity``), or the acceptance
      does not say what severity it covered. A next scan reporting the same
      signature as critical refreshes the severity and leaves the status alone,
      and a medium someone chose to carry is not a critical they chose to carry.

    ``valid_until`` is the earliest moment a standing acceptance lapses, which is
    when the decision stops being the one its inputs imply without any write --
    recorded with the decision so the first read after it recomputes
    (:func:`current_decision`). ``None`` when nothing here expires.
    """
    # `deployment` is among the columns read. Read through the related manager, each
    # row is handed the deployment it was read from by its `deployment_id`; deferred,
    # that column was fetched back one query per accepted finding (Phase 5 item 3:
    # 74 extra queries in one recompute of a deployment carrying 88 accepted risks).
    accepted = list(
        deployment.findings.filter(status=Finding.Status.ACCEPTED).only(
            "uuid", "title", "severity", "risk_accepted_until", "risk_accepted_severity", "deployment"
        )
    )
    standing = [
        f
        for f in accepted
        if f.risk_accepted_until is not None
        and f.risk_accepted_until > now
        and _acceptance_covers(f)
    ]
    lapsed = [f for f in accepted if f not in standing]
    cap = None
    if standing:
        cap = _worse(cap, ACCEPTED_RISK_CAPS["standing"])
    if lapsed:
        cap = _worse(cap, ACCEPTED_RISK_CAPS["lapsed_undated_or_outgrown"])
    return {
        "cap": cap,
        "standing": standing,
        "lapsed": lapsed,
        "valid_until": min((f.risk_accepted_until for f in standing), default=None),
    }


def decision_now(deployment: Deployment):
    """The moment ``deployment``'s decision is judged at: the clock, but never earlier
    than the moment its own record was last written (``updated_at``).

    Time moves the decision where no write does -- a risk accepted until a moment that
    has passed -- so the decision reads the clock, and a clock that steps back (an NTP
    correction, a machine restored from a snapshot, a host set wrong) used to take the
    decision back with it: an acceptance the record had already seen lapse, and had
    recorded the lapse of, read as standing again, and a recompute wrote READY_RESTRICTED
    over the NEEDS_MORE_EVIDENCE it had recorded. Every write of the record stamps
    ``updated_at`` with the clock as it read then -- the decision's own write among
    them (:func:`assurance.revision._write`) -- so no moment the record has been
    judged at is ever judged again as not yet reached. A clock read ahead only makes
    an acceptance lapse early, which holds the decision back, never lifts it.

    A step back that nothing wrote across is not seen: the record holds no later
    moment to be held to."""
    now = timezone.now()
    written = getattr(deployment, "updated_at", None)
    return written if written is not None and written > now else now


def _acceptance_covers(finding: Finding) -> bool:
    """Whether the severity accepted covers the finding's severity now. An
    acceptance that recorded none covers nothing, and a severity this platform does
    not rank is not shown to be within one it does."""
    accepted_at = (finding.risk_accepted_severity or "").strip().lower()
    current = (finding.severity or "").strip().lower()
    # Off the module, as `severity_rank` reads it: one order, the one the policy pins.
    ranked = _models.SEVERITY_ORDER
    if accepted_at not in ranked or current not in ranked:
        return False
    return severity_rank(current) <= severity_rank(accepted_at)


def _no_accepted_risk() -> dict:
    return {"cap": None, "standing": [], "lapsed": [], "valid_until": None}


def _completed_scan_signal(deployment: Deployment) -> str | None:
    """READY once a scan has run to completion against this deployment, else ``None``.

    Folded into the finding signal with :func:`_worse`, so it is a floor and not a
    cap: it lifts an unassessed deployment to READY and cannot make any real state
    look better. The distinction it carries is the one the finding count cannot --
    "a scan finished and found nothing" versus "nothing has ever been scanned"."""
    if deployment.last_complete_scan_at is None:
        return None
    return COMPLETED_SCAN_SIGNAL


def incomplete_evidence_cap(deployment: Deployment) -> str | None:
    """The cap a deployment's *unfinished* latest scan imposes, or ``None``.

    A scan the engine stopped early (the operator hit the failsafe, a ceiling
    tripped) leaves the deployment assessed by a fraction of the work, and the
    scanners that did not run are the ones that would have found the rest. So
    partial evidence caps at NEEDS_MORE_EVIDENCE: it can hold a decision back,
    never improve one. Nothing about it is a finding, which is why the finding
    signal alone could read a stopped scan as READY."""
    if deployment.evidence_incomplete:
        return SCAN_INCOMPLETE_CAP
    return None


@dataclass(frozen=True)
class DecisionParts:
    """Every input a decision is computed from, read once.

    This exists because reading them twice is a bug with no symptom. A caller that
    wants the decision *and* the reasoning behind it -- which is the whole job of
    :func:`decision_support` -- used to read each input once for the payload and
    then call :func:`compute_decision`, which read all of them again. Between the
    two reads a writer can land, and the answer is then stitched from two moments:
    ordinary-looking, internally impossible, and indistinguishable from a real one.

    Reproduced before this change: 81 samples of ``decision_support`` against a
    concurrent writer whose every write was atomic returned four distinct shapes,
    two of which no single database state can produce -- three contradicted claims
    beside ``decision=None`` (three contradicted claims force a cap), and a clean
    claim set beside ``needs_remediation`` (nothing was left to impose one).

    Frozen because these are facts as of one read, not a mutable scratchpad.
    """

    from_findings: str | None
    completed_scan: str | None
    complete_audit: str | None
    claim_signal: dict
    scan_cap: str | None
    coverage_cap: str | None
    # The per-workflow assurance chains, composed by `assurance.composition`'s
    # rule and narrowed by `workflow_chains.composition_decision_signal`. The
    # whole `Composition` rather than just the signal, because `decision_support`
    # reports the census and the deciding workflows, and reading those a second
    # time is the tear this dataclass exists to close.
    composition: Composition
    # Where those chains' outcomes came from. Part of the same read for the
    # same reason: a provenance census from a later moment, published beside
    # this composition, would describe a graph nobody ever had. It takes no
    # part in the decision -- `decide` never reads it -- and is carried here
    # only so the payload can report it without a second read.
    chain_provenance: dict
    # The risks a person has accepted (:func:`accepted_risk_signal`), read at the
    # same moment as everything else -- including the clock it was read against,
    # which is what makes an acceptance standing or lapsed.
    accepted_risk: dict = field(default_factory=_no_accepted_risk)


def read_decision_parts(deployment: Deployment, *, keyring=_READ_KEYRING, now=None) -> DecisionParts:
    """Read every decision input, in one pass.

    Wrapped in a transaction by callers that need the set to be consistent. The
    transaction narrows the window; reading each fact exactly once is what closes
    the demonstrated tear, and it does so at any isolation level -- on READ
    COMMITTED a second read of the same fact is a second moment even inside one
    transaction, so "read it once" is the load-bearing half.
    """
    from .authority_chain_records import read_approved

    # The approved set, read once: the composition counts what it expects from it,
    # and the authority chains read which effects need a chain from it.
    approved = read_approved(deployment)
    return DecisionParts(
        from_findings=_decision_from_findings(deployment),
        completed_scan=_completed_scan_signal(deployment),
        complete_audit=complete_audit_signal(deployment),
        claim_signal=claim_decision_signal(deployment, keyring=keyring, approved=approved),
        scan_cap=incomplete_evidence_cap(deployment),
        coverage_cap=coverage_decision_cap(deployment),
        composition=composition_for(deployment, keyring, expected=list(approved.values()) or None),
        # Read here with everything else, inside the caller's transaction, for
        # the reason the docstring above gives: reading each fact exactly once
        # is what closes the tear. A census read later would describe a
        # different moment from the composition it is published beside.
        chain_provenance=read_chain_provenance(deployment),
        accepted_risk=accepted_risk_signal(deployment, now=now or decision_now(deployment)),
    )


def decide(parts: DecisionParts) -> str | None:
    """The decision those parts imply. Pure: no reads, no writes, no clock."""
    # A completed scan is an assessment even when it found nothing, so it enters
    # as READY and `_worse` does the rest: it can only turn "nothing has assessed
    # this" into READY, never improve a real finding-based state. Without it a
    # deployment scanned clean read as "not yet assessed", which is the same
    # answer as a deployment nobody ever scanned.
    base = _worse(
        _worse(
            _worse(parts.from_findings, parts.completed_scan),
            # A complete audit that found nothing is an assessment too, and the reason
            # coverage is recorded rather than only reported: without it, a deployment
            # whose every declared component was assessed clean has no findings and so
            # reads as unassessed -- indistinguishable from one nobody has looked at.
            parts.complete_audit,
        ),
        # The compositional assurance graph: what the deployment's per-workflow
        # authority-to-effect chains establish, composed worst-of-N by
        # `assurance.composition`. It enters through `_worse` like the other two
        # assessments, and it can only be READY here when the approved workflow set
        # is recorded and fully reported -- `composition_decision_signal` returns
        # None otherwise, precisely so one held chain cannot make an unassessed
        # deployment ready. A chain that VIOLATES sets NOT_RECOMMENDED, and this is
        # the only signal that can: a deployment producing an effect its authority
        # does not cover is a fact about the deployment, not a doubt about it.
        composition_decision_signal(parts.composition),
    )
    cap = parts.claim_signal["cap"]
    accepted_cap = parts.accepted_risk["cap"]
    # Coverage of the system, not strength of the evidence: something the customer
    # declared, or something flagged high risk, was never assessed at all. Every
    # fact gathered can be genuine and the audit still be incomplete.
    if (
        base is None
        and cap is None
        and parts.scan_cap is None
        and parts.coverage_cap is None
        and accepted_cap is None
    ):
        # Assessed by nothing at all: genuinely no decision.
        return None
    # A risk a person accepted is a cap like the others: it holds the decision back,
    # never lifts it.
    return _worse(_worse(_worse(_worse(base, cap), parts.scan_cap), parts.coverage_cap), accepted_cap)


def compute_decision(
    deployment: Deployment,
    *,
    paused: bool = False,
    parts: DecisionParts | None = None,
    keyring=_READ_KEYRING,
) -> str | None:
    """The six-state decision implied by a deployment's active findings, its
    current assurance claims (Stage 1C), whether its latest scan finished, and
    what its approved workflows' assurance chains establish.

    The decision is the *worse* of the finding-based signal, the claim-based cap,
    the incomplete-evidence cap and the compositional chain signal
    (:mod:`assurance.composition`, read by :mod:`assurance.workflow_chains`). ``paused`` (the operator failsafe, passed by
    the caller) overrides everything. Returns ``None`` — no decision — only when
    nothing has assessed the deployment; an absent decision is never READY.

    ``parts`` lets a caller that has already read the inputs hand them over
    instead of having them read a second time. That is not an optimisation: two
    reads of the same fact are two moments, and a caller reporting both the
    decision and its reasoning must report one moment or neither.
    """
    if paused:
        # Nothing is read at all: the failsafe decides, so no fact about the
        # deployment can change the answer.
        return Deployment.Decision.PAUSED
    return decide(parts if parts is not None else read_decision_parts(deployment, keyring=keyring))


def _standing_brief(claim: AssuranceClaim, signal: dict) -> dict:
    """:func:`_claim_brief`, with the claim's standing (assurance.claim_footing) where it
    is not plain current. Read from what :func:`claim_decision_signal` computed: no
    statement of its own."""
    standing = signal.get("standings", {}).get(str(claim.uuid))
    return {**_claim_brief(claim), **({"standing": standing} if standing else {})}


def _claim_brief(claim: AssuranceClaim) -> dict:
    """The minimal, non-sensitive identity of a claim for a decision-support view —
    what it is and where it stands, no raw evidence."""
    return {
        "uuid": str(claim.uuid),
        "claim_type": claim.claim_type,
        "status": claim.status,
        "statement": claim.statement,
    }


def _unread_conditions_note(conditions) -> str:
    """Why the decision is held when the only thing holding it is a declared
    precondition nobody can read -- naming each claim and what it rests on."""
    named = "; ".join(
        f"the {c.claim.claim_type} claim rests on {c.subject!r} ({c.get_kind_display().lower()}), "
        + (
            "which cannot be read"
            if c.state == LatentCondition.State.UNOBSERVABLE
            else "whose evaluation failed"
            if c.state == LatentCondition.State.EVALUATION_FAILED
            else "watched on a version a re-derive closed and not yet carried to the current one"
        )
        for c in conditions
    )
    return (
        f"Held at 'needs more evidence' by {len(conditions)} declared precondition(s) that "
        f"cannot be checked now: {named}. What cannot be established is not read as holding."
    )


def _held_by_fired_note(claims) -> str:
    """Why the decision is held when what holds it is a declared condition that
    fired on a claim whose row does not say so -- naming each claim."""
    named = ", ".join(sorted({c.claim_type for c in claims}))
    return (
        f"Held at 'needs more evidence' by a declared condition that fired on {len(claims)} "
        f"claim(s) ({named}) and still holds: the precondition each rests on gave way, and "
        "nothing has found it back at its baseline or accepted it. The claim reads no better "
        "than stale until the condition re-arms or a person withdraws it."
    )


def _tool_brief(binding) -> dict:
    from .tool_contract import brief

    return brief(binding)


def _chain_brief(recorded) -> dict:
    from .authority_chain_records import chain_brief

    return chain_brief(recorded)


def _effect_brief(effect, deployment) -> dict:
    from .authority_chain_records import effect_brief

    return effect_brief(effect, str(deployment.uuid))


def _hops_named(records, verdict: str) -> str:
    """Each chain and the hops of ``verdict`` in it, with the first reason each."""
    parts = []
    for r in records:
        hops = [h for h in r.verdict.hops if h.verdict == verdict]
        named = "; ".join(
            f"hop {h.index} {h.hop.source.ref!r} {h.hop.relation} {h.hop.target.ref!r}"
            + (f" ({h.reasons[0].detail})" if h.reasons else "")
            for h in hops
        )
        parts.append(f"{r.row.workflow} -> {r.row.effect}: {named}")
    return " | ".join(parts)


def _broken_chains_note(records) -> str:
    # The one broken reading that says an effect was NOT produced (F1): a provider's
    # signed readback answered not_applied (assurance.authority_chain.readback).
    not_produced = "effect_not_produced"
    codes = {
        reading.code
        for record in records
        for hop in record.verdict.hops
        if hop.verdict == "broken"
        for reading in hop.reasons
        if reading.verdict == "broken"
    }
    authority = (
        " The effect was produced through authority this deployment's own graph, approvals or Action Gate say it "
        "did not have."
    )
    readback = (
        " A provider's signed readback says the effect was not produced: record the chain the effect was produced "
        "through, if it was."
    )
    if codes == {not_produced}:
        said = readback
    elif not_produced in codes:
        said = authority + readback
    else:
        said = authority
    return (
        f"Held at 'needs remediation' by {len(records)} authority chain(s) the record contradicts: "
        f"{_hops_named(records, 'broken')}.{said}"
    )


def _unproven_chains_note(records) -> str:
    return (
        f"Held at 'needs more evidence' by {len(records)} authority chain(s) with a hop nothing "
        f"proves: {_hops_named(records, 'unproven')}. A chain with an unproven hop cannot read ready."
    )


def _effects_named(effects) -> str:
    return "; ".join(
        f"{f'workflow {e.workflow!r}' if e.workflow else 'no approved workflow'} through {e.kind} "
        f"{e.identifier!r} ({', '.join(e.reasons)})"
        for e in effects
    )


def _authority_gaps_note(signal) -> str:
    """Every authority gap that holds the decision at needs more evidence, each named:
    the chains with an unproven hop, the consequential effects no chain names, and the
    tools whose effect class nobody declared."""
    parts = []
    if signal["authority_chains_unproven"]:
        parts.append(_unproven_chains_note(signal["authority_chains_unproven"]))
    missing, unknown = signal["authority_chains_missing"], signal["effect_classes_unknown"]
    if missing:
        parts.append(
            f"Held at 'needs more evidence' by {len(missing)} consequential effect(s) no authority chain in "
            f"force names: {_effects_named(missing)}. Record the chain each was produced through; a missing "
            "chain reads as an unproven one."
        )
    if unknown:
        parts.append(
            f"Held at 'needs more evidence' by {len(unknown)} approved tool(s) whose effect class is unknown: "
            f"{_effects_named(unknown)}. Nothing says whether their effect needs an authority chain; declare "
            "the effect class (read, write or destructive)."
        )
    return " ".join(parts)


def _accepted_brief(finding: Finding) -> dict:
    """An accepted finding for the decision-support view: what it is, how severe,
    and when its acceptance ends (``None`` for one that never named an end)."""
    until = finding.risk_accepted_until
    return {
        "uuid": str(finding.uuid),
        "title": finding.title,
        "severity": finding.severity,
        "accepted_until": until.isoformat() if until else None,
    }


#: A composition that assessed nothing, used to ask what the decision would be
#: WITHOUT the chain signal. `decision_support` needs that counterfactual to say
#: whether the chains are the binding constraint or merely agree with something
#: else, and a note that says "the chains place it there" when the findings
#: already did is the kind of near-miss sentence an operator acts on wrongly.
#: Pure and constant: `compose([])` reads nothing and calls no clock.
_NO_CHAINS: Composition = compose_chains([])


def decision_support(deployment: Deployment, *, paused: bool | None = None) -> dict:
    """The deployment's decision with *why* — the honest decision-support artifact
    (Stage 1C). Shows the final decision, the finding-based signal and the claim cap
    that combined into it, and exactly which current claims support or undermine it,
    so a reader can see that a READY decision stands only while its claims stay
    current.

    A read-only computed view; it does not persist anything.

    Every input is read ONCE, inside one transaction, and the decision is derived
    from that one read rather than recomputed from a second one. This function is
    the artifact the roadmap's "no torn read" bar is about -- it returns the
    decision *and the claims behind it*, which is exactly the pair that must not
    come from two moments -- and it was the one place doing it twice.

    The revision the parts were read at rides in the payload so a consumer can
    fence its own next read (``assurance.revision.read_decision(at_least=...)``).
    Before this, the fence existed only for in-process Python callers: nothing over
    HTTP could tell a fresh answer from a stale one.

    ``paused``: ``None`` -- the default, and the only reading fit to publish --
    takes the operator's pause from the same row, in the same statement, as the
    revision. ``True``/``False`` impose one instead, which is a what-if: the
    revision in the payload is still the row's, so it no longer names the pause
    the body was computed under.

    The row's decision IN FORCE: a row behind its own transition log is read as
    the log records it (:func:`assurance.revision.published_decision`), and that
    is where the pause comes from. Read off the stale row, a pause the log holds
    was published as ``paused: False`` and a live READY. Nothing is written here
    to repair it -- that is :func:`current_decision`'s, through the one writer.
    """
    # Lazy import: assurance.policy imports the decision rules from THIS module, so
    # a top-level import here would be circular.
    from .policy import policy_pin
    from .revision import published_decision

    with transaction.atomic():
        # The pin of the rules the parts are read under, taken before them: a rule
        # that moved while they were read is not named beside a decision it did not
        # compute (see recompute_decision).
        pin = policy_pin(deployment)
        parts = read_decision_parts(deployment)
        # Read inside the same transaction as the parts, so the revision names the
        # moment the parts describe rather than a later one. The pause is the
        # stored decision, so it comes from this same row read too: the route used
        # to take it from the instance it loaded BEFORE this transaction, and a
        # pause committed in between was published as a live READY under the
        # revision that records the pause.
        row = published_decision(deployment.pk)
    stored, revision = row if row is not None else (None, None)
    if paused is None:
        paused = stored == Deployment.Decision.PAUSED
    signal = parts.claim_signal
    from_findings = None if paused else parts.from_findings
    scan_cap = None if paused else parts.scan_cap
    coverage_cap = None if paused else parts.coverage_cap
    # Nulled under `paused` like the other signals, for the same reason: the
    # failsafe decides, so no signal contributed to THIS decision. The census
    # below is NOT nulled -- a paused deployment's violated chain is still a
    # violated chain, and hiding it would be the silent zero with a good excuse.
    chain_signal = None if paused else composition_decision_signal(parts.composition)
    decision = compute_decision(deployment, paused=paused, parts=parts)
    # What the decision would be if the chains had said nothing. Not an
    # optimisation: it is the only way to tell a chain that SET the decision from
    # one that agrees with a finding that already had.
    without_chains = None if paused else decide(replace(parts, composition=_NO_CHAINS))
    chains_are_binding = not paused and decision != without_chains
    # The same counterfactual for the risks a person accepted: they are named as
    # the reason only when they are what holds the decision where it is.
    accepted = parts.accepted_risk
    accepted_cap = None if paused else accepted["cap"]
    without_acceptance = None if paused else decide(replace(parts, accepted_risk=_no_accepted_risk()))
    acceptance_is_binding = not paused and decision != without_acceptance

    if paused:
        note = "Operator failsafe is paused; the deployment is not deploying regardless of findings or claims."
    elif (
        chain_signal == Deployment.Decision.READY_RESTRICTED
        and parts.composition.decision == composition_READY
        and parts.composition.authorization_checked
        and chains_are_binding
    ):
        # Every approved workflow holds, and the chains alone place the deployment
        # here -- restricted, because some of what holds is a permit check. Its own
        # sentence: the generic one below says the chains "place it there" without
        # saying why a composition whose every chain held is not READY.
        note = (
            f"Ready with restrictions: every one of the {parts.composition.workflows_expected} "
            f"approved workflow(s) has a chain outcome and all of them hold, but "
            f"{len(parts.composition.authorization_checked)} hold on an authorization check "
            "alone -- the gate authorized the action at dispatch, and no record shows the "
            f"effect happened within that authority. {explain_composition(parts.composition)}"
        )
    elif chain_signal is not None and chain_signal != composition_READY and chains_are_binding:
        # The per-workflow chains, and nothing else, place the deployment here --
        # `chains_are_binding` is what earns the "not" in the sentence. Without the
        # counterfactual this branch fired whenever the chains merely AGREED with the
        # finding signal, and told the operator to go look at workflow chains for a
        # decision the findings had already made.
        note = (
            f"{explain_composition(parts.composition)} Approved-workflow chains, not "
            f"findings or claims, place it there: without them this deployment would "
            f"read {without_chains or 'not yet assessed'}."
        )
    elif coverage_cap is not None and decision == Deployment.Decision.AUDIT_INCOMPLETE:
        manifest = coverage_manifest(deployment)
        note = (
            f"Held at 'audit incomplete': {manifest['summary']}. Parts of the system "
            "were never assessed, so every fact gathered here can be genuine and the "
            "assessment still be short."
        )
    elif acceptance_is_binding and accepted["lapsed"]:
        titles = ", ".join(sorted(f.title for f in accepted["lapsed"]))
        note = (
            f"Held at 'needs more evidence' by {len(accepted['lapsed'])} accepted risk(s) "
            f"whose acceptance has lapsed or never named an end ({titles}). Accepting a "
            "risk is a decision to carry it for a stated time; past that time nobody "
            "has decided to carry it."
        )
    elif acceptance_is_binding:
        titles = ", ".join(sorted(f.title for f in accepted["standing"]))
        note = (
            f"Ready with restrictions: {len(accepted['standing'])} risk(s) accepted until "
            f"{accepted['valid_until'].isoformat()} at the earliest ({titles}). An accepted "
            "risk is carried, not removed; when its acceptance lapses the decision needs "
            "more evidence."
        )
    elif scan_cap is not None and _worse(from_findings, signal["cap"]) != decision:
        note = (
            "Held at 'needs more evidence' because the latest scan stopped before "
            "it finished; the scanners that did not run are not accounted for, so "
            "this is not an assurance result."
        )
    elif signal["cap"] and _worse(from_findings, signal["cap"]) == signal["cap"] and from_findings != signal["cap"]:
        held = ", ".join(sorted({c.claim_type for c in signal["contradicted"] + signal["stale"] + signal["unknown"]}))
        if signal["contradicted"]:
            note = f"Held at 'needs remediation' by a contradicted assurance claim ({held}); a current claim's boundary does not hold."
        elif signal["authority_chains_broken"]:
            note = _broken_chains_note(signal["authority_chains_broken"])
        elif signal["held"] and not (signal["stale"] or signal["unknown"] or signal["retest_pending"]):
            note = _held_by_fired_note(signal["held"])
        elif signal["superseded_tool_contracts"] and not (
            signal["stale"] or signal["unknown"] or signal["retest_pending"]
        ):
            tools = ", ".join(sorted({b.tool_identifier for b in signal["superseded_tool_contracts"]}))
            note = (
                f"Held at 'needs more evidence' by {len(signal['superseded_tool_contracts'])} approval(s) "
                f"or claim(s) bound to a tool contract that has since changed ({tools}). An approval "
                "made under a tool's earlier schema or effect class does not authorize what the tool "
                "may do now; bind it again to the contract in force."
            )
        elif signal["unread_conditions"] and not (
            signal["stale"] or signal["unknown"] or signal["retest_pending"] or signal["legally_stale"]
        ):
            note = _unread_conditions_note(signal["unread_conditions"])
        elif (
            signal["authority_chains_unproven"]
            or signal["authority_chains_missing"]
            or signal["effect_classes_unknown"]
        ) and not (signal["stale"] or signal["unknown"] or signal["retest_pending"] or signal["legally_stale"]):
            note = _authority_gaps_note(signal)
        elif not (signal["stale"] or signal["unknown"] or signal["retest_pending"]):
            legal = ", ".join(sorted({c.claim_type for c in signal["legally_stale"]}))
            note = (
                f"Held at 'needs more evidence' by a claim a person judged legally stale ({legal}); "
                "an obligation beneath it moved materially, and it needs re-assessing on legal grounds."
            )
        else:
            reason = "an open retest obligation" if signal["retest_pending"] and not (signal["stale"] or signal["unknown"]) else f"a stale or unproven claim ({held})"
            note = f"Held at 'needs more evidence' by {reason}; supporting evidence is not current."
    elif decision == Deployment.Decision.READY and not signal["supporting"] and signal.get("withdrawn"):
        note = (
            "Ready, and supported by no current assurance claim: "
            f"{len(signal['withdrawn'])} current claim version(s) left out as withdrawn, none counted."
        )
    elif decision == Deployment.Decision.READY and signal["supporting"]:
        # The partially-verified ones are counted SEPARATELY. They impose no cap
        # -- an unreadable reference is a limit on the measurement, not a defect
        # to remediate -- but folding them silently into one "supported by N"
        # tells the operator that N claims stand behind this, when one of them
        # was established over a graph it could not read whole. The decision is
        # right; the sentence about it has to be right too.
        partial = [c for c in signal["supporting"] if c.status == AssuranceClaim.ClaimStatus.PARTIALLY_VERIFIED]
        if partial:
            note = (
                f"Ready, and supported by {len(signal['supporting'])} current assurance claim(s) "
                f"with no open retest — {len(partial)} of them only partially verified "
                f"({', '.join(sorted(c.claim_type for c in partial))}), measured over a graph "
                "part of which could not be read."
            )
        else:
            note = f"Ready, and supported by {len(signal['supporting'])} current assurance claim(s) with no open retest."
        if signal.get("withdrawn"):
            note += f" {len(signal['withdrawn'])} current claim version(s) left out as withdrawn, not counted."
    elif chain_signal == composition_READY and chains_are_binding:
        # READY that came from the chains rather than from a scan or a claim. Before
        # this the sentence fell through to "Decision reflects the deployment's
        # active findings", which for a deployment with no findings at all is a
        # statement about nothing, offered as the reason.
        note = (
            f"Ready: every one of the {parts.composition.workflows_expected} approved "
            f"workflow(s) has a chain outcome and all of them hold. "
            f"{explain_composition(parts.composition)}"
        )
    elif decision is None:
        note = "Not yet assessed: no findings, no assurance claims and no workflow chains."
    else:
        note = "Decision reflects the deployment's active findings; no current claim holds it back."

    return {
        "decision": decision,
        "decision_label": Deployment.Decision(decision).label if decision else None,
        # The monotonic revision the whole payload was read at. A consumer that
        # acts on this answer can pass it back as `at_least` and be told, rather
        # than guess, whether what it is holding has been superseded.
        "revision": revision,
        "from_findings": from_findings,
        "claim_cap": signal["cap"],
        "coverage_cap": coverage_cap,
        "accepted_risk_cap": accepted_cap,
        # Every risk a person has accepted, standing or lapsed, with the moment
        # each acceptance ends. Reported even when it is not what binds the
        # decision: a carried risk is part of what the decision rests on.
        "accepted_risk": {
            "standing": [_accepted_brief(f) for f in accepted["standing"]],
            "lapsed": [_accepted_brief(f) for f in accepted["lapsed"]],
            "valid_until": accepted["valid_until"].isoformat() if accepted["valid_until"] else None,
        },
        # The compositional assurance graph, reported rather than only decided
        # with. Shaped by `workflow_chains.composition_payload` because the ingest
        # routes publish the same block, and two hand-written copies of one shape
        # are two things that can disagree about the same deployment.
        "composition": composition_payload(
            parts.composition,
            signal=chain_signal,
            provenance=parts.chain_provenance,
        ),
        "paused": paused,
        # The assurance policy this decision is made under — pinned so a later
        # change to the rules can tell whether the policy still holds.
        "policy_version": pin,
        "claims": {
            "has_claims": signal["has_claims"],
            "retest_pending": signal["retest_pending"],
            # Each marked with its standing where it is not plain current (withdrawn,
            # narrowed, superseded), as `supporting` marks narrowed: a deployment with
            # none publishes what it always did.
            "contradicted": [_standing_brief(c, signal) for c in signal["contradicted"]],
            "stale": [_standing_brief(c, signal) for c in signal["stale"]],
            "unknown": [_standing_brief(c, signal) for c in signal["unknown"]],
            "legally_stale": [_claim_brief(c) for c in signal["legally_stale"]],
            "unread_conditions": [
                {"uuid": str(c.uuid), "state": c.state, "kind": c.kind, "subject": c.subject,
                 "claim": _claim_brief(c.claim)}
                for c in signal["unread_conditions"]
            ],
            # The current claims a fired condition holds, whatever their rows read.
            "held": [_claim_brief(c) for c in signal["held"]],
            # The approvals and claims bound to a tool contract that has since moved.
            "superseded_tool_contracts": [_tool_brief(b) for b in signal["superseded_tool_contracts"]],
            # The authority chains in force whose hops the record contradicts, and
            # those with a hop nothing proves -- each with the hops that hold it.
            "authority_chains_broken": [_chain_brief(r) for r in signal["authority_chains_broken"]],
            "authority_chains_unproven": [_chain_brief(r) for r in signal["authority_chains_unproven"]],
            # The consequential effects no chain in force names -- each with the chain
            # to record -- and the approved tools whose effect class is unknown.
            "authority_chains_missing": [_effect_brief(e, deployment) for e in signal["authority_chains_missing"]],
            "effect_classes_unknown": [_effect_brief(e, deployment) for e in signal["effect_classes_unknown"]],
            "supporting": [
                {**_claim_brief(c), **({"standing": "narrowed"} if str(c.uuid) in signal.get("narrowed", ()) else {})}
                for c in signal["supporting"]
            ],
            # The current versions left out of every figure here, withdrawn: said where
            # there are any, so a deployment with none publishes what it always did.
            **({"withdrawn_not_counted": len(signal["withdrawn"])} if signal.get("withdrawn") else {}),
        },
        "note": note,
    }


class TransactionLostInHook(Exception):
    """``recompute_decision``'s ``also_in_transaction`` failed in a way that ended,
    or may have ended, the decision's transaction. Nothing was committed; the caller
    runs the recompute again without it."""


class DecisionMovedWhileRead(Exception):
    """A decision computed from inputs read with no transaction open was NOT written:
    the row it was read from has been written since (``recompute_decision(read_first=
    ...)``). Nothing was written; the caller reads again, or leaves the decision held."""


@dataclass(frozen=True)
class ReadFirst:
    """A decision computed BEFORE its write, from inputs read with no write transaction
    open (:func:`recompute_decision_read_first`), and the row it was read from.

    ``row``: the decision columns as read (:func:`_as_read`); ``in_force``: the decision
    in force and its revision, as read; ``decision`` and the ``parts``, ``keyring`` and
    ``pin`` it was computed from (``parts`` and ``pin`` None for a pause, which reads
    nothing)."""

    row: tuple
    in_force: tuple
    decision: str | None
    parts: DecisionParts | None
    keyring: object
    pin: str | None
    #: Whether the decision was another writer's (no stamp of this release's) BEFORE a
    #: recompute's own token took the place of its stamp (:data:`READING_PREFIX`); None
    #: where the row names no such token, and it is judged from the row as locked.
    foreign: bool | None = None
    #: The version of the row that was read (:func:`_row_version`), where the write is made
    #: on that version alone; None where a token in the row says whether it was written.
    version: str | None = None


def _as_read(row: Deployment) -> tuple:
    """The decision columns of ``row``: what a write computed from a read of it requires
    to be unchanged. Every write of them -- a recompute, a hold, another take-down's
    hold, a refresh -- goes through :func:`recompute_decision`, which rewrites the policy
    column; a hold names its own token there (:func:`recompute_decision_read_first`)."""
    return (
        row.decision,
        row.decision_revision,
        row.decision_policy,
        row.decision_keyring,
        row.decision_valid_until,
    )


#: Where a stored decision is held when it could not be recomputed
#: (``recompute_decision(unrecomputed=...)``): the state this vocabulary already reads
#: an input nobody can read as -- a declared precondition that cannot be read, or
#: whose evaluation failed, caps here too (:data:`CLAIM_CAPS`). The vocabulary has no
#: "could not be computed" of its own, and READY_RESTRICTED or READY would be a
#: decision nothing computed. Not the worst state: that would say something was
#: found, and nothing was.
UNRECOMPUTED_HOLD = Deployment.Decision.NEEDS_MORE_EVIDENCE

#: What the policy column of a decision held that way holds, before why: never a
#: policy stamp (``<pin>@r<revision>``), so every publishing read recomputes it
#: (:func:`current_decision`) and it stands only until one can.
UNRECOMPUTED_PREFIX = "unrecomputed:"

#: What the policy column of a decision that is NOT held names while a recompute reads
#: its inputs with no write transaction open (:func:`recompute_decision_read_first`,
#: ``hold=False``), before the recompute's own token: ``reading:s<token>`` for a row
#: this release had stamped, ``reading:f<token>`` for another writer's. The decision
#: stays where it stands -- nothing read, nothing moved (``recompute_decision(mark=
#: ...)``) -- and every other write of the decision columns rewrites the column, so a
#: write landing between the read and its write is seen. Never a policy stamp, so a
#: publishing read meanwhile recomputes the row itself rather than publish it.
READING_PREFIX = "reading:"


def recompute_decision(
    deployment: Deployment,
    *,
    paused: bool | None = None,
    brought_current: bool = False,
    claim: str | None = None,
    after_claim: str | None = None,
    also_in_transaction=None,
    unrecomputed: str | None = None,
    unrecomputed_at_least: str | None = None,
    read_first: ReadFirst | None = None,
    mark: str | None = None,
    row_fields: dict | None = None,
) -> str | None:
    """Compute and persist the deployment's decision. Returns the new decision
    (``None`` for a deployment neither findings nor claims have assessed).

    The write goes through :func:`assurance.revision.accept_transition` rather
    than a bare save, so the decision, its monotonic revision and the transition
    recording the move all commit together. Before that, the decision moved on its
    own: a consumer reading it alongside the claims behind it could catch the two
    from different moments, and the result was an ordinary-looking answer
    assembled from a state that never existed.

    Computed UNDER the row lock, from inside the transaction that writes it. It was
    computed first and written after, so a signed violation recorded between the
    two was overwritten by the READY computed before it arrived, and an operator's
    pause committed in between was lifted by a caller that had read "not paused"
    at the start of its request.

    ``paused``: ``True`` pauses, ``False`` computes without a pause (an explicit
    lift), and ``None`` -- the default -- keeps the pause in force under the row
    LOCK, which is the only reading of "don't change the pause" a concurrent
    operator cannot slip past. In force, not merely stored: a row written back
    beneath its transition log holds the decision from before the log's last
    move, and the log is what was recorded and published
    (:func:`assurance.revision.decision_in_force`). Reading the pause off such a
    row recorded, on the repair, a lift -- or a re-pause -- no operator made.

    ``brought_current``: the caller carried what the release before left and read
    every watch (or there was none to read). Any other recompute of a decision
    another writer left keeps it recognisable -- the policy stamp cleared -- so the
    next publishing read still brings it current. ``claim``: what
    :func:`_claim_for_this_release` leaves in the policy column of such a decision in
    place of the stamp, a token of that claim's own. ``after_claim``: the token the
    caller's claim left before the watches were read. The row is brought current only
    if it still holds that token -- every recompute since, by anyone, rewrote the
    column: another refresh's claim, a revoke, the recompute route -- and its keyring
    column is still marked: a recompute of the release before since rewrote that
    bare. Either way a recompute the watches did not see landed after they were read,
    and the row is left recognisable.

    ``also_in_transaction``: called with the locked row and the new decision after
    the decision is written, inside the same transaction, so what it writes commits
    with the decision or not at all. It must not wait: the recompute route passes
    the record of a dispatch the decision now owes
    (:class:`assurance.dispatch.OwedRecorder`), written in a savepoint. If it raises,
    or leaves the transaction marked for rollback -- SQLite rolls a whole
    transaction back on some I/O, full-disk, memory and busy errors, and a
    swallowed error there left the outer block to roll back SILENTLY, undoing a
    pause the route then reported as done -- this raises
    :class:`TransactionLostInHook` instead of committing, and nothing is written.

    ``unrecomputed``: why the decision could not be computed, for a stop that has
    landed while the recompute of the decision it moved failed (a claim taken down,
    ``assurance.views._take_down``). Nothing is read and no rule applied: the decision
    is held at :data:`UNRECOMPUTED_HOLD`, or where it stands if that is worse -- a
    pause stays a pause, a NOT_RECOMMENDED is not lifted -- so it is never READY and
    never better than before. Its policy column names why (:data:`UNRECOMPUTED_PREFIX`)
    and is never a stamp, so the first publishing read recomputes it, and while that
    cannot either the read fails rather than publish a decision nothing computed.
    Through this writer, as every write of the decision columns is.

    ``read_first``: the decision computed already, from inputs read with NO write
    transaction open (:func:`recompute_decision_read_first`). Nothing is read here but
    the row and its log head: the decision is written only if the row is still as it
    was read -- its decision columns and the decision in force -- and otherwise
    :class:`DecisionMovedWhileRead` is raised and nothing is written. The write is the
    same as any recompute's.

    ``row_fields``: columns of the deployment's own row that the caller's transaction
    still has to write, by name: the decision is computed with them, and they are written
    with it. A caller that wrote them first would hold the row for the whole read.

    WHERE THE INPUTS ARE READ. Under the lock -- but inside a caller's open transaction, on
    a database with row locks, BEFORE it, and written only if the row is still the version
    that was read (:func:`_recompute_read_before_the_lock`). A stop of the deployment writes
    that row, and waited for the whole read.

    ``mark``: with ``read_first``, place this token in the policy column and nothing
    else, only if the row is still as it was read (else :class:`DecisionMovedWhileRead`):
    no input or rule read, the decision, its revision, keyring and lapse left where they
    stand, no transition. A recompute that reads with no write transaction open writes
    only if the row still names it (:data:`READING_PREFIX`). Through this writer, as
    every write of the decision columns is.
    """
    from . import observed_outcomes
    from .revision import accept_transition, decision_in_force

    row_fields = row_fields or {}
    reads_inputs = paused is not True and unrecomputed is None and mark is None
    if read_first is None and reads_inputs and _holds_a_row_lock_until_its_caller_ends():
        try:
            return _recompute_read_before_the_lock(
                deployment,
                paused=paused,
                row_fields=row_fields,
                brought_current=brought_current,
                claim=claim,
                after_claim=after_claim,
                also_in_transaction=also_in_transaction,
            )
        except DecisionMovedWhileRead:
            pass  # overtaken on every try: read under the lock below, so it is decided
    with transaction.atomic():
        # no_key: a pause waits for no row being inserted under the deployment, and two
        # recomputes still wait for each other (assurance.revision, "What the lock does").
        locked = Deployment.objects.select_for_update(no_key=True).get(pk=deployment.pk)
        if read_first is not None and _as_read(locked) != read_first.row:
            raise DecisionMovedWhileRead(deployment.pk)
        if read_first is not None and read_first.version is not None and _row_version(locked.pk) != read_first.version:
            raise DecisionMovedWhileRead(deployment.pk)
        for name, value in row_fields.items():
            setattr(locked, name, value)
        if mark is not None:
            # A token for a recompute reading with no write transaction open: the
            # decision and every other column where they stand, nothing read.
            decision, columns = locked.decision, {"decision_policy": mark}
        else:
            # Another writer's decision stays recognisable unless this caller brought it
            # current, and no recompute of that writer's has landed since it did.
            foreign = locked.decision is not None and not stamped_in_force(locked)
            if read_first is not None and read_first.foreign is not None:
                # The row names the recompute's own token in place of its stamp: whose
                # the decision was is what the token says it was before.
                foreign = read_first.foreign
            if after_claim is not None:
                brought_current = brought_current and _still_claimed(locked, after_claim)
            keep_foreign = foreign and not brought_current
            # ONE reading of the decision in force, under the lock: the pause is taken
            # from it and the move is made from it, so the two cannot disagree, and a
            # row behind its log is repaired -- and reported -- once.
            in_force = decision_in_force(locked)
            if read_first is not None and (in_force.decision, in_force.revision) != read_first.in_force:
                raise DecisionMovedWhileRead(deployment.pk)
            hold_pause = in_force.decision == Deployment.Decision.PAUSED if paused is None else paused
            keyring = read_first.keyring if read_first is not None else observed_outcomes.trusted_keyring()
            # ONE read of the keyring: the decision is computed under it and stamped
            # with it. Three reads (here, inside the composition, and in the
            # fingerprint) could each see a different file mid-rotation, and a READY
            # computed under the old keys was stamped as current under the new ones.
            # Read once, so the decision and the moment it stops holding come from the
            # same reading. A pause reads nothing, and nothing about it expires.
            #
            # The rules' pin likewise, and BEFORE any rule is applied: the stamp names the
            # rules the decision was read under. Taken after, a rule that moved during the
            # evaluation stamped a decision the old rules computed as the new rules' own,
            # and every publishing read served it as current -- a READY_RESTRICTED the
            # rules in force hold at needs-remediation. Taken before, the stamp names the
            # rules it read, and a publishing read recomputes it under the ones in force.
            #
            # A decision held where no recompute could reach (`unrecomputed`) reads no input
            # and no rule, as a pause does not.
            reads = not hold_pause and unrecomputed is None
            if read_first is not None:
                # Read before this transaction, from the row as it still stands: nothing
                # is read under the lock.
                pin, parts = read_first.pin, read_first.parts
            else:
                pin = _current_policy_pin() if reads else None
                parts = _read_inputs_once(locked, keyring) if reads else None
            if read_first is not None and unrecomputed is None:
                decision = read_first.decision
            elif unrecomputed is not None:
                # ``unrecomputed_at_least``: a floor the caller knows from the rules alone (a
                # contradiction's cap), so the hold is never more permissive than the
                # decision the recompute will reach.
                decision = (
                    Deployment.Decision.PAUSED
                    if hold_pause
                    else _worse(_worse(in_force.decision, UNRECOMPUTED_HOLD), unrecomputed_at_least)
                )
            else:
                decision = compute_decision(locked, paused=hold_pause, parts=parts, keyring=keyring)
            moved = accept_transition(locked, to_decision=decision, in_force=in_force)
            columns = dict(
                # Marked as this release's (`keyring_stamp`): the release before rewrites
                # this column bare on every recompute of its own, one that moves nothing
                # included, and that is how such a recompute is told apart.
                decision_keyring=keyring_stamp(observed_outcomes.keyring_fingerprint(keyring)),
                decision_valid_until=parts.accepted_risk["valid_until"] if parts is not None else None,
                # The rules this was computed under, AND the revision it stands at. Kept
                # recognisable, no stamp: the claim's token for a claim, else nothing --
                # which takes any claim's token away with it. A held decision names why.
                decision_policy=(
                    f"{UNRECOMPUTED_PREFIX}{unrecomputed}"[:80]
                    if unrecomputed is not None
                    else claim if keep_foreign else policy_stamp(moved["revision"], pin=pin)
                ),
            )
        Deployment.objects.filter(pk=locked.pk).update(**row_fields, **columns)
        if mark is not None:
            return decision
        if also_in_transaction is not None:
            try:
                also_in_transaction(locked, decision)
            except Exception as exc:
                raise TransactionLostInHook(deployment.pk) from exc
            if transaction.get_rollback():
                # Committing now would silently commit NOTHING while the caller
                # reports the decision it computed.
                raise TransactionLostInHook(deployment.pk)
    deployment.refresh_from_db(
        fields=[
            "decision", "decision_revision", "decision_keyring", "decision_valid_until", "decision_policy", *row_fields
        ]
    )
    # Level with its transition log -- the move above was made from the log's
    # reading -- so publishing this instance next asks the log nothing.
    deployment.logged_revision = deployment.decision_revision
    return decision


#: The version of a deployment's row, on PostgreSQL: the transaction that wrote it as it
#: stands. Every UPDATE of the row changes it, one that leaves each column as it was
#: included; a lock does not.
_ROW_VERSION = "SELECT xmin::text FROM assurance_deployment WHERE id = %s"


def _row_version(pk) -> str | None:
    """The version of deployment ``pk``'s row now (:data:`_ROW_VERSION`)."""
    from django.db import connection

    with connection.cursor() as cursor:
        cursor.execute(_ROW_VERSION, [pk])
        found = cursor.fetchone()
    return None if found is None else found[0]


def _holds_a_row_lock_until_its_caller_ends() -> bool:
    """Whether a recompute made here keeps the deployment's row locked past its own write:
    inside a caller's transaction, on PostgreSQL. On SQLite an open transaction already
    holds the whole database's write lock, so nothing is written between a read and a
    write of it, and there is nothing to keep the read out of."""
    from django.db import connection

    return connection.vendor == "postgresql" and connection.in_atomic_block


def _recompute_read_before_the_lock(deployment: Deployment, *, paused, row_fields, **written) -> str | None:
    """:func:`recompute_decision` inside a caller's open transaction: the inputs read with
    the deployment's row NOT locked, then the lock, and the decision written only if the row
    is still the version that was read; otherwise read again. Raises
    :class:`DecisionMovedWhileRead` when it was overtaken on each of
    ``READ_FIRST_ROUNDS`` tries, and the caller reads under the lock.

    The lock is held until the caller's transaction ends, and a pause waits for it. Held
    for the read as well, that was half a second for a thousand findings, and more with
    each.

    WHY A STALE READ CANNOT BE THE LAST WORD. Every writer of a decision input recomputes
    after its write, in the same transaction or once it has committed
    (``assurance.signals``). So an input this read missed belongs to a writer that

    - recomputed and committed before this one took the lock. Every recompute writes the
      row, one that leaves the decision where it stood included, so the row is not the
      version that was read, and it is read again; or
    - has yet to recompute. That waits for this lock, or comes after it, and reads what is
      written here.

    The version is compared and not the revision alone: a recompute that reaches the
    decision already in force moves no revision, and the input behind it would go unseen
    (``tests/postgres_lock_cases.py``)."""
    from .revision import READ_FIRST_ROUNDS

    for _attempt in range(READ_FIRST_ROUNDS):
        # The version before the row: a write landing between the two is read again for
        # nothing, and never missed.
        version = _row_version(deployment.pk)
        row = _read_with_its_log_head(deployment.pk)
        for name, value in row_fields.items():
            setattr(row, name, value)
        computed = replace(_read_first(row, paused=paused), version=version)
        try:
            return recompute_decision(deployment, read_first=computed, paused=paused, row_fields=row_fields, **written)
        except DecisionMovedWhileRead:
            continue
    raise DecisionMovedWhileRead(deployment.pk)


def _read_inputs_once(locked: Deployment, keyring) -> DecisionParts:
    """:func:`read_decision_parts` for a recompute, with ``locked``'s component graph
    read once for every reader of it.

    Each reader -- the coverage manifest, the tool contracts in force, the route map,
    effective access, the authority chains' graph, the effects that need a chain --
    reads ``deployment.assets.all()`` and asks its caller to prefetch, and nothing
    did; the authority chains and the chain outcomes each read the asset table again
    for the route serving now. One recompute read that table nine times and fetched
    each provider the route map named one query at a time (Phase 5 item 3). Read here
    once -- the components with their providers, and the declared architecture --
    under the row lock and inside the recompute's transaction, every reader reads one
    moment of the graph, as :class:`DecisionParts` reads one moment of everything
    else, and the route serving now is computed from it
    (:func:`assurance.served_route.route_held`). ``locked`` is the recompute's own
    row, read in this transaction, so no caller's earlier prefetch is read or left
    behind. Only a recompute that reads inputs calls this: a pause, or a decision held
    where no recompute could reach, reads nothing and costs nothing more."""
    from django.db.models import Prefetch, prefetch_related_objects

    from .models import Asset
    from .served_route import route_held

    prefetch_related_objects(
        [locked],
        Prefetch("assets", queryset=Asset.objects.select_related("provider")),
        "declared_components",
    )
    with route_held(locked):
        return read_decision_parts(locked, keyring=keyring)


def hold_unrecomputed(deployment: Deployment, *, reason: str, at_least: str | None = None) -> str | None:
    """Hold ``deployment``'s stored decision where a recompute could not reach it, and
    return the decision held: the one writer's ``unrecomputed`` move
    (:func:`recompute_decision`), which reads no input and applies no rule.

    Its own name because it is not the refresh: a take-down whose recompute failed
    holds the decision through this, and the recompute's failure -- a table the
    decision reads that cannot be read, a rule that raises -- is not this one's."""
    return recompute_decision(deployment, unrecomputed=reason, unrecomputed_at_least=at_least)


def recompute_decision_read_first(
    deployment: Deployment,
    *,
    rounds: int | None = None,
    hold_reason: str | None = None,
    mark: str | None = None,
    brought_current: bool = False,
    hold: bool = True,
    paused: bool | None = None,
    also_in_transaction=None,
    claim: str | None = None,
    after_claim: str | None = None,
) -> tuple[str | None, str | None]:
    """Recompute ``deployment``'s held decision reading every input with NO write
    transaction open, then write it in ONE short transaction, and only if the row is
    unchanged since it was read (``recompute_decision(read_first=...)``). Returns
    ``(decision, why not)``: ``why not`` is None when the decision was recomputed --
    here, or by another recompute that landed after the hold this one read from.

    :func:`recompute_decision` reads every input under the row lock, inside the
    transaction that writes it; on SQLite that is the whole database's write lock
    (BEGIN IMMEDIATE), so every other write -- a stop's among them -- waited for the
    whole read. Here the lock is held only for the write.

    The read is compared against a hold that names a token of its own in the policy
    column (``unrecomputed:<hold_reason><mark><token>``): a take-down's hold carries
    one; where the row carries none, one is placed first (a hold reads no input). Every
    write of the decision columns rewrites that column, so a write that lands between
    this read and its write -- another take-down's hold, a refresh after an input
    moved, even one that leaves the decision where it stood -- is seen, and this one is
    not written. Then the row is read again, for at most ``rounds`` reads. A token
    replaced by a recompute that is not a hold is a recompute that read every input
    under its lock after the hold: the decision is current, and nothing more is done.
    Where none can land, the decision is left held -- never READY, never better than it
    stood -- and its first publishing read recomputes it (:func:`current_decision`).

    Inside a caller's open transaction there is no lock to keep the read out of: this
    is :func:`recompute_decision`.

    ``hold``: False for a decision that is not held and is not to be -- a publishing
    read after a rotation or a lapse, the recompute route, the keyring command, the
    post-migrate receiver, the after-commit refresh and its claim
    (:func:`refresh_stored_decisions`, :func:`_claim_for_this_release`). Where the row names no token, the token placed is the
    recompute's own (:data:`READING_PREFIX`), and the decision stays where it stands
    (``recompute_decision(mark=...)``) rather than held. Only a row that moved before
    every one of the ``rounds`` writes is held, as above, and its first publishing read
    recomputes it.

    ``rounds``, ``hold_reason`` and ``mark`` default to :mod:`assurance.revision`'s
    ``READ_FIRST_ROUNDS``, ``HELD_FOR_RECOMPUTE`` and ``HOLD_TOKEN_MARK``.
    ``brought_current``, ``paused`` and ``also_in_transaction`` are
    :func:`recompute_decision`'s. With ``paused`` given (a pause or a lift asked for),
    a token another write replaced is never read as that write having done this one's
    work: the row is read again.

    ``claim`` and ``after_claim`` are :func:`recompute_decision`'s too, for a refresh of
    a decision another writer left (:func:`_claim_for_this_release`): the claim is
    written as the decision this read computed, kept recognisable. A recompute after
    the claim brings the row current only if the claim still stood when this read's
    token took its place -- every recompute since by anyone rewrote the column -- and
    no write landed between that token and this write; a row read again has lost it,
    and is left recognisable."""
    from django.db import connection

    from .revision import HELD_FOR_RECOMPUTE, HOLD_TOKEN_MARK, READ_FIRST_ROUNDS

    rounds = READ_FIRST_ROUNDS if rounds is None else rounds
    hold_reason = HELD_FOR_RECOMPUTE if hold_reason is None else hold_reason
    mark = HOLD_TOKEN_MARK if mark is None else mark
    if connection.in_atomic_block:
        decided = recompute_decision(
            deployment,
            brought_current=brought_current,
            paused=paused,
            also_in_transaction=also_in_transaction,
            claim=claim,
            after_claim=after_claim,
        )
        return decided, None
    seen = False
    row = None
    for attempt in range(rounds + 1):
        row = _read_with_its_log_head(deployment.pk)
        if seen and paused is None and not (row.decision_policy or "").startswith((UNRECOMPUTED_PREFIX, READING_PREFIX)):
            # The token this read from was replaced by a recompute that is not a hold
            # and not another read's token.
            _level_with(deployment)
            return row.decision, None
        if attempt == rounds:
            break
        # Whether the caller's claim stood until this read's token took its place: a
        # token already there is another read's or a hold's, which took the claim away.
        claim_stood = False
        if not _carries_a_token(row, mark):
            if hold:
                hold_unrecomputed(row, reason=f"{hold_reason}{mark}{uuid.uuid4().hex[:16]}")
                row = _read_with_its_log_head(deployment.pk)
            else:
                claim_stood = after_claim is not None and _still_claimed(row, after_claim)
                try:
                    _mark_for_reading(row)
                except DecisionMovedWhileRead:
                    continue
            if not _carries_a_token(row, mark):
                continue
        seen = True
        computed = _read_first(row, paused=paused)
        try:
            decision = recompute_decision(
                row,
                read_first=computed,
                brought_current=brought_current and (after_claim is None or claim_stood),
                paused=paused,
                also_in_transaction=also_in_transaction,
                claim=claim,
            )
        except DecisionMovedWhileRead:
            continue
        _level_with(deployment)
        return decision, None
    why = f"moved_while_read_x{rounds}"
    logger.warning(
        "deployment %s: the decision's recompute read its inputs %s times and the row moved each time before "
        "its write; it is left held at %s, and its first publishing read recomputes it",
        deployment.pk,
        rounds,
        row.decision if row is not None else None,
    )
    if not hold:
        # Not held for the read, and every read lost: held now, as a hold leaves it --
        # never READY, never better than it stood -- not left on a decision no
        # recompute of the inputs in force reached.
        hold_unrecomputed(
            Deployment.objects.get(pk=deployment.pk), reason=f"{hold_reason}{mark}{uuid.uuid4().hex[:16]}"
        )
    _level_with(deployment)
    return deployment.decision, why


def _level_with(deployment: Deployment) -> None:
    """``deployment``, the caller's instance, brought to the decision columns as they
    stand, level with its transition log."""
    deployment.refresh_from_db(
        fields=["decision", "decision_revision", "decision_keyring", "decision_valid_until", "decision_policy"]
    )
    deployment.logged_revision = deployment.decision_revision


def _held_with_a_token(row: Deployment, mark: str) -> bool:
    """Whether ``row`` holds a decision held by a hold that named a token of its own."""
    policy = row.decision_policy or ""
    return policy.startswith(UNRECOMPUTED_PREFIX) and mark in policy


def _carries_a_token(row: Deployment, mark: str) -> bool:
    """Whether ``row``'s policy column names a token a recompute reading first can write
    against: a hold's own (:func:`_held_with_a_token`) or a read's
    (:data:`READING_PREFIX`)."""
    return _held_with_a_token(row, mark) or (row.decision_policy or "").startswith(READING_PREFIX)


def _mark_for_reading(row: Deployment) -> None:
    """Place a token of a read's own in ``row``'s policy column, if the row is still as
    read (else :class:`DecisionMovedWhileRead`): ``reading:s<token>`` for a decision this
    release had stamped, ``reading:f<token>`` for another writer's. Nothing else moves.
    ``row`` is left naming it."""
    foreign = row.decision is not None and not stamped_in_force(row)
    token = f"{READING_PREFIX}{'f' if foreign else 's'}{uuid.uuid4().hex[:16]}"
    unread = ReadFirst(row=_as_read(row), in_force=(), decision=None, parts=None, keyring=None, pin=None)
    recompute_decision(row, read_first=unread, mark=token)
    row.decision_policy = token


def _read_with_its_log_head(pk) -> Deployment:
    """Deployment ``pk`` with the head of its transition log, read in ONE statement
    (:func:`assurance.revision.logged_head`), no lock: the decision in force is read
    off one moment of the row and its log."""
    from .revision import logged_head

    return Deployment.objects.annotate(**logged_head()).get(pk=pk)


#: The most held rows one sweep recomputes (:func:`sweep_held_decisions`), and the most
#: seconds after it starts that it begins another. Each row's own work is bounded too:
#: :func:`recompute_decision_read_first` reads at most ``READ_FIRST_ROUNDS`` times.
SWEEP_ROWS = 200
SWEEP_SECONDS = 60.0
#: Why the sweep leaves a held row with a live watch held: its watches are read, and its
#: decision brought current, by its first publishing read (:func:`current_decision`).
SWEEP_LEFT_FOR_ITS_READ = "live_watch: left held for its first publishing read"


class SweepInTransaction(RuntimeError):
    """:func:`sweep_held_decisions` was called inside an open transaction. It is refused,
    and nothing is read: inside one, a recompute reads every input under the lock that
    transaction holds (on SQLite the database's write lock), which is what the sweep
    exists not to do."""


@dataclass(frozen=True)
class HeldSweep:
    """What one sweep did. ``recomputed``: the pks whose held decision it recomputed.
    ``left_held``: ``(pk, why)`` for each it found and left held, never READY and never
    better than it stood. ``more``: whether held rows were left for a later sweep, past
    the row or the time bound."""

    recomputed: tuple
    left_held: tuple
    more: bool


def sweep_held_decisions(*, rows: int = SWEEP_ROWS, seconds: float = SWEEP_SECONDS, clock=None) -> HeldSweep:
    """Recompute the stored decisions held ``unrecomputed:`` that nobody has read since.

    A take-down holds its deployment's decision and starts no recompute: the first
    publishing read recomputes it (:func:`current_decision`). A held row nobody reads --
    the process died before anyone did -- stayed held. This brings those rows current,
    each through :func:`recompute_decision_read_first`: every input read with NO write
    transaction open, then one short compare-and-swap write, only if the row is unchanged
    since; otherwise it reads again, a bounded number of times, and leaves the row held.
    So no stop -- a pause, a take-down, a failsafe draft, any other write -- waits on this
    sweep's reads, and a row a stop moves while the sweep reads is never written back
    over it.

    Bounded: at most ``rows`` rows, in pk order, and no row begun after ``seconds``
    (``clock``, :func:`time.monotonic` by default). A row whose deployment has a live
    watch is left held for its first publishing read, which reads its watches
    (:data:`SWEEP_LEFT_FOR_ITS_READ`); this sweep evaluates none. A row the sweep cannot
    recompute -- a fault in its read, a database that refuses the write -- stays held,
    and the sweep goes on to the next. A recomputed row is left recognisable (its policy
    stamp cleared, ``brought_current`` false), so its first publishing read still
    carries and reads what a publishing read does.

    Where it runs: ``manage.py recompute_held_decisions``, once a process has started
    (after ``migrate``), and whenever an operator asks. Never at import, never in a
    request, and so never on a stop's path. Refused inside an open transaction
    (:class:`SweepInTransaction`)."""
    import time

    from django.db import connection

    from .models import LATENT_LIVE_STATES

    if connection.in_atomic_block:
        raise SweepInTransaction("the sweep of held decisions runs outside any transaction")
    clock = time.monotonic if clock is None else clock
    began = clock()
    found = list(
        Deployment.objects.filter(decision_policy__startswith=UNRECOMPUTED_PREFIX)
        .order_by("pk")
        .values_list("pk", flat=True)[: rows + 1]
    )
    more = len(found) > rows
    recomputed: list = []
    left_held: list = []
    for pk in found[:rows]:
        if clock() - began >= seconds:
            more = True
            break
        try:
            deployment = Deployment.objects.filter(pk=pk).first()
            if deployment is None or not (deployment.decision_policy or "").startswith(UNRECOMPUTED_PREFIX):
                continue  # deleted, or recomputed by someone else since it was found
            if LatentCondition.objects.filter(deployment_id=pk, state__in=LATENT_LIVE_STATES).exists():
                left_held.append((pk, SWEEP_LEFT_FOR_ITS_READ))
                continue
            _decided, why = recompute_decision_read_first(deployment)
        except Exception as exc:  # noqa: BLE001 - one row's fault leaves THAT row held, never READY; the rest are swept
            logger.exception("the sweep of held decisions could not recompute deployment %s; it is left held", pk)
            left_held.append((pk, f"{type(exc).__name__}: left held"))
            continue
        if why is None:
            recomputed.append(pk)
        else:
            left_held.append((pk, why))
    return HeldSweep(recomputed=tuple(recomputed), left_held=tuple(left_held), more=more)


def _read_first(row: Deployment, *, paused: bool | None = None) -> ReadFirst:
    """Every input of ``row``'s decision, read with no write transaction open, and the
    decision they imply -- as :func:`recompute_decision` computes it under its lock:
    the pause in force (or ``paused``, where a pause or a lift is asked for) decides
    alone and reads nothing; else the rules' pin before the inputs, and the inputs once
    (:func:`_read_inputs_once`)."""
    from . import observed_outcomes
    from .revision import in_force_of

    in_force = in_force_of(row.decision, row.decision_revision, row.logged_revision, row.logged_decision)
    hold_pause = in_force[0] == Deployment.Decision.PAUSED if paused is None else paused
    policy = row.decision_policy or ""
    # A read's own token says whose the decision was before it (`_mark_for_reading`).
    foreign = policy[len(READING_PREFIX)] == "f" if policy.startswith(READING_PREFIX) else None
    keyring = observed_outcomes.trusted_keyring()
    pin = parts = None
    if not hold_pause:
        pin = _current_policy_pin()
        parts = _read_inputs_once(row, keyring)
    return ReadFirst(
        row=_as_read(row),
        in_force=tuple(in_force),
        decision=compute_decision(row, paused=hold_pause, parts=parts, keyring=keyring),
        parts=parts,
        keyring=keyring,
        pin=pin,
        foreign=foreign,
    )


def _current_policy_pin() -> str:
    """The pin of the rules in force (see Deployment.decision_policy). Imported
    here because assurance.policy reads this module's constants."""
    from .policy import policy_pin

    return policy_pin()


def policy_stamp(revision, *, pin=None) -> str:
    """What ``Deployment.decision_policy`` holds for a decision this release's rules
    computed and that stands at ``revision``: the pin of the rules, and the revision.

    The revision is the half that tells another writer's decision apart. The release
    before this one, still writing mid-rollout, computes under its own rules and
    moves the decision -- and the revision -- without touching the stamp, which it
    does not know. Stamped with the pin alone, its decision read as stamped under the
    rules in force and was published: a fired condition's hold read by this release,
    and a READY from that one (``current_decision``). Stamped with the revision too,
    its move leaves the stamp naming a revision the row has left, and the first
    publishing read recomputes it. ``pin``: the pin in force, read once by a caller
    stamping many."""
    return f"{pin or _current_policy_pin()}@r{revision}"


#: What marks ``Deployment.decision_keyring`` as written by this release's recompute.
#: The release before it writes the column BARE -- the keyring fingerprint, 64 hex
#: characters, or "" for no keyring -- on EVERY recompute, one whose decision did not
#: move included. That recompute leaves the revision where it was and the policy stamp
#: with it, so by the stamp alone a READY it re-read under its own rules, after it
#: wrote an input this release reads more strictly (a legal ruling, an accepted
#: finding), was published as this release's -- with no bound on how long. A bare
#: value is that recompute; this release never writes one.
_KEYRING_MARK = "~"


def keyring_stamp(fingerprint: str) -> str:
    """``decision_keyring`` as this release writes it: the keyring fingerprint behind
    :data:`_KEYRING_MARK`, cut to the column's 64 characters.

    The cut drops the fingerprint's last hex digit. Whether the column is this
    release's is read off the mark alone, which no bare value carries, so the cut
    cannot make another writer's value read as this one's; two keyrings read as the
    same one only if their SHA-256 fingerprints agree in the first 252 bits."""
    return (_KEYRING_MARK + (fingerprint or ""))[:64]


def _stamped(policy, keyring, revision) -> bool:
    """Whether a row with this policy stamp, keyring column and revision holds a
    decision this release's rules computed, at that revision, and that no writer that
    does not stamp has recomputed since (see :func:`stamped_in_force`)."""
    if policy != policy_stamp(revision):
        return False
    # NULL predates the signed-outcome rule; the keyring branch of `current_decision`
    # and the upgrade receiver reconcile it.
    return keyring is None or keyring.startswith(_KEYRING_MARK)


def stamped_in_force(deployment) -> bool:
    """Whether ``deployment``'s stored decision (as the instance holds it) is one the
    rules in force computed, at the revision it stands at -- and one the release
    before has not recomputed since, even to the same decision: its recompute
    rewrites the keyring column bare (:data:`_KEYRING_MARK`)."""
    return _stamped(
        getattr(deployment, "decision_policy", None),
        getattr(deployment, "decision_keyring", None),
        deployment.decision_revision,
    )


#: What the policy column of a decision another writer left holds while a refresh of
#: this release reads its watches (:func:`_claim_for_this_release`), before the
#: claim's own token. Never a policy stamp: one reads ``<pin>@r<revision>``.
_CLAIM_PREFIX = "claim:"


def _claim_for_this_release(deployment) -> str | None:
    """Before the watches are read for a decision another writer left: recompute it
    as not yet brought current (:func:`recompute_decision_read_first`, its inputs read
    with no write transaction open), which marks its keyring
    column as this release's and leaves, in place of the policy stamp, a token of
    this claim's own. The token of the claim made; ``None`` -- one query, no lock and
    no write -- for a row that is this release's.

    The recompute that follows the watches brings the row current only if it still
    holds both (``after_claim``). Every other recompute of the row takes the token
    away -- another release's, a revoke, a contradict, the recompute route, a pause
    or its lift, ``recompute_chain_decisions``, the first read, another refresh's
    claim -- and a recompute of the release before rewrites the keyring column bare.
    Only the token says which: the release before's column comes back marked after
    any recompute of this release's, and another refresh's claim marks it too."""
    row = Deployment.objects.filter(pk=deployment.pk).only(
        "decision", "decision_policy", "decision_keyring", "decision_revision"
    ).first()
    if row is None or row.decision is None or stamped_in_force(row):
        return None
    token = f"{_CLAIM_PREFIX}{uuid.uuid4().hex}"
    # Read first: no stop waits on the claim's read of the inputs. A write that lands
    # meanwhile takes the claim's place, and the recompute after the watches then
    # leaves the row recognisable, as it would after any recompute since the claim.
    recompute_decision_read_first(deployment, hold=False, claim=token)
    return token


def _still_claimed(locked, token) -> bool:
    """Whether the locked row is as the claim that left ``token`` left it: the token
    still in the policy column, and the keyring column still marked."""
    keyring = locked.decision_keyring
    return locked.decision_policy == token and keyring is not None and keyring.startswith(_KEYRING_MARK)


def _watches_read_since(deployment_id, since) -> bool:
    """Whether every watch on ``deployment_id`` the decision could read as not true
    was read at or after ``since``: none left on a closed version with a current one
    (a carry refused), and every PENDING one on a current, unrevoked claim read since.
    A refused evaluation that wrote nothing leaves them as they stood."""
    from django.db.models import Exists, OuterRef

    pending = LatentCondition.objects.filter(deployment_id=deployment_id, state=LatentCondition.State.PENDING)
    # The claim versions are this deployment's (a condition's deployment is its
    # claim's: assurance.latent.declare_condition), read through its index. Unscoped,
    # `claim__in=AssuranceClaim.objects.closed()` and `.current()` were lists SQLite
    # built by scanning every claim version of every deployment -- a refresh whose
    # work grew with the whole database rather than with its own deployment (Phase 5
    # item 3). The same scoping of the same kind of list in
    # `conditions_the_decision_reads` is #176's, not this change's.
    claims = AssuranceClaim.objects.filter(deployment_id=deployment_id)
    left_behind = pending.filter(claim__in=claims.closed()).filter(
        Exists(
            AssuranceClaim.objects.current().filter(
                deployment_id=OuterRef("deployment_id"), fingerprint=OuterRef("claim__fingerprint")
            )
        )
    )
    if left_behind.exists():
        return False
    return not (
        pending.filter(claim__in=claims.current())
        .exclude(claim__status=AssuranceClaim.ClaimStatus.REVOKED)
        .filter(Q(last_evaluated_at__isnull=True) | Q(last_evaluated_at__lt=since))
        .exists()
    )


def refresh_stored_decisions(deployment_ids) -> None:
    """Recompute the stored decision of each deployment named, by pk.

    For writers that know which deployments they touched but hold no instance of
    them: the after-commit backstop in :mod:`assurance.signals`. A deployment deleted since its input was written has
    no decision left to refresh and is skipped. Each keeps its operator's pause as
    it is in force under its LOCKED row, as every refresh does.

    Before the recompute: what a release that did not carry left is carried
    (:func:`assurance.carry.converge`), the declared latent conditions are evaluated,
    and the served route is noted -- each writing in its own short transactions and
    scheduling no other refresh of this deployment, since this one follows. Call it
    outside any transaction, as the backstop does after the commit: inside one, those
    reads run under the lock that transaction holds.
    """
    ids = {pk for pk in deployment_ids if pk is not None}
    if not ids:
        return
    from .carry import converge
    from .latent import fire_due_conditions
    from .approval_history import note_approvals_quietly
    from .edge_history import note_edges_quietly
    from .served_route import note_route_quietly
    from .signals import refresh_deferred

    # In pk order, so two writers refreshing the same pair of deployments take
    # their row locks in the same order rather than each holding the other's.
    for deployment in Deployment.objects.filter(pk__in=ids).order_by("pk"):
        since = timezone.now()
        claim = _claim_for_this_release(deployment)
        with refresh_deferred(deployment.pk):
            # Whatever a release that did not carry left on a closed version, first,
            # so it is evaluated below with the rest.
            try:
                converge(deployment)
            except Exception:  # the decision still reads it (claim_decision_signal)
                logger.exception(
                    "what a release that did not carry left on deployment %s was not carried; "
                    "its decision reads it where it is, and the next refresh tries again",
                    deployment.pk,
                )
            # A declared latent condition the write made true fires, so the decision
            # refreshed here reads the claim it marked STALE.
            fire_due_conditions(deployment, schedule_refresh=False)
            # And the route the write left serving is noted, so a run after it binds.
            note_route_quietly(deployment)
            # And the approvals as they stand, so a dispatch after now is read against
            # them: the backstop for a write no signal saw (assurance.approval_history).
            note_approvals_quietly(deployment)
            # And the graph's edges, likewise (assurance.edge_history).
            note_edges_quietly(deployment)
        # Brought current only under the claim made here, still standing: a row this
        # release's before the watches were read is left recognisable if another
        # writer's recompute made it not, whoever recomputed after. Read first: this
        # runs after every refreshing write commits, and read under the write lock it
        # held back every stop made meanwhile, of any deployment.
        recompute_decision_read_first(
            deployment,
            hold=False,
            brought_current=claim is not None and _watches_read_since(deployment.pk, since),
            after_claim=claim,
        )


def _bring_current_after_another_writer(deployment: Deployment) -> None:
    """Recompute a stored decision this release's rules did not compute, after
    carrying what a release that did not carry left behind (``assurance.carry``).

    Where the deployment has a live watch, the deployment's refresh -- which
    evaluates the watches -- is scheduled for once this read's transaction commits,
    or runs now outside one. A watch it carried has not been read against the
    claim's current version. And the release before never evaluates a watch: a write
    of its that made one true -- a tool that appeared, recomputed after under its own
    rules -- left the watch pending, and recomputed here alone the decision read it
    as still not true. The decision published here already reads every hold and
    unread condition on any version of the claim, so it does not wait for that."""
    from .carry import converge
    from .models import LATENT_LIVE_STATES
    from .signals import schedule_decision_refresh

    try:
        carried = converge(deployment)
    except Exception:  # the decision still reads it where it is
        logger.exception(
            "what a release that did not carry left on deployment %s was not carried at "
            "its read; its decision reads it where it is",
            deployment.pk,
        )
        carried = None
    watches = bool(
        carried is None
        or carried.get("watches_carried")
        or LatentCondition.objects.filter(deployment_id=deployment.pk, state__in=LATENT_LIVE_STATES).exists()
    )
    # Stamped here only with no watch to read; else the refresh stamps it once it has
    # read them, and until then the next read tries again.
    if (getattr(deployment, "decision_policy", None) or "").startswith(UNRECOMPUTED_PREFIX):
        # A decision held where nothing recomputed it -- a take-down's, which starts no
        # recompute of its own: read with NO write transaction open, and written in one
        # short one only if the row is unchanged since; else it stays held, never READY,
        # and is published held (:func:`recompute_decision_read_first`). Read under the
        # write lock, this read held back every stop made meanwhile.
        recompute_decision_read_first(deployment, brought_current=not watches)
    else:
        # Another writer's decision, not held: read with NO write transaction open as
        # well, the decision left where it stands while it is read, and written only if
        # the row is still as read (``hold=False``). Read under the write lock, this
        # read held back every stop made meanwhile.
        recompute_decision_read_first(deployment, brought_current=not watches, hold=False)
    if watches:
        schedule_decision_refresh(deployment.pk)
        deployment.refresh_from_db(
            fields=["decision", "decision_revision", "decision_keyring", "decision_valid_until", "decision_policy"]
        )
        deployment.logged_revision = deployment.decision_revision


def current_decision(deployment: Deployment) -> str | None:
    """The stored decision, reconciled first if it was computed under a different
    outcome keyring than the one in force -- or before the signed-outcome rule.

    For the surfaces that PUBLISH the stored decision (the receipt, the bundle, the
    incident pack). Every other input reaches the decision through a write that
    recomputes it; the keyring is a file, and a withdrawn key used to leave a
    stored READY behind that the receipt went on reporting. Only deployments with
    chain outcomes can move on a keyring change, so only they are reconciled.

    Before the keyring, the row is held to its own transition log
    (:func:`assurance.revision.hold_to_its_log`): a row behind its log is brought
    up to it through the one writer, and ``deployment`` holds the decision the log
    records even where the row cannot be written. A logged pause the stale row
    does not hold is published as the pause it is, never as the READY beneath it.
    Asking costs nothing for an instance read with the log head
    (:func:`assurance.revision.logged_head`), as the list and the bundle read
    theirs, and one query otherwise.

    The cost is paid by the first read after a rotation: one recompute, under the
    row lock, per stale deployment it publishes -- about twenty queries each -- and
    a read that meets a writer holding that lock waits for it. If the wait outlasts
    the database timeout the read fails rather than publish a decision computed
    under the withdrawn keys. The eager path is ``manage.py recompute_chain_decisions``,
    run when the keyring changes, after which every read is the two-query one."""
    from django.db import DatabaseError

    from . import observed_outcomes
    from .revision import StaleDecisionRead, hold_to_its_log

    # The row as read, before the log moves the instance: a row `loaddata` restored
    # beneath its log carries the stamp of its OWN revision, which is this release's
    # decision at that revision -- not another writer's move.
    as_read = (
        getattr(deployment, "decision_policy", None),
        getattr(deployment, "decision_keyring", None),
        deployment.decision_revision,
        deployment.decision,
    )
    hold_to_its_log(deployment)
    # Rules move the decision where no write does too: a release that adds a cap
    # changes what the same stored inputs imply. A decision stamped under other
    # rules is recomputed rather than published under rules that no longer hold.
    # Any deployment: every rule is a rule of every decision. So is a stored
    # decision with NO stamp: nothing says which rules it was computed under. The
    # post-migrate receiver recomputes every such decision at the migrate that adds
    # the column, but a row can arrive unstamped after it -- `loaddata` of a fixture
    # dumped before the stamp, which the receiver ran before -- and it was published
    # as stored. And so is one a writer that does not stamp moved since: the release
    # before this one, still writing mid-rollout, computed it under ITS rules -- a
    # READY over a claim a fired condition holds, a ruling its re-derive dropped --
    # and it was published while decision-support, computing afresh, said otherwise.
    # What that release's re-derive left behind is carried first, so the recompute
    # and the record agree. A deployment nothing has decided has no stamp and
    # nothing to redo. That release's recompute that moved nothing is recognised by
    # the keyring column it rewrote bare (`_KEYRING_MARK`).
    if deployment.decision is not None and not stamped_in_force(deployment):
        if deployment.decision == Deployment.Decision.PAUSED and as_read[3] == Deployment.Decision.PAUSED:
            # A pause the row itself holds reads nothing -- no rule, keyring, lapse or
            # watch moves it -- and the dispatch fence a pause's response runs reads it
            # here: left recognisable by the pause, it is brought current by the read
            # after the lift, and the pause's response waits on no watch.
            return deployment.decision
        try:
            _bring_current_after_another_writer(deployment)
        except (DatabaseError, StaleDecisionRead):
            policy, keyring, revision, decision = as_read
            beneath_its_log = revision != deployment.decision_revision
            if not (beneath_its_log and (decision is None or _stamped(policy, keyring, revision))):
                raise  # another writer's decision is never published unrecomputed
            # A row restored beneath its log with this release's own stamp, and the
            # row cannot be written now: publish what the log records, as
            # `hold_to_its_log` does when it cannot bring the row up to it. Raised,
            # every surface answered 500 -- a pause the log records included.
            logger.exception(
                "deployment %s: stored decision is behind its transition log and could not be "
                "recomputed; publishing the decision the log records",
                deployment.pk,
            )
        return deployment.decision
    # Time moves the decision where no write does: a risk accepted until a moment
    # that has now passed. The stored decision records when that happens, and the
    # first read after it recomputes -- rather than go on publishing the
    # READY_RESTRICTED an acceptance that no longer stands was holding up. Read after
    # the stamp: read first, a decision another writer left was recomputed here --
    # and stamped -- without the watches that writer made true being read.
    valid_until = getattr(deployment, "decision_valid_until", None)
    if valid_until is not None and decision_now(deployment) >= valid_until:
        # Read first, as every recompute outside a write is: no stop waits on the read.
        recompute_decision_read_first(deployment, hold=False)
        return deployment.decision
    if deployment.decision_keyring == keyring_stamp(observed_outcomes.keyring_fingerprint()):
        return deployment.decision
    # Stale or never stamped -- but only a deployment with chain outcomes can move
    # on a keyring change. A caller that already knows (the bundle annotates it in
    # its one query) saves the lookup.
    has_chains = getattr(deployment, "has_chain_outcomes", None)
    if has_chains is None:
        has_chains = deployment.chain_outcomes.exists()
    if has_chains:
        recompute_decision_read_first(deployment, hold=False)
    return deployment.decision
