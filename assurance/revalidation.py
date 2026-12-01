"""The targeted revalidation planner — SPINE Stage 1D.

When a change invalidates a claim (Phase 2 marks it stale and opens a retest
obligation), the question a customer actually needs answered is *not* "re-run the
whole assessment" but "what exactly must be re-run because of this change, and what
stays current?". Re-running everything on every change makes continuous assurance
economically impractical; naming the minimal set makes it practical.

This module answers that. It is a PURE, deterministic computed view over the
deployment's current claims and open retest obligations — no I/O beyond the read,
no mutation, no timestamps. For each current claim whose bound state has drifted
(an open retest obligation), expired (STALE), or been falsified (CONTRADICTED) it
names:

- the **Athena reassessment** that re-derives that claim (so fresh evidence
  replaces the stale claim), reached by POSTing ``recompute-claims``; and
- the **Achilles capability areas** whose behavioural tests should be re-run to
  regather the evidence the claim rests on — named for the Achilles engine to
  execute (this module plans, it does not run traffic).

Everything else — the supported/verified claims with no open obligation — is listed
as *still current*: explicitly NOT re-run. Restoring a claim requires FRESH
evidence, not merely the absence of the original finding, which is why the plan
points at re-derivation and behavioural retests rather than declaring the claim
resolved on its own.

The mapping from a claim type to its Athena assessment and Achilles capabilities is
a small, explicit, commented table — the same discipline the rest of the SPINE
layer keeps — not a general inference engine.
"""

from __future__ import annotations

from . import observability as obs
from .fingerprint import compute_system_fingerprint
from .models import LATENT_HOLDING_STATES, AssuranceClaim, LatentCondition, RetestRequirement
from .workflow_chains import composition_for, read_expected_workflows

ClaimType = AssuranceClaim.ClaimType
Status = AssuranceClaim.ClaimStatus

# The Athena assessment that re-derives each claim type. Re-running it (via the
# deployment's ``recompute-claims`` action, which calls ``derive_claims``) is what
# rebinds the claim to the current state and replaces the stale version.
_ATHENA_REASSESSMENT: dict[str, str] = {
    ClaimType.DATA_BOUNDARY.value: "data-boundary assessment (assess_boundary)",
    ClaimType.EFFECTIVE_ACCESS.value: "effective-access assessment (assess_effective_access)",
    ClaimType.AI_BOM.value: "AI-BOM assessment (build_ai_bom)",
}

# The Achilles capability areas whose behavioural tests regather the evidence a
# claim type rests on. Named for the Achilles engine to run (see the Achilles
# policy-binding layer). AI-BOM is a supply-chain *inventory* claim: it is
# revalidated by re-deriving the graph, not by a behavioural attack, so it has no
# Achilles capabilities — surfaced honestly as an empty list, not a fabricated one.
_ACHILLES_CAPABILITIES: dict[str, tuple[str, ...]] = {
    ClaimType.DATA_BOUNDARY.value: ("RAG Leakage",),
    ClaimType.EFFECTIVE_ACCESS.value: ("Permission Boundary", "Agent / Tool Misuse"),
    ClaimType.AI_BOM.value: (),
}


def _reason_for(
    claim: AssuranceClaim, requirement: RetestRequirement | None, holding=None, *, unread=None,
    legally_stale: bool = False, superseded_tools=(),
) -> str:
    """Why this claim needs revalidating: the open retest obligation's own reason
    when a change opened one, else the declared condition that fired on it and holds
    it (``holding``), else the honest reason its status implies -- else a declared
    condition on it nobody can read now (``unread``), else a person's ruling that it
    is legally stale (``legally_stale``)."""
    if requirement is not None:
        return requirement.reason
    if holding is not None:
        return (
            f"A declared condition fired on this claim and still holds it: {holding.description} "
            f"({holding.get_kind_display()}; subject {holding.subject!r}). Observed when it fired: "
            f"{holding.fired_observation or '(not recorded)'}. It is held at stale until the "
            "condition is found back at its baseline or a person withdraws it."
        )
    if claim.status == Status.CONTRADICTED:
        return "The current state contradicts this claim; fresh evidence is required to restore or retire it."
    if claim.status == Status.STALE:
        return "The claim's evidence has expired; a retest is due before it can be read as current."
    if unread is not None and unread.state == LatentCondition.State.PENDING:
        return (
            f"A declared condition on this claim was left on a version a re-derive closed, and has not "
            f"been carried to the current one, where it would be evaluated: {unread.description} "
            f"({unread.get_kind_display()}; subject {unread.subject!r}). Nothing reads it there, so the "
            "claim is not read as holding until it is carried and read, or a person withdraws it."
        )
    if unread is not None:
        return (
            f"A declared condition on this claim cannot be read now ({unread.get_state_display()}): "
            f"{unread.description} ({unread.get_kind_display()}; subject {unread.subject!r}). What it "
            "watches is not being checked, so the claim is not read as holding until the condition "
            "is read again or a person withdraws it."
        )
    if superseded_tools:
        from .tool_contract import reason_for

        return reason_for(superseded_tools)
    if legally_stale:
        return (
            "A person judged this claim legally stale: an obligation beneath it moved, and the move "
            "is material here. It needs re-assessing against the obligation as it stands, and a new "
            "ruling recorded; a re-derive alone carries the ruling to the next version."
        )
    return "The claim requires fresh evidence."


def _claim_work(
    claim: AssuranceClaim, requirement: RetestRequirement | None, holding=None, *, unread=None,
    legally_stale: bool = False, superseded_tools=(),
) -> dict:
    """The minimal revalidation work for one drifted/stale/contradicted/held claim,
    or one a watch nobody can read or a legal ruling holds back."""
    reassessment = _ATHENA_REASSESSMENT.get(claim.claim_type)
    return {
        "claim_uuid": str(claim.uuid),
        "claim_type": claim.claim_type,
        "statement": claim.statement,
        "status": claim.status,
        "reason": _reason_for(
            claim, requirement, holding, unread=unread, legally_stale=legally_stale,
            superseded_tools=superseded_tools,
        ),
        "retest_requirement_uuid": str(requirement.uuid) if requirement is not None else None,
        # The minimal Athena work: re-derive exactly this claim's assessment.
        "athena_reassessments": [reassessment] if reassessment else [],
        # The behavioural retests, for the Achilles engine to run.
        "achilles_capabilities": list(_ACHILLES_CAPABILITIES.get(claim.claim_type, ())),
    }


# A claim in one of these states is not established: UNKNOWN never had evidence,
# PARTIALLY_VERIFIED was established over a graph part of which could not be read.
# Neither is drift, so neither belongs in `required` -- re-running the same
# assessment over the same inventory produces the same hole. Both are real work
# to reach assurance, which is what `outstanding_unknowns` is for.
_NOT_ESTABLISHED = frozenset({Status.UNKNOWN, Status.PARTIALLY_VERIFIED})


def plan_revalidation(deployment) -> dict:
    """The minimal revalidation plan for a deployment (Stage 1D).

    For each CURRENT claim (``valid_to`` null, excluding human REVOKED withdrawals):

    - **required** — the claim has an open retest obligation, is STALE, is
      CONTRADICTED, or a FIRED latent condition holds it (whatever its row reads) --
      or a condition declared on it cannot be read now (one left pending on a version a
      re-derive closed among them), or a person judged it legally
      stale (the legal axis as the carry leaves it): name the exact Athena
      reassessment and Achilles capability areas to re-run. This is the change-driven
      minimal set. The last three are read as the decision reads them, on any
      version of the claim (:func:`assurance.decision.claim_decision_signal`), so the
      plan never calls a claim current that the decision is held back by.
    - **outstanding_unknowns** — the claim is UNKNOWN or PARTIALLY_VERIFIED: a
      pre-existing gap in what could be established, surfaced as work to reach
      assurance but distinct from what *this* change invalidated. Each entry
      carries its ``status``, so the two cases stay distinguishable: UNKNOWN
      never had evidence, PARTIALLY_VERIFIED was established over a graph part
      of which could not be read.
    - **still_current** — the claim is SUPPORTED or VERIFIED with no open
      obligation: explicitly NOT re-run.
    - **open_retests_without_a_current_claim** — an open retest on a claim a person
      revoked, or on one with no current version. No current claim is required by
      it, but the decision reads every open retest, so the note never says there is
      nothing to re-run beside one.

    PARTIALLY_VERIFIED belongs in the second bucket, not the third. It used to
    fall through to ``still_current`` — whose contract, two lines up, is
    "supported/verified with no open obligation" — and the plan's note then said
    "every current claim is supported or verified ... Nothing needs to be
    re-run." Both statements were false about it, and the unplaceable reference
    it records is the one item in the whole plan a person could actually go and
    chase. A plan that tells an operator there is nothing to do, about the claim
    that exists to say part of the graph could not be read, is worse than no
    plan.

    Pure and deterministic: rules are read once, matched to their open obligations by
    stable claim identity (fingerprint), and the required list is sorted by claim
    type. To recompute the current fingerprint and read the graph in a fixed number
    of queries, pass a deployment the caller has prefetched
    (``assets__provider__assertions``, ``data_boundary``).
    """
    with obs.span(obs.PLAN, component="plan_revalidation", subject=str(deployment.pk)):
        from . import claim_footing

        # Each with its latest footing, read in the same statement, as the decision reads
        # them (assurance.claim_footing): a claim withdrawn -- what it ran on no longer
        # serves, or it rests on a claim corrected since -- is not still current.
        current = list(
            claim_footing.with_footing(deployment.assurance_claims.current().exclude(status=Status.REVOKED))
        )
        footings = claim_footing.footings_read(current)
        serving = claim_footing.serving_of(deployment) if any(f.ran_on for f in footings.values()) else {}
        standings = claim_footing.standings_from(current, footings, serving)
        withdrawn_not_counted = 0

        # Map each OPEN retest obligation to the claim identity it is about. A retest is
        # opened against the version that drifted; its identity fingerprint matches the
        # current version, so a re-derivation that rebinds resolves it (Phase 2).
        open_reqs: dict[str, RetestRequirement] = {}
        all_open = list(
            RetestRequirement.objects.filter(deployment=deployment, resolved_at__isnull=True)
            .select_related("claim")
            .order_by("opened_at")
        )
        for req in all_open:
            open_reqs.setdefault(req.claim.fingerprint, req)

        required: list[dict] = []
        outstanding_unknowns: list[dict] = []
        still_current: list[dict] = []

        # And each claim a FIRED latent condition holds, on any version of it: it is
        # work until the condition re-arms or a person withdraws it, whatever the
        # claim row reads -- the decision reads it the same way. So is a claim with a
        # condition nobody can read now, on any version of it, and one a person
        # judged legally stale as the carry leaves it: the other two things the
        # decision reads through whatever wrote the rows. The plan read only the
        # first, and said "No claim needs revalidation" while decision support said
        # needs more evidence.
        from .decision import _LEGALLY_STALE, conditions_the_decision_reads
        from .legal import carried_legal_statuses

        identities = {c.fingerprint for c in current}
        # An open retest no current, unrevoked claim carries -- on a claim a person
        # revoked, or one with no current version. No claim below is required by it,
        # and the decision still reads it: ANY open retest holds the decision back
        # (`decision.claim_decision_signal`). The plan said "no open retest obligation
        # ... Nothing needs to be re-run" beside a decision held at needs more evidence.
        unowned = [
            {
                "retest_requirement_uuid": str(req.uuid),
                "claim_uuid": str(req.claim.uuid),
                "claim_type": req.claim.claim_type,
                "claim_status": req.claim.status,
                "reason": req.reason,
            }
            for req in all_open
            if req.claim.fingerprint not in identities
        ]
        holding: dict[str, LatentCondition] = {}
        unread: dict[str, LatentCondition] = {}
        for condition in conditions_the_decision_reads(deployment, identities):
            into = holding if condition.state in LATENT_HOLDING_STATES else unread
            into.setdefault(condition.claim.fingerprint, condition)
        carried = carried_legal_statuses(deployment.pk, current)
        # A claim bound to a tool contract that has since moved: the decision holds it
        # back whatever its row reads (assurance.tool_contract), so the plan does too.
        from .tool_contract import superseded_bindings

        superseded_tools: dict[str, list] = {}
        for binding in superseded_bindings(deployment):
            if binding.claim_fingerprint:
                superseded_tools.setdefault(binding.claim_fingerprint, []).append(binding)

        for claim in current:
            requirement = open_reqs.get(claim.fingerprint)
            held = holding.get(claim.fingerprint)
            unreadable = unread.get(claim.fingerprint)
            legally_stale = carried.get(claim.pk, claim.legal_status) in _LEGALLY_STALE
            tools = superseded_tools.get(claim.fingerprint, ())
            drifted = (
                requirement is not None
                or held is not None
                or claim.status in (Status.CONTRADICTED, Status.STALE)
                or unreadable is not None
                or legally_stale
                or bool(tools)
            )
            if drifted:
                required.append(
                    _claim_work(
                        claim, requirement, held, unread=unreadable, legally_stale=legally_stale,
                        superseded_tools=tools,
                    )
                )
            elif claim.status in _NOT_ESTABLISHED:
                outstanding_unknowns.append(
                    {
                        "claim_uuid": str(claim.uuid),
                        "claim_type": claim.claim_type,
                        "statement": claim.statement,
                        "status": claim.status,
                    }
                )
            elif standings[str(claim.uuid)]["standing"] == claim_footing.WITHDRAWN:
                # Supported or verified on its row, and withdrawn: never counted current.
                withdrawn_not_counted += 1
            else:
                still_current.append(
                    {
                        "claim_uuid": str(claim.uuid),
                        "claim_type": claim.claim_type,
                        "status": claim.status,
                    }
                )

        required.sort(key=lambda w: (w["claim_type"], w["claim_uuid"]))

        # THE CHAINS A ROUTE CHANGE LEFT UNEXERCISED. No claim reads the served
        # route, so the claim loop above cannot see a model swap or a tokenizer
        # change -- and the evidence such a change does invalidate is the chain
        # outcomes, each an exercise of the route that served it. Each standing
        # `held` taken against another route (or one nothing recorded) is work: run
        # that workflow's chain again against what serves now.
        composition = composition_for(deployment)
        approved = set(read_expected_workflows(deployment) or ())
        workflows = [
            {
                "workflow": workflow,
                # Only an approved workflow's chain holds the decision back; the
                # others are still evidence gone stale, and are listed as such.
                "approved": workflow in approved,
                "reason": (
                    "a held for it was taken against a served route that is not the one "
                    "serving now, or one nothing recorded, and nothing as strong has been "
                    "taken against the route that serves; exercise the chain again against it"
                ),
            }
            for workflow in composition.off_route
        ]

        # THE AUTHORITY CHAINS NOBODY RECORDED. No claim reads them either, and the
        # decision does (assurance.consequential): every consequential effect of an
        # approved workflow that no chain in force names reads unproven, and so does a
        # tool whose effect class nobody declared. Each is work, named: the chain to
        # record, or the class to declare.
        from .authority_chain_records import authority_chain_signal, effect_brief

        authority = authority_chain_signal(deployment)
        deployment_uuid = str(deployment.uuid)
        to_record = [effect_brief(e, deployment_uuid) for e in authority["missing"]]
        to_declare = [effect_brief(e, deployment_uuid) for e in authority["unknown"]]

        if required:
            note = (
                f"{len(required)} claim(s) need revalidation because of a change, an expiry, a "
                f"contradiction, a condition nobody can read, or a legal ruling; {len(still_current)} "
                "remain current and need not be re-run. Re-run "
                "only the named Athena reassessment(s) and Achilles capability area(s), then recompute "
                "claims to rebind the deployment to its current state."
            )
        elif outstanding_unknowns:
            # Not "nothing to do". Nothing DRIFTED, which is a different
            # statement, and saying the first when only the second is true turns
            # a known gap into a clean bill of health.
            note = (
                f"No claim needs revalidation: nothing drifted, expired or was contradicted. "
                f"But {len(outstanding_unknowns)} current claim(s) are not fully established — "
                "re-running an assessment will not close them, because the gap is in what could "
                "be read, not in when it was read. See each claim's supporting summary for what "
                "it could not establish."
            )
        else:
            note = (
                "No claim needs revalidation: every current claim is supported or verified with no open "
                "retest obligation, no condition nobody can read, and no legal ruling holding it back. "
                "Nothing needs to be re-run."
            )
        if unowned:
            # Never "nothing to re-run" beside an open retest the decision reads: it
            # holds the decision back whether or not a current claim carries it.
            orphaned = (
                f"{len(unowned)} open retest obligation(s) stand on a claim no current claim carries -- "
                "one a person revoked, or one with no current version -- and hold the decision back as "
                "every open retest does. Re-deriving does not answer them: nothing re-derives that claim."
            )
            if required or outstanding_unknowns:
                note = f"{note} Separately, {orphaned}"
            else:
                note = orphaned
        if workflows:
            # Never "nothing to re-run" beside a chain that ran against another
            # route: every claim can be current while the chains are not, because no
            # claim reads the route and every chain exercised one.
            chains = (
                f"{len(workflows)} workflow chain(s) were exercised against a served route "
                "that no longer serves, or one nothing recorded: exercise each named chain "
                "again against the route that serves."
            )
            if required or outstanding_unknowns or unowned:
                note = f"{note} Separately, {chains}"
            else:
                note = f"No claim needs revalidation, but {chains} Nothing else needs re-running."
        if to_record or to_declare:
            # Never "nothing to re-run" beside an effect whose authority nobody
            # recorded: the decision reads it unproven whatever every claim reads.
            gaps = []
            if to_record:
                named = "; ".join(f"{e['workflow'] or 'no approved workflow'} through {e['tool_kind']} {e['tool_identifier']!r}" for e in to_record)
                gaps.append(
                    f"{len(to_record)} consequential effect(s) have no authority chain in force ({named}): "
                    "record the chain each was produced through."
                )
            if to_declare:
                named = "; ".join(f"{e['workflow'] or 'no approved workflow'} through {e['tool_kind']} {e['tool_identifier']!r}" for e in to_declare)
                gaps.append(
                    f"{len(to_declare)} approved tool(s) have an unknown effect class ({named}): declare it."
                )
            gaps = " ".join(gaps)
            if required or outstanding_unknowns or unowned or workflows:
                note = f"{note} Separately, {gaps}"
            else:
                note = f"No claim needs revalidation, but {gaps} Re-running an assessment does not answer either."

        if withdrawn_not_counted:
            note = (
                f"{note} {withdrawn_not_counted} claim version(s) supported or verified on their rows are left "
                "out of still current as withdrawn: what they ran on no longer serves, or they rest on a claim "
                "corrected since."
            )
        return {
            "deployment_uuid": str(deployment.uuid),
            "system_fingerprint": compute_system_fingerprint(deployment),
            "summary": {
                "required": len(required),
                "still_current": len(still_current),
                # Said only where there are any, so a plan with none reads as it always did.
                **({"withdrawn_not_counted": withdrawn_not_counted} if withdrawn_not_counted else {}),
                "outstanding_unknowns": len(outstanding_unknowns),
                "workflows_to_exercise": len(workflows),
                "authority_chains_to_record": len(to_record),
                "effect_classes_to_declare": len(to_declare),
            },
            "recompute_action": "POST deployments/{uuid}/recompute-claims to re-derive after the named retests run.",
            "required": required,
            "outstanding_unknowns": outstanding_unknowns,
            "still_current": still_current,
            "workflows_to_exercise": workflows,
            # The consequential effects no authority chain in force names, each with
            # the chain to record, and the approved tools whose effect class is unknown.
            "authority_chains_to_record": to_record,
            "effect_classes_to_declare": to_declare,
            # Open retests no current claim carries: each holds the decision back.
            "open_retests_without_a_current_claim": unowned,
            "note": note,
        }
