"""What this service's own record says of a weak spot: the finding, its plan, and its own check.

Read only. **Nothing here changes a finding**, its status, its severity or its owner, and nothing
that came from the other side is read here but one digest that is compared.

**The own check** (:func:`own_check`) is this service's own engine's word and no other: the newest
retest it filed (:mod:`assurance.retest_checks`), or, for a permission, the claim of effective
access derived again (:mod:`assurance.claims`). It counts from after the repair was in place. The replay
a runner handed in (:mod:`assurance.closure_evidence`) is the other side's work and is never one.

**The plan** (:func:`plan_differs`): the other side names a plan by its digest, on the word of whoever
asked for its run. Here is the plan itself, and the replay that was handed in. The attack that was
sent, the ordinary tasks, their order and how each went are held against both."""

from __future__ import annotations

from datetime import datetime
from typing import NamedTuple

from assurance.models import (
    RESOLVED_FINDING_STATUSES,
    AssuranceClaim,
    EvidenceClass,
    Finding,
    RepairContract,
    RetestClosureEvidence,
)
from assurance.records import repair_plans, repair_tries
from assurance.records.models import RepairPlan, RepairPlanAct

from . import core as ho

#: What each type of finding of ours says of the weak spot, and where. Weaknesses and no attacks: what
#: the other side does with one is its own affair. A person may choose other words.
_NOT_KNOWN = "not_known"
_PERMISSION, _ROUTE = "permission_not_checked", "route_open"
KINDS = {
    "prompt_injection": ("outside_text_reaches_the_ai", _NOT_KNOWN),
    "indirect_prompt_injection": ("outside_text_reaches_the_ai", "document"),
    "approval_check_missing": (_PERMISSION, "tool_call"),
    "tenant_isolation_missing": (_PERMISSION, _NOT_KNOWN),
    "broken_access_control": (_PERMISSION, "route"),
    "missing_authentication": (_PERMISSION, "route"),
    "missing_authorization": (_PERMISSION, "route"),
    "idor": (_PERMISSION, "route"),
    "exposed_route": (_ROUTE, "route"),
    "excessive_agency": ("tool_can_do_too_much", "tool_call"),
    "data_exposure": ("data_in_reach", _NOT_KNOWN),
    "sensitive_data_exposure": ("data_in_reach", _NOT_KNOWN),
    "insecure_output_handling": ("output_is_run", _NOT_KNOWN),
    "xss": ("output_is_run", "page"),
    "ssrf": ("server_makes_the_request", "route"),
}
_SOURCES = {_PERMISSION: "permission", _ROUTE: "route"}
_SEEN = {EvidenceClass.TECHNICALLY_VERIFIED, EvidenceClass.CONFIGURATION_VERIFIED}
_LIKELY = {EvidenceClass.PARTIALLY_VERIFIED, EvidenceClass.DOCUMENT_SUPPORTED}


def kind_of(finding: Finding) -> tuple[str, str]:
    return KINDS.get(finding.finding_type.strip().lower(), (ho.NOT_KNOWN, ho.NOT_KNOWN))


def said_done(finding: Finding) -> bool:
    """Whether somebody says the repair is done and the finding is open all the same."""
    return finding.remediation_state == Finding.RemediationState.RESOLVED


def source_of(finding: Finding) -> str:
    return "repair_said_done" if said_done(finding) else _SOURCES.get(kind_of(finding)[0], "scanner")


def severity_of(finding: Finding) -> str:
    return finding.severity if finding.severity in ho.SEVERITIES else ho.NOT_KNOWN


def strength_of(finding: Finding) -> str:
    """By the weakest evidence of the finding, as the decision takes it."""
    found = finding.evidence_class
    return "seen" if found in _SEEN else "likely" if found in _LIKELY else "stated"


def evidence_of(finding: Finding) -> str:
    """A digest over what the finding rests on. It says which record was meant, and none of it."""
    from assurance.closure_evidence import canonical_digest

    return canonical_digest({
        "finding": str(finding.uuid), "last_seen": finding.last_seen.isoformat(), "severity": finding.severity,
        "evidence": sorted([str(one.uuid), one.classification, one.content_hash] for one in finding.evidence.all()),
    })


def from_the_other_side(finding: Finding) -> bool:
    from assurance.achilles_results import EVIDENCE_SOURCE

    return any(one.source == EVIDENCE_SOURCE for one in finding.evidence.all())


def is_open(finding: Finding) -> bool:
    return finding.status not in RESOLVED_FINDING_STATUSES


def finding(deployment, ref: str | None) -> Finding | None:
    """The finding of this deployment by its uuid, or None."""
    if ref is None or not repair_plans._UUID.fullmatch(ref):
        return None
    return Finding.objects.filter(deployment_id=deployment.pk, uuid=ref).prefetch_related("evidence").first()


# ------------------------------------------------------------------------- the plan


class Plan(NamedTuple):
    digest: str
    attack: str
    tasks: tuple[str, ...]
    #: Since when it has its yes, or None.
    agreed_at: datetime | None


def plan(deployment, ref: str) -> Plan | None:
    """The newest version of the finding's plan, or None where there is none that can be read."""
    row = repair_plans.newest(deployment, ref)
    if row is None or repair_plans.digest(row) != row.content_digest:
        return None
    yes = RepairPlanAct.objects.filter(plan_id=row.pk, act=repair_plans.APPROVE).values_list("at", flat=True).first()
    return Plan(row.content_digest, row.document["attack"], tuple(row.document["ordinary_work"]), yes)


def has_plan(deployment, ref: str) -> bool:
    return RepairPlan.objects.filter(deployment_id=deployment.pk, finding_ref=ref).exists()


def contract(found: Finding) -> str | None:
    """The digest of the repair contract in force."""
    return RepairContract.objects.filter(
        finding_id=found.pk).order_by("-version").values_list("content_digest", flat=True).first()


def plan_differs(deployment, ref: str | None, tried: dict) -> str | None:
    """Why a second try does not count for the plan that is here, or None when it does."""
    from assurance.closure_evidence import canonical_digest

    here = None if ref is None else plan(deployment, ref)
    if here is None:
        return "no plan of this repair is on record here"
    if tried["plan"] != here.digest:
        return "it names another plan than the newest one here"
    if tried["replay"] is None:
        return "it names no replay"
    found = RetestClosureEvidence.objects.filter(
        finding__deployment_id=deployment.pk, finding__uuid=ref, content_digest=tried["replay"])
    for evidence in found.select_related("finding").order_by("-created_at", "-pk"):
        if not isinstance(evidence.document, dict) or canonical_digest(evidence.document) != tried["replay"]:
            continue
        [read] = repair_tries.of_evidence(deployment, [evidence])
        if read["said"]:
            return _run_differs(here, read, tried)
    return "the replay it names was not handed in here, or cannot be read"


def _run_differs(here: Plan, read: dict, tried: dict) -> str | None:
    if read["plan"] != here.digest:
        return "the replay it names was not made under this plan"
    if read["attack"]["name"] != here.attack:
        return "the replay it names sent another attack than this plan names"
    if tuple(one["name"] for one in read["tasks"]) != here.tasks:
        return "the replay it names ran other ordinary tasks than this plan names"
    if read["attack"]["reads"] != repair_tries.STOPPED or read["variants_stopped"] != read["variant_count"]:
        return "in the replay it names the attack, or a variant of it, was not stopped"
    went = [one["reads"] for one in read["tasks"]]
    done, failed = went.count(repair_tries.STILL_DONE), went.count(repair_tries.BROKEN)
    if tried["work"] != {"done": done, "failed": failed, ho.NOT_TRIED: len(went) - done - failed}:
        return "it says of the ordinary tasks what the replay it names does not"
    return None


# ------------------------------------------------------------------- our own check


class OwnCheck(NamedTuple):
    #: A word of ``ho.OWN_CHECKS``.
    word: str
    at: datetime | None
    says: str


def own_check(found: Finding, repair_at: datetime) -> OwnCheck:
    """The newest word of this service's own engine on the repair that is in place since ``repair_at``."""
    after = repair_at + ho.CLOCK_MAY_BE_OFF

    def since(words):
        return [one for one in words if one.at is not None and one.at > after]

    # The access of the whole system says less of one finding than a retest of it does.
    words = since(_retests(found)) or since(_access(found, repair_at))
    if found.last_seen > after:
        words.append(OwnCheck(ho.DID_NOT_HOLD, found.last_seen, "a scan of this service saw it again"))
    if not words:
        return OwnCheck(ho.NOT_CHECKED, None, "this service's own engine has not checked it since the repair")
    return max(words, key=lambda one: (one.at, one.word == ho.DID_NOT_HOLD))


def _retests(found: Finding):
    """What the engine filed, by the date it gave. A verdict without one is dated after nothing."""
    for one in found.retest_checks.all():
        if one.verdict == "closed":
            yield OwnCheck(ho.HELD, one.engine_checked_at, "this service's own engine looked again and did not find it")
        elif one.verdict == "still_open":
            yield OwnCheck(ho.DID_NOT_HOLD, one.engine_checked_at, "this service's own engine looked again and found it")
        else:
            yield OwnCheck(ho.NOT_CHECKED, one.engine_checked_at, "this service's own engine looked again and could not tell")


def _access(found: Finding, repair_at: datetime):
    """The claim of effective access, derived again after the repair. It counts as held only where it
    was contradicted before the repair: a claim that never read so says nothing of this one."""
    if kind_of(found)[0] != _PERMISSION:
        return
    status = AssuranceClaim.ClaimStatus
    rows = AssuranceClaim.objects.filter(
        deployment_id=found.deployment_id, claim_type=AssuranceClaim.ClaimType.EFFECTIVE_ACCESS)
    now = rows.current().order_by("-pk").first()
    if now is None or not _was_contradicted(rows, repair_at):
        return
    if now.status == status.CONTRADICTED:
        yield OwnCheck(ho.DID_NOT_HOLD, now.last_seen, "the access that is on record still contradicts it")
    elif now.status == status.VERIFIED:
        yield OwnCheck(ho.HELD, now.last_seen, "the access that is on record was derived again and no longer contradicts it")


def _was_contradicted(rows, repair_at: datetime) -> bool:
    from assurance.models import ClaimEvent

    status = AssuranceClaim.ClaimStatus.CONTRADICTED
    return ClaimEvent.objects.filter(claim__in=rows, to_status=status, created_at__lte=repair_at).exists()


def last_seen(deployment, ref: str | None) -> datetime | str:
    """When this service itself last saw the weak spot. Not known without a finding to look at."""
    found = finding(deployment, ref)
    if found is None:
        return ho.NOT_KNOWN
    seen = [one.engine_checked_at or one.collected_at for one in found.retest_checks.all() if one.verdict == "still_open"]
    return max([found.last_seen, *seen])
