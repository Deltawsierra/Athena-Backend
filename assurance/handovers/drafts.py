"""Writing a draft: what this side would say, from this service's own record, for a person to read.

A draft leaves nothing and starts nothing. **The fields only:** no title of a finding, no address, no
location, no text of one goes in, and none can be typed. A person chooses words of closed lists (the
kind and the place of a weak spot, whether the way in was found, the class of a repair), which finding
is meant, and since when a repair is in place. The rest is read here: the plan, the contract, the
attack the plan names, and this service's own check (:mod:`assurance.handovers.ours`).

**The service drafts by itself** what is serious, was seen in the last thirty days, is of a kind the
other side can try and stands in no thread of the pair yet, and a repair somebody says is done. Each
waits for a person."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime

from django.utils import timezone
from mythos_core import handover as ho

from assurance.ingest import _host

from . import ours, pairs, threads
from .models import Row
from .pairs import Pair

#: What the service drafts by itself. A person may draft the others.
SERIOUS = ("critical", "high")
#: How a document spells the name of a case. A plan that names its attack otherwise names none there.
_CASE = re.compile(r"[a-z][a-z0-9_]{0,60}\.[a-z][a-z0-9_]{0,60}")


class NotDrafted(ValueError):
    """Why there is no draft, for a person."""


def host_of(finding, pair: Pair, deployment) -> str:
    """The host the weak spot was seen on, of those this side holds for the pair."""
    held = pairs.hosts_of(pair, deployment)
    scanned = _host(finding.scan.target_url) if finding.scan_id else ""
    if scanned and (scanned in held or (not pair.hosts and deployment.engagement_id
                                        and deployment.engagement.covers(scanned))):
        return scanned
    if not scanned and len(held) == 1:
        return held[0]
    raise NotDrafted(
        "that finding was seen on another system than this pair" if scanned
        else "nothing says on which host that finding was seen, and this side holds none or several for the pair")


def problem(finding) -> str | None:
    """Why a finding is not handed over, or None."""
    if not ours.is_open(finding):
        return "that finding is closed, accepted or judged false; there is nothing to try"
    if ours.from_the_other_side(finding):
        return "that finding came from the other side"
    if timezone.now() - finding.last_seen > ho.MAX_AGE:
        return "that finding was last seen more than 30 days ago; look again first"
    return None


def opening(pair: Pair, deployment, finding, kind: str | None = None, place: str | None = None) -> dict:
    """The draft that opens a thread: this weak spot was seen."""
    why = problem(finding)
    if why:
        raise NotDrafted(why)
    spot = ours.kind_of(finding)
    return ho.draft(
        ho.WEAK_SPOT,
        {
            "source": ours.source_of(finding), "ref": str(finding.uuid), "severity": ours.severity_of(finding),
            "seen_at": ho.spelled(finding.last_seen), "strength": ours.strength_of(finding),
            "evidence": ours.evidence_of(finding),
        },
        line=pair.line, host=host_of(finding, pair, deployment), kind=kind or spot[0], place=place or spot[1])


def by_itself(pair: Pair, deployment, finding) -> bool:
    """Whether the service writes this draft without being asked."""
    return (
        (finding.severity in SERIOUS or ours.said_done(finding))
        and ours.kind_of(finding)[0] != ho.NOT_KNOWN and problem(finding) is None)


def plain_no(to: ho.HandoverVerdict, way_in: str = ho.COULD_NOT_TELL) -> dict:
    """The answer that says of no work that it was done."""
    nothing = dict.fromkeys(("ref", "repair_class", "repair_at", "plan", "contract", "case"))
    return ho.draft_answer(
        ho.CHECKED,
        {"way_in": way_in, "repair": ho.NO_REPAIR, "own_check": ho.NOT_CHECKED,
         "checked_at": ho.spelled(timezone.now()), **nothing}, to)


def answer(thread: threads.Thread, to: ho.HandoverVerdict, chosen: Mapping[str, str | None], at: datetime) -> dict:
    """The draft that says what this side found. ``chosen`` is what the person said: ``finding``,
    ``repair_class`` and ``repair_at``, each may be None. Written ``at``."""
    ref = chosen.get("finding") or thread.ref
    if thread.opener["what"] == ho.WEAK_SPOT and ref != thread.opener["ref"]:
        raise NotDrafted("this thread is about another finding")
    found = ours.finding(thread.deployment, ref)
    if found is None:
        raise NotDrafted("name the finding that is the way in; it has to be one of this system")
    plan = ours.plan(thread.deployment, ref)
    wanted, since = chosen.get("repair_class"), _instant(chosen.get("repair_at"), at)
    if plan is None and (wanted or since):
        raise NotDrafted("no plan of this repair is on record here, or it cannot be read; record the plan first")
    if plan is not None and wanted is None:
        raise NotDrafted("say of which class the repair is")
    if since is not None and (plan.agreed_at is None or since < plan.agreed_at):
        raise NotDrafted("a repair is in place under its plan only after somebody said yes to that plan")
    check = ours.own_check(found, since) if since else ours.OwnCheck(ho.NOT_CHECKED, None, "")
    case = plan.attack if plan and _CASE.fullmatch(plan.attack) else None
    return ho.draft_answer(
        ho.CHECKED,
        {
            "way_in": ho.FOUND, "ref": ref,
            "repair": ho.NO_REPAIR if plan is None else ho.IN_PLACE if since else ho.PROPOSED,
            "repair_class": wanted, "repair_at": None if since is None else ho.spelled(since),
            "plan": plan.digest if plan else None, "contract": ours.contract(found) if plan else None,
            "case": case, "own_check": check.word, "checked_at": ho.spelled(check.at or at),
        }, to)


def instant(said: str) -> datetime:
    """An instant as a document spells it."""
    return datetime.fromisoformat(said)


def _instant(said: str | None, now: datetime) -> datetime | None:
    if said is None:
        return None
    try:
        at = datetime.fromisoformat(said)
    except (TypeError, ValueError):
        at = None
    if at is None or at.tzinfo is None:
        raise NotDrafted("repair_at is an instant with its zone, such as 2027-01-08T09:00:00Z")
    if at > now:
        raise NotDrafted("a repair that is in place was not put there later than now")
    return at


def row(pair: Pair, deployment, document: dict, by: int | None, chosen: Mapping | None = None) -> Row:
    return Row(
        what=ho.DRAFTED, deployment_id=deployment.pk, pair=pair.number, handover=document["handover"],
        draft={"document": document, "chosen": dict(chosen or {})}, by=by)
