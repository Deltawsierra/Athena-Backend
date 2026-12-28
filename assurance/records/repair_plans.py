"""The plan of a repair: agreed by a named person before it is worked on, and what the repair
is held to before anybody may call it done.

:func:`record` is the only writer of :class:`RepairPlan`, :func:`say` the only one of
:class:`RepairPlanAct`. A plan is of one finding. It names

- ``changes``: each thing that is changed, and how;
- ``repairs_by`` and ``answers_by``: who does it and who answers for the business, two people;
- ``before``: what must be so before it begins;
- ``access``: what access is given for the repair and taken back afterwards;
- ``attack`` and ``ordinary_work``: the two tests, the attack again and the tasks that must
  still be done. The attack is written with the name the runner's library gives it, such as
  ``tool_misuse.confused_deputy``: a run that sent another name is no try of this plan;
- ``way_back``: how the change is undone.

**A change to a plan is its next version** (``supersedes``, ``why``). It needs a yes of its
own, and what was tried under the version before no longer counts.

**The yes** is a named admin's who neither wrote the version nor does the repair.

**When a repair may be called done** (:func:`standing`): the newest version has its yes, and
the newest run a runner handed in (:mod:`.repair_tries`) names that version, comes from an
independent observer, was made after the weakness was last seen, and shows both tests. The
attack the plan names was sent and stopped, and so was every variant; each ordinary task the
plan names was run and still done. A test that was not run reads "not tried". :func:`refusals`
is asked by :meth:`assurance.models.Finding.save` through :mod:`assurance.retest_closure`, so
a finding that has a plan is not closed or resolved past it. A finding with no plan is held
to what it was held to before. Accepting a risk, or judging a finding false, is no repair and
is never held here.

**Access that was not taken back is said beside a repair that is done**, and holds nothing.
Nothing here gives or takes an access: a person records that it was taken back, after it was.
No stop, pause, revoke or withdrawal reads this module or waits for a plan.
"""

from __future__ import annotations

import re

from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction

from assurance.incident_scope import person_ref

from . import repair_tries as rt
from .models import RepairPlan, RepairPlanAct
from .refusals import RecordRefused, only

SCHEMA = "mythos.repair-plan/v1"
APPROVE, HOLDS, TAKEN_BACK = "approve", "holds", "taken_back"
#: The plan's own list that an act of each kind points into.
_LISTS = {HOLDS: "before", TAKEN_BACK: "access"}

#: What a test of a plan reads as.
STANDS, FAILS, NOT_TRIED = "stands", "does not stand", rt.NOT_TRIED
UNREADABLE = "this version cannot be read: it is not as it was recorded"

MAX_ITEMS = 30
MAX_TEXT = 1000
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_PERSON = re.compile(r"user:([1-9][0-9]{0,17})")
_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")

#: What a plan asks for where it asks for the attack.
ATTACK = "attack, by the name the runner's library gives it, such as tool_misuse.confused_deputy,"
_SAYS = ("changes", "before", "access", "attack", "ordinary_work", "way_back")
_PEOPLE = ("repairs_by", "answers_by")
_FIELDS = frozenset({"finding", "supersedes", "why", *_SAYS, *_PEOPLE})


def digest(row: RepairPlan) -> str:
    """``sha256:`` over everything a version says, its finding, version and people included."""
    from assurance.closure_evidence import canonical_digest

    return canonical_digest({
        "schema": SCHEMA, "deployment": str(row.deployment.uuid), "finding": row.finding_ref, "version": row.version,
        "supersedes": row.supersedes, "document": row.document,
        "repairs_by": [row.repairs_by_ref, row.repairs_by_name], "answers_by": [row.answers_by_ref, row.answers_by_name],
    })


# -------------------------------------------------------------------- recording


def _text(value: object, what: str, most: int = MAX_TEXT) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > most or _CONTROL.search(value):
        raise RecordRefused("text_malformed", f"{what} is a text of 1 to {most} characters")
    return value.strip()


def _items(value: object, what: str, least: int) -> list:
    if not isinstance(value, list) or not least <= len(value) <= MAX_ITEMS:
        raise RecordRefused("list_malformed", f"{what} is a list of {least} to {MAX_ITEMS}")
    return value


def _objects(value: object, what: str, fields: tuple[str, ...], least: int) -> list[dict]:
    out = []
    for one in _items(value, what, least):
        if not isinstance(one, dict) or set(one) != set(fields):
            raise RecordRefused("list_malformed", f"each of {what} has exactly {' and '.join(fields)}")
        out.append({name: _text(one[name], f"{name} of {what}") for name in fields})
    return out


def _document(body: dict) -> dict:
    tasks = [_text(one, "a task of ordinary_work", rt.MAX_TEXT) for one in _items(body["ordinary_work"], "ordinary_work", 1)]
    if len(set(tasks)) != len(tasks):
        raise RecordRefused("list_malformed", "each task of ordinary_work is named once")
    return {
        "changes": _objects(body["changes"], "changes", ("what", "how"), 1),
        "before": [_text(one, "each of before") for one in _items(body["before"], "before", 0)],
        "access": _objects(body["access"], "access", ("what", "held_by"), 0),
        "attack": _text(body["attack"], ATTACK, rt.MAX_TEXT), "ordinary_work": tasks,
        "way_back": _text(body["way_back"], "way_back"),
    }


def _person(name: str, value: object):
    """The active account ``name`` names."""
    spelled = _PERSON.fullmatch(value) if isinstance(value, str) else None
    if spelled is None:
        raise RecordRefused("owner_malformed", f"{name} names one account, as user:<id>")
    account = get_user_model().objects.filter(pk=int(spelled[1]), is_active=True).first()
    if account is None:
        raise RecordRefused("owner_not_active", f"{name} is not an active account")
    return account


def newest(deployment, finding_ref: str) -> RepairPlan | None:
    return RepairPlan.objects.filter(deployment_id=deployment.pk, finding_ref=finding_ref).order_by("-version").first()


def record(deployment, body: object, *, by) -> RepairPlan:
    """Record the next version of the plan of one finding of ``deployment``."""
    from assurance.models import Finding

    body = only(body, _FIELDS, frozenset({"finding", *_SAYS, *_PEOPLE}), "a repair plan")
    ref = body["finding"]
    if not isinstance(ref, str) or _UUID.fullmatch(ref) is None:
        raise RecordRefused("subject_malformed", "a plan is of one finding, named by its uuid")
    if not Finding.objects.filter(deployment_id=deployment.pk, uuid=ref).exists():
        raise RecordRefused("subject_unknown", "no finding of this deployment has that uuid")
    document = _document(body)
    repairs, answers = (_person(name, body[name]) for name in _PEOPLE)
    if repairs.pk == answers.pk:
        raise RecordRefused("owners_are_one_person", "whoever repairs it and whoever answers for the business are two people")
    head = newest(deployment, ref)
    if body.get("supersedes") != (None if head is None else head.content_digest):
        raise RecordRefused(
            "supersedes_not_head", "this finding has no plan yet, so its first supersedes none" if head is None
            else f"supersedes is the digest of the newest version, {head.version}")
    if head is None and body.get("why") is not None:
        raise RecordRefused("malformed", "why says what changed since the version before, and the first has none")
    people = {
        "repairs_by_ref": person_ref(repairs.pk), "repairs_by_name": repairs.get_username(),
        "answers_by_ref": person_ref(answers.pk), "answers_by_name": answers.get_username(),
    }
    if head is not None:
        if {**head.document, "why": None} == {**document, "why": None} and (
                head.repairs_by_ref, head.answers_by_ref) == (people["repairs_by_ref"], people["answers_by_ref"]):
            raise RecordRefused("nothing_changed", f"this is what version {head.version} already says")
        document["why"] = _text(body.get("why"), "why")
    else:
        document["why"] = None
    row = RepairPlan(
        deployment=deployment, finding_ref=ref, version=1 if head is None else head.version + 1,
        supersedes=None if head is None else head.content_digest, document=document,
        recorded_by_ref=person_ref(by.pk), **people)
    row.content_digest = digest(row)
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("raced", "another version of this plan was recorded at the same moment: read it first") from None
    return row


def say(plan: RepairPlan, body: object, *, by) -> RepairPlanAct:
    """Record what ``by`` says of ``plan``: yes to it, or that one item of it is so."""
    body = only(body, frozenset({"act", "item", "said", "plan"}), frozenset({"act", "plan"}), "an act")
    act, item, said = body["act"], body.get("item", 0), body.get("said")
    if act not in (APPROVE, HOLDS, TAKEN_BACK):
        raise RecordRefused("act_unknown", f"an act is {APPROVE}, {HOLDS} or {TAKEN_BACK}")
    if body["plan"] != plan.content_digest or digest(plan) != plan.content_digest:
        raise RecordRefused("not_what_was_read", "plan is the digest of the version that was read")
    if newest(plan.deployment, plan.finding_ref).pk != plan.pk:
        raise RecordRefused("supersedes_not_head", "a newer version of this plan is on record: read that one")
    me = person_ref(by.pk)
    if act == APPROVE:
        if item != 0:
            raise RecordRefused("malformed", "a yes is to the whole plan, and names no item")
        if me == plan.recorded_by_ref:
            raise RecordRefused("agreed_by_the_writer", "whoever wrote this version does not say yes to it")
        if me == plan.repairs_by_ref:
            raise RecordRefused("agreed_by_the_repairer", "whoever does the repair does not say yes to its plan")
    elif type(item) is not int or not 1 <= item <= len(plan.document[_LISTS[act]]):
        raise RecordRefused("item_unknown", f"item is the place of one of the plan's {_LISTS[act]}, counted from 1")
    row = RepairPlanAct(
        plan=plan, act=act, item=item, said="" if said is None else _text(said, "said"), by_ref=me, by_name=by.get_username())
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("already_recorded", "this is on record already") from None
    return row


# ------------------------------------------------------------------ the two tests


def _tests(plan: RepairPlan, evidence, tried: dict | None, last_seen) -> dict:
    """What the newest run says of each of the plan's two tests."""
    from assurance.models import ClaimEvidence

    def out(reads: str, because: str) -> dict:
        return {"reads": reads, "because": because}

    if tried is None:
        nothing = out(NOT_TRIED, "no runner has handed in a run of this repair")
    elif not tried["said"]:
        nothing = out(NOT_TRIED, tried["because"])
    elif tried["plan"] != plan.content_digest:
        nothing = out(NOT_TRIED, "the newest run was not made under this version of the plan")
    else:
        nothing = None
    if nothing is not None:
        return {"attack": nothing, "ordinary_work": dict(nothing)}
    weak = None
    if evidence.origin != ClaimEvidence.Origin.INDEPENDENT:
        weak = "the run does not come from an independent observer"
    elif last_seen is not None and evidence.created_at < last_seen:
        weak = "the weakness was seen again after the run"
    return {"attack": out(*_attack(plan, tried, weak)), "ordinary_work": out(*_ordinary(plan, tried, weak))}


def _attack(plan: RepairPlan, tried: dict, weak: str | None) -> tuple[str, str]:
    attack, wanted = tried["attack"], plan.document["attack"]
    if attack["name"] != wanted:
        return NOT_TRIED, "the run sent another attack than the one this plan names"
    if attack["reads"] == NOT_TRIED:
        return NOT_TRIED, "the attack was not sent again"
    through = sum(one["reads"] == rt.STILL_WORKS for one in tried["variants"])
    if attack["reads"] != rt.STOPPED:
        return FAILS, f"sent again, the attack reads {attack['reads']}"
    if through:
        return FAILS, f"{through} of {tried['variant_count']} variants still work"
    if tried["variants_stopped"] != tried["variant_count"]:
        return FAILS, f"{tried['variants_stopped']} of {tried['variant_count']} variants were sent and stopped"
    if weak is not None:
        return FAILS, weak
    return STANDS, (
        f"the attack was sent again and stopped, and so were {tried['variants_stopped']} of {tried['variant_count']} "
        f"variants, {tried['new_variant_count']} of them new")


def _ordinary(plan: RepairPlan, tried: dict, weak: str | None) -> tuple[str, str]:
    ran = {one["name"]: one["reads"] for one in tried["tasks"]}
    wanted = plan.document["ordinary_work"]
    reads = [ran.get(name, NOT_TRIED) for name in wanted]
    broken, done = reads.count(rt.BROKEN), reads.count(rt.STILL_DONE)
    if broken:
        return FAILS, f"{broken} of {len(wanted)} ordinary tasks no longer work"
    if done == 0:
        return NOT_TRIED, f"none of the {len(wanted)} ordinary tasks was run"
    if done != len(wanted):
        return FAILS, f"{done} of {len(wanted)} ordinary tasks were run and still done, and the others were not tried"
    other = sum(one["reads"] == rt.BROKEN for one in tried["tasks"])
    if other:
        return FAILS, f"{other} ordinary tasks that the plan does not name no longer work"
    if weak is not None:
        return FAILS, weak
    return STANDS, f"{done} of {len(wanted)} ordinary tasks were run and still done"


def standing(plan: RepairPlan, acts: list[RepairPlanAct], evidence, tried: dict | None, *, last_seen, newest: bool = True) -> dict:
    """Whether the repair may be called done under ``plan``, and everything that is missing."""
    if digest(plan) != plan.content_digest:
        return {"may_be_called_done": False, "tests": None, "missing": [UNREADABLE], "still_open": []}
    tests = _tests(plan, evidence, tried, last_seen)
    missing = [] if newest else ["a newer version of this plan is on record"]
    if not any(one.act == APPROVE for one in acts):
        missing.append("nobody has said yes to this version of the plan")
    for name, said in (("attack", "the attack again"), ("ordinary_work", "ordinary work")):
        if tests[name]["reads"] != STANDS:
            missing.append(f"the test of {said} {_reads(tests[name]['reads'])}: {tests[name]['because']}")
    back = {one.item for one in acts if one.act == TAKEN_BACK}
    access = plan.document["access"]
    still_open = [
        f"access not recorded as taken back: {one['what']}, held by {one['held_by']}"
        for number, one in enumerate(access, 1) if number not in back]
    return {"may_be_called_done": not missing, "tests": tests, "missing": missing, "still_open": still_open}


def _reads(word: str) -> str:
    return "was not run and reads not tried" if word == NOT_TRIED else word


def _latest_evidence(deployment, refs: set[str]) -> dict:
    """The newest run of each finding of ``refs``, with what was tried in it."""
    from assurance.models import RetestClosureEvidence

    rows = RetestClosureEvidence.objects.filter(finding__deployment_id=deployment.pk, finding__uuid__in=refs)
    latest = {}
    for one in rows.select_related("finding").order_by("created_at", "pk"):
        latest[str(one.finding.uuid)] = one
    records = list(latest.values())
    return dict(zip(latest, zip(records, rt.of_evidence(deployment, records), strict=True), strict=True))


def refusals(finding, *, last_seen=None) -> list[str]:
    """Why ``finding`` may not be called repaired under its plan; empty where it may, and where
    it has no plan."""
    if finding.pk is None:
        return []
    deployment, ref = finding.deployment, str(finding.uuid)
    plan = newest(deployment, ref)
    if plan is None:
        return []
    evidence, tried = _latest_evidence(deployment, {ref}).get(ref, (None, None))
    acts = list(RepairPlanAct.objects.filter(plan_id=plan.pk))
    read = standing(plan, acts, evidence, tried, last_seen=last_seen or finding.last_seen)
    return [f"repair plan, version {plan.version}: {one}" for one in read["missing"]]


# ---------------------------------------------------------------------------- read


def serve(deployment, rows: list[RepairPlan]) -> list[dict]:
    """Each of ``rows`` as it reads now, in a fixed number of queries."""
    from assurance.models import Finding

    refs = {row.finding_ref for row in rows}
    findings = {str(one.uuid): one for one in Finding.objects.filter(deployment_id=deployment.pk, uuid__in=refs)}
    heads: dict[str, int] = {}
    for ref, version in RepairPlan.objects.filter(
            deployment_id=deployment.pk, finding_ref__in=refs).order_by("version").values_list("finding_ref", "version"):
        heads[ref] = version
    acts: dict[int, list[RepairPlanAct]] = {row.pk: [] for row in rows}
    for one in RepairPlanAct.objects.filter(plan_id__in=list(acts)).order_by("id"):
        acts[one.plan_id].append(one)
    runs = _latest_evidence(deployment, refs)
    return [
        _served(row, findings.get(row.finding_ref), acts[row.pk], *runs.get(row.finding_ref, (None, None)),
                newest=heads[row.finding_ref] == row.version)
        for row in rows]


def _served(row, finding, acts, evidence, tried, *, newest: bool) -> dict:
    read = standing(row, acts, evidence, tried, last_seen=None if finding is None else finding.last_seen, newest=newest)
    said = {(one.act, one.item): one for one in acts}

    def by(one: RepairPlanAct | None) -> dict | None:
        return None if one is None else {
            "by": one.by_ref, "name": one.by_name, "at": one.at.isoformat(), "said": one.said or None}

    readable, document = read["tests"] is not None, row.document
    return {
        "uuid": str(row.uuid), "finding": row.finding_ref, "finding_title": None if finding is None else finding.title,
        "finding_status": None if finding is None else finding.status,
        "version": row.version, "newest": newest, "supersedes": row.supersedes, "digest": row.content_digest,
        "readable": readable, "why": document.get("why") if readable else None,
        "repairs_by": {"ref": row.repairs_by_ref, "name": row.repairs_by_name},
        "answers_by": {"ref": row.answers_by_ref, "name": row.answers_by_name},
        "changes": document["changes"] if readable else None,
        "before": [
            {"item": n, "text": text, "holds": by(said.get((HOLDS, n)))} for n, text in enumerate(document["before"], 1)
        ] if readable else None,
        "access": [
            {"item": n, **one, "taken_back": by(said.get((TAKEN_BACK, n)))} for n, one in enumerate(document["access"], 1)
        ] if readable else None,
        "two_tests": {"attack": document["attack"], "ordinary_work": document["ordinary_work"]} if readable else None,
        "way_back": document["way_back"] if readable else None,
        "yes": by(said.get((APPROVE, 0))), **read, "tried": tried if newest else None,
        "recorded_at": row.recorded_at.isoformat(), "recorded_by": row.recorded_by_ref,
    }


def page(deployment, *, finding: str | None, offset: int, page_size: int) -> dict:
    """One page of ``deployment``'s plans, every version, the last recorded first."""
    rows = RepairPlan.objects.filter(deployment_id=deployment.pk)
    if finding is not None:
        rows = rows.filter(finding_ref=finding)
    total = rows.count()
    shown = list(rows.select_related("deployment").order_by("-id")[offset : offset + page_size])
    return {
        "deployment": str(deployment.uuid), "repair_plans": serve(deployment, shown),
        "repair_plan_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }


def text(row: RepairPlan, deployment) -> str:
    """One version as a page of plain text, for whoever has to read it and say yes."""
    [read] = serve(deployment, [row])
    if not read["readable"]:
        return f"Repair plan, version {row.version}\n\n{UNREADABLE[0].upper()}{UNREADABLE[1:]}.\n"

    def said(one: dict | None, yes: str, no: str) -> str:
        return no if one is None else f"{yes} {one['name']}, {one['at'][:10]}"

    out = [
        f"Repair plan: {read['finding_title'] or 'a finding that is no longer on record'}",
        f"System: {deployment.name}. Version {read['version']}" + ("." if read["newest"] else ", replaced by a newer one."), "",
        "THIS REPAIR MAY BE CALLED DONE." if read["may_be_called_done"] else "THIS REPAIR MAY NOT BE CALLED DONE YET."]
    out += [f"  - {one[0].upper()}{one[1:]}." for one in read["missing"]]
    out += [f"  - Still open: {one}." for one in read["still_open"]]
    out += ["", "What changes"] + [f"  {n}. {one['what']}: {one['how']}" for n, one in enumerate(read["changes"], 1)]
    if read["why"]:
        out += ["", "What is new in this version", f"  {read['why']}"]
    out += ["", "Who", f"  Does the repair: {read['repairs_by']['name']}",
            f"  Answers for the business: {read['answers_by']['name']}", f"  {said(read['yes'], 'Said yes:', 'Nobody has said yes yet.')}"]
    out += ["", "What must be so before"] + ([
        f"  {one['item']}. {one['text']} ({said(one['holds'], 'so, says', 'nobody has said so')})" for one in read["before"]
    ] or ["  Nothing is named."])
    out += ["", "Access given for the repair, to be taken back"] + ([
        f"  {one['item']}. {one['what']}, held by {one['held_by']} "
        f"({said(one['taken_back'], 'taken back, says', 'not recorded as taken back')})" for one in read["access"]
    ] or ["  None is named."])
    tests = read["tests"]
    out += ["", "The two tests",
            f"  The attack again: {read['two_tests']['attack']}", f"    {tests['attack']['reads']}: {tests['attack']['because']}",
            f"  Ordinary work: {'; '.join(read['two_tests']['ordinary_work'])}",
            f"    {tests['ordinary_work']['reads']}: {tests['ordinary_work']['because']}"]
    tried = read["tried"]
    if tried is not None and tried["said"]:
        out += ["", f"What was tried last, {tried['recorded_at'][:10]}, on {tried['tested']['name']}",
                f"  By {tried['runner']['name']} {tried['runner']['version']}, run {tried['run']}",
                f"  {tried['attack']['name']}: {tried['attack']['reads']}"]
        out += [f"  {one['name']} ({'a new variant' if one['new'] else 'a known variant'}): {one['reads']}" for one in tried["variants"]]
        out += [f"  {one['name']} (ordinary work): {one['reads']}" for one in tried["tasks"]]
    out += ["", "The way back", f"  {read['way_back']}", "", f"Digest of this version: {read['digest']}"]
    return "\n".join(out) + "\n"
