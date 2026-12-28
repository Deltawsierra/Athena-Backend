"""What makes a result old: which parts it rests on, which of them moved, and who does the
retest that is owed, by which day.

A result was made with something: the route a model was served by, the parser that read the
report, the SDK, the grader, the clock, the meter, a cache in front. When one of those
changes, the result says nothing any more about what runs now. This module records

- :class:`PartVersion`: which version of a part is in use since a moment. The newest of a part
  is the one in use. The **route of a model is not typed**: it is read from the deployment, as
  the claims read it (:func:`assurance.claim_footing.routes_now`);
- :class:`ResultFooting`: which parts one result of one test rests on, each at the version it
  had. The newest result of a test is the one that is read;
- :class:`RetestOwner`: who does a retest that is owed, and by which day.

**How a result stands** (:func:`_standing`), worked out at every read and stored nowhere:

- ``holds``: every part it rests on is in use at the version it had;
- ``old``: at least one part moved. The reading names each, and those that did not move are
  not counted. A result that rests on none of the parts that moved is not touched;
- ``not known``: no part moved, and of at least one nobody ever said which version is in use.

A retest is owed for each old result, and for each claim whose retest is open
(``assurance.models.RetestRequirement``, which the service opens by itself). It ends when a
newer result of the same test rests on the parts in use, or when the claim is derived again.
A retest nobody was named for says so, and one whose day has passed reads ``late``.

Nothing here runs a test, moves a claim or a release decision, or is read by a stop.
"""

from __future__ import annotations

import re
from datetime import date

from django.db import IntegrityError, transaction
from django.utils import timezone

from assurance.incident_scope import person_ref

from . import evidence as ev
from . import fixed_lists as fl
from .models import PartVersion, ResultFooting, RetestOwner
from .refusals import RecordRefused, only
from .repair_plans import _items as items_of
from .repair_plans import _person as person_named
from .repair_plans import _text as text_of

MODEL_ROUTE = "model_route"
TYPED = tuple(kind for kind, _label in PartVersion.KINDS)
KINDS = (MODEL_ROUTE, *TYPED)
HOLDS, OLD, NOT_KNOWN = "holds", "old", "not known"
RESULT, CLAIM = "result", "claim"
#: What a result may be a record of beside the evidence an answer names: a measured run, or
#: the replay after a repair.
MEASURED_RUN, REPLAY = "measured_run", "replay"
NOT_SERVING = "it no longer serves"

#: The most tests, and the most parts, one answer reads. More is said, and never cut in silence.
MOST = 2000
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,127}")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


# --------------------------------------------------------------------------- the parts


def in_use(deployment) -> dict[tuple[str, str], dict]:
    """Each part of ``deployment`` and the version in use, with who said so and when."""
    from assurance.claim_footing import routes_now

    now = {}
    for row in PartVersion.objects.filter(deployment_id=deployment.pk).order_by("id"):
        now[(row.kind, row.name)] = {
            "version": row.version, "since": row.recorded_at.isoformat(), "by": row.recorded_by_ref, "said": row.said or None}
    for asset, route in routes_now(deployment).items():
        now[(MODEL_ROUTE, asset)] = {"version": route, "since": None, "by": None, "said": None}
    return now


def _named(kind: object, name: object) -> tuple[str, str]:
    if kind not in KINDS:
        raise RecordRefused("kind_unknown", f"a part is one of {', '.join(KINDS)}")
    if kind == MODEL_ROUTE:
        if not isinstance(name, str) or ev._UUID.fullmatch(name) is None:
            raise RecordRefused("name_malformed", "a model route is named by the uuid of the component that serves it")
    elif not isinstance(name, str) or fl.NAME.fullmatch(name) is None:
        raise RecordRefused("name_malformed", "a part's name is 1 to 64 of a-z, 0-9, dot, dash and underscore")
    return kind, name


def _versioned(kind: str, version: object) -> str:
    spelled = _FINGERPRINT if kind == MODEL_ROUTE else _VERSION
    if not isinstance(version, str) or spelled.fullmatch(version) is None:
        raise RecordRefused(
            "version_malformed", "the version of a model route is its fingerprint, 64 of 0-9 and a-f" if kind == MODEL_ROUTE
            else "a version is 1 to 128 letters, digits and ._:/+@-, with no space")
    return version


def record_part(deployment, body: object, *, by) -> PartVersion:
    """Record which version of a part is in use from now on."""
    body = only(body, frozenset({"kind", "name", "version", "said"}), frozenset({"kind", "name", "version"}), "a part")
    if body["kind"] == MODEL_ROUTE:
        raise RecordRefused("read_not_said", "the route of a model is read from the deployment, and is not posted")
    kind, name = _named(body["kind"], body["name"])
    version = _versioned(kind, body["version"])
    last = PartVersion.objects.filter(deployment_id=deployment.pk, kind=kind, name=name).order_by("-id").first()
    if last is not None and last.version == version:
        raise RecordRefused("nothing_changed", f"{version} is the version in use already")
    row = PartVersion(
        deployment=deployment, kind=kind, name=name, version=version, recorded_by_ref=person_ref(by.pk),
        said="" if body.get("said") is None else text_of(body["said"], "said"))
    with transaction.atomic():
        row.save()
    return row


# ------------------------------------------------------------------------- the results


def _result(deployment, value: object) -> dict:
    """The record a result is in, of this deployment."""
    from assurance.models import RetestClosureEvidence

    from .models import MeasuredRun

    if not isinstance(value, dict) or set(value) != {"kind", "ref"}:
        raise RecordRefused("evidence_malformed", "the result is one record, a kind and a ref")
    kind, ref = value["kind"], value["ref"]
    if kind in (MEASURED_RUN, REPLAY):
        if not isinstance(ref, str) or ev._UUID.fullmatch(ref) is None:
            raise RecordRefused("evidence_malformed", "the ref of a result is a uuid this service gave")
        there = (
            MeasuredRun.objects.filter(deployment_id=deployment.pk, uuid=ref) if kind == MEASURED_RUN
            else RetestClosureEvidence.objects.filter(finding__deployment_id=deployment.pk, uuid=ref)).exists()
    else:
        wrong = ev.malformed([value])
        if wrong is not None:
            raise RecordRefused("evidence_malformed", f"{wrong}, or {MEASURED_RUN} or {REPLAY}")
        there = bool(ev.standing(deployment, [(kind, ref)]))
    if not there:
        raise RecordRefused("evidence_unknown", "this is no record of this deployment that stands now")
    return {"kind": kind, "ref": ref}


def record_footing(deployment, body: object, *, by) -> ResultFooting:
    """Record which parts one result of one test rests on."""
    fields = frozenset({"test", "result", "parts"})
    body = only(body, fields, fields, "what a result rests on")
    parts = []
    for one in items_of(body["parts"], "parts", 1):
        if not isinstance(one, dict) or set(one) != {"kind", "name", "version"}:
            raise RecordRefused("list_malformed", "each part has a kind, a name and the version the result was made with")
        kind, name = _named(one["kind"], one["name"])
        parts.append({"kind": kind, "name": name, "version": _versioned(kind, one["version"])})
    if len({(one["kind"], one["name"]) for one in parts}) != len(parts):
        raise RecordRefused("list_malformed", "each part is named once")
    row = ResultFooting(
        deployment=deployment, test=text_of(body["test"], "test", 200), result=_result(deployment, body["result"]),
        parts=parts, recorded_by_ref=person_ref(by.pk))
    with transaction.atomic():
        row.save()
    return row


def _standing(parts: list[dict], now: dict) -> dict:
    """How a result stands, and which of its parts moved. Pure."""
    moved, unsaid = [], []
    for one in parts:
        used = now.get((one["kind"], one["name"]))
        if used is None and one["kind"] != MODEL_ROUTE:
            unsaid.append({"kind": one["kind"], "name": one["name"]})
        elif used is None or used["version"] != one["version"]:
            moved.append({
                **one, "now": NOT_SERVING if used is None else used["version"], "since": None if used is None else used["since"]})
    return {
        "reads": OLD if moved else NOT_KNOWN if unsaid else HOLDS, "part_count": len(parts), "moved_count": len(moved),
        "moved": moved, "nobody_said_which_is_in_use": unsaid}


def _newest_of_each_test(deployment) -> list[ResultFooting]:
    from django.db.models import Max

    newest = ResultFooting.objects.filter(deployment_id=deployment.pk).order_by().values("test").annotate(last=Max("id"))
    return list(ResultFooting.objects.filter(
        pk__in=list(newest.values_list("last", flat=True)[: MOST + 1])).order_by("-id"))


def _owners(deployment) -> dict[tuple[str, str], RetestOwner]:
    owners = {}
    for row in RetestOwner.objects.filter(deployment_id=deployment.pk).order_by("version"):
        owners[(row.owed, row.owed_ref)] = row
    return owners


def _owner(row: RetestOwner | None, today: date) -> dict:
    if row is None:
        return {"owner": None, "due_on": None, "late": None, "says": "nobody is named for this retest, and no day is set"}
    late = row.due_on < today
    return {
        "owner": {"ref": row.owner_ref, "name": row.owner_name}, "due_on": row.due_on.isoformat(), "late": late,
        "version": row.version, "why": row.why or None,
        "says": f"{row.owner_name} does it by {row.due_on.isoformat()}" + (", and that day has passed" if late else "")}


def _served(row: ResultFooting, now: dict) -> dict:
    return {
        "uuid": str(row.uuid), "test": row.test, "result": row.result, "parts": row.parts, **_standing(row.parts, now),
        "recorded_at": row.recorded_at.isoformat(), "recorded_by": row.recorded_by_ref}


def read(deployment) -> dict:
    """The parts in use, how the newest result of each test stands, and every retest that is
    owed, with who does it and by when."""
    from assurance.models import RetestRequirement

    now, owners, today = in_use(deployment), _owners(deployment), timezone.now().date()
    rows = _newest_of_each_test(deployment)
    results = [_served(row, now) for row in rows[:MOST]]
    owed = [
        {"owed": RESULT, "ref": one["uuid"], "what": one["test"],
         "because": [f"{part['kind']} {part['name']} was {part['version']} and is {part['now']}" if part["now"] != NOT_SERVING
                     else f"{part['kind']} {part['name']}: {NOT_SERVING}" for part in one["moved"]],
         **_owner(owners.get((RESULT, one["uuid"])), today)}
        for one in results if one["reads"] == OLD]
    claims = RetestRequirement.objects.filter(deployment_id=deployment.pk, resolved_at__isnull=True).select_related("claim")
    owed += [
        {"owed": CLAIM, "ref": str(one.uuid), "what": one.claim.claim_type, "because": [one.reason or "no reason is on record"],
         **_owner(owners.get((CLAIM, str(one.uuid))), today)}
        for one in claims.order_by("-opened_at", "-id")]
    return {
        "deployment": str(deployment.uuid), "kinds": list(KINDS),
        "parts_in_use": [{"kind": kind, "name": name, **said} for (kind, name), said in sorted(now.items())],
        "results": results, "result_count": len(results), "truncated": len(rows) > MOST,
        **{f"{word.replace(' ', '_')}_count": sum(one["reads"] == word for one in results) for word in (HOLDS, OLD, NOT_KNOWN)},
        "retests_owed": owed, "owed_count": len(owed), "without_owner_count": sum(one["owner"] is None for one in owed),
        "late_count": sum(one["late"] is True for one in owed),
        "limits": ["A result that nobody recorded the parts of is not here, and nothing here says that it holds."],
    }


# --------------------------------------------------------------------- who does a retest


def record_owner(deployment, body: object, *, by) -> RetestOwner:
    """Name who does a retest that is owed, and by which day."""
    body = only(body, frozenset({"owed", "ref", "owner", "due_on", "why"}), frozenset({"owed", "ref", "owner", "due_on"}),
                "who does a retest")
    owed = next((one for one in read(deployment)["retests_owed"] if (one["owed"], one["ref"]) == (body["owed"], body["ref"])), None)
    if owed is None:
        raise RecordRefused("nothing_owed", "no retest of this deployment that is owed now has that name")
    owner = person_named("owner", body["owner"])
    due = body["due_on"]
    try:
        due = date.fromisoformat(due) if isinstance(due, str) and _DAY.fullmatch(due) else None
    except ValueError:
        due = None
    if due is None or due < timezone.now().date():
        raise RecordRefused("day_malformed", "due_on is a day, YYYY-MM-DD, that has not passed")
    last = RetestOwner.objects.filter(
        deployment_id=deployment.pk, owed=owed["owed"], owed_ref=owed["ref"]).order_by("-version").first()
    why = "" if body.get("why") is None else text_of(body["why"], "why")
    if last is not None and not why:
        raise RecordRefused("reason_missing", f"why says for what reason this replaces {last.owner_name}, {last.due_on.isoformat()}")
    row = RetestOwner(
        deployment=deployment, owed=owed["owed"], owed_ref=owed["ref"], version=1 if last is None else last.version + 1,
        owner_ref=person_ref(owner.pk), owner_name=owner.get_username(), due_on=due, why=why,
        recorded_by_ref=person_ref(by.pk))
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("raced", "somebody else was named for this retest at the same moment: read it first") from None
    return row
