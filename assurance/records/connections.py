"""Which connections lead into a deployment, and which of them somebody looked at.

The coverage of a deployment knew its assets and its checks. A modem nobody listed, or the way in a
supplier uses for its support, was in neither, and a deployment read complete with both open.

**A list** (:func:`record_list`) is one version of the connections of one kind: ``route``, or
``supplier_way_in``. Whoever records it says whether it is whole: ``yes``, ``no``, or ``not_known``
where nobody can list them. **A look** (:func:`record_look`) is that somebody looked at one
connection on the list, with how and what it rests on, or could not.

:func:`section` reads them for the coverage page. One that is listed and not looked at, or not for
:data:`MAX_AGE`, keeps the deployment incomplete. So does a list somebody recorded as not whole:
those connections read "not known". A kind nobody has listed reads "not known" too, and so does the
way in of a supplier that holds data here and has none on the list.

It is people's word about connections, not a scan of them, and the page says so. The release
decision does not read it, because a revoke computes that decision again and must not wait for these
tables. No stop, pause, revoke or withdrawal reads this.
"""

from __future__ import annotations

from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from assurance.incident_scope import person_ref

from . import evidence as ev
from . import versions
from .models import ConnectionList, ConnectionLook, SupplierSheet
from .recovery_reads import ELSEWHERE
from .refusals import RecordRefused, only
from .repair_plans import _text as text_of

SCHEMA = "mythos.connection-list/v1"
ROUTE, SUPPLIER_WAY_IN = "route", "supplier_way_in"
KINDS = {ROUTE: "routes into it", SUPPLIER_WAY_IN: "suppliers' ways in"}
YES, NO, NOT_KNOWN = "yes", "no", "not_known"
LOOKED_AT, COULD_NOT_LOOK = "looked_at", "could_not_look"
MAX_CONNECTIONS = 100
#: How long a look counts for.
MAX_AGE = timedelta(days=90)

INCOMPLETE, COMPLETE = "incomplete", "complete"
NOBODY_LISTED = "nobody has listed them"
CANNOT_LIST = "nobody can list them"
NOT_WHOLE = "the list is not whole, and what is missing from it is not known"
UNREADABLE = "the list cannot be read: it is not as it was recorded"
NOBODY_LOOKED = "nobody has looked at it"
FALLEN = "the look rests on a record that no longer stands"
TOO_OLD = f"the newest look is more than {MAX_AGE.days} days old"


def digest(row: ConnectionList) -> str:
    return versions.digest_of(SCHEMA, row.deployment, row, {
        "kind": row.kind, "whole": row.whole, "connections": row.connections})


def _kind(value: object) -> str:
    if not isinstance(value, str) or value not in KINDS:
        raise RecordRefused("part_unknown", f"a kind of connection is one of {', '.join(KINDS)}")
    return value


def record_list(deployment, body: object, *, by) -> ConnectionList:
    """Record the next version of the connections of one kind."""
    body = only(body, frozenset({"kind", "whole", "connections", "why", "supersedes"}),
                frozenset({"kind", "whole", "connections"}), "a list of connections")
    kind, whole, given = _kind(body["kind"]), body["whole"], body["connections"]
    if whole not in (YES, NO, NOT_KNOWN):
        raise RecordRefused("word_unknown", f"whole is {YES}, {NO} or {NOT_KNOWN}: whether every one of them is on the list")
    if not isinstance(given, list) or len(given) > MAX_CONNECTIONS:
        raise RecordRefused("list_malformed", f"connections is a list of at most {MAX_CONNECTIONS}")
    fields = ("name", "leads_to", "supplier") if kind == SUPPLIER_WAY_IN else ("name", "leads_to")
    out = []
    for one in given:
        if not isinstance(one, dict) or set(one) != set(fields):
            raise RecordRefused("list_malformed", f"each connection of this kind has exactly {', '.join(fields)}")
        out.append({field: text_of(one[field], f"{field} of a connection", 120) for field in fields})
    if len({one["name"].casefold() for one in out}) != len(out):
        raise RecordRefused("list_malformed", "each connection is on the list once, under a name of its own")
    why = "" if body.get("why") is None else text_of(body["why"], "why")
    if whole != YES and not why:
        raise RecordRefused("reason_missing", "why says what keeps the list from being whole")
    return versions.append(
        ConnectionList, deployment, {"kind": kind}, {"whole": whole, "connections": out}, what=KINDS[kind], why=why,
        supersedes=body.get("supersedes"), digest=digest, by=by, now=timezone.now())


def _head(deployment, kind: str) -> ConnectionList | None:
    row = ConnectionList.objects.filter(deployment_id=deployment.pk, kind=kind).order_by("-version").first()
    if row is not None:
        row.deployment = deployment
    return row


def record_look(deployment, body: object, *, by) -> ConnectionLook:
    """Record that somebody looked at one connection on the list, or could not."""
    from .recoveries import _rests_on as rests_on_of

    body = only(body, frozenset({"kind", "name", "says", "how", "rests_on"}), frozenset({"kind", "name", "says", "how"}), "a look")
    kind, head = _kind(body["kind"]), None
    head = _head(deployment, kind)
    if head is None or body["name"] not in [one["name"] for one in head.connections]:
        raise RecordRefused("subject_unknown", "name is one connection of the list in force, as it is spelled there")
    if body["says"] not in (LOOKED_AT, COULD_NOT_LOOK):
        raise RecordRefused("word_unknown", f"a look says {LOOKED_AT} or {COULD_NOT_LOOK}")
    rests_on = []
    if body["says"] == LOOKED_AT:
        rests_on = rests_on_of(deployment, body.get("rests_on"), "a look")
    elif body.get("rests_on") is not None:
        raise RecordRefused("field_unrecognised", "a look that could not be had rests on nothing, and how says why")
    row = ConnectionLook(
        deployment=deployment, kind=kind, name=body["name"], says=body["says"], how=text_of(body["how"], "how"),
        rests_on=rests_on, by_ref=person_ref(by.pk), by_name=by.get_username(), at=timezone.now())
    with transaction.atomic():
        row.save()
    return row


# ---------------------------------------------------------------------------- reading


def _connection(one: dict, look: ConnectionLook | None, stands: set, now) -> dict:
    reads, because = "not looked at", NOBODY_LOOKED
    if look is not None:
        named = [(piece["kind"], piece["ref"]) for piece in look.rests_on if piece["kind"] != ELSEWHERE]
        if look.says == COULD_NOT_LOOK:
            because = f"it could not be looked at: {look.how}"
        elif now - look.at > MAX_AGE:
            because = TOO_OLD
        elif set(named) - stands:
            because = FALLEN
        else:
            reads, because = "looked at", look.how
    return {**one, "reads": reads, "because": because, "looked_by": None if look is None else look.by_name,
            "looked_at": None if look is None else look.at.isoformat(), "rests_on": [] if look is None else look.rests_on}


def section(deployment) -> dict:
    """The connections of a deployment, kind by kind, and whether one of them keeps it incomplete."""
    now, looks = timezone.now(), {}
    for look in ConnectionLook.objects.filter(deployment_id=deployment.pk).order_by("id"):
        looks[look.kind, look.name] = look
    named = [(one["kind"], one["ref"]) for look in looks.values() for one in look.rests_on if one["kind"] != ELSEWHERE]
    stands = ev.standing(deployment, named) if named else set()
    suppliers = sorted(set(SupplierSheet.objects.filter(deployment_id=deployment.pk).order_by().values_list("supplier", flat=True)))
    kinds, open_ones, gap = [], 0, False
    for kind, said in KINDS.items():
        row = _head(deployment, kind)
        readable = row is not None and versions.intact(row, digest)
        listed = [_connection(one, looks.get((kind, one["name"])), stands, now) for one in row.connections] if readable else []
        not_looked_at = sum(1 for one in listed if one["reads"] != "looked at")
        if row is None or not readable:
            reads, because = "not known", NOBODY_LISTED if row is None else UNREADABLE
        elif row.whole == YES:
            reads, because = "listed", row.why
        else:
            reads, because = "not known", f"{CANNOT_LIST if row.whole == NOT_KNOWN else NOT_WHOLE}: {row.why}"
        without = []
        if kind == SUPPLIER_WAY_IN:
            have = {one["supplier"].casefold() for one in listed}
            without = [{"supplier": name, "reads": "not known"} for name in suppliers if name.casefold() not in have]
        open_ones += not_looked_at
        gap = gap or bool(not_looked_at) or (row is not None and (not readable or row.whole != YES))
        kinds.append({
            "kind": kind, "is": said, "reads": reads, "because": because, "connections": listed, "listed": len(listed),
            "looked_at": len(listed) - not_looked_at, "not_looked_at": not_looked_at, "suppliers_without_a_way_in": without,
            "digest": None if row is None else row.content_digest, "version": None if row is None else row.version,
            "by": None if row is None else row.by_name, "at": None if row is None else row.at.isoformat()})
    unknown = any(one["reads"] == "not known" or one["suppliers_without_a_way_in"] for one in kinds)
    return {
        "reads": INCOMPLETE if gap else ("not known" if unknown else COMPLETE), "keeps_it_incomplete": gap,
        "listed": sum(one["listed"] for one in kinds), "not_looked_at": open_ones, "kinds": kinds,
        "is": "What people said of the connections into this deployment. It is no scan, and the release decision does not read it.",
    }
