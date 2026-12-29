"""Which exact objects a repair is of, and one record that joins what was decided, who said yes,
the state before, what was done, the state after and the retest.

:func:`record` is the only writer of :class:`RepairObjects`. An object is one file, setting or
part: its ``path``, its ``digest_before`` and ``digest_after`` (``sha256:`` over its bytes), its
``owner`` and who ``made`` it. Only the path is needed; whatever nobody knows is ``null`` and reads
"not known". A change is the next version, with why.

:func:`read` joins. It takes each of the six parts from the record that already holds it and
writes none of them down again: the repair contract and the plan's changes, the named yes to the
plan's newest version, the digests here, and the newest try a runner handed in. A part with no
record reads "not known", and no part is worked out from another: a digest that changed does not
say that the weakness is gone, and a retest that stopped the attack does not say which bytes it
ran against.

It decides nothing: whether a repair may be called done stays with :mod:`.repair_plans`. No stop,
pause, revoke or withdrawal reads this, writes it or waits for it.
"""

from __future__ import annotations

import re

from django.utils import timezone

from . import repair_plans, repair_tries, versions
from .models import RepairObjects
from .own_incidents import _exactly, _moment
from .refusals import RecordRefused, only
from .repair_plans import _text as text_of

SCHEMA = "mythos.repair-objects/v1"
NOT_KNOWN = "not known"
ON_RECORD = "on record"
UNREADABLE = "the objects on record cannot be read: they are not as they were recorded"
NOBODY = "nobody has recorded it"
PARTS = {
    "decision": "What was decided", "authority": "Who said yes", "before": "The state before", "response": "What was done",
    "after": "The state after", "retest": "The retest",
}
#: What an object is said to be, in the order it is shown.
FIELDS = ("path", "digest_before", "digest_after", "owner", "made_by", "made_at")
MAX_OBJECTS = 50
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def digest(row: RepairObjects) -> str:
    return versions.digest_of(SCHEMA, row.deployment, row, {"finding": row.finding_ref, "objects": row.objects_named})


def _finding(deployment, ref: object):
    from assurance.models import Finding

    if not isinstance(ref, str) or _UUID.fullmatch(ref) is None:
        raise RecordRefused("subject_malformed", "finding is the uuid of a finding")
    finding = Finding.objects.filter(deployment_id=deployment.pk, uuid=ref).first()
    if finding is None:
        raise RecordRefused("subject_unknown", "no finding with that uuid is on record for this deployment")
    return finding


def _object(given: object, now) -> dict:
    given = _exactly(given, "each object", FIELDS)
    for name in ("digest_before", "digest_after"):
        if given[name] is not None and (not isinstance(given[name], str) or _DIGEST.fullmatch(given[name]) is None):
            raise RecordRefused("digest_malformed", f"{name} is sha256: and 64 small hex digits, or null: not known")
    return {
        "path": text_of(given["path"], "path", 500), "digest_before": given["digest_before"], "digest_after": given["digest_after"],
        "owner": None if given["owner"] is None else text_of(given["owner"], "owner", 200),
        "made_by": None if given["made_by"] is None else text_of(given["made_by"], "made_by", 200),
        "made_at": _moment(given["made_at"], "made_at", now)}


def record(deployment, body: object, *, by) -> RepairObjects:
    """Record ``by``'s next version of the objects one finding's repair is of."""
    body = only(body, frozenset({"finding", "objects", "why", "supersedes"}), frozenset({"finding", "objects"}), "the objects of a repair")
    now, finding, given = timezone.now(), _finding(deployment, body["finding"]), body["objects"]
    if not isinstance(given, list) or not 1 <= len(given) <= MAX_OBJECTS:
        raise RecordRefused("list_malformed", f"objects is a list of 1 to {MAX_OBJECTS}")
    named = [_object(one, now) for one in given]
    if len({one["path"] for one in named}) < len(named):
        raise RecordRefused("list_malformed", "each path is named once")
    return versions.append(
        RepairObjects, deployment, {"finding_ref": str(finding.uuid)}, {"objects_named": named}, what="the objects of this repair",
        why="" if body.get("why") is None else text_of(body["why"], "why"), supersedes=body.get("supersedes"), digest=digest,
        by=by, now=now)


# ----------------------------------------------------------------------------- reading


def _part(name: str, held: object, because: str = NOBODY, **more) -> dict:
    return {"part": name, "is": PARTS[name], "reads": ON_RECORD if held else NOT_KNOWN, "because": None if held else because, **more}


def _state(name: str, objects: list[dict], field: str, because: str) -> dict:
    """The digests of every object at one side of the repair: known only where each has one."""
    lacks = [one["path"] for one in objects if one[field] is None]
    why = because if not objects else f"no digest is on record of {len(lacks)} of {len(objects)} objects"
    return _part(name, objects and not lacks, why, digests={one["path"]: one[field] for one in objects})


def read(deployment, finding) -> dict:
    """The one record of ``finding``'s repair."""
    ref = str(finding.uuid)
    row = RepairObjects.objects.filter(deployment_id=deployment.pk, finding_ref=ref).order_by("-version").first()
    if row is not None:
        row.deployment = deployment
    readable = row is not None and versions.intact(row, digest)
    objects = row.objects_named if readable else []
    unnamed = "nobody has named the objects of this repair" if row is None or readable else UNREADABLE
    contract = finding.repair_contracts.order_by("-version").first()
    plans = repair_plans.page(deployment, finding=ref, offset=0, page_size=1)["repair_plans"]
    tries = repair_tries.page(deployment, finding=ref, offset=0, page_size=1)["repair_tries"]
    plan, tried = plans[0] if plans else None, tries[0] if tries else None
    agreed = None if contract is None else {
        "version": contract.version, "digest": contract.content_digest, "prohibited_effect": contract.prohibited_effect,
        "agreed_at": contract.agreed_at.isoformat()}
    yes = None if plan is None else plan["yes"]
    parts = [
        _part("decision", agreed, "no repair contract is agreed", contract=agreed),
        _part("authority", yes, "no plan of this repair is on record" if plan is None else
              f"nobody has said yes to version {plan['version']} of the plan", yes=yes, plan_version=None if plan is None else plan["version"]),
        _state("before", objects, "digest_before", unnamed),
        _part("response", plan is not None and plan["changes"], "no plan says what was changed",
              changes=None if plan is None else plan["changes"], repaired_by=None if plan is None else plan["repairs_by"]["name"]),
        _state("after", objects, "digest_after", unnamed),
        _part("retest", tried is not None and tried["said"], "no run was handed in" if tried is None else tried["because"], tried=tried),
    ]
    return {
        "finding": ref, "finding_title": finding.title, "finding_status": finding.status,
        "objects": [{**one, "same_bytes": None if None in (one["digest_before"], one["digest_after"]) else
                     one["digest_before"] == one["digest_after"],
                     "not_known": [name for name in FIELDS if one[name] is None]} for one in objects],
        "because": None if objects else unnamed, "parts": parts,
        "not_known": [one["part"] for one in parts if one["reads"] == NOT_KNOWN],
        "word": None if row is None else {
            "digest": row.content_digest, "version": row.version, "why": row.why or None, "by": row.by_name, "at": row.at.isoformat()},
    }


def page(deployment, *, finding: str | None, offset: int, page_size: int) -> dict:
    """The repairs whose objects somebody named, the newest first; or the one of ``finding``."""
    from assurance.models import Finding

    if finding is not None:
        refs = [str(_finding(deployment, finding).uuid)]
    else:
        refs = list(dict.fromkeys(
            RepairObjects.objects.filter(deployment_id=deployment.pk).order_by("-id").values_list("finding_ref", flat=True)))
    shown = refs[offset : offset + page_size]
    rows = {str(one.uuid): one for one in Finding.objects.filter(deployment_id=deployment.pk, uuid__in=shown)}
    return {"total": len(refs), "offset": offset, "page_size": page_size,
            "repairs": [read(deployment, rows[ref]) for ref in shown if ref in rows]}
