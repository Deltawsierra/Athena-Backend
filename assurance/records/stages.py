"""How well each running copy is covered by evidence, stage by stage: network, host, identity
and application.

"We found nothing" says something only beside what was looked at. A **look** is one signed
document (:data:`SCHEMA`) of a collector: at this moment it ran these checks on one stage of
one running copy, while the copy ran these bytes. It is taken in as every sighting is
(:mod:`.collected`): signed by a collector's key, and typed by nobody.

Each stage of each copy reads as one of two words (:func:`coverage`):

- :data:`LOOKED_AT`: the newest look at it verifies, and at least one of its checks gave an
  answer. The counts say how many held, how many did not, and how many could not be answered
  or were not run. It is no verdict: a stage where every check failed was looked at;
- :data:`NOT_LOOKED_AT`: everything else, with why. Nobody has looked, no check in the look
  gave an answer, its signature does not verify now, the copy has been seen running other
  bytes since, or the look is older than :data:`MAX_AGE`.

The copies are those of every ``running_copies`` list in force and every copy a collector has
seen that is on no list, but not one last seen gone. The list is the word of whoever fixed it,
so a copy nobody listed and nobody saw is not here, and the answer says so.

It moves no decision, and the release decision does not read it.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from django.db.models import Max, Q
from django.utils import timezone

from assurance import observed_outcomes

from . import copies
from . import fixed_lists as fl
from . import run_inputs as ri
from .models import CollectedRecord, FixedList

SCHEMA = "mythos.stage-look/v1"
NETWORK, HOST, IDENTITY, APPLICATION = "network", "host", "identity", "application"
STAGES = (NETWORK, HOST, IDENTITY, APPLICATION)
LOOKED_AT, NOT_LOOKED_AT = "looked at", "not looked at"

HELD, DID_NOT_HOLD, COULD_NOT_TELL, NOT_RUN = "held", "did_not_hold", "could_not_tell", "not_run"
ANSWERS = (HELD, DID_NOT_HOLD, COULD_NOT_TELL, NOT_RUN)
FIELDS = frozenset({"schema", "deployment", "software", "copy", "stage", "artifact", "checks", "seen_at"})
MAX_CHECKS = 200
#: How long a look counts for.
MAX_AGE = timedelta(days=90)
#: The most copies one answer reads.
MAX_COPIES = 500
#: How many records one query asks for by name and moment.
_AT_ONCE = 50

NOBODY = "nobody has looked"
NO_ANSWER = "no check of the newest look gave an answer"
NOT_VERIFIED = "the signature of the newest look does not verify now"
OTHER_BYTES = "it was looked at, and the copy has been seen running other bytes since"
TOO_OLD = f"the newest look is more than {MAX_AGE.days} days old"

LIMITS = (
    "The copies are those somebody listed or a collector saw. A copy that nobody listed and nobody saw is not here.",
    "Looked at says that checks were run and gave an answer. It does not say that the stage is safe.",
)


def check(document: object) -> datetime:
    """When the stage was looked at, or :class:`.copies.DocumentRefused`."""
    refuse = copies.DocumentRefused
    if not isinstance(document, dict) or set(document) != FIELDS:
        raise refuse(f"a look has exactly {', '.join(sorted(FIELDS))}")
    if document["schema"] != SCHEMA or document["stage"] not in STAGES:
        raise refuse(f"a look is a {SCHEMA} document of one stage: {', '.join(STAGES)}")
    if not isinstance(document["deployment"], str):
        raise refuse("the deployment is its uuid")
    for name in ("software", "copy"):
        if not isinstance(document[name], str) or fl.NAME.fullmatch(document[name]) is None:
            raise refuse(f"the {name} is 1 to 64 of a-z, 0-9, dot, dash and underscore")
    if not isinstance(document["artifact"], str) or ri.DIGEST.fullmatch(document["artifact"]) is None:
        raise refuse("the artifact is the digest of what the copy ran: sha256: and 64 of 0-9 and a-f")
    checks = document["checks"]
    if not isinstance(checks, list) or not 1 <= len(checks) <= MAX_CHECKS:
        raise refuse(f"checks are a list of 1 to {MAX_CHECKS}")
    named = set()
    for one in checks:
        if not isinstance(one, dict) or set(one) != {"check", "answer"} or one["answer"] not in ANSWERS:
            raise refuse(f"each check has a name and an answer: {', '.join(ANSWERS)}")
        if not isinstance(one["check"], str) or fl.NAME.fullmatch(one["check"]) is None or one["check"] in named:
            raise refuse("a check is named once, in 1 to 64 of a-z, 0-9, dot, dash and underscore")
        named.add(one["check"])
    try:
        return ri.instant(document["seen_at"], "seen_at")
    except ri.InputsRefused as refused:
        raise refuse(str(refused)) from None


# ---------------------------------------------------------------------- reading


def _listed(deployment) -> tuple[dict[tuple[str, str], str], int]:
    """Each copy of the lists in force, and what its list calls it; and how many lists there
    are that cannot be read."""
    from .lists import as_fixed

    heads: dict[str, FixedList] = {}
    for row in FixedList.objects.filter(deployment_id=deployment.pk, purpose=fl.RUNNING_COPIES).order_by("version"):
        heads[row.key] = row
    named: dict[tuple[str, str], str] = {}
    unreadable = 0
    for row in heads.values():
        if copies.unreadable(as_fixed(row, deployment)) is not None:
            unreadable += 1
            continue
        for item in row.items:
            named.setdefault((row.terms["software"], item["id"]), item["text"])
    return named, unreadable


def _newest(deployment, kind: str, *by: str) -> dict[tuple, CollectedRecord]:
    """The newest record of ``kind`` for each of ``by``; of two of one moment, the last one
    recorded."""
    rows = CollectedRecord.objects.filter(deployment_id=deployment.pk, kind=kind)
    last = {tuple(one[name] for name in by): one["last"]
            for one in rows.order_by().values(*by).annotate(last=Max("observed_at"))}
    found: dict[tuple, CollectedRecord] = {}
    wanted = list(last.items())
    for start in range(0, len(wanted), _AT_ONCE):
        at = Q()
        for of, when in wanted[start : start + _AT_ONCE]:
            at |= Q(observed_at=when, **dict(zip(by, of, strict=True)))
        for row in rows.filter(at).order_by("id"):
            row.deployment = deployment
            # The columns are written out: how many of them say what a record is of depends on its kind.
            found[(row.belongs_to, row.subject, row.event)[: len(by)]] = row
    return found


def _stage(look: CollectedRecord | None, sighting: CollectedRecord | None, *, verifies, now) -> dict:
    row = {"reads": NOT_LOOKED_AT, "because": NOBODY, "looked_at": None, "record": None, "signed_by": None,
           "check_count": None, **dict.fromkeys(ANSWERS)}
    if look is None:
        return row
    row.update(looked_at=look.observed_at.isoformat(), record=str(look.uuid), signed_by=look.signer)
    if not verifies(look):
        return {**row, "because": NOT_VERIFIED}
    answers = [one["answer"] for one in look.document["checks"]]
    row.update(check_count=len(answers), **{answer: answers.count(answer) for answer in ANSWERS})
    if not row[HELD] + row[DID_NOT_HOLD]:
        return {**row, "because": NO_ANSWER}
    if sighting is not None and sighting.observed_at > look.observed_at \
            and sighting.document["artifact"] != look.document["artifact"]:
        return {**row, "because": OTHER_BYTES}
    if now - look.observed_at > MAX_AGE:
        return {**row, "because": TOO_OLD}
    return {**row, "reads": LOOKED_AT, "because": None}


def coverage(deployment, *, now: datetime | None = None) -> dict:
    """Each running copy of ``deployment`` with its four stages, and the counts of each stage."""
    from . import collected

    now = now or timezone.now()
    keyring = observed_outcomes.trusted_keyring()

    def verifies(row: CollectedRecord) -> bool:
        return collected.stands(row, deployment, keyring)

    listed, unreadable = _listed(deployment)
    seen = _newest(deployment, collected.RUNNING_COPY, "belongs_to", "subject")
    looks = _newest(deployment, collected.STAGE_LOOK, "belongs_to", "subject", "event")
    names = sorted(set(listed) | set(seen) | {of[:2] for of in looks})
    out, gone = [], 0
    for software, copy in names:
        sighting = seen.get((software, copy))
        if sighting is not None and sighting.event == copies.GONE and verifies(sighting):
            gone += 1
            continue
        out.append({"software": software, "copy": copy, "named": listed.get((software, copy)),
                    "on_a_list": (software, copy) in listed, "_seen": sighting})
    shown = out[:MAX_COPIES]
    for row in shown:
        sighting = row.pop("_seen")
        row["stages"] = {
            stage: _stage(looks.get((row["software"], row["copy"], stage)), sighting, verifies=verifies, now=now)
            for stage in STAGES}
    counts = {
        stage: {"looked_at": sum(row["stages"][stage]["reads"] == LOOKED_AT for row in shown), "of": len(shown)}
        for stage in STAGES}
    whole = sum(all(one["reads"] == LOOKED_AT for one in row["stages"].values()) for row in shown)
    return {
        "deployment": str(deployment.uuid), "read_at": now.isoformat(), "stages": list(STAGES),
        "copies": shown, "copy_count": len(out), "copies_not_shown": len(out) - len(shown), "gone": gone,
        "lists_that_cannot_be_read": unreadable, "by_stage": counts, "looked_at_on_every_stage": whole,
        "reads": _sentence(counts, len(shown), whole), "limits": list(LIMITS),
    }


def _sentence(counts: dict, shown: int, whole: int) -> str:
    if not shown:
        return "No running copy of this system is listed or was seen, so nothing says what was looked at."
    parts = ", ".join(f"{stage} {one['looked_at']} of {one['of']}" for stage, one in counts.items())
    return f"Looked at, by copies: {parts}. {whole} of {shown} copies were looked at on every stage."
