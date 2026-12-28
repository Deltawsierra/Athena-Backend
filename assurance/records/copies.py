"""Which running copies of some software an update reached. PURE: plain data in, one plain
document out, with no database, clock, network or file.

After an emergency update somebody fixes the list of the copies it must reach
(``running_copies``, :mod:`assurance.records.fixed_lists`): what the update is, the digest of
the bytes a repaired copy runs, when the update began, and who says that these are the
copies. Collectors then sign what they see each copy run. Nobody types an answer, and
nothing else counts: that a rollout finished, or that a provider took the order, moves no
copy.

Each copy reads as an action does, in the core's words, by the last time it was seen since
the update began:

- ``committed``: it was seen running the expected bytes;
- ``failed``: it was seen running any others;
- ``gone``: it was seen to be there no longer. It is counted apart;
- ``unknown``: nobody has seen it since, or the last time is too long ago, or the last
  record of it cannot be relied on.

A copy that was seen and is on no list is named too, and holds the receipt unless it runs
the expected bytes or is gone. So is one seen shortly before the update and never since: it
is the copy that a list forgets. The receipt says that the update reached every listed copy
only where each of them is ``committed`` or ``gone``, at least one still runs, and nothing
off the list holds it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from mythos_core.status import AUDIT_INCOMPLETE, COMMITTED, FAIL, FAILED, NOT_RUN, OBSERVED, PASS, UNKNOWN

from . import fixed_lists as fl
from . import run_inputs as ri

SCHEMA = "mythos.running-copy/v1"
RECEIPT = "mythos.remediation-receipt/v1"

#: What a collector can say of a copy.
RUNNING = "running"
GONE = "gone"
EVENTS = (RUNNING, GONE)
STATES = (COMMITTED, FAILED, UNKNOWN, GONE)

FIELDS = frozenset({"schema", "deployment", "software", "copy", "event", "artifact", "seen_at"})
TERMS = frozenset({"update", "software", "artifact", "began_at", "listed_from", "max_age_hours"})
#: The longest a sighting may count for, in hours: thirty days.
MAX_AGE_HOURS = 720

NEVER_SEEN = "nobody has seen it since the update began"
BEFORE = "it was last seen before the update began"
TOO_OLD = "it was last seen longer ago than this list lets a sighting count"
NOT_VERIFIED = "the signature of its last sighting does not verify now"
AT_ODDS = "two sightings of the same moment do not agree"

LIMITS = (
    "The list of copies is the word of whoever fixed it. A copy that is on no list and that no collector saw is not here.",
    "A copy that runs the expected bytes runs the update. Whether that closes the weakness is shown by a test of it.",
    "This receipt is not signed. It is read again from the collectors' signed records each time it is asked for.",
)


class DocumentRefused(ValueError):
    """What a collector sent is not a sighting, and why."""


@dataclass(frozen=True, kw_only=True)
class Sighting:
    """One record of one copy. ``stands`` is whether its signature verifies now."""

    copy: str
    event: str
    artifact: str | None
    seen_at: datetime
    ref: str
    stands: bool
    signer: str = ""


# ---------------------------------------------------------------------- a sighting


def check(document: object) -> datetime:
    """When the copy was seen, or :class:`DocumentRefused`: the document has every field and
    no other."""
    if not isinstance(document, dict) or set(document) != FIELDS:
        raise DocumentRefused(f"a sighting has exactly {', '.join(sorted(FIELDS))}")
    if document["schema"] != SCHEMA:
        raise DocumentRefused(f"a sighting is a {SCHEMA} document")
    for name in ("software", "copy"):
        if not isinstance(document[name], str) or fl.NAME.fullmatch(document[name]) is None:
            raise DocumentRefused(f"the {name} is 1 to 64 of a-z, 0-9, dot, dash and underscore")
    if not isinstance(document["deployment"], str):
        raise DocumentRefused("the deployment is its uuid")
    if document["event"] not in EVENTS:
        raise DocumentRefused(f"a copy was seen {' or '.join(EVENTS)}")
    artifact = document["artifact"]
    if document["event"] == GONE:
        if artifact is not None:
            raise DocumentRefused("a copy that is gone runs nothing: its artifact is null")
    elif not isinstance(artifact, str) or ri.DIGEST.fullmatch(artifact) is None:
        raise DocumentRefused("the artifact is the digest of what the copy runs: sha256: and 64 of 0-9 and a-f")
    try:
        return ri.instant(document["seen_at"], "seen_at")
    except ri.InputsRefused as refused:
        raise DocumentRefused(str(refused)) from None


# ------------------------------------------------------------------------ the list


def _line(value: object, most: int = 200) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value.isprintable() and len(value) <= most


def terms_refusal(terms: object) -> str | None:
    """Why ``terms`` are not those of a list of running copies, or None."""
    if not isinstance(terms, dict) or set(terms) != TERMS:
        return f"the terms of a list of running copies are exactly {', '.join(sorted(TERMS))}"
    if not _line(terms["update"]):
        return "the update is named in one printable line of 1 to 200 characters"
    if not _line(terms["listed_from"]):
        return "listed_from says where the list of copies came from, in one printable line of 1 to 200 characters"
    if not isinstance(terms["software"], str) or fl.NAME.fullmatch(terms["software"]) is None:
        return "the software is 1 to 64 of a-z, 0-9, dot, dash and underscore"
    if not isinstance(terms["artifact"], str) or ri.DIGEST.fullmatch(terms["artifact"]) is None:
        return "the artifact is the digest a repaired copy runs: sha256: and 64 of 0-9 and a-f"
    age = terms["max_age_hours"]
    if type(age) is not int or not 1 <= age <= MAX_AGE_HOURS:
        return f"max_age_hours is a whole number from 1 to {MAX_AGE_HOURS}"
    try:
        ri.instant(terms["began_at"], "began_at")
    except ri.InputsRefused as refused:
        return str(refused)
    return None


def items_refusal(items: object) -> str | None:
    """Why ``items`` are not running copies, or None. An item's id is the name the collectors
    know the copy by."""
    refused = fl.items_refusal(items, fl.MAX_COPIES)
    if refused is not None:
        return refused
    if any(set(item) != {"id", "text"} for item in items):
        return "a copy on the list has an id and a text, and nothing else"
    return None


def began(terms: Mapping) -> datetime:
    """When the update began."""
    return ri.instant(terms["began_at"], "began_at")


def unreadable(fixed: fl.Fixed) -> str | None:
    """Why ``fixed`` cannot be read as a list of running copies, or None."""
    return fl.unreadable(fixed) or items_refusal(fixed.items) or terms_refusal(fixed.terms)


# --------------------------------------------------------------------- the reading


def _last(sightings: Iterable[Sighting]) -> dict[str, tuple[Sighting, bool]]:
    """The last sighting of each copy, and whether another of the same moment says something
    else."""
    last: dict[str, tuple[Sighting, bool]] = {}
    for one in sightings:
        held = last.get(one.copy)
        if held is None or one.seen_at > held[0].seen_at:
            last[one.copy] = (one, False)
        elif one.seen_at == held[0].seen_at:
            same = (one.event, one.artifact) == (held[0].event, held[0].artifact)
            both = replace(held[0], stands=held[0].stands and one.stands)
            last[one.copy] = (both, held[1] or not same)
    return last


def _read_copy(name: str, seen: tuple[Sighting, bool] | None, terms: Mapping, *, now: datetime) -> dict:
    row = {"copy": name, "state": UNKNOWN, "basis": None, "because": NEVER_SEEN, "last_seen": None, "artifact": None,
           "record": None, "signed_by": None}
    if seen is None:
        return row
    one, at_odds = seen
    row.update(last_seen=one.seen_at.isoformat(), artifact=one.artifact, record=one.ref, signed_by=one.signer or None)
    if at_odds:
        return {**row, "because": AT_ODDS}
    if not one.stands:
        return {**row, "because": NOT_VERIFIED}
    if one.event == GONE:
        # What is gone stays gone until it is seen again, however long ago that was.
        return {**row, "state": GONE, "basis": OBSERVED, "because": None}
    if one.seen_at < began(terms):
        return {**row, "because": BEFORE}
    if now - one.seen_at > timedelta(hours=terms["max_age_hours"]):
        return {**row, "because": TOO_OLD}
    return {**row, "state": COMMITTED if one.artifact == terms["artifact"] else FAILED, "basis": OBSERVED, "because": None}


def _word(listed: list[dict], unlisted: list[dict], *, all_read: bool) -> str:
    states = [row["state"] for row in (*listed, *unlisted)]
    if all(row["because"] in (NEVER_SEEN, BEFORE) for row in (*listed, *unlisted)):
        return NOT_RUN
    if FAILED in states:
        return FAIL
    if UNKNOWN in states or not all_read or not any(row["state"] == COMMITTED for row in listed):
        return AUDIT_INCOMPLETE
    return PASS


def _copies(n: int) -> str:
    return f"{n} {'copy' if n == 1 else 'copies'}"


def _sentence(word: str, count: Mapping[str, int], unlisted: list[dict], *, all_read: bool) -> str:
    listed = f"{_copies(sum(count.values()))} listed"
    parts = [f"{count[COMMITTED]} run the update", f"{count[FAILED]} run something else", f"{count[UNKNOWN]} not known",
             f"{count[GONE]} gone"]
    said = f"{listed}: {', '.join(parts)}"
    holding = [row for row in unlisted if row["state"] in (FAILED, UNKNOWN)]
    if holding:
        said += f"; {_copies(len(holding))} on no list {'does' if len(holding) == 1 else 'do'} not show the update"
    if not all_read:
        said += "; more copies on no list were seen than are read here"
    if word == PASS:
        return f"the update was seen on every listed copy that still runs. {said}"
    if word == NOT_RUN:
        return f"no copy has been seen since the update began. {said}"
    return said


def since(terms: Mapping) -> datetime:
    """The first moment whose sightings are read: as long before the update began as one may
    count for, so that a copy seen until then and never since is not lost."""
    return began(terms) - timedelta(hours=terms["max_age_hours"])


def read(fixed: fl.Fixed, sightings: Iterable[Sighting] = (), *, now: datetime, all_read: bool = True) -> dict:
    """What ``sightings`` say of each copy of ``fixed`` at ``now``. ``all_read`` is whether every copy that was seen is
    among them: where one may be missing, the update is never read as having reached all."""
    why = unreadable(fixed)
    if why is not None:
        return {
            "readable": False, "release": AUDIT_INCOMPLETE, "listed": None, **dict.fromkeys(STATES), "copies": None,
            "unlisted": None, "all_seen_copies_read": None, "reads": f"this list cannot be read: {why}", "limits": list(LIMITS),
        }
    terms, start = fixed.terms, began(fixed.terms)
    last = _last(one for one in sightings if one.seen_at >= since(terms))
    listed = [
        {**_read_copy(item["id"], last.pop(item["id"], None), terms, now=now), "text": item["text"]} for item in fixed.items]
    unlisted = [
        _read_copy(name, seen, terms, now=now) for name, seen in sorted(last.items())
        # What was gone before the update began, and is on no list, is no copy of it.
        if not (seen[0].event == GONE and seen[0].seen_at < start and seen[0].stands and not seen[1])
    ]
    count = {state: sum(1 for row in listed if row["state"] == state) for state in STATES}
    word = _word(listed, unlisted, all_read=all_read)
    return {
        "readable": True, "release": word, "listed": len(listed), **count, "copies": listed, "unlisted": unlisted,
        "all_seen_copies_read": all_read, "reads": _sentence(word, count, unlisted, all_read=all_read),
        "limits": list(LIMITS),
    }
