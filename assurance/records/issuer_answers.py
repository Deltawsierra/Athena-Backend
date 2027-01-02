"""What was done with a key after an incident, and whether its issuer still takes it. Pure.

A key that is deleted in somebody's own list still opens the door for whoever has a copy. Only its
issuer can end it. So three things are kept apart, each a part of a key's own record
(:mod:`assurance.records.dependents`), said by a person or by a tool of the customer's own:

- ``in_an_incident``: who issued the key, in which incidents it was, and since when others may
  have had it;
- ``our_side``: what our side did with it, where and when. It ends nothing, whatever it is called;
- ``issuer_answer``: what the issuer answered when the key was tried, when that was, and by whom or
  by what.

**Ended** is a key that the issuer itself has refused over half an hour, from a first refusal to
the newest clear answer, with no acceptance and no use seen between them. Some issuers go on
accepting an ended key for a while, because some of their servers refuse it and others do not yet.
After a first refusal it reads as refused, with the moment from which to ask again. That is about
the word alone: a key is turned off at once, and nobody waits for the half hour before doing so.
A refusal by anything else, such as a gateway in front of it, is not taken as one.

**Still accepted** stands until a later refusal: a try that gave no clear answer leaves it standing.
Of two tries of one moment the one that was accepted counts. An answer recorded by mistake is taken
back by name, with the reason, and both stay in the history. A word that cannot be read as it was
recorded ends no key.

Nothing here tries a key, and no part of this service does: no connector here asks an issuer.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime, timedelta
from itertools import takewhile

from .no_key_kept import text_of
from .own_incidents import _exactly, _one_of
from .refusals import RecordRefused

INCIDENT, OUR_SIDE, ANSWER = "in_an_incident", "our_side", "issuer_answer"
PARTS = (INCIDENT, OUR_SIDE, ANSWER)
NAMED, DONE, NO, NOT_KNOWN = "named", "done", "no", "not_known"
REFUSED, ACCEPTED, NOT_TRIED, TAKEN_BACK = "refused", "still_accepted", "not_tried", "taken_back"
WORDS = {
    INCIDENT: (NAMED,), OUR_SIDE: (DONE, NO, NOT_KNOWN), ANSWER: (REFUSED, ACCEPTED, NOT_TRIED, NOT_KNOWN, TAKEN_BACK)}
#: The words that say why and hold nothing else.
ONLY_WHY = frozenset({NO, NOT_KNOWN, NOT_TRIED})
DID = {
    "deleted_in_a_list": "deleted in a list of our own", "asked_the_issuer": "asked the issuer to end it",
    "ended_at_the_issuer": "ended it in the issuer's own pages", "replaced": "replaced by a new one where it was used",
}
ISSUER, ELSEWHERE = "issuer", "something_else"
#: How a key reads, and in which order a list stands: what is open comes first.
READS = {ACCEPTED: "still accepted", NOT_KNOWN: "not known", NOT_TRIED: "not tried", REFUSED: "refused by the issuer"}
ORDER = tuple(READS)
MAX_INCIDENTS = 20
#: Over how long the issuer refuses a key before it counts as ended. Deleted Google API keys went on working for nearly 8 to nearly
#: 23 minutes (Aikido Security, 21 May 2026, aikido.dev/blog/google-api-keys-deletion). For other issuers it is our caution.
REFUSED_FOR = timedelta(minutes=30)
NOBODY = "nobody has said what the issuer answered"
UNREADABLE = "an answer on record cannot be read: it is not as it was recorded"
USED_SINCE = "something was seen to use it after the issuer had refused it"
NOT_OUR_SIDE = "What our side did ends no key. Only the issuer's refusal does."


def _at(value: str) -> datetime:
    return datetime.fromisoformat(value)


# ------------------------------------------------------------------------- what is taken


def in_an_incident(given: object, subject_of: Callable[[object], dict], moment: Callable[[object, str], str | None]) -> dict:
    """Who issued the key and in which incidents it was. ``subject_of`` refuses one not on record."""
    given = _exactly(given, "that a key was in an incident", ("issued_by", "incidents", "others_may_have_it_since"))
    listed = given["incidents"]
    if not isinstance(listed, list) or len(listed) > MAX_INCIDENTS:
        raise RecordRefused("list_malformed", f"incidents is a list of at most {MAX_INCIDENTS}, each a kind and a ref")
    named = [{"kind": one["subject_kind"], "ref": one["subject_ref"]} for one in map(subject_of, listed)]
    if len({(one["kind"], one["ref"]) for one in named}) != len(named):
        raise RecordRefused("list_malformed", "an incident is named once")
    return {"issued_by": text_of(given["issued_by"], "issued_by", 200), "incidents": named,
            "others_may_have_it_since": moment(given["others_may_have_it_since"], "others_may_have_it_since")}


def our_side(given: object, moment: Callable[[object, str], str | None]) -> dict:
    given = _exactly(given, "what our side did", ("did", "where", "at"))
    return {"did": _one_of(given["did"], "did", tuple(DID)), "where": text_of(given["where"], "where", 300),
            "at": moment(given["at"], "at")}


def answer(says: str, given: object, known: Callable[[object, str], str], before: Iterable) -> dict:
    """What came back when the key was tried, or which answer in ``before`` is taken back."""
    if says == TAKEN_BACK:
        named = _exactly(given, "an answer taken back", ("answer",))["answer"]
        gone = _taken_back(before)
        if named in gone or named not in {row.content_digest for row in before if row.says in (REFUSED, ACCEPTED)}:
            raise RecordRefused("subject_unknown", "answer is the digest of an answer on record for this key that still counts")
        return {"answer": named}
    given = _exactly(given, "what the issuer answered", ("tried_at", "tried_by", "answered_by", "came_back"))
    by = _one_of(given["answered_by"], "answered_by", (ISSUER, ELSEWHERE))
    if says == REFUSED and by != ISSUER:
        raise RecordRefused(
            "not_the_issuer", "a key is ended by its issuer's refusal alone. Where something else turned it away, what the "
            f"issuer would say is {NOT_KNOWN}")
    return {"tried_at": known(given["tried_at"], "tried_at"), "tried_by": text_of(given["tried_by"], "tried_by", 300),
            "answered_by": by, "came_back": text_of(given["came_back"], "came_back", 300)}


# ----------------------------------------------------------------------- what it reads as


def _taken_back(rows: Iterable) -> set[str]:
    return {row.document.get("answer") for row in rows if row.says == TAKEN_BACK}


def _open_since(tries: list, since: str | None) -> dict:
    """Since when a key that is still accepted has been open, as far back as is known. ``tries`` are
    its clear answers, the last tried first."""
    run = list(takewhile(lambda row: row.says == ACCEPTED, tries))
    first = run[-1].document["tried_at"]
    if len(run) < len(tries):
        return {"at": first, "is": f"it was accepted again then, after a refusal at {tries[len(run)].document['tried_at']}"}
    if since is not None and _at(since) <= _at(first):
        return {"at": since, "is": "others may have had it from then on"}
    return {"at": first, "is": "it was first tried then, and accepted. How long before that it was open is not known"}


def _refusals(tries: list, used_at: str | None) -> list:
    """The newest refusals in a row, the last tried first: none from before an acceptance or a use that was seen."""
    return list(takewhile(
        lambda row: row.says == REFUSED and (used_at is None or _at(row.document["tried_at"]) >= _at(used_at)), tries))


def _not_yet(run: list, again: str) -> str:
    """What is missing where the issuer has refused the key, and not yet over half an hour."""
    first, newest = run[-1].document["tried_at"], run[0].document["tried_at"]
    times = f"once, at {first}" if len(run) == 1 else f"{len(run)} times, from {first} to {newest}"
    return (f"its issuer refused it {times}. So it is turned off already, and only one more look is missing: some issuers go on "
            f"accepting an ended key for a while. Ask the issuer again from {again} on")


def read(rows: list, *, intact: Callable, since: str | None, used_at: str | None, acted_at: str | None) -> dict:
    """What the issuer's answers ``rows``, the oldest first, come to now. ``since`` is when others may
    have had the key, ``used_at`` when something was last seen to use it, ``acted_at`` when our
    side did what it did."""
    whole, gone = [row for row in rows if intact(row)], _taken_back(row for row in rows if intact(row))
    clear = sorted(
        (row for row in whole if row.says in (REFUSED, ACCEPTED) and row.content_digest not in gone),
        key=lambda row: (_at(row.document["tried_at"]), row.says == ACCEPTED), reverse=True)
    top, opened, run, again = clear[0] if clear else None, None, [], None
    if top is not None and top.says == ACCEPTED:
        word, because, opened = ACCEPTED, None, _open_since(clear, since)
    elif len(whole) < len(rows):
        word, because = NOT_KNOWN, UNREADABLE
    elif top is not None and used_at is not None and _at(used_at) > _at(top.document["tried_at"]):
        word, because = NOT_KNOWN, USED_SINCE
    elif top is not None:
        word, because, run = REFUSED, None, _refusals(clear, used_at)
        ends = _at(run[-1].document["tried_at"]) + REFUSED_FOR
        if _at(top.document["tried_at"]) < ends:
            again = ends.isoformat()
            because = _not_yet(run, again)
    else:
        unclear = [row for row in whole if row.says in (NOT_TRIED, NOT_KNOWN)]
        word, because = (unclear[-1].says, unclear[-1].why) if unclear else (NOT_KNOWN, NOBODY)
    tried = {} if top is None else top.document
    return {
        "says": word, "reads": READS[word], "ended": word == REFUSED and again is None, "because": because, "open_since": opened,
        # Since when the issuer has refused it without a break, and from when to ask it again where that is not yet half an hour.
        "refused_since": run[-1].document["tried_at"] if run else None, "ask_again_from": again,
        "tried_at": tried.get("tried_at"), "tried_by": tried.get("tried_by"), "answered_by": tried.get("answered_by"),
        "came_back": tried.get("came_back"), "answer": None if top is None else top.content_digest,
        "tried_after_our_side_acted": None if top is None or acted_at is None else _at(tried["tried_at"]) >= _at(acted_at)}


def line(name: str, read_: dict) -> str:
    """One key's standing in one sentence."""
    if read_["says"] == ACCEPTED:
        return (f"{name} is still accepted: open since {read_['open_since']['at']} ({read_['open_since']['is']}). Last tried at "
                f"{read_['tried_at']} by {read_['tried_by']}.")
    if read_["ended"]:
        return (f"{name} is ended: its issuer has refused it from {read_['refused_since']} to {read_['tried_at']}, last tried by "
                f"{read_['tried_by']}.")
    if read_["says"] == REFUSED:
        return f"{name} was refused and does not count as ended yet: {read_['because']}."
    return f"{name} is not known to be ended. {READS[read_['says']].capitalize()}: {read_['because'].rstrip('.')}."
