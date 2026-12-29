"""How much of a posture source was read, in words that keep a part apart from the whole.

A check passes on what it saw. Whether it saw everything is another question, and this
module holds the words for it: how each list ended, what is known of each field that was
wanted, and whether a source has to be read anew.

**How a list ended** (:data:`ENDED`). Only ``source_said`` is the whole: the source marked
its last page, said that nothing follows, or gave a total that was reached. A source that
says nothing at all has not said that its list ended (``not_said``).

**What is known of a field** (:data:`FIELD_WORDS`). ``not_there``, ``not_readable`` and
``not_asked`` are three words and never one: the answer came and does not hold the field;
this account may not read it; nobody asked for it. ``not_read`` is the fourth case, where it
was asked for and no answer that can be read came. A "not found" is ``not_read`` too: some
sources answer that for what an account may not see, so it shows neither.

A source says the first three itself, beside its lists or in a row, under
:data:`ACCESS_KEY`: one word for everything in the answer, or a word for each name.
``readable`` there is what lets an empty list pass: an account that may not see the entries
is given an empty list by many services, so an empty list alone shows nothing.

**Read anew** (:func:`carry`). A resource whose read was cut (a limit, an error, a page that
repeats, a next page that cannot be followed) must be read anew, and says so with the day
the gap began until one whole read of it has succeeded. A read that merely does not say how
it ended neither opens such a gap nor closes one. A record without these words reads
:data:`NOT_KNOWN_WORDS`, never as a whole read.

Pure: no request, no clock, no database. Nothing here is on a stop's path.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

SOURCE_SAID = "source_said"
OUR_LIMIT = "our_limit"
ERROR = "error"
PAGE_REPEATED = "page_repeated"
CANNOT_FOLLOW = "cannot_follow"
NOT_SAID = "not_said"

#: How a list ended, each in the words it is said in.
ENDED: dict[str, str] = {
    SOURCE_SAID: "the source said that its list ended",
    OUR_LIMIT: "this read stopped at a limit of its own",
    ERROR: "the source could not be read to the end",
    PAGE_REPEATED: "the source gave a page that was already read",
    CANNOT_FOLLOW: "the source says there is more, or fewer were read than it counts, and the rest could not be asked for",
    NOT_SAID: "the source did not say whether its list ended",
}

#: The ends that say nothing was cut.
_NOT_CUT = frozenset({SOURCE_SAID, NOT_SAID})

READ = "read"
NOT_THERE = "not_there"
NOT_READABLE = "not_readable"
NOT_ASKED = "not_asked"
NOT_READ = "not_read"

#: What is known of a field that a check wants, each in the words it is said in.
FIELD_WORDS: dict[str, str] = {
    READ: "it was read",
    NOT_THERE: "the answer does not hold it",
    NOT_READABLE: "this account may not read it",
    NOT_ASKED: "it was not asked for",
    NOT_READ: "it was asked for, and no answer that can be read came",
}

#: Where a source says what this account may read of its answer, and the word that says it may.
ACCESS_KEY = "field_access"
READABLE = "readable"
#: From the least favourable: what several pages of one answer say together.
_ACCESS = (NOT_READABLE, NOT_ASKED, NOT_THERE, READABLE)

WHOLE = "whole"
READ_ANEW = "must_be_read_anew"
NOT_KNOWN = "not_known"
NOT_KNOWN_WORDS = "how much was read is not known"

#: Where a resource stands over all its reads, each in the words it is said in.
STANDINGS: dict[str, str] = {
    WHOLE: "the last read of it was whole",
    READ_ANEW: "it must be read anew: no whole read has succeeded since one was cut",
    NOT_KNOWN: NOT_KNOWN_WORDS,
}

#: Said where an empty list is all there is, and nothing shows that the account sees entries.
EMPTY_UNSHOWN = "its list is empty, and the source does not say that this account may see what would be in it"


@dataclass(frozen=True)
class Reading:
    """One read of one resource: how it ``ended``, ``pages`` read, and ``why`` it is not the
    whole. ``refused`` is true where the source answered that the account may not read it."""

    ended: str
    pages: int = 0
    why: str = ""
    refused: bool = False
    asked: bool = True

    @property
    def whole(self) -> bool:
        return self.ended == SOURCE_SAID

    @property
    def cut(self) -> bool:
        """Whether something that was to be read was not. Silence about the end is not that."""
        return self.ended not in _NOT_CUT

    def as_dict(self) -> dict:
        return {
            "ended": self.ended,
            "ended_words": ENDED.get(self.ended, NOT_KNOWN_WORDS),
            "whole": self.whole,
            "pages": self.pages,
            "why": self.why,
        }


def access(holder: Any, name: str) -> str | None:
    """What ``holder``, an answer or a row, says this account may read of ``name``; None when
    it says nothing that is one of the words."""
    said = holder.get(ACCESS_KEY) if isinstance(holder, Mapping) else None
    word = said.get(name) if isinstance(said, Mapping) else said
    return word if isinstance(word, str) and word in _ACCESS else None


def join_access(before: Any, after: Any) -> Any:
    """What two pages say of access, together: for each name the less favourable word, and
    the one that was said where only one page says it."""
    if before is None or after is None:
        return after if before is None else before
    names = {str(k) for one in (before, after) if isinstance(one, Mapping) for k in one}
    if not names:
        return _worse(before, after)
    return {
        name: _worse(access({ACCESS_KEY: before}, name), access({ACCESS_KEY: after}, name)) for name in names
    }


def _worse(one: Any, other: Any) -> str | None:
    said = [word for word in (one, other) if isinstance(word, str) and word in _ACCESS]
    return min(said, key=_ACCESS.index, default=None)


def field_word(body: Any, name: str, reading: Reading) -> str:
    """The word for the list ``name`` of the answer ``body``."""
    if not reading.asked:
        return NOT_ASKED
    if reading.refused:
        return NOT_READABLE
    if not isinstance(body, Mapping):
        return NOT_READ
    said = access(body, name)
    if body.get(name) is not None:
        return said if said in (NOT_READABLE, NOT_ASKED) and body[name] == [] else READ
    return said if said in (NOT_READABLE, NOT_ASKED) else NOT_THERE


def carry(kept: Any, readings: Mapping[str, Reading], at: str) -> dict:
    """The record of a domain's reads after ``readings`` at ``at``, given the one ``kept``."""
    before = resources_of(kept)
    found: dict[str, dict] = {}
    for resource, reading in readings.items():
        since = (before.get(resource) or {}).get("read_anew_since")
        if reading.whole:
            since = None
        elif reading.cut:
            since = since or at
        found[resource] = {**reading.as_dict(), "at": at, "read_anew_since": since}
    return {"at": at, "resources": found}


def another_source(kept: Any) -> dict:
    """The record once the binding points at another source or carries another credential:
    what was read before says nothing of it, and an open gap stays open."""
    return {
        "resources": {
            resource: {"read_anew_since": row["read_anew_since"]}
            for resource, row in resources_of(kept).items() if row.get("read_anew_since")
        }
    }


def resources_of(kept: Any) -> dict[str, dict]:
    rows = kept.get("resources") if isinstance(kept, Mapping) else None
    return {str(k): dict(v) for k, v in rows.items() if isinstance(v, Mapping)} if isinstance(rows, Mapping) else {}


def standing(row: Any) -> dict:
    """Where one resource stands, by its kept ``row`` or by none."""
    row = row if isinstance(row, Mapping) else {}
    ended = row.get("ended")
    if row.get("read_anew_since") or (ended in ENDED and ended not in _NOT_CUT):
        word = READ_ANEW
    else:
        word = WHOLE if ended == SOURCE_SAID else NOT_KNOWN
    return {"standing": word, "standing_words": STANDINGS[word], "read_anew_since": row.get("read_anew_since")}


def standing_of(kept: Any, resources: tuple[str, ...]) -> dict:
    """Where a domain stands over ``resources``: the least favourable of them, and each."""
    rows = resources_of(kept)
    each = [{"resource": name, **standing(rows.get(name))} for name in resources]
    words = {row["standing"] for row in each}
    word = next((w for w in (READ_ANEW, NOT_KNOWN) if w in words), WHOLE) if each else NOT_KNOWN
    return {
        "standing": word,
        "standing_words": STANDINGS[word],
        "last_read_at": kept.get("at") if isinstance(kept, Mapping) else None,
        "resources": each,
    }
