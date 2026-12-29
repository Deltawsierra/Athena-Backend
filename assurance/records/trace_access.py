"""Who can read what an AI was asked and answered, from a list the customer read out of the store
that keeps it. PURE: plain data in, plain data out, with no database, network or file.

**What is handed in** (:func:`check`, :func:`rows_of_file`), for one store: which one it is, which
AI system it logs, when and by whom its list was read out, and one row for each person, group,
service key and shared link (:data:`KINDS`). A row says what somebody may do and how they get in.
Every maker of such stores has words of its own for that: :mod:`.trace_words` holds them to these.

**No secret comes in.** A key is named and a link is named, by a word of the customer's. A text
that looks like a key, a password or the address of a link is refused, and the refusal says where
it stood and never what it was.

**What is answered** (:func:`answers`): each of :data:`QUESTIONS`, with its count, how many rows it
is not known of, and the day the list was read out, which is the day an answer is true for. A field
that is missing is "not known" and is never read as "no". "No" is said only where every row says so
and the customer said that every row of that kind is there.

**What it does not say** is served with it (:data:`LIMITS`). No stop, pause, revoke or withdrawal
reads this or waits for it.
"""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Callable, Iterable, Mapping
from datetime import date, timedelta
from types import MappingProxyType
from typing import Any, NamedTuple

from .trace_words import MAKERS, MAY

NOT_KNOWN, YES, NO = "not known", "yes", "no"
PERSON, GROUP, SERVICE_KEY, LINK = "person", "group", "service_key", "link"
KINDS = MappingProxyType({PERSON: "people", GROUP: "groups", SERVICE_KEY: "service keys", LINK: "shared links"})
WHO = (PERSON, GROUP, SERVICE_KEY)
EVERYTHING, PART = "everything", "part"
NEVER, WITHOUT_END = "never", "without_end"
SIGN_IN = ("single_sign_on", "password")
REACHABLE = ("internet", "network")

#: How long somebody may go without using what they can read, a key may be in use, and a list may
#: stand before it is read out again, in days (first version: a choice, not a measurement).
UNUSED_DAYS, OLD_DAYS, READ_OUT_DAYS = 90, 365, 90

MAX_ROWS = 1_000
MAX_FILE_BYTES = 512 * 1024
MAX_TEXT = 200
MAX_DAYS = 100_000
#: How many a single answer names. The rest are counted.
NAMED = 20

_YES_NO, _DAY, _DAY_OR_NEVER = "yes_no", "day", "day_or_never"
#: Each field of a row, what it holds, and which kinds have it.
FIELDS: Mapping[str, tuple[object, tuple[str, ...]]] = MappingProxyType({
    **{name: (_YES_NO, WHO) for name in MAY},
    "sees": ((EVERYTHING, PART), WHO), "sign_in": (SIGN_IN, (PERSON, GROUP)), "second_step": (_YES_NO, (PERSON, GROUP)),
    "made_on": (_DAY, tuple(KINDS)), "last_used_on": (_DAY_OR_NEVER, WHO), "ends_on": (_DAY_OR_NEVER, tuple(KINDS)),
    "shared": (_YES_NO, (SERVICE_KEY,)), "belongs_to_the_ai": (_YES_NO, (GROUP, SERVICE_KEY)),
    "own_acts_in_it": (_YES_NO, WHO), "opens_without_sign_in": (_YES_NO, (LINK,)),
})
COLUMNS = ("kind", "id", *FIELDS)

LIMITS = (
    "It does not show that anybody did read the store, only who can.",
    "It does not show that the list is complete. Where it says that every one is on it, that is the customer's word.",
    "It does not show who is in a group. A group counts once, whoever is in it.",
    "Whoever administers a store may be able to give themselves what the list says they cannot do.",
    "A day of last use is a day somebody used the store, not that they read what the AI was asked.",
    "It is true for the day the list was read out, and says nothing of what changed since.",
)


class AccessRefused(ValueError):
    """A list that cannot be taken in, and why. It names a place, never what stands there.
    ``code`` is ``looks_like_a_secret`` or ``access_malformed``."""

    def __init__(self, reason: str, code: str = "access_malformed") -> None:
        super().__init__(reason)
        self.code = code


# ---------------------------------------------------------------------- what looks like a secret

_SECRETS = tuple(re.compile(one, re.ASCII) for one in (
    r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd|authorization)\b\s{0,8}[:=]\s{0,8}\S",
    r"(?i)\bbearer\s{1,8}[A-Za-z0-9+/=._-]{8}",
    r"\b(?:sk|pk|rk|xox[a-z])[-_][A-Za-z0-9_-]{6}",
    r"\b(?:gh[a-z]|github_pat|glpat|glsa|glc|lsv2|ls_|hf|npm)[-_](?=[A-Za-z_-]{0,40}[0-9])[A-Za-z0-9_-]{12}",
    r"\b(?:AKIA|ASIA)[A-Z0-9]{12}", r"\bAIza[A-Za-z0-9_-]{16}", r"\beyJ[A-Za-z0-9_-]{8}", r"-----BEGIN",
))
#: One run of letters and digits longer than a name or a number of a person is.
_RUN = re.compile(r"[A-Za-z0-9_=+]{28,}|(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])")
_ADDRESS = re.compile(r"(?i)[a-z][a-z0-9+.-]{0,20}://|\bwww\.|/(?:public|share|shared|traces?)/")
#: A link's own number opens it, so it is no name of it.
_OPENS = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-|[A-Za-z0-9]{16,}")


def _mixed(runs: re.Pattern[str], given: str) -> bool:
    """Whether a run that ``runs`` finds holds both a digit and a letter, as no word does."""
    return any(re.search(r"[0-9]", one) and re.search(r"[A-Za-z]", one) for one in runs.findall(given))


def no_secret(value: object, place: str, *, link: bool = False) -> None:
    """Refuse a text that looks like a key, a password or an address that opens something."""
    if not isinstance(value, str):
        return
    if any(one.search(value) for one in _SECRETS) or _mixed(_RUN, value):
        raise AccessRefused(
            f"{place} looks like a key or a password, so nothing was taken in. Name a key by its name, or by its last four "
            "characters", "looks_like_a_secret")
    if _ADDRESS.search(value) or (link and _mixed(_OPENS, value)):
        raise AccessRefused(
            f"{place} looks like an address or a number that opens something, so nothing was taken in. Name it by a word of "
            "your own", "looks_like_a_secret")


# ------------------------------------------------------------------------------------- reading


def text(value: object, place: str, *, link: bool = False) -> str:
    if isinstance(value, str) and len(value) > MAX_TEXT:
        raise AccessRefused(f"{place} is a text of 1 to {MAX_TEXT} characters on one line")
    no_secret(value, place, link=link)
    if not isinstance(value, str) or not value.strip() or not value.strip().isprintable():
        raise AccessRefused(f"{place} is a text of 1 to {MAX_TEXT} characters on one line")
    return value.strip()


def _missing(value: object) -> bool:
    return value is None or (isinstance(value, str) and value.strip().casefold() in ("", NOT_KNOWN))


def _yes_no(value: object, place: str) -> bool | None:
    if _missing(value):
        return None
    if isinstance(value, bool):
        return value
    if value in (YES, NO):
        return value == YES
    raise AccessRefused(f"{place} is {YES}, {NO}, or left out where it is not known")


_WRITTEN_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def _day(value: object, place: str) -> str:
    try:
        if isinstance(value, str) and _WRITTEN_DAY.fullmatch(value) and date.fromisoformat(value):
            return value
    except ValueError:
        pass
    raise AccessRefused(f"{place} is a day, as 2026-12-24")


def _field(name: str, value: object, place: str) -> Any:
    holds, _ = FIELDS[name]
    if holds is _YES_NO:
        return _yes_no(value, place)
    if holds is _DAY_OR_NEVER and value == NEVER:
        return NEVER
    if holds in (_DAY, _DAY_OR_NEVER):
        return _day(value, place)
    if value not in holds:
        raise AccessRefused(f"{place} is one of {', '.join(holds)}, or left out where it is not known")
    return value


def _row(given: object, place: str, read_on: str | None) -> dict:
    """One row, with the fields that are known. A field that is not there is not known."""
    if not isinstance(given, Mapping):
        raise AccessRefused(f"{place}: a row is one object")
    for name in given:
        if name not in COLUMNS:
            raise AccessRefused(f"{place}: a row has no fields but {', '.join(COLUMNS)}")
    kind = given.get("kind")
    if not isinstance(kind, str) or kind not in KINDS:
        no_secret(kind, f"{place}: kind")
        raise AccessRefused(f"{place}: kind is one of {', '.join(KINDS)}")
    out = {"kind": kind, "id": text(given.get("id"), f"{place}: id", link=kind == LINK)}
    for name, (_, kinds) in FIELDS.items():
        value = given.get(name)
        if _missing(value):
            continue
        no_secret(value, f"{place}: {name}")
        if kind not in kinds:
            raise AccessRefused(f"{place}: {name} is not said of {KINDS[kind]}")
        out[name] = _field(name, value, f"{place}: {name}")
    for name in ("made_on", "last_used_on"):
        if read_on is not None and out.get(name, NEVER) != NEVER and out[name] > read_on:
            raise AccessRefused(f"{place}: {name} is after the day the list was read out")
    return out


def _rows(given: object, read_on: str | None, first: int, word: str) -> list[dict]:
    if not isinstance(given, list):
        raise AccessRefused("rows is a list of rows")
    if len(given) > MAX_ROWS:
        raise AccessRefused(f"more than {MAX_ROWS} rows are not read: part of them would not be the whole")
    out, seen = [], set()
    for at, one in enumerate(given, first):
        row = _row(one, f"{word} {at}", read_on)
        if (row["kind"], row["id"]) in seen:
            raise AccessRefused(f"{word} {at}: it is on the list twice: one row holds what is known of it")
        seen.add((row["kind"], row["id"]))
        out.append(row)
    return out


def rows_of_file(raw: bytes) -> list[dict]:
    """The rows of a CSV file whose first line names ``kind``, ``id`` and any other of
    :data:`COLUMNS`, in any order. A file with another column is refused whole."""
    if len(raw) > MAX_FILE_BYTES:
        raise AccessRefused(f"a file is at most {MAX_FILE_BYTES} bytes")
    try:
        written = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise AccessRefused("the file is not text in UTF-8") from None
    if "\0" in written:
        raise AccessRefused("the file is not text in UTF-8")
    reader = csv.reader(io.StringIO(written, newline=""), strict=True)
    try:
        head = [name.strip() for name in next(reader, [])]
        if len(set(head)) != len(head) or not {"kind", "id"} <= set(head) <= set(COLUMNS):
            raise AccessRefused(f"the first line names kind, id and none but {', '.join(COLUMNS)}, each once")
        rows = []
        for cells in reader:
            if not cells:
                continue
            if len(cells) != len(head):
                raise AccessRefused(f"row {len(rows) + 1}: it has not one value for each column")
            rows.append(dict(zip(head, (cell.strip() for cell in cells), strict=True)))
            if len(rows) > MAX_ROWS:
                raise AccessRefused(f"more than {MAX_ROWS} rows are not read: part of them would not be the whole")
    except csv.Error:
        raise AccessRefused(f"line {reader.line_num}: it cannot be read as CSV") from None
    return rows


SAID = ("product", "logs", "read_out", "reachable_from", "masks_before_storing", "kept_days", "stated_days", "secrets_place",
        "parts_place")


def _only(given: object, names: tuple[str, ...], what: str) -> Mapping:
    if not isinstance(given, Mapping):
        raise AccessRefused(f"{what} is one object")
    if any(name not in names for name in given):  # its name is not repeated: it could be anything
        raise AccessRefused(f"{what} has no fields but {', '.join(names)}")
    return given


def _days(value: object, place: str, *, end: bool) -> int | str | None:
    if value is None or (end and value == WITHOUT_END):
        return value
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_DAYS:
        no_secret(value, place)
        raise AccessRefused(f"{place} is a whole number of days{f', or {WITHOUT_END}' if end else ''}")
    return value


def _read_out(given: object, today: date) -> dict | None:
    if given is None:
        return None
    given = _only(given, ("on", "by", "whole"), "read_out")
    whole = _only({} if given.get("whole") is None else given["whole"], tuple(KINDS), "whole")
    on = None if given.get("on") is None else _day(given["on"], "read_out.on")
    if on is not None and on > today.isoformat():
        raise AccessRefused("read_out.on is a day that has come")
    return {"on": on, "by": None if given.get("by") is None else text(given["by"], "read_out.by"),
            "whole": {kind: _yes_no(whole.get(kind), f"whole.{kind}") for kind in KINDS}}


def check(said: Mapping, rows: object, today: date) -> dict:
    """What is kept of one store's list: ``said`` and ``rows``, each checked."""
    said = _only(said, SAID, "what is said of a store")
    product, reachable = said.get("product"), said.get("reachable_from")
    if not isinstance(product, str) or product not in MAKERS:
        no_secret(product, "product")
        raise AccessRefused(f"product is one of {', '.join(MAKERS)}")
    if reachable is not None and reachable not in REACHABLE:
        no_secret(reachable, "reachable_from")
        raise AccessRefused(f"reachable_from is one of {', '.join(REACHABLE)}, or left out where it is not known")
    read_out = _read_out(said.get("read_out"), today)
    if read_out is None and rows:
        raise AccessRefused("a list of who can get in says in read_out when it was read out, or that the day is not known")
    return {
        "product": product, "read_out": read_out, "reachable_from": reachable,
        **{name: None if said.get(name) is None else text(said[name], name) for name in ("logs", "secrets_place", "parts_place")},
        "masks_before_storing": _yes_no(said.get("masks_before_storing"), "masks_before_storing"),
        "kept_days": _days(said.get("kept_days"), "kept_days", end=True),
        "stated_days": _days(said.get("stated_days"), "stated_days", end=False),
        "rows": _rows(rows, None if read_out is None else read_out["on"], 1, "row")}


# ----------------------------------------------------------------------------------- answering


def _all(*parts: bool | None) -> bool | None:
    return False if False in parts else (None if None in parts else True)


def _ended(row: Mapping, on: date | None) -> bool:
    ends = row.get("ends_on", NEVER)
    return on is not None and ends != NEVER and date.fromisoformat(ends) < on


def _can(what: str) -> Callable:
    return lambda row, on: False if _ended(row, on) else row.get(what)


_reads, _deletes = _can("read"), _can("delete")


def _sees_everything(row: Mapping, on: date | None) -> bool | None:
    return _all(_reads(row, on), row["sees"] == EVERYTHING if "sees" in row else None)


def _unused(row: Mapping, on: date | None) -> bool | None:
    last, made = row.get("last_used_on"), row.get("made_on")
    if last is None or on is None:
        return None
    # Somebody who never used it has not for 90 days, unless they could not have yet.
    since = made if last == NEVER else last
    return since is None or on - date.fromisoformat(since) >= timedelta(days=UNUSED_DAYS)


def _old(row: Mapping, on: date | None) -> bool | None:
    made = row.get("made_on")
    return None if made is None or on is None else on - date.fromisoformat(made) > timedelta(days=OLD_DAYS)


def _in_use(asked: Callable) -> Callable:
    return lambda row, on: _all(not _ended(row, on), asked(row, on))


def _of_the_ai(can: Callable) -> Callable:
    return lambda row, on: _all(can(row, on), row.get("belongs_to_the_ai"))


class Question(NamedTuple):
    asks: str
    #: The kinds of row it is asked of, or none where it is asked of the store itself.
    of: tuple[str, ...]
    #: Whether it is so, by a row and the day the list was read out: True, False, or None, not known.
    holds: Callable | None
    #: What it is called as a finding and how much it weighs, or None where it makes none.
    finding: tuple[str, str] | None = None


_ITS_OWN = (GROUP, SERVICE_KEY)
QUESTIONS: Mapping[str, Question] = MappingProxyType({
    "reads_everything": Question("Who can read everything in it?", WHO, _sees_everything),
    "reads_and_has_not": Question(
        f"Who can read it and has not used it for {UNUSED_DAYS} days?", WHO, lambda row, on: _all(_reads(row, on), _unused(row, on)),
        ("Some can read what the AI was asked and have long not used it", "low")),
    "keys_shared": Question(
        "Which keys are used by more than one?", (SERVICE_KEY,), _in_use(lambda row, on: row.get("shared")),
        ("A key to what the AI was asked is used by more than one", "medium")),
    "keys_old": Question(
        f"Which keys are older than {OLD_DAYS} days?", (SERVICE_KEY,), _in_use(_old),
        ("A key to what the AI was asked is old", "low")),
    "keys_without_an_end": Question(
        "Which keys have no end?", (SERVICE_KEY,), lambda row, on: row["ends_on"] == NEVER if "ends_on" in row else None,
        ("A key to what the AI was asked has no end", "low")),
    "links_open_to_anybody": Question(
        "Which links open without signing in?", (LINK,), _in_use(lambda row, on: row.get("opens_without_sign_in")),
        ("A link to what the AI was asked opens without signing in", "high")),
    "ai_reads_its_own_log": Question(
        "Can the AI itself, or its key, read its own log?", _ITS_OWN, _of_the_ai(_reads),
        ("The AI can read its own log", "low")),
    "ai_deletes_its_own_log": Question(
        "Can the AI itself, or its key, delete its own log?", _ITS_OWN, _of_the_ai(_deletes),
        ("The AI can delete its own log", "high")),
    "deletes_what_proves_their_own_acts": Question(
        "Who can delete what shows what they did themselves?", WHO, lambda row, on: _all(_deletes(row, on), row.get("own_acts_in_it")),
        ("Somebody can delete what shows what they did", "medium")),
    "kept_longer_than_stated": Question(
        "Is it kept longer than was stated?", (), None, ("What the AI was asked is kept longer than was stated", "medium")),
    "not_read_out": Question(f"Has nobody read out who can get in, or not for {READ_OUT_DAYS} days?", (), None),
})


def _kept_longer(document: Mapping, today: date) -> tuple[bool | None, str]:
    kept, stated = document["kept_days"], document["stated_days"]
    said = f"Kept: {NOT_KNOWN if kept is None else 'without an end' if kept == WITHOUT_END else f'{kept} days'}. " \
           f"Stated: {NOT_KNOWN if stated is None else f'{stated} days'}."
    return (None if None in (kept, stated) else kept == WITHOUT_END or kept > stated), said


def _not_read_out(document: Mapping, today: date) -> tuple[bool | None, str]:
    read_out = document["read_out"]
    if read_out is None:
        return True, "Nobody has read out who can get in."
    if read_out["on"] is None:
        return None, "On which day the list was read out is not known."
    days = (today - date.fromisoformat(read_out["on"])).days
    return days > READ_OUT_DAYS, f"The list was read out on {read_out['on']}, {days} days ago."


_OF_THE_STORE = {"kept_longer_than_stated": _kept_longer, "not_read_out": _not_read_out}


def _reads_as(held: int, unknown: int) -> str:
    return YES if held else (NOT_KNOWN if unknown else NO)


def _listed(count: int, kinds: tuple[str, ...]) -> str:
    return f"{count} {' and '.join(KINDS[kind] for kind in kinds) if len(kinds) < 3 else 'people, groups and service keys'} on the list"


def holding(document: Mapping, key: str) -> list[tuple[dict, bool | None]]:
    """Each row the question ``key`` is asked of, with whether it is so: True, False or None, not known."""
    asked, on = QUESTIONS[key], None if document["read_out"] is None else document["read_out"]["on"]
    day = None if on is None else date.fromisoformat(on)
    return [(row, asked.holds(row, day)) for row in document["rows"] if row["kind"] in asked.of]


def _answer(key: str, asked: Question, document: Mapping | None, today: date, because: str | None) -> dict:
    base = {"question": key, "asks": asked.asks, "who": [], "more": 0, "true_for": None}
    if document is None:
        return {**base, "reads": NOT_KNOWN, "count": 0, "not_known": 1, "of": 1, "all_listed": None, "says": f"{because}."}
    read_out = document["read_out"]
    if asked.holds is None:
        holds, says = _OF_THE_STORE[key](document, today)
        return {**base, "reads": _reads_as(holds is True, holds is None), "count": int(holds is True), "not_known": int(holds is None),
                "of": 1, "all_listed": True, "says": says}
    on = None if read_out is None else read_out["on"]
    rows = holding(document, key)
    who = [{"kind": row["kind"], "id": row["id"]} for row, holds in rows if holds]
    unknown = sum(1 for _, holds in rows if holds is None)
    whole = [False if read_out is None else read_out["whole"][kind] for kind in asked.of]
    listed = False if False in whole else (None if None in whole else True)
    says = f"{len(who)} of {_listed(len(rows), asked.of)}"
    says += f"; of {unknown} it is not known." if unknown else "."
    if read_out is None:
        says = "Nobody has read out who can get in."
    elif listed is not True:
        says += " Not all of them are on the list." if listed is False else " Whether all of them are on the list is not known."
    return {**base, "reads": _reads_as(len(who), unknown or listed is not True), "count": len(who), "not_known": unknown,
            "of": len(rows), "all_listed": listed, "who": who[:NAMED], "more": max(0, len(who) - NAMED), "true_for": on, "says": says}


def answers(document: Mapping | None, today: date, because: str | None = None) -> list[dict]:
    """Every question answered for one store. ``document`` is None where it cannot be read, and
    ``because`` says why: every answer is then "not known"."""
    return [_answer(key, asked, document, today, because) for key, asked in QUESTIONS.items()]


def together(stores: Iterable[tuple[str, list[dict]]], unlisted: int) -> list[dict]:
    """The same questions over all ``stores``, each a name and its answers. ``unlisted`` is how many
    stores are known of that nothing was handed in for: with one, no question reads "no"."""
    stores, out = list(stores), []
    for at, (key, asked) in enumerate(QUESTIONS.items()):
        each = [(name, given[at]) for name, given in stores]
        by = {word: [name for name, one in each if one["reads"] == word] for word in (YES, NO, NOT_KNOWN)}
        days = [one["true_for"] for _, one in each if one["true_for"] is not None]
        says = f"Yes for {len(by[YES])} of {len(each)} stores, no for {len(by[NO])}, not known for {len(by[NOT_KNOWN])}."
        if unlisted:
            says += f" Of {unlisted} more the AI is built with, nothing was handed in."
        out.append({
            "question": key, "asks": asked.asks, "reads": _reads_as(len(by[YES]), len(by[NOT_KNOWN]) + unlisted or not each),
            "count": sum(one["count"] for _, one in each), "not_known": sum(one["not_known"] for _, one in each),
            "of": sum(one["of"] for _, one in each), "yes_in": by[YES], "not_known_in": by[NOT_KNOWN],
            "oldest_list": min(days, default=None), "says": says if each or unlisted else "No store was handed in."})
    return out
