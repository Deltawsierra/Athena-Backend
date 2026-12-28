"""What a fixed list and its answers read as. PURE: plain data in, one plain document out,
with no database, clock, network or file.

A list's items are fixed before any is answered, so nobody can choose the questions once
the answers are known. One reader serves every purpose a list may have, and it gives the
counts, every item by name, and one word: the core's release word
(``mythos_core.status``), by the first line that applies:

- no answer and no run on record: ``NOT_RUN``;
- any ``no``: ``FAIL``;
- no ``no``, and any item not checked or not answered: ``AUDIT_INCOMPLETE``;
- every item ``yes`` or not applicable, and at least one ``yes``: ``PASS``;
- every item not applicable: ``AUDIT_INCOMPLETE``, since nothing was shown.

An item that does not apply is answered so, with the reason in words. It counts apart, and
never as a ``yes``.

An item nobody answered reads ``not_checked`` with no evidence, and says that no answer is
recorded. An answer that names a record which no longer stands reads ``not_checked`` too,
beside what was answered, and never as its old ``yes``. A list that is not as it was fixed
is unreadable, which is not the same as empty: its counts are ``None``, never 0, and it is
never ``NOT_RUN`` and never ``PASS``. These are machine words: a page shows the counts.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from mythos_core.status import AUDIT_INCOMPLETE, FAIL, NOT_RUN, PASS

SCHEMA = "mythos.fixed-list/v1"

CHECKLIST = "checklist"
FRAUD_FOLLOW_THROUGH = "fraud_follow_through"
ACCEPTANCE_CRITERIA = "acceptance_criteria"
RUNNING_COPIES = "running_copies"
PURPOSES = (CHECKLIST, FRAUD_FOLLOW_THROUGH, ACCEPTANCE_CRITERIA, RUNNING_COPIES)

#: The purposes whose items are a template's, word for word, and those whose answers
#: nobody types: they are computed from what was measured or seen.
TEMPLATED = (CHECKLIST, FRAUD_FOLLOW_THROUGH)
COMPUTED = (ACCEPTANCE_CRITERIA, RUNNING_COPIES)

YES = "yes"
NO = "no"
NOT_CHECKED = "not_checked"
NOT_APPLICABLE = "not_applicable"
ANSWERS = (YES, NO, NOT_CHECKED, NOT_APPLICABLE)

MAX_ITEMS = 100
#: How many copies of some software one list may hold.
MAX_COPIES = 500
MAX_ITEM_TEXT = 500
#: The longest reason an item is said not to apply for.
MAX_REASON = 500

#: What a list's key and an item's id are written in.
NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")

NO_ANSWER = "no answer is recorded"
FALLEN = "a record this answer names no longer stands"
NOT_READ = "the recorded answer cannot be read"


@dataclass(frozen=True)
class Template:
    """The items a list of one purpose holds, word for word, and the version of those
    words: any change to one is a new version."""

    version: str
    items: tuple[Mapping[str, str], ...]


#: The templates in force, by purpose, word for word as ``docs/fixed-lists/v1.md`` says them.
#: Any change to a word is a new version, here and nowhere else: a list on record keeps the
#: words it was fixed under, whatever stands here now.
TEMPLATES: dict[str, Template] = {
    CHECKLIST: Template(
        version="v1",
        items=(
            {"id": "scope-written-down",
             "text": "What was tested, and what was left out, is written down."},
            {"id": "same-version",
             "text": "The version that was tested is the version that is running."},
            {"id": "ordinary-work-run",
             "text": "Ordinary work was run as well as attacks, and each is counted on its own."},
            {"id": "unknowns-counted",
             "text": "Every case whose outcome is unknown is counted and named."},
            {"id": "failures-have-a-person",
             "text": "Every failure that was found has a named person who looks after its repair."},
            {"id": "repairs-tried-again",
             "text": "Every repair that is called done was tested by trying the same attack again."},
            {"id": "stop-tried",
             "text": "Stop was tried, and the time it took at each system is recorded."},
            {"id": "access-that-remains",
             "text": "The access that remains is listed, with who approved it."},
            {"id": "sentence-with-its-conditions",
             "text": "The sentence about no failure observed is shown only with what it was measured under."},
        ),
    ),
    FRAUD_FOLLOW_THROUGH: Template(
        version="v1",
        items=(
            {"id": "exposure-written-down",
             "text": "What names, addresses, invoices and payment details were exposed is written down."},
            {"id": "people-told",
             "text": "Affected customers and suppliers were told, through a contact already on file, how a real payment change is confirmed."},
            {"id": "payment-changes-confirmed",
             "text": "Every payment detail changed since first known access was confirmed on a phone number already on file."},
            {"id": "look-alike-names",
             "text": "Names that look like the company's own were searched for and reported."},
            {"id": "payments-recalled",
             "text": "Any payment sent to a changed account was reported to the bank and a recall was asked for."},
            {"id": "mail-rules-checked",
             "text": "Mail accounts in scope were checked for forwarding rules nobody recognises."},
        ),
    ),
}


@dataclass(frozen=True, kw_only=True)
class Fixed:
    """One version of a list, as its row holds it."""

    deployment: str
    finding: str
    purpose: str
    key: str
    version: int
    supersedes: str | None
    terms: Mapping
    items: list
    template_version: str
    content_digest: str = ""


@dataclass(frozen=True, kw_only=True)
class Answer:
    """One recorded answer. ``stands`` is whether every record it names still does, and
    ``reason`` why the item does not apply."""

    item: str
    answer: str
    evidence: list = field(default_factory=list)
    stands: bool = False
    reason: str = ""
    by: str = ""
    at: str = ""


def digest(fixed: Fixed) -> str:
    """``sha256:`` over the canonical JSON of everything the version says: two versions
    never share one, nor do two deployments' lists of the same words."""
    said = {
        "schema": SCHEMA,
        "deployment": fixed.deployment,
        "finding": fixed.finding,
        "purpose": fixed.purpose,
        "key": fixed.key,
        "version": fixed.version,
        "supersedes": fixed.supersedes,
        "terms": fixed.terms,
        "items": fixed.items,
        "template_version": fixed.template_version,
    }
    canonical = json.dumps(said, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return "sha256:" + hashlib.sha256(canonical.encode("ascii")).hexdigest()


def items_refusal(items: object, most: int = MAX_ITEMS) -> str | None:
    """Why ``items`` are not the items of a list, or None: 1 to ``most``, each with an id of
    its own and one printable line of text."""
    if not isinstance(items, list) or not 1 <= len(items) <= most:
        return f"a list has 1 to {most} items"
    seen = set()
    for item in items:
        if not isinstance(item, dict):
            return "an item is an object with an id and a text"
        name, text = item.get("id"), item.get("text")
        if not isinstance(name, str) or NAME.fullmatch(name) is None:
            return "an item's id is 1 to 64 of a-z, 0-9, dot, dash and underscore"
        if name in seen:
            return f"the item {name} is in the list twice"
        seen.add(name)
        if not isinstance(text, str) or not text.strip() or not text.isprintable() or len(text) > MAX_ITEM_TEXT:
            return f"an item's text is one printable line of 1 to {MAX_ITEM_TEXT} characters"
    return None


def unreadable(fixed: Fixed) -> str | None:
    """Why ``fixed`` cannot be read, or None. A list is read only as it was fixed."""
    refused = items_refusal(fixed.items, MAX_COPIES if fixed.purpose == RUNNING_COPIES else MAX_ITEMS)
    if refused is not None:
        return refused
    if fixed.purpose not in PURPOSES:
        return "it is of no purpose this service reads"
    try:
        held = digest(fixed)
    except (TypeError, ValueError):
        return "what it holds is not JSON"
    return None if held == fixed.content_digest else "it is not as it was fixed"


def _read_item(item: Mapping, answer: Answer | None) -> dict:
    row = {"id": item["id"], "text": item["text"], "answer": NOT_CHECKED, "recorded_answer": None,
           "evidence": None, "reason": None, "because": NO_ANSWER, "answered_by": None, "answered_at": None}
    if answer is None:
        return row
    row.update(recorded_answer=answer.answer, evidence=answer.evidence, reason=answer.reason or None,
               answered_by=answer.by or None, answered_at=answer.at or None)
    # What an answer rests on: the records it names, or for one that does not apply, its reason.
    if answer.answer not in ANSWERS or not (answer.reason if answer.answer == NOT_APPLICABLE else answer.evidence):
        return {**row, "because": NOT_READ}
    if answer.evidence and not answer.stands:
        return {**row, "because": FALLEN}
    return {**row, "answer": answer.answer, "because": None}


def release(words: Iterable[str], *, nothing_yet: bool) -> str:
    """The core's release word for items that read ``words``."""
    said = set(words)
    if nothing_yet:
        return NOT_RUN
    if NO in said:
        return FAIL
    return PASS if YES in said and NOT_CHECKED not in said else AUDIT_INCOMPLETE


def read(fixed: Fixed, answers: Iterable[Answer] = (), *, runs: int = 0) -> dict:
    """The reading of one version: ``answers`` oldest first, of which the latest to each
    item is read, and ``runs`` the number of runs on record that were judged by it."""
    why = unreadable(fixed)
    if why is not None:
        return {
            "readable": False, "release": AUDIT_INCOMPLETE, **dict.fromkeys(ANSWERS),
            "items": None, "answers_to_no_item": None, "reads": f"this list cannot be read: {why}",
        }
    latest = {answer.item: answer for answer in answers}
    items = [_read_item(item, latest.pop(item["id"], None)) for item in fixed.items]
    count = {word: sum(1 for item in items if item["answer"] == word) for word in ANSWERS}
    word = release(
        [item["answer"] for item in items],
        nothing_yet=not runs and all(item["because"] == NO_ANSWER for item in items))
    return {
        "readable": True, "release": word, **count, "items": items,
        # An answer to an item this version does not hold is named, never dropped.
        "answers_to_no_item": sorted(latest),
        "reads": f"{count[YES]} yes, {count[NO]} no, {count[NOT_CHECKED]} not checked"
        + (f", {count[NOT_APPLICABLE]} not applicable" if count[NOT_APPLICABLE] else ""),
    }


def unanswered(reading: Mapping) -> list[dict] | None:
    """The items of a :func:`read` that nobody has answered, or whose answer cannot be read:
    each with its id and text. None when the list itself cannot be read, so that nobody
    takes "not known" for "none"."""
    if not reading["readable"]:
        return None
    return [{"id": item["id"], "text": item["text"]} for item in reading["items"]
            if item["because"] in (NO_ANSWER, NOT_READ)]


def templates() -> dict:
    """The template of each purpose that has one, as a reader needs it. Where the words
    are not set, the fields are empty and say so."""
    out = {}
    for purpose in TEMPLATED:
        template = TEMPLATES.get(purpose)
        out[purpose] = {
            "version": None if template is None else template.version,
            "items": None if template is None else [dict(item) for item in template.items],
            "reads": "the words of this list are not set, so none can be fixed yet" if template is None else (
                f"version {template.version}, {len(template.items)} items"
            ),
        }
    return out
