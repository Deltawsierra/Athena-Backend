"""What a fixed list and its answers read as. PURE: plain data in, one plain document out,
with no database, clock, network or file.

A list's items are fixed before any is answered, so nobody can choose the questions once
the answers are known. One reader serves every purpose a list may have, and it gives the
three counts, every item by name, and one word: the core's release word
(``mythos_core.status``), by the first line that applies:

- no answer and no run on record: ``NOT_RUN``;
- any ``no``: ``FAIL``;
- no ``no``, and any item not checked or not answered: ``AUDIT_INCOMPLETE``;
- every item ``yes``: ``PASS``.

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
ANSWERS = (YES, NO, NOT_CHECKED)

MAX_ITEMS = 100
#: How many copies of some software one list may hold.
MAX_COPIES = 500
MAX_ITEM_TEXT = 500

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


#: The templates in force, by purpose. EMPTY: the words of the checklist and of the fraud
#: follow-through have not been set, so no list of either can be fixed yet, and a read says
#: so. A word is added here and nowhere else.
TEMPLATES: dict[str, Template] = {}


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
    """One recorded answer. ``stands`` is whether every record it names still does."""

    item: str
    answer: str
    evidence: list = field(default_factory=list)
    stands: bool = False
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
           "evidence": None, "because": NO_ANSWER, "answered_by": None, "answered_at": None}
    if answer is None:
        return row
    row.update(recorded_answer=answer.answer, evidence=answer.evidence, answered_by=answer.by or None,
               answered_at=answer.at or None)
    if answer.answer not in ANSWERS or not answer.evidence:
        return {**row, "because": NOT_READ}
    if not answer.stands:
        return {**row, "because": FALLEN}
    return {**row, "answer": answer.answer, "because": None}


def release(words: Iterable[str], *, nothing_yet: bool) -> str:
    """The core's release word for items that read ``words``."""
    said = set(words)
    if nothing_yet:
        return NOT_RUN
    if NO in said:
        return FAIL
    return AUDIT_INCOMPLETE if NOT_CHECKED in said else PASS


def read(fixed: Fixed, answers: Iterable[Answer] = (), *, runs: int = 0) -> dict:
    """The reading of one version: ``answers`` oldest first, of which the latest to each
    item is read, and ``runs`` the number of runs on record that were judged by it."""
    why = unreadable(fixed)
    if why is not None:
        return {
            "readable": False, "release": AUDIT_INCOMPLETE, YES: None, NO: None, NOT_CHECKED: None,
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
        "reads": f"{count[YES]} yes, {count[NO]} no, {count[NOT_CHECKED]} not checked",
    }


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
