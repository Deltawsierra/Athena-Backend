"""What a supplier's sheet says and reads as. PURE: plain data in, plain data out, with no
database, clock, network or file.

A sheet names the copies of a customer's data one supplier holds: for each copy its fields,
what it is for, who receives it, how long it is kept and who holds its key. An
administrator records it, from the customer's own exports; nothing here looks into a
supplier's systems, and every reading says so. Field NAMES are recorded, never a value.

What nobody recorded is ``None`` and is listed under ``open``: it never reads as an answer.
A trial says whether one piece of work still ran with some fields left out. It speaks for
that piece of work and for those fields together: two trials are never added up.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .fixed_lists import NAME

SCHEMA = "mythos.supplier-sheet/v1"

MAX_COPIES = 40
MAX_FIELDS = 200
MAX_TRIALS = 10
MAX_TEXT = 300
MAX_ROWS = 10**12

#: Who holds the key to a copy, and how the sheet says it. ``None`` is "not recorded".
KEY_HOLDERS = {
    "customer": "you do",
    "supplier": "the supplier does",
    "both": "you and the supplier both do",
    "none": "nobody: the copy is not encrypted",
}
RAN = ("yes", "no", "not_checked")

BASIS = "This is what your administrator recorded. Nobody looked into the supplier's systems for it."

#: What is asked of every copy, and how the sheet says that nobody answered.
QUESTIONS = {
    "purpose": "what the copy is for",
    "receiver": "who at the supplier receives it",
    "kept": "how long it is kept",
    "key_holder": "who holds its key",
    "export": "an export of your own that shows the fields",
    "trials": "whether the work still runs with fewer fields",
}

_FIVE_DIGITS = re.compile(r"[0-9]{5}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_COPY_FIELDS = {"id", "what", "fields", *QUESTIONS}


@dataclass(frozen=True, kw_only=True)
class Sheet:
    """One version of a supplier's sheet, as its row holds it."""

    deployment: str
    key: str
    supplier: str
    version: int
    supersedes: str | None
    copies: list
    content_digest: str = ""


class SheetRefused(ValueError):
    """What was given is not a sheet, and why, without repeating any of it."""


def names_a_field(name: object) -> bool:
    """Whether ``name`` can be the name of a field. It is not a value: it starts with a
    letter or an underscore, holds no ``@`` and no five digits in a row, so an address, an
    account number or a date from a file without a line of names is refused.
    ``tools/export_fields.py`` keeps the same rule on the customer's own machine."""
    return (
        type(name) is str and 1 <= len(name) <= 64 and name.isprintable() and name == name.strip()
        and (name[0].isalpha() or name[0] == "_") and "@" not in name and _FIVE_DIGITS.search(name) is None
    )


def line(value: object, what: str, most: int = MAX_TEXT) -> str:
    if type(value) is not str or not value.strip() or not value.isprintable() or len(value) > most:
        raise SheetRefused(f"{what} is one printable line of 1 to {most} characters")
    return value


def a_day(value: object, what: str) -> str:
    try:
        return datetime.date.fromisoformat(value).isoformat() if type(value) is str and len(value) == 10 else _no_day(what)
    except ValueError:
        return _no_day(what)


def _no_day(what: str):
    raise SheetRefused(f"{what} is a day, written as 2026-12-25")


def an_object(value: object, what: str, needed: set, may: set) -> Mapping:
    if not isinstance(value, dict):
        raise SheetRefused(f"{what} is an object")
    if needed - set(value):
        raise SheetRefused(f"{what} needs {', '.join(sorted(needed - set(value)))}")
    if set(value) - needed - may:
        raise SheetRefused(f"{what} takes only {', '.join(sorted(needed | may))}")
    return value


def _fields(value: object, what: str) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_FIELDS:
        raise SheetRefused(f"{what} are 1 to {MAX_FIELDS} names")
    for place, name in enumerate(value, 1):
        if not names_a_field(name):
            raise SheetRefused(
                f"number {place} of {what} does not read as the name of a field. A name starts with a letter or an "
                "underscore, has at most 64 characters, no @ and no five digits in a row. Record names, never values")
    if len(set(value)) != len(value):
        raise SheetRefused(f"{what} name one field twice")
    return list(value)


def _export(value: object, what: str) -> dict | None:
    if value is None:
        return None
    given = an_object(value, what, {"name", "sha256", "read_on"}, {"rows"})
    if type(given["sha256"]) is not str or _SHA256.fullmatch(given["sha256"]) is None:
        raise SheetRefused(f"the sha256 of {what} is 64 of 0-9 and a-f")
    rows = given.get("rows")
    if rows is not None and (type(rows) is not int or not 0 <= rows <= MAX_ROWS):
        raise SheetRefused(f"the rows of {what} are a whole number")
    return {"name": line(given["name"], f"the name of {what}"), "sha256": given["sha256"], "rows": rows,
            "read_on": a_day(given["read_on"], f"the read_on of {what}")}


def _trial(value: object, fields: list[str], what: str) -> dict:
    given = an_object(value, what, {"without", "work", "ran"}, {"on"})
    without = _fields(given["without"], f"the fields left out in {what}")
    if set(without) - set(fields):
        raise SheetRefused(f"{what} leaves out a field the copy does not have")
    if type(given["ran"]) is not str or given["ran"] not in RAN:
        raise SheetRefused(f"the ran of {what} is one of {', '.join(RAN)}")
    on = given.get("on")
    if (on is None) != (given["ran"] == "not_checked"):
        raise SheetRefused(f"{what} has its day in `on` where it was run, and none where it was not checked")
    return {"without": without, "work": line(given["work"], f"the work of {what}"), "ran": given["ran"],
            "on": None if on is None else a_day(on, f"the on of {what}")}


def copies_of(value: object) -> list[dict]:
    """``value`` as the copies of a sheet, every question of each present, or refused."""
    if not isinstance(value, list) or len(value) > MAX_COPIES:
        raise SheetRefused(f"copies are a list of at most {MAX_COPIES}")
    said, seen = [], set()
    for place, one in enumerate(value, 1):
        what = f"copy {place}"
        given = an_object(one, what, {"id", "what", "fields"}, _COPY_FIELDS)
        if type(given["id"]) is not str or NAME.fullmatch(given["id"]) is None:
            raise SheetRefused(f"the id of {what} is 1 to 64 of a-z, 0-9, dot, dash and underscore")
        if given["id"] in seen:
            raise SheetRefused(f"{what} has the id of another")
        seen.add(given["id"])
        fields = _fields(given["fields"], f"the fields of {what}")
        holder, trials = given.get("key_holder"), given.get("trials") or []
        if holder is not None and (type(holder) is not str or holder not in KEY_HOLDERS):
            raise SheetRefused(f"the key_holder of {what} is one of {', '.join(KEY_HOLDERS)}, or null where nobody knows")
        if not isinstance(trials, list) or len(trials) > MAX_TRIALS:
            raise SheetRefused(f"the trials of {what} are a list of at most {MAX_TRIALS}")
        said.append({
            "id": given["id"], "what": line(given["what"], f"the what of {what}"), "fields": fields,
            **{name: None if given.get(name) is None else line(given[name], f"the {name} of {what}")
               for name in ("purpose", "receiver", "kept")},
            "key_holder": holder, "export": _export(given.get("export"), f"the export of {what}"),
            "trials": [_trial(trial, fields, f"trial {n} of {what}") for n, trial in enumerate(trials, 1)],
        })
    return said


def days(copies: Iterable[Mapping]) -> set[str]:
    """Every day the copies name, for the writer, which has a clock."""
    return {one["export"]["read_on"] for one in copies if one["export"]} | {
        trial["on"] for one in copies for trial in one["trials"] if trial["on"]}


def digest_of(said: Mapping) -> str:
    """``sha256:`` over the canonical JSON of ``said``."""
    canonical = json.dumps(said, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return "sha256:" + hashlib.sha256(canonical.encode("ascii")).hexdigest()


def digest(sheet: Sheet) -> str:
    """The digest of everything the version says."""
    return digest_of({"schema": SCHEMA, "deployment": sheet.deployment, "key": sheet.key, "supplier": sheet.supplier,
            "version": sheet.version, "supersedes": sheet.supersedes, "copies": sheet.copies})


def unreadable(sheet: Sheet) -> str | None:
    """Why ``sheet`` cannot be read, or None. It is read only as it was recorded."""
    try:
        if copies_of(sheet.copies) != sheet.copies or digest(sheet) != sheet.content_digest:
            return "it is not as it was recorded"
    except (SheetRefused, TypeError, ValueError):
        return "it is not as it was recorded"
    return None


def ran_without(copy: Mapping) -> dict | None:
    """The one trial that left out most and still ran, or None. A trial does not count where
    another left out the same fields, or some of them, and its work did not run."""
    broke = [set(trial["without"]) for trial in copy["trials"] if trial["ran"] == "no"]
    held = [trial for trial in copy["trials"]
            if trial["ran"] == "yes" and not any(left <= set(trial["without"]) for left in broke)]
    return max(held, key=lambda trial: len(trial["without"]), default=None)


def _open(copy: Mapping) -> list[str]:
    asked = [name for name in QUESTIONS if name != "trials" and copy[name] is None]
    return asked if any(trial["ran"] != "not_checked" for trial in copy["trials"]) else [*asked, "trials"]


def read(sheet: Sheet) -> dict:
    """The sheet's reading: each copy with what is still open, and the counts. An unreadable
    one has no counts, which is not the same as holding nothing."""
    why = unreadable(sheet)
    if why is not None:
        return {"readable": False, "because": why, "basis": BASIS, "copies": None, "copy_count": None,
                "field_count": None, "open_count": None}
    copies = [{**one, "ran_without": ran_without(one), "open": _open(one)} for one in sheet.copies]
    return {
        "readable": True, "because": None, "basis": BASIS, "copies": copies, "copy_count": len(copies),
        "field_count": len({name for one in copies for name in one["fields"]}),
        "open_count": sum(len(one["open"]) for one in copies),
    }


def holders(sheets: Iterable[Sheet]) -> tuple[dict[str, list[dict]], list[str]]:
    """Which supplier holds each field, over ``sheets``, and the keys of those that cannot be
    read. By name as written: a field another supplier names otherwise is listed apart."""
    held: dict[str, list[dict]] = {}
    unread = []
    for sheet in sheets:
        if unreadable(sheet) is not None:
            unread.append(sheet.key)
            continue
        for one in sheet.copies:
            for name in one["fields"]:
                held.setdefault(name, []).append({"key": sheet.key, "supplier": sheet.supplier, "copy": one["id"]})
    return {name: held[name] for name in sorted(held)}, sorted(unread)


def _trial_line(trial: Mapping) -> str:
    left = ", ".join(trial["without"])
    if trial["ran"] == "not_checked":
        return f"\"{trial['work']}\" was not tried without {left}"
    return f"\"{trial['work']}\" {'ran' if trial['ran'] == 'yes' else 'did not run'} without {left} ({trial['on']})"


def text(sheet: Sheet, *, in_force: bool, recorded_on: str) -> str:
    """The sheet as one short page of plain text, for a person."""
    lines = [
        "Mythos AI Security", f"What {sheet.supplier} holds of your customers' data", "",
        f"Version {sheet.version}, recorded on {recorded_on}." + ("" if in_force else " A newer version replaces it."),
        BASIS, "",
    ]
    reading = read(sheet)
    if not reading["readable"]:
        return "\n".join([*lines, "This version cannot be read: it is not as it was recorded. What the supplier holds",
                          "is unknown from it. Record the sheet again.", ""])
    if not reading["copies"]:
        lines += ["No copy is recorded in this version.", ""]
    for place, one in enumerate(reading["copies"], 1):
        export = one["export"]
        rows = "" if export is None or export["rows"] is None else f", {export['rows']} rows"
        lines += [
            f"{place}. {one['what']}",
            f"   Fields ({len(one['fields'])}): {', '.join(one['fields'])}",
            f"   For: {one['purpose'] or 'not recorded'}",
            f"   Received by: {one['receiver'] or 'not recorded'}",
            f"   Kept: {one['kept'] or 'not recorded'}",
            f"   Who holds the key: {KEY_HOLDERS.get(one['key_holder'], 'not recorded')}",
            "   Read from: " + ("no export of yours" if export is None
                                else f"{export['name']}{rows}, on {export['read_on']}"),
            *(f"   Tried: {_trial_line(trial)}" for trial in one["trials"]),
            "",
        ]
    still = [f"- {one['what']}: {QUESTIONS[name]}" for one in reading["copies"] for name in one["open"]]
    if still:
        lines += ["Still open. Ask the supplier, or look in your own contract and exports:", *still, ""]
    return "\n".join(lines)
