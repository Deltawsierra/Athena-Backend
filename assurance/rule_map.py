"""The rule map: which records of ours could be evidence for a part of a published rule.

A map is one JSON file a person puts on this installation. This repository holds its
form and its reader, and no map: nothing here names a rule. **It is switched off as
delivered.** Two variables, read from the environment, switch it on together:

- ``ATHENA_RULE_MAP_FILE``: the file's path;
- ``ATHENA_RULE_MAP_SHA256``: the digest of the file's bytes, typed by the person who
  put it there. A file whose bytes are not that digest is not shown.

**What a map says, and what it never says.** A row names a part of a rule, what it asks,
the records of ours that could be evidence for it, what those records do not show, and
what the customer does. A map of the second form (:data:`SCHEMA`) also says of each rule what
kind of text it is (:data:`KINDS`) and whom it binds, and of each part its own title and the
day it was read at its source, or that it was not. A map of the first form (:data:`SCHEMA_1`)
still loads, and is served as not saying these. A row with no record says so (``nothing_of_ours``). The form
refuses a row that hands out a verdict (:data:`VERDICT_WORDS`), and a row that names a
record and not what it leaves out. Until a lawyer is named in ``counsel``,
with the digest of the content they read, every answer carries :data:`DRAFT_NOTICE`. One
changed row changes that digest, and the map is a draft again.

**How a changed rule makes the map say so** (:func:`rule_state`). The state is worked out
on every read, from the file and today's date. Nothing here asks a publisher: a person
reads the rule and adds a reading to the file. The worst state of a rule stands:

``out_of_date``      a reading found another version or another text than the rows were
                     made against, or a change already adopted has reached its date
``not_checked``      the next reading is overdue, or a date to look at has passed since
                     the last one. If nobody looks, the date alone brings a rule here
``draft``            neither, and no lawyer has read this content
``read_by_counsel``  neither, and one has

Pure functions but for :func:`load`, which reads the one file once. No database, no
network, and nothing on a stop's path.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import threading
from datetime import date

from mythos_core import strict

SCHEMA = "mythos.rule-map/v2"
SCHEMA_1 = "mythos.rule-map/v1"
FILE_ENV = "ATHENA_RULE_MAP_FILE"
DIGEST_ENV = "ATHENA_RULE_MAP_SHA256"

MAX_FILE_BYTES = 1024 * 1024
#: Five regulators need twelve rules today: one text of each kind, and for each reader it binds.
MAX_RULES = 16
MAX_ROWS = 200
MAX_LISTED = 40
MAX_TEXT = 2000
#: A rule is read again within this many days of its last reading: a first figure, not a
#: measurement.
MAX_DAYS_BETWEEN_READINGS = 31

DRAFT_NOTICE = (
    "Draft. No lawyer has read it. It names records that could be evidence for a part of "
    "a rule. It does not say that anyone meets a rule."
)
NOTHING_OF_OURS = "Nothing of ours."

#: What a rule's text is, and how that is written.
KINDS = {
    "law": "Law: a statute",
    "rule": "Rule: a regulation with the force of law",
    "guidance": "Guidance: no regulation, and it binds only as said here",
}
NOT_SAID = "This map does not say what kind of text this is, or whom it binds."

OUT_OF_DATE = "out_of_date"
NOT_CHECKED = "not_checked"
DRAFT = "draft"
READ_BY_COUNSEL = "read_by_counsel"
#: Worst first.
STATES = (OUT_OF_DATE, NOT_CHECKED, DRAFT, READ_BY_COUNSEL)

#: What is on its way for a rule. Only an adopted change alters a rule by its date alone.
ADOPTED = "adopted_not_in_force"
COMING_KINDS = ("proposed", ADOPTED, "suspended", "reported_only")

#: Words that hand out a verdict. Refused in a row's own words, allowed inside double
#: quotation marks, where a rule or a notice is speaking.
VERDICT_WORDS = (
    "meets", "satisfies", "satisfied", "complies", "compliant", "compliance", "covers", "covered",
    "fulfils", "fulfills", "passes", "certified", "guarantees", "guaranteed",
)
_VERDICT = re.compile(r"\b(?:" + "|".join(VERDICT_WORDS) + r")\b", re.IGNORECASE)
_QUOTED = re.compile(r'"[^"]*"')
_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")


class RuleMapUnreadable(Exception):
    """The map cannot be shown. ``code`` says why, ``where`` names the field."""

    def __init__(self, code: str, where: str, reason: str):
        super().__init__(f"{where}: {reason}")
        self.code, self.where, self.reason = code, where, reason


def _refuse(where: str, reason: str, code: str = "malformed"):
    raise RuleMapUnreadable(code, where, reason)


def _object(value, where: str, fields: tuple[str, ...]) -> dict:
    if not isinstance(value, dict) or set(value) != set(fields):
        _refuse(where, f"holds exactly these fields: {', '.join(fields)}")
    return value


def _list(value, where: str, most: int, *, least: int = 0) -> list:
    if not isinstance(value, list) or not least <= len(value) <= most:
        _refuse(where, f"is a list of {least} to {most}")
    return value


def _text(value, where: str, *, most: int = MAX_TEXT) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > most:
        _refuse(where, f"is a text of 1 to {most} characters")
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value):
        _refuse(where, "holds no control character")
    return value


def _own_words(value, where: str) -> str:
    """A text in our own words: no verdict outside a quotation."""
    text = _text(value, where)
    found = _VERDICT.search(_QUOTED.sub("", text))
    if found:
        _refuse(where, f"says {found.group(0)!r}, which hands out a verdict", "verdict")
    return text


def _date(value, where: str) -> date:
    try:
        if isinstance(value, str) and len(value) == 10:
            return date.fromisoformat(value)
    except ValueError:
        pass  # refused below, as any other text that is no date
    _refuse(where, "is a date, YYYY-MM-DD")


def _matching(value, where: str, pattern: re.Pattern, said: str) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        _refuse(where, f"is {said}")
    return value


def _coming(value, where: str) -> None:
    for i, item in enumerate(_list(value, where, MAX_LISTED)):
        at = f"{where}[{i}]"
        _object(item, at, ("kind", "of", "what", "address", "date"))
        if item["kind"] not in COMING_KINDS:
            _refuse(f"{at}.kind", f"is one of {', '.join(COMING_KINDS)}")
        if item["of"] not in ("this_rule", "neighbour"):
            _refuse(f"{at}.of", "is this_rule or neighbour")
        _text(item["what"], f"{at}.what")
        _text(item["address"], f"{at}.address")
        if item["date"] is not None:
            _date(item["date"], f"{at}.date")


def _reading(value: dict, where: str) -> None:
    """What a reading of a rule found, the first one or a later one."""
    _text(value["version"], f"{where}.version")
    _text(value["read_by"], f"{where}.read_by")
    if value["text_digest"] is not None:
        _matching(value["text_digest"], f"{where}.text_digest", _DIGEST, "sha256: and 64 hex digits, or null")
    read, again = _date(value["read_on"], f"{where}.read_on"), _date(value["read_again_by"], f"{where}.read_again_by")
    if not 0 < (again - read).days <= MAX_DAYS_BETWEEN_READINGS:
        _refuse(f"{where}.read_again_by", f"is 1 to {MAX_DAYS_BETWEEN_READINGS} days after read_on")
    _coming(value["coming"], f"{where}.coming")


_READING = ("read_on", "read_by", "version", "text_digest", "read_again_by", "coming")


def _rule(value, where: str, *, second: bool) -> str:
    _object(value, where, ("id", "name", "addresses", "in_force_since", *(("kind", "binds") if second else ()), *_READING))
    if second:
        if value["kind"] not in tuple(KINDS):
            _refuse(f"{where}.kind", f"is one of {', '.join(KINDS)}")
        _own_words(value["binds"], f"{where}.binds")
    _text(value["name"], f"{where}.name", most=200)
    _text(value["in_force_since"], f"{where}.in_force_since", most=300)
    for i, address in enumerate(_list(value["addresses"], f"{where}.addresses", MAX_LISTED, least=1)):
        _text(address, f"{where}.addresses[{i}]")
    _reading(value, where)
    return _matching(value["id"], f"{where}.id", _ID, "lower-case words joined by hyphens")


def _row(value, where: str, rules: set[str], *, second: bool) -> tuple[str, str]:
    _object(value, where, ("rule", "number", "asks", "nothing_of_ours", "records", "not_shown", "customer_does",
                           *(("title", "read_on") if second else ())))
    if second:
        _text(value["title"], f"{where}.title", most=300)
        if value["read_on"] is not None:
            _date(value["read_on"], f"{where}.read_on")
    if value["rule"] not in rules:
        _refuse(f"{where}.rule", "names a rule of this map")
    _text(value["number"], f"{where}.number", most=120)
    for field in ("asks", "customer_does"):
        _own_words(value[field], f"{where}.{field}")
    records = _list(value["records"], f"{where}.records", MAX_LISTED)
    for i, record in enumerate(records):
        at = f"{where}.records[{i}]"
        _object(record, at, ("what", "how_to_get_it", "source"))
        _own_words(record["what"], f"{at}.what")
        _own_words(record["how_to_get_it"], f"{at}.how_to_get_it")
        source = _object(record["source"], f"{at}.source", ("repository", "file", "line", "holds"))
        for field in ("repository", "file", "holds"):
            _text(source[field], f"{at}.source.{field}", most=300)
        if type(source["line"]) is not int or source["line"] < 1:
            _refuse(f"{at}.source.line", "is a line number")
    not_shown = _list(value["not_shown"], f"{where}.not_shown", MAX_LISTED)
    for i, one in enumerate(not_shown):
        _own_words(one, f"{where}.not_shown[{i}]")
    if value["nothing_of_ours"] is not (not records):
        _refuse(f"{where}.nothing_of_ours", "is true exactly when no record is named")
    if records and not not_shown:
        _refuse(f"{where}.not_shown", "says what the records named leave out")
    return value["rule"], value["number"]


def content_digest(document: dict) -> str:
    """The digest of what a lawyer reads: the rules as the rows were made
    against them, the rows, and the periods. Later readings are not part of it."""
    content = {field: document[field] for field in ("rules", "rows", "periods")}
    spelled = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(spelled.encode("utf-8")).hexdigest()


def parse(raw: bytes) -> dict:
    """The map ``raw`` holds, or :class:`RuleMapUnreadable`."""
    try:
        document = strict.loads(raw)
    except strict.StrictRefused as exc:
        raise RuleMapUnreadable("malformed", "the file", f"is not JSON with one reading ({exc.code})") from None
    _object(document, "the file", ("schema", "map_version", "supersedes", "written_on", "written_against", "counsel",
                                   "rules", "rows", "periods", "readings"))
    if document["schema"] not in (SCHEMA, SCHEMA_1):
        _refuse("schema", f"is {SCHEMA} or {SCHEMA_1}", "another_form")
    second = document["schema"] == SCHEMA
    if type(document["map_version"]) is not int or document["map_version"] < 1:
        _refuse("map_version", "is a whole number from 1")
    if document["supersedes"] is not None:
        _matching(document["supersedes"], "supersedes", _DIGEST, "sha256: and 64 hex digits, or null")
    _date(document["written_on"], "written_on")
    if not isinstance(document["written_against"], dict) or len(document["written_against"]) > MAX_LISTED:
        _refuse("written_against", "names each repository and its commit")
    for name, commit in document["written_against"].items():
        _text(name, "written_against", most=100)
        _matching(commit, f"written_against.{name}", _COMMIT, "a commit of 40 hex digits")

    ids = [_rule(rule, f"rules[{i}]", second=second) for i, rule in enumerate(_list(document["rules"], "rules", MAX_RULES, least=1))]
    if len(set(ids)) != len(ids):
        _refuse("rules", "names each rule once")
    rows = _list(document["rows"], "rows", MAX_ROWS, least=1)
    numbers = [_row(row, f"rows[{i}]", set(ids), second=second) for i, row in enumerate(rows)]
    if len(set(numbers)) != len(numbers):
        _refuse("rows", "gives each part of a rule one row")
    if set(ids) != {rule for rule, _number in numbers}:
        _refuse("rows", "has a row for every rule")
    for i, period in enumerate(_list(document["periods"], "periods", MAX_ROWS)):
        at = f"periods[{i}]"
        _object(period, at, ("rule", "number", "the_rule_says", "we_keep"))
        if period["rule"] not in ids:
            _refuse(f"{at}.rule", "names a rule of this map")
        _text(period["number"], f"{at}.number", most=120)
        _text(period["the_rule_says"], f"{at}.the_rule_says")
        _own_words(period["we_keep"], f"{at}.we_keep")
    began = {rule["id"]: _date(rule["read_on"], "rules") for rule in document["rules"]}
    for i, reading in enumerate(_list(document["readings"], "readings", MAX_ROWS)):
        at = f"readings[{i}]"
        _object(reading, at, ("rule", *_READING))
        if reading["rule"] not in ids:
            _refuse(f"{at}.rule", "names a rule of this map")
        _reading(reading, at)
        if _date(reading["read_on"], at) < began[reading["rule"]]:
            _refuse(f"{at}.read_on", "is no earlier than the reading the rows were made from")
    if document["counsel"] is not None:
        counsel = _object(document["counsel"], "counsel", ("name", "read_on", "content_digest"))
        _text(counsel["name"], "counsel.name", most=200)
        _date(counsel["read_on"], "counsel.read_on")
        if counsel["content_digest"] != content_digest(document):
            _refuse("counsel.content_digest", "is not this content's: what was read has changed since", "counsel_stale")
    return document


def _another(rule: dict, reading: dict) -> bool:
    """Whether ``reading`` found another rule than the rows were made against. A digest
    that was not taken on either side compares nothing; the version always does."""
    both = rule["text_digest"] is not None and reading["text_digest"] is not None
    return reading["version"] != rule["version"] or (both and reading["text_digest"] != rule["text_digest"])


def rule_state(document: dict, rule: dict, today: date) -> tuple[str, str]:
    """The state ``rule`` is in on ``today`` and the sentence that says why."""
    name = rule["name"]
    readings = [one for one in document["readings"] if one["rule"] == rule["id"]]
    for reading in readings:
        if _another(rule, reading):
            return OUT_OF_DATE, (
                f"OUT OF DATE. A reading of {reading['read_on']} found {name} changed: {reading['version']}. "
                f"These rows were made against {rule['version']}."
            )
    # One dated after today is not a reading anybody has made yet.
    made = [one for one in (rule, *readings) if date.fromisoformat(one["read_on"]) <= today]
    if not made:
        return NOT_CHECKED, f"The reading of {name} is dated after today, so nobody has checked this rule."
    last = max(made, key=lambda one: one["read_on"])
    for item in last["coming"]:
        if item["date"] is None or date.fromisoformat(item["date"]) > today:
            continue
        if item["kind"] == ADOPTED and item["of"] == "this_rule":
            return OUT_OF_DATE, f"OUT OF DATE since {item['date']}: {item['what']}"
        if last["read_on"] < item["date"]:
            return NOT_CHECKED, f"Nobody has checked {name} since {last['read_on']}, and {item['date']} has passed: {item['what']}"
    if today > date.fromisoformat(last["read_again_by"]):
        return NOT_CHECKED, f"Nobody has checked {name} since {last['read_on']}. It was to be read again by {last['read_again_by']}."
    if document["counsel"] is not None:
        counsel = document["counsel"]
        return READ_BY_COUNSEL, f"Read by {counsel['name']} on {counsel['read_on']}, against {rule['version']}."
    return DRAFT, f"As read on {last['read_on']}. No lawyer has read these rows."


def notice(states: list[str], document: dict) -> str:
    """What stands over the whole map. Anything short of every rule read by a lawyer, and
    none of them changed or overdue, is a draft."""
    if states and all(state == READ_BY_COUNSEL for state in states):
        counsel = document["counsel"]
        return (
            f"Read by {counsel['name']} on {counsel['read_on']}. It names records that could be evidence for a part "
            "of a rule. It does not say that anyone meets a rule."
        )
    return DRAFT_NOTICE


def _read_at_source(row: dict, document: dict) -> str | None:
    """Whether somebody opened this part at its source for this map; ``None`` where the map's
    form has no place for it."""
    if "read_on" not in row:
        return None
    if row["read_on"] is None:
        return f"Not checked at its source on {document['written_on']}."
    return f"Read at its source on {row['read_on']}."


def served(document: dict, digest: str, today: date) -> dict:
    """The map as an administrator reads it. Where a record stands in our source is kept
    out: it is for whoever checks the map, not for whoever reads it."""
    rules, states = [], {}
    for rule in document["rules"]:
        state, why = rule_state(document, rule, today)
        states[rule["id"]] = state
        readings = [one for one in document["readings"] if one["rule"] == rule["id"]]
        last = max((rule, *readings), key=lambda one: one["read_on"])
        rows = [row for row in document["rows"] if row["rule"] == rule["id"]]
        nothing = sum(row["nothing_of_ours"] for row in rows)
        rules.append({
            "id": rule["id"], "name": rule["name"], "kind": rule.get("kind"),
            "kind_says": KINDS.get(rule.get("kind"), NOT_SAID), "binds": rule.get("binds"), "addresses": rule["addresses"], "version": rule["version"],
            "in_force_since": rule["in_force_since"], "made_from_reading_of": rule["read_on"],
            "last_read_on": last["read_on"], "read_again_by": last["read_again_by"], "coming": last["coming"],
            "state": state, "why": why, "rows": len(rows), "rows_with_nothing_of_ours": nothing,
            "no_evidence": (
                f"We hold no record that could be evidence for any part of {rule['name']} listed here."
                if nothing == len(rows) else None
            ),
        })
    said = notice([one["state"] for one in rules], document)
    return {
        "switched_on": True,
        "notice": said,
        "map_version": document["map_version"],
        "digest": digest,
        "written_on": document["written_on"],
        "signed": False,
        "rules": rules,
        "rows": [
            {
                "rule": row["rule"], "number": row["number"], "title": row.get("title"),
                "read_at_source": _read_at_source(row, document), "asks": row["asks"],
                "nothing_of_ours": row["nothing_of_ours"],
                "records": [{"what": one["what"], "how_to_get_it": one["how_to_get_it"]} for one in row["records"]],
                "not_shown": row["not_shown"], "customer_does": row["customer_does"], "state": states[row["rule"]],
            }
            for row in document["rows"]
        ],
        "periods": [{**period, "state": states[period["rule"]]} for period in document["periods"]],
    }


_held_lock = threading.Lock()
_held: dict[tuple[str, str], dict] = {}


def read_file(path: str) -> bytes:
    """The bytes of the map at ``path``, or :class:`RuleMapUnreadable`. The path is not repeated."""
    try:
        # A plain file only: a pipe or a device could hold the reader for as long as it liked.
        if not stat.S_ISREG(os.stat(path).st_mode):
            _refuse("the file", "is not a plain file", "not_a_file")
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except (OSError, ValueError) as exc:
        raise RuleMapUnreadable("not_read", "the file", f"could not be read ({type(exc).__name__})") from None
    if len(raw) > MAX_FILE_BYTES:
        _refuse("the file", f"is over {MAX_FILE_BYTES} bytes", "too_large")
    return raw


def load() -> tuple[dict, str] | None:
    """The map this installation is switched on with and its digest, ``None`` when it is
    switched off, or :class:`RuleMapUnreadable`. A map once read whole is kept: its digest
    is fixed, so the same two variables can name no other."""
    path, digest = os.environ.get(FILE_ENV) or "", (os.environ.get(DIGEST_ENV) or "").strip().lower()
    if not path and not digest:
        return None
    if not path or not digest:
        _refuse("the switch", f"needs both {FILE_ENV} and {DIGEST_ENV}", "half_switched")
    digest = digest if digest.startswith("sha256:") else f"sha256:{digest}"
    with _held_lock:
        document = _held.get((path, digest))
    if document is None:
        raw = read_file(path)
        if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
            _refuse("the file", f"is not the one {DIGEST_ENV} names", "another_file")
        document = parse(raw)
        with _held_lock:
            _held.clear()
            _held[(path, digest)] = document
    return document, digest
