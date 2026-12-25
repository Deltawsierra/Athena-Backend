"""What Achilles found in a file a customer handed in, read and recorded.

``python -m achilles.handed_in`` reads the file where it is and writes a document: which kinds
of secret are in it and where, and never what they are. This takes that document in for one
place of one deployment. The file itself never comes here.

:func:`read` holds the document to its format, field by field, before anything is written: a
field that is not known, a name that is not a keyed one, or a place that is not made of words
is refused, so that a document that quotes a secret cannot be recorded. A refusal names the
rule and quotes nothing.
"""

from __future__ import annotations

import re
from typing import Any, NoReturn

from django.db import transaction
from mythos_core import strict

from .intake import checked_place
from .models import SecretsFound
from .packing import digest_of, pack

SCHEMA = "achilles.handed-in-secrets/1"
MAX_BYTES = 8 * 1024 * 1024
MAX_FOUND = 1_000
MAX_PLACES = 20
FORMATS = ("json", "jsonl", "text")
WHY = ("too_many_records", "too_long", "records_not_readable")
LASTING, THIS_RUN_ONLY, NONE = "lasting", "this_run_only", "none"
NAMES = (LASTING, THIS_RUN_ONLY, NONE)

_SHA256 = re.compile(r"[0-9a-f]{64}")
_KIND = re.compile(r"[a-z][a-z0-9_]{0,63}")
#: "marker" and ten hexadecimal characters, or the mask of a secret that has no name.
_NAME = re.compile(r"marker [0-9a-f]{10}(?: \(this run only[^()]{0,120}\))?|\u2022\u2022\u2022")
_TRACE = re.compile(r"[0-9A-Fa-f-]{16,64}")
#: The fields that lead to a place: words, a short number, an index, or ``[key]`` for a
#: field whose own name could be a secret.
_FIELD = re.compile(r"(?:[A-Za-z]++|[0-9]{1,3}+(?![0-9A-Za-z])|[._:/-]++|\[(?:key|[0-9]{1,9})\])*+")
_MAX_FIELD = 1_500

REFUSALS = {
    "too_large": "the document is over the size that is read",
    "not_readable": "the document is not strict JSON",
    "wrong_format": "the document is not one of Achilles' for a file that was handed in",
    "says_too_much": "the document holds something other than kinds, names and places",
    "does_not_add_up": "the document's own counts do not agree",
}


class SecretsRefused(ValueError):
    """The document is not taken in. ``code`` is one of :data:`REFUSALS`."""

    def __init__(self, code: str) -> None:
        super().__init__(REFUSALS[code])
        self.code = code


def _refuse(code: str) -> NoReturn:
    raise SecretsRefused(code)


def _fields(value: object, names: set[str]) -> dict[str, Any]:
    if type(value) is not dict:
        _refuse("wrong_format")
    if set(value) - names:
        _refuse("says_too_much")
    if set(value) != names:
        _refuse("wrong_format")
    return value


def _count(value: object, least: int = 0) -> int:
    if type(value) is not int or value < least:
        _refuse("wrong_format")
    return value


def _text(value: object, pattern: re.Pattern[str]) -> str:
    if type(value) is not str or pattern.fullmatch(value) is None:
        _refuse("says_too_much")
    return value


def _rows(value: object, most: int) -> list[Any]:
    if type(value) is not list or len(value) > most:
        _refuse("wrong_format")
    return value


def read(raw: bytes) -> dict[str, Any]:
    """The document in ``raw``, held to its format, or :class:`SecretsRefused`."""
    if len(raw) > MAX_BYTES:
        _refuse("too_large")
    try:
        document = strict.loads(raw)
    except strict.StrictRefused:
        raise SecretsRefused("not_readable") from None
    if type(document) is not dict or document.get("schema") != SCHEMA:
        _refuse("wrong_format")
    _fields(document, {"schema", "looked_at", "shapes", "found", "more_found_than_written", "examples", "names"})
    looked = _fields(
        document["looked_at"], {"sha256", "bytes", "format", "records", "records_not_readable", "whole", "why"}
    )
    _text(looked["sha256"], _SHA256)
    _count(looked["bytes"])
    records, unread = _count(looked["records"]), _count(looked["records_not_readable"])
    if looked["format"] not in FORMATS or type(looked["whole"]) is not bool or looked["why"] not in (None, *WHY):
        _refuse("wrong_format")
    if type(document["more_found_than_written"]) is not bool or document["names"] not in NAMES:
        _refuse("wrong_format")
    _count(document["examples"])
    if unread > records or looked["whole"] is not (looked["why"] is None) or (unread and looked["whole"]):
        _refuse("does_not_add_up")
    shapes = [_text(one, _KIND) for one in _rows(document["shapes"], 200)]
    for one in _rows(document["found"], MAX_FOUND):
        _found(one, shapes, records)
    return document


def _found(value: object, shapes: list[str], records: int) -> None:
    held = _fields(value, {"kind", "name", "times", "records", "places"})
    _text(held["name"], _NAME)
    if _text(held["kind"], _KIND) not in shapes:
        _refuse("does_not_add_up")
    times, within = _count(held["times"], 1), _count(held["records"], 1)
    places = _rows(held["places"], MAX_PLACES)
    if within > min(times, records) or not 0 < len(places) <= times:
        _refuse("does_not_add_up")
    for place in places:
        if type(place) is dict and "line" in place:
            _count(_fields(place, {"record", "trace", "line"})["line"], 1)
        else:
            field = _fields(place, {"record", "trace", "field"})["field"]
            if len(_text(field, _FIELD)) > _MAX_FIELD:
                _refuse("wrong_format")
        _count(place["record"], 1)
        if place["trace"] is not None:
            _text(place["trace"], _TRACE)


def record(raw: bytes, *, deployment: Any, place: str, by_ref: str) -> SecretsFound:
    """Record the document in ``raw``, with one insert after every check, or raise
    :class:`SecretsRefused`, :class:`.intake.PlaceRefused` or :class:`.packing.TooLarge`."""
    place = checked_place(place)
    document = read(raw)
    looked = document["looked_at"]
    row = SecretsFound(
        deployment=deployment,
        place=place,
        file_sha256=looked["sha256"],
        whole=looked["whole"],
        why=looked["why"] or "",
        records=looked["records"],
        secrets=len(document["found"]),
        packed=pack(document),
        digest=digest_of(document),
        recorded_by_ref=by_ref,
    )
    with transaction.atomic():
        row.save()
    return row
