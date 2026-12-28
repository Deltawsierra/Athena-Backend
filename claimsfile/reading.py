"""How a recorded claims file reads now, as one of the core's named states.

``current``, ``missing``, ``unreadable``, ``unsigned``, ``not_verified``, ``behind`` and
``product_file_moved``: the core decides which (``claims_file.reading_of``), and only
``current`` hands a file back. This module finds the row, holds it to what was recorded,
and turns a failure of its own into ``unreadable``, so a reader is answered and never
raised at, not even when the core's format cannot be loaded. No state but ``current`` lets a sentence cite a line, so none of them reads as
"nothing stands in the way".
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from contextlib import nullcontext
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from django.db import connection, transaction

from .keyring import KeyringUnreadable, configured_keyring
from .models import ClaimsFileVersion
from .recording import PRODUCT, head_of, stored_as_recorded
from .resolvers import fallen_lines

logger = logging.getLogger(__name__)

#: The reasons this service gives beside the core's. Each is of the state ``unreadable``.
RECORD_NOT_READ = "record_not_read"
NOT_AS_RECORDED = "not_as_recorded"
KEYRING_NOT_READ = "keyring_unreadable"


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True)
class NotRead:
    """The core's ``ClaimsFileReading``, field for field, for when the format that defines
    it cannot be loaded. Its state is only ever ``unreadable``."""

    state: str
    file: None
    digest: str | None
    reasons: tuple[str, ...]
    at: str | None = None
    fallen: Sequence[str] = ()
    projection_of: str | None = None
    entries_withheld: int = 0
    #: No field, as in the core, which works it out from the reasons: a format that
    #: cannot be loaded has no words for one.
    way_out = None


def _unreadable(reason: str, digest: str | None = None):
    try:
        from mythos_core.claims_file import ClaimsFileReading as Reading
    except Exception:  # noqa: BLE001 - whatever keeps the format from loading, a reader is answered
        Reading = NotRead
    return Reading("unreadable", None, digest, (reason,), _now())


def _reading(row: ClaimsFileVersion | None, at_least: int | None):
    """``row``'s reading, a ``ClaimsFileReading``. Its ``fallen`` names the lines that rest
    on an assurance claim that does not stand now: the core refuses a citation of each."""
    from mythos_core import claims_file as cf

    if row is None:
        return cf.reading_of(None, None, at=_now())
    try:
        keyring = configured_keyring()
    except KeyringUnreadable:
        return _unreadable(KEYRING_NOT_READ)
    product_digest = None
    if row.subject != PRODUCT:
        newest = ClaimsFileVersion.objects.filter(subject=PRODUCT).order_by("-version")
        product_digest = newest.values_list("digest", flat=True).first()
    reading = cf.reading_of(row.envelope, keyring, at=_now(), at_least=at_least, product_digest=product_digest)
    # A digest is given for an envelope that verified: only then is there anything the row
    # could differ from.
    if reading.digest is not None and not stored_as_recorded(row, reading.digest):
        return _unreadable(NOT_AS_RECORDED, reading.digest)
    if reading.file is None:
        return reading
    return replace(reading, fallen=fallen_lines(reading.file))


def _guarded(find):
    """``find()``'s row and reading, or no row and ``unreadable``. In a caller's
    transaction it reads inside a savepoint, so a failed statement leaves that one usable."""
    try:
        with transaction.atomic() if connection.in_atomic_block else nullcontext():
            return find()
    except Exception:
        logger.exception("a claims file could not be read; it reads as unreadable")
        return None, _unreadable(RECORD_NOT_READ)


def newest(subject: str, *, at_least: int | None = None):
    """The newest version's row and how it reads. ``(None, missing)`` when none is
    recorded. Never raises."""

    def find():
        row = head_of(subject)
        return row, _reading(row, at_least)

    return _guarded(find)


def numbered(subject: str, version: int):
    """Version ``version``'s row and how it reads: ``behind`` when a newer one is
    recorded. Never raises."""

    def find():
        row = ClaimsFileVersion.objects.filter(subject=subject, version=version).first()
        head = ClaimsFileVersion.objects.filter(subject=subject).order_by("-version")
        return row, _reading(row, head.values_list("version", flat=True).first())

    return _guarded(find)


def read_subject(subject: str, *, at_least: int | None = None):
    return newest(subject, at_least=at_least)[1]
