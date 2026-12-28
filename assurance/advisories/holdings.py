"""The copies of public advisory files this installation holds, on disk and on record.

A copy is kept on disk under the digest of its bytes, in the directory named by the
environment variable ``ATHENA_ADVISORY_DIR``, and nowhere when that is not set
(:class:`NoDirectory`). No name from outside is ever part of a path. :func:`take_in` has a
file written beside the others within the reader's own bound, reads it to its end, and only
then gives it its name and records it; :func:`keep` does so for a file a person opened. Ended
at any point before that, it leaves the
copy in force as it was, and a half-written file that is never read.

**The copy in force** (:func:`in_force`) for an ecosystem is the whole one with the newest
news in it, not the one that arrived last: an older file carried in by mistake changes
nothing. A copy that is refused is recorded with why and takes nothing away. So is one that
holds under nine tenths of the records of the one in force (``fewer_records``), because a
file cut short upstream reads as advisories that are gone: a person who has looked says
``accept_fewer``.

Two copies are kept for each ecosystem. What is no longer named is removed once it is a day
old, so that a load running beside this one loses nothing.
"""

from __future__ import annotations

import logging
import os
import re
import tempfile
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import BinaryIO

from django.db import DatabaseError, transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from . import osv
from .models import AdvisoryCopy

logger = logging.getLogger(__name__)

DIRECTORY_VARIABLE = "ATHENA_ADVISORY_DIR"
#: Whole copies kept on disk for each ecosystem.
KEPT = 2
#: How old a file nothing names is before it is removed, in seconds.
FORGOTTEN_AFTER = 86_400
#: How far ahead of this machine's clock a record's last change may be. In force, a copy with
#: one further ahead would keep every later copy out until that day.
AHEAD = timedelta(days=1)
#: A new copy holds at least this share of the records of the one in force, in tenths.
AT_LEAST_TENTHS = 9
_KEPT_NAME = re.compile(r"[0-9a-f]{64}\.zip")
_INCOMING = "incoming-"
_CHUNK = 1024 * 1024

#: Why a copy is refused: the reader's reasons, and the ones that are about this holding.
REFUSALS = {
    **osv.REFUSALS,
    "not_answered": "the address did not answer with a file",
    "dated_ahead": "a record in the copy says it was changed after today, so nothing says how old the copy is",
    "undated": "no record in the copy says when it was changed, so nothing says how old it is",
    "fewer_records": "the copy holds under nine tenths of the records of the one in force; look at it first",
}


class NotAnswered(osv.CopyRefused):
    """The file never arrived, so there is nothing to read."""

    def __init__(self) -> None:
        Exception.__init__(self, REFUSALS["not_answered"])
        self.code = "not_answered"


class NoDirectory(Exception):
    """No directory for advisory copies is named, or it cannot be written in."""


def directory() -> Path:
    named = os.environ.get(DIRECTORY_VARIABLE, "").strip()
    if not named:
        raise NoDirectory(f"{DIRECTORY_VARIABLE} names no directory for advisory copies")
    path = Path(named)
    if not path.is_dir() or not os.access(path, os.W_OK | os.X_OK):
        raise NoDirectory(f"the directory {DIRECTORY_VARIABLE} names is not there, or cannot be written in")
    return path


def in_force(ecosystem: str) -> AdvisoryCopy | None:
    """The whole copy with the newest news in it, or None where none was ever read whole."""
    return _whole(ecosystem).first()


def _whole(ecosystem: str):
    rows = AdvisoryCopy.objects.filter(source=osv.SOURCE, ecosystem=ecosystem, state=AdvisoryCopy.WHOLE)
    return rows.order_by("-newest_change", "-id")


def path_of(copy: AdvisoryCopy) -> Path:
    """Where a whole copy's file is. Its name is the digest on record and nothing else."""
    name = f"{copy.sha256}.zip"
    if not _KEPT_NAME.fullmatch(name):
        raise ValueError("the copy on record has no digest a file could be kept under")
    return directory() / name


def keep(
    source: BinaryIO,
    ecosystem: str,
    *,
    fetched_at: datetime,
    brought_by: str,
    by_ref: str = "",
    accept_fewer: bool = False,
    limits: osv.Limits = osv.LIMITS,
) -> AdvisoryCopy:
    """Take in one OSV file for ``ecosystem`` that somebody has opened (:func:`take_in`)."""
    return take_in(
        lambda handle, most: _copy_within(source, handle, most),
        ecosystem,
        fetched_at=fetched_at,
        brought_by=brought_by,
        by_ref=by_ref,
        accept_fewer=accept_fewer,
        limits=limits,
    )


def take_in(
    fill: Callable[[BinaryIO, int], None],
    ecosystem: str,
    *,
    fetched_at: datetime,
    brought_by: str,
    by_ref: str = "",
    accept_fewer: bool = False,
    limits: osv.Limits = osv.LIMITS,
) -> AdvisoryCopy:
    """Take in one OSV file for ``ecosystem`` and record it: whole, or refused with why.
    ``fill`` writes the file it is handed, at most so many bytes, or raises
    :class:`.osv.CopyRefused`. Nothing is recorded, and nothing kept, when the directory
    cannot be used."""
    if ecosystem not in osv.ECOSYSTEMS:
        raise ValueError("an ecosystem that is not read")
    folder = directory()
    held = in_force(ecosystem)
    told = {"fetched_at": fetched_at, "brought_by": brought_by, "recorded_by_ref": by_ref}
    descriptor, incoming = tempfile.mkstemp(prefix=_INCOMING, suffix=".part", dir=folder)
    try:
        with os.fdopen(descriptor, "w+b") as handle:
            try:
                fill(handle, limits.file_bytes)
                read = osv.read_copy(handle, (), limits=limits)
            except osv.CopyRefused as refused:
                return _record(ecosystem, state=AdvisoryCopy.REFUSED, why=refused.code, **told)
            handle.flush()
            os.fsync(handle.fileno())
        found = {"sha256": read.sha256, "size": read.size, "records": read.records}
        if read.newest_change is None:
            return _record(ecosystem, state=AdvisoryCopy.REFUSED, why="undated", **found, **told)
        found["newest_change"] = parse_datetime(read.newest_change)
        if found["newest_change"] > timezone.now() + AHEAD:
            return _record(ecosystem, state=AdvisoryCopy.REFUSED, why="dated_ahead", **found, **told)
        if held is not None and not accept_fewer and read.records * 10 < held.records * AT_LEAST_TENTHS:
            return _record(ecosystem, state=AdvisoryCopy.REFUSED, why="fewer_records", **found, **told)
        os.replace(incoming, folder / f"{read.sha256}.zip")
        row = _record(ecosystem, state=AdvisoryCopy.WHOLE, **found, **told)
    finally:
        Path(incoming).unlink(missing_ok=True)
    try:
        forget(folder)
    except (OSError, DatabaseError):
        # The copy is kept and recorded, whatever becomes of the older ones.
        logger.warning("advisory copies that are no longer needed could not be removed", exc_info=True)
    return row


def _copy_within(source: BinaryIO, target: BinaryIO, most: int) -> None:
    left = most + 1
    while left > 0 and (chunk := source.read(min(_CHUNK, left))):
        target.write(chunk)
        left -= len(chunk)
    if left <= 0:
        raise osv.CopyRefused("too_large")


def _record(ecosystem: str, **columns) -> AdvisoryCopy:
    with transaction.atomic():
        return AdvisoryCopy.objects.create(source=osv.SOURCE, ecosystem=ecosystem, **columns)


def forget(folder: Path) -> int:
    """Remove the files in ``folder`` that this module wrote, that none of the kept copies
    names, and that are a day old. How many went. A file that will not go is said in the log
    and tried again next time."""
    kept = {
        f"{sha256}.zip"
        for ecosystem in osv.ECOSYSTEMS
        for sha256 in _whole(ecosystem).values_list("sha256", flat=True)[:KEPT]
    }
    before = time.time() - FORGOTTEN_AFTER
    gone = 0
    for path in folder.iterdir():
        ours = _KEPT_NAME.fullmatch(path.name) or (path.name.startswith(_INCOMING) and path.suffix == ".part")
        if not ours or path.name in kept:
            continue
        try:
            if path.stat().st_mtime < before:
                path.unlink()
                gone += 1
        except OSError:
            logger.warning("an advisory copy that is no longer needed was not removed", exc_info=True)
    return gone
