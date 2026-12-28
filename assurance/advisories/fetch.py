"""Bringing the public advisory files in: one address, asked by a schedule and by nobody else.

**Off as delivered.** Nothing is asked for unless ``ATHENA_ADVISORY_FETCH`` is ``on``.

The one address is :data:`ADDRESS`, an ecosystem's whole file in OSV's public bucket. The
request names an ecosystem and nothing else: no component, no version, no deployment and no
customer, so whoever answers learns only that somebody keeps a copy. It carries no credential,
follows no redirect and reads no proxy from the environment (:func:`safety.outbound.download`).
No setting, argument or row names another address: :func:`ask` is given an ecosystem of the
fixed list and never an address, and an answer that points elsewhere is a file that did not
arrive.

What arrives is written to disk as it comes, within the same bounds a file carried in by a
person is held to, read to its end, and taken in or refused by the same rules
(:func:`.holdings.take_in`). A file that did not arrive is recorded as refused,
``not_answered``, and the copy in force stays as it was.

It runs in the process of ``manage.py fetch_advisories`` and in no other: no page, no request
and no stop calls it, and no transaction is open while it waits.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator, Sequence
from typing import BinaryIO

import requests
from django.utils import timezone

from safety import outbound

from . import holdings, osv
from .models import AdvisoryCopy

logger = logging.getLogger(__name__)

SWITCH = "ATHENA_ADVISORY_FETCH"
#: The one address, with an ecosystem's name in it, as OSV's own documentation spells it
#: (google.github.io/osv.dev/data, "Per-ecosystem downloads", read on 28 December 2026).
#: No file has been fetched from it with this code yet.
ADDRESS = "https://storage.googleapis.com/osv-vulnerabilities/{ecosystem}/all.zip"
#: Connect and read, and the whole call, in seconds.
TIMEOUT = (10.0, 60.0)
TOTAL_SECONDS = 900.0


class SwitchedOff(Exception):
    """Fetching is off, and nothing was sent."""


def switched_on() -> bool:
    return os.environ.get(SWITCH, "").strip().lower() == "on"


def ask(ecosystem: str, into: BinaryIO, *, most: int) -> None:
    """Write the file of ``ecosystem`` to ``into``, or raise :class:`.osv.CopyRefused`."""
    if ecosystem not in osv.ECOSYSTEMS:
        raise ValueError("an ecosystem that is not read")
    try:
        status = outbound.download(ADDRESS.format(ecosystem=ecosystem), into, total=TOTAL_SECONDS, limit=most, timeout=TIMEOUT)
    except outbound.AnswerTooLarge:
        raise osv.CopyRefused("too_large") from None
    except requests.RequestException as exc:
        # The exception says a fixed message and its own class (safety.outbound).
        logger.warning("an advisory file did not arrive: %s", type(exc).__name__)
        raise holdings.NotAnswered() from None
    if status != 200:
        logger.warning("an advisory file did not arrive: the answer was %d", status)
        raise holdings.NotAnswered()


def fetch(ecosystems: Sequence[str] = tuple(osv.ECOSYSTEMS)) -> Iterator[AdvisoryCopy]:
    """Fetch and take in the file of each of ``ecosystems``, one after the other."""
    unknown = [one for one in ecosystems if one not in osv.ECOSYSTEMS]
    if unknown:
        raise ValueError("an ecosystem that is not read")
    if not switched_on():
        raise SwitchedOff(f"fetching is off: {SWITCH} is not on, and nothing was sent")
    holdings.directory()
    for ecosystem in ecosystems:
        yield holdings.take_in(
            lambda handle, most, named=ecosystem: ask(named, handle, most=most),
            ecosystem,
            fetched_at=timezone.now(),
            brought_by="fetch",
        )
