"""How one watcher's window reads: arithmetic on spans of time, and no database.

A span is a pair of instants. :func:`read` cuts a window into pieces that touch, each with one word:

- ``heard``: heard, at least as often as was asked, or heard where nothing was asked;
- ``not_heard``: silent for longer than was asked. It begins at the last instant heard;
- ``not_due``: silent, and not yet longer than was asked;
- ``not_expected``: silent, and nobody had said that it should be heard;
- ``service_not_running``: silent, while this service did not answer its own question;
- ``not_known``: this service had not read, or could not read, whether anything came.

The last two are left out when a silence is measured, so neither ever makes another piece
``not_heard``."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from typing import NamedTuple

HEARD, NOT_HEARD, NOT_DUE = "heard", "not_heard", "not_due"
NOT_EXPECTED, NOT_RUNNING, NOT_KNOWN = "not_expected", "service_not_running", "not_known"

#: Two instants no further apart than this are one span (:mod:`assurance.watching.heard`), so it is
#: also the shortest interval that can be asked for.
JOINED = timedelta(minutes=5)
#: How much later than asked a watcher may be before its silence counts.
GRACE = timedelta(minutes=1)
#: Which word stands when several watchers are read together, first one first.
_FIRST = (HEARD, NOT_KNOWN, NOT_HEARD, NOT_RUNNING, NOT_DUE, NOT_EXPECTED)

BEGINNING = datetime(1970, 1, 1, tzinfo=UTC)

Span = tuple[datetime, datetime]


class Period(NamedTuple):
    """What was asked of a watcher from ``begin`` to ``end``: heard every ``every`` since ``since``,
    or, where ``every`` is None, nothing."""

    begin: datetime
    end: datetime
    every: timedelta | None
    since: datetime


class Piece(NamedTuple):
    word: str
    begin: datetime
    end: datetime


def merged(spans: Iterable[Span], within: timedelta = timedelta(0)) -> list[Span]:
    """The spans in order, those no further apart than ``within`` as one."""
    out: list[Span] = []
    for begin, end in sorted(spans):
        if out and begin - out[-1][1] <= within:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((begin, end))
    return out


def inside(spans: Iterable[Span], begin: datetime, end: datetime) -> list[Span]:
    return [(max(a, begin), min(b, end)) for a, b in spans if max(a, begin) < min(b, end)]


def outside(spans: list[Span], begin: datetime, end: datetime) -> list[Span]:
    """What of ``begin`` to ``end`` none of ``spans`` (in order, apart) covers."""
    out, at = [], begin
    for a, b in inside(spans, begin, end):
        if a > at:
            out.append((at, a))
        at = max(at, b)
    return [*out, (at, end)] if at < end else out


def lasts(spans: Iterable[Span]) -> timedelta:
    return sum((b - a for a, b in spans), timedelta(0))


def read(
    heard: Iterable[Span], asked: list[Period], *, begin: datetime, now: datetime, down: list[Span], unread: list[Span],
) -> list[Piece]:
    """The pieces of ``begin`` to ``now``. ``heard`` holds the last span before ``begin`` too, where
    there is one. ``asked`` are periods that touch and end at ``now``. ``down``: this service did not
    answer. ``unread``: nobody looked whether anything came. Both in order and apart."""
    spans = merged(heard)
    unread = [span for one in unread for span in outside(down, *one)]
    out: list[Piece] = []
    last = BEGINNING
    for a, b in spans:
        out += _quiet(last, a, asked, down, unread, ended=last != BEGINNING)
        out.append(Piece(HEARD, a, b))
        last = b
    out += _quiet(last, now, asked, down, unread, ended=False)
    return _joined(out, begin, now)


def _quiet(a: datetime, b: datetime, asked: list[Period], down, unread, *, ended: bool) -> list[Piece]:
    """The pieces of the silence from ``a`` to ``b``. ``ended``: it was heard at both ends."""
    if not ended and a != BEGINNING and b - a <= JOINED and not inside(down, a, b):
        return [Piece(HEARD, a, b)]  # what was heard this moment ago stands: the record is right to five minutes
    out: list[Piece] = []
    for period in asked:
        begin, end = max(a, period.begin), min(b, period.end)
        if begin >= end:
            continue
        if period.every is None:
            out += [Piece(NOT_KNOWN, *span) for span in inside(unread, begin, end)]
            out += [Piece(NOT_EXPECTED, *span) for span in outside(unread, begin, end)]
            continue
        measured_from, longest = max(a, period.since), period.every + GRACE
        if ended and measured_from == a and end == b and b - a <= longest:
            out += [Piece(HEARD, begin, end)]
            continue
        left_out = sorted([*down, *unread])
        silent = lasts(outside(left_out, measured_from, end)) > longest
        out += [Piece(NOT_RUNNING, *span) for span in inside(down, begin, end)]
        out += [Piece(NOT_KNOWN, *span) for span in inside(unread, begin, end)]
        out += [Piece(NOT_HEARD if silent else NOT_DUE, *span) for span in outside(left_out, begin, end)]
    return out


def _joined(pieces: Iterable[Piece], begin: datetime, now: datetime) -> list[Piece]:
    """The pieces within the window, in order, neighbors of one word as one. An instant at which
    something was heard once stays, with no length."""
    out: list[Piece] = []
    for word, a, b in sorted(pieces, key=lambda piece: (piece.begin, piece.end)):
        if b < begin or a > now or (a < b and (b == begin or a == now)):
            continue
        a, b = max(a, begin), min(b, now)
        if out and out[-1].word == word and a <= out[-1].end:
            out[-1] = Piece(word, out[-1].begin, max(out[-1].end, b))
        else:
            out.append(Piece(word, a, b))
    return out


def together(watchers: list[list[Piece]]) -> list[Piece]:
    """The same window for all of them: ``heard`` where any was, and else the first word of
    :data:`_FIRST` that any of them has. Each list touches from end to end of one window."""
    if not watchers:
        return []
    cuts = sorted({at for pieces in watchers for piece in pieces for at in (piece.begin, piece.end)})
    at, out = [0] * len(watchers), []
    for a, b in pairwise(cuts):
        words = set()
        for number, pieces in enumerate(watchers):
            while pieces[at[number]].end <= a:
                at[number] += 1
            words.add(pieces[at[number]].word)
        out.append(Piece(next(word for word in _FIRST if word in words), a, b))
    return _joined(out, cuts[0], cuts[-1])
