"""The last hours of each deployment: its state, which watchers were heard, and what waits for a person.

:func:`last_hours` answers for as many deployments as :data:`DEPLOYMENTS_AT_MOST` in one reading, and says so
where it left some out. It writes nothing of its own; the state is read as every other page reads it
(:func:`assurance.decision.current_decision`).

**Three silences, never one word** (:mod:`.spans`). ``not_heard``: a person had asked for this watcher and nothing
came for longer than asked. ``not_expected``: nobody had asked. ``service_not_running``: this service itself did
not answer. The last is known from one thing alone: ``manage.py note_who_was_watching --ask`` is a program of its own
that asks this service each minute. Where that did not run, or was given no address, nobody asked, and
``service_ran`` beside a silence says "not known": the watcher may have called while nobody was there to hear it."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

from django.db import DatabaseError
from django.db.models import Case, F, Max, Q, Value, When
from django.utils import timezone

from assurance.decision import current_decision
from assurance.models import DecisionTransition, Deployment
from assurance.revision import StaleDecisionRead

from . import spans, waits
from .heard import ENGINE, KEPT_DAYS, RECORD_KINDS
from .models import HeardSpan, OwnSpan, WatchersExpected
from .spans import BEGINNING, JOINED, Period, Piece, Span

HOURS, HOURS_AT_MOST = 24, 7 * 24
DEPLOYMENTS_AT_MOST = 100
#: The most rows of what was heard that one answer reads, newest first. What is older is not known.
ROWS_AT_MOST = 20_000
#: The most pieces shown of one watcher, and the most changes of state of one deployment, newest first.
PIECES_AT_MOST = 200
CHANGES_AT_MOST = 50

YES, NOT_KNOWN = "yes", "not_known"
ANSWERED, DID_NOT = OwnSpan.ANSWERED, OwnSpan.SILENT
#: How much of a silence may lie beyond any answer of this service for it to be said to have run.
_UNASKED = timedelta(minutes=2)

WORDS = {
    spans.HEARD: "Heard, and as often as was asked where somebody asked.",
    spans.NOT_HEARD: "Nothing was heard for longer than was asked.",
    spans.NOT_DUE: "Nothing was heard, and nothing was overdue yet.",
    spans.NOT_EXPECTED: "Nothing was heard, and nobody had said that it should be. This is no gap.",
    spans.NOT_RUNNING: "This service itself did not answer when it was asked, so nobody could be heard.",
    spans.NOT_KNOWN: "This service has not read, or could not read, whether anything came.",
}
NOTE = (
    "Hearing a watcher proves that it was running then. It does not prove that it saw everything, and silence does not "
    "prove that nothing happened or that something did."
)
HOW_KNOWN = (
    "A program of its own asks this service each minute whether it answers. Where nobody asked, whether this service "
    "ran is not known."
)


def last_hours(deployments, hours: int = HOURS) -> dict:
    """``deployments``: the queryset of what the caller may read, with the head of each one's log
    (:func:`assurance.revision.logged_head`). ``hours`` back from now."""
    now = timezone.now()
    begin = now - timedelta(hours=hours)
    total = deployments.count()
    # The paused first, so that none of them is what a cut leaves out. A pause can stand in the log alone
    # (assurance.revision), so a row is first when either says it. Its state is read in force, below.
    pause = Deployment.Decision.PAUSED
    paused = Case(When(Q(decision=pause) | Q(logged_decision=pause), then=Value(0)), default=Value(1))
    rows = list(deployments.annotate(paused_first=paused).order_by("paused_first", "-updated_at", "-pk")[:DEPLOYMENTS_AT_MOST])
    left_out = max(0, total - len(rows))
    states = {row.pk: _state(row) for row in rows}
    changes, waiting = _changes(rows, states, begin), waits.of(states)
    own = _Own(begin, now)
    heard = _Heard([row.pk for row in rows], begin, now, own)
    return {
        "read_at": now.isoformat(), "from": begin.isoformat(), "until": now.isoformat(), "hours": hours,
        "service": {"pieces": own.shown(), "how_known": HOW_KNOWN},
        "deployments": [
            {
                "deployment": str(row.uuid), "name": row.name, "environment": row.environment,
                **changes[row.pk], **heard.of(row.pk), "waits": waiting[row.pk],
            }
            for row in rows
        ],
        "count": total, "at_most": DEPLOYMENTS_AT_MOST, "cut": left_out > 0,
        "cut_says": f"{left_out} more are not shown here. Ask for one of them by itself." if left_out else "",
        "words": WORDS, "waits_not_looked_at": list(waits.NOT_LOOKED_AT), "waits_says": waits.SAYS, "note": NOTE,
    }


def _state(row: Deployment) -> tuple[bool, str | None]:
    """Whether the state could be read, and the state: None where nothing was ever assessed."""
    try:
        return True, current_decision(row)
    except (DatabaseError, StaleDecisionRead):
        return False, None


def _changes(rows: list[Deployment], states: dict[int, tuple[bool, str | None]], begin: datetime) -> dict[int, dict]:
    log = DecisionTransition.objects.filter(deployment_id__in=list(states))
    since = {
        one.deployment_id: one for one in log.filter(revision=F("deployment__decision_revision")).only(
            "deployment_id", "to_decision", "created_at")
    }
    of: dict[int, list[DecisionTransition]] = defaultdict(list)
    most = CHANGES_AT_MOST * DEPLOYMENTS_AT_MOST
    window = list(log.filter(created_at__gte=begin).order_by("-created_at", "-pk")[: most + 1])
    for one in window[:most]:
        of[one.deployment_id].append(one)
    out = {}
    for row in rows:
        known, state = states[row.pk]
        newest = since.get(row.pk)
        at = newest.created_at if known and newest and (newest.to_decision or None) == state else None
        shown = of[row.pk][:CHANGES_AT_MOST]
        cut = len(of[row.pk]) > len(shown) or len(window) > most
        if of[row.pk]:
            first = None if cut else {"known": True, "decision": of[row.pk][-1].from_decision or None}
        else:
            first = {"known": True, "decision": state} if at and at < begin else None
        out[row.pk] = {
            "state": {
                "known": known, "decision": state, "label": _label(state) if known else "Not known",
                # None: no change is on record that says since when.
                "since": at.isoformat() if at else None,
            },
            "state_at_start": first or {"known": False, "decision": None},
            "changes": [
                {"at": one.created_at.isoformat(), "from": one.from_decision or None, "to": one.to_decision or None}
                for one in reversed(shown)
            ],
            "changes_cut": cut,
        }
    return out


def _label(state: str | None) -> str:
    return Deployment.Decision(state).label if state in Deployment.Decision.values else "Not assessed"


class _Own:
    """What is known of this service itself since the oldest row that is kept."""

    def __init__(self, begin: datetime, now: datetime):
        self.begin, self.now = begin, now
        rows: dict[str, list[Span]] = {OwnSpan.RAN: [], ANSWERED: [], DID_NOT: []}
        kept = OwnSpan.objects.filter(heard_until__gte=now - timedelta(days=KEPT_DAYS))
        for what, a, b in kept.order_by("-heard_until").values_list("what", "heard_from", "heard_until"):
            rows[what].append((a, b))
        self.ran = spans.merged(rows[OwnSpan.RAN], JOINED)
        self.down = [span for span in spans.merged(rows[DID_NOT]) if span[0] < span[1]]
        self.answered = self._to_now(spans.merged(rows[ANSWERED], JOINED))
        #: Until when the records that arrived were read. None: never.
        self.read_until = self.ran[-1][1] if self.ran else None

    def _to_now(self, rows: list[Span]) -> list[Span]:
        """The answer of the last minutes stands until the next question is due."""
        if rows and self.now - rows[-1][1] <= JOINED and not (self.down and self.down[-1][1] > rows[-1][1]):
            rows[-1] = (rows[-1][0], self.now)
        return rows

    def ran_during(self, a: datetime, b: datetime) -> str:
        return YES if spans.lasts(spans.outside(self.answered, a, b)) <= _UNASKED else NOT_KNOWN

    def shown(self) -> list[dict]:
        pieces = [Piece(DID_NOT, *span) for span in spans.inside(self.down, self.begin, self.now)]
        for span in spans.inside(self.answered, self.begin, self.now):
            pieces += [Piece(ANSWERED, *part) for part in spans.outside(self.down, *span)]
        known = spans.merged((piece.begin, piece.end) for piece in pieces)
        pieces += [Piece(NOT_KNOWN, *span) for span in spans.outside(known, self.begin, self.now)]
        return [_shown(piece) for piece in sorted(pieces, key=lambda piece: piece.begin)[-PIECES_AT_MOST:]]


class _Heard:
    """What was asked and what was heard of these deployments, read once for all of them."""

    def __init__(self, deployments: list[int], begin: datetime, now: datetime, own: _Own):
        self.begin, self.now, self.own = begin, now, own
        asked = WatchersExpected.objects.filter(deployment_id__in=deployments)
        before = asked.filter(said_at__lt=begin).order_by().values("deployment_id").annotate(newest=Max("id")).values("newest")
        self.asked: dict[int, list[WatchersExpected]] = defaultdict(list)
        for one in [*asked.filter(id__in=before), *asked.filter(said_at__gte=begin).order_by("id")]:
            self.asked[one.deployment_id].append(one)
        rows = HeardSpan.objects.filter(deployment_id__in=deployments)
        self.heard: dict[int, dict[str, list[Span]]] = defaultdict(lambda: defaultdict(list))
        found = list(
            rows.filter(heard_until__gte=begin).order_by("-heard_until")
            .values_list("deployment_id", "watcher", "heard_from", "heard_until")[: ROWS_AT_MOST + 1]
        )
        #: Before this instant the rows were too many to read. None: all were read.
        self.cut_before = found[-1][3] if len(found) > ROWS_AT_MOST else None
        for pk, watcher, a, b in found:
            self.heard[pk][watcher].append((a, b))
        earlier = rows.filter(heard_until__lt=begin).order_by().values("deployment_id", "watcher").annotate(at=Max("heard_until"))
        for pk, watcher, at in earlier.values_list("deployment_id", "watcher", "at"):
            self.heard[pk][watcher].append((at, at))

    def of(self, pk: int) -> dict:
        said, heard = self.asked[pk], self.heard[pk]
        now_asked = {one["watcher"]: one["every_minutes"] for one in (said[-1].watchers if said else [])}
        names = {one["watcher"] for row in said for one in row.watchers}
        names |= {name for name, rows in heard.items() if max(b for _, b in rows) >= self.begin}
        watchers, all_pieces = [], []
        for name in sorted(names):
            pieces = self._pieces(name, _periods(name, said, self.now), heard.get(name, []))
            all_pieces.append(pieces)
            last = max((b for _, b in heard.get(name, [])), default=None)
            watchers.append({
                "watcher": name, "says": _says(name), "expected_every_minutes": now_asked.get(name),
                # None: not once in the days that are kept.
                "last_heard_at": last.isoformat() if last else None,
                "now": pieces[-1].word, "pieces": self._shown(pieces), "pieces_cut": len(pieces) > PIECES_AT_MOST,
            })
        all_together = spans.together(all_pieces) or [Piece(spans.NOT_EXPECTED, self.begin, self.now)]
        return {
            "expected": None if not said else {"said_at": said[-1].said_at.isoformat(), "said_by": said[-1].said_by_name},
            "watchers": watchers,
            "together": self._shown(all_together), "together_cut": len(all_together) > PIECES_AT_MOST,
        }

    def _pieces(self, name: str, asked: list[Period], heard: list[Span]) -> list[Piece]:
        own, end, unread = self.own, self.now, []
        if name in RECORD_KINDS or name.startswith(ENGINE):
            # Read by the command and not as it arrives. What it did not read is not known; the
            # minute since its last run is no silence.
            if name.startswith(ENGINE):
                unread += spans.outside(own.ran, BEGINNING, self.now)
            elif own.read_until is None:
                unread.append((BEGINNING, self.now))
            elif self.now - own.read_until > JOINED:
                unread.append((own.read_until, self.now))
            if own.read_until is not None and self.now - own.read_until <= JOINED:
                end = max([own.read_until, *(b for _, b in heard)])
        if self.cut_before is not None:
            unread.append((BEGINNING, self.cut_before))
        pieces = spans.read(heard, asked, begin=self.begin, now=end, down=own.down, unread=spans.merged(unread))
        if end < self.now:
            word = pieces[-1].word
            if word == spans.HEARD and self.now - max(b for _, b in heard) > JOINED:
                word = spans.NOT_DUE if asked[-1].every else spans.NOT_EXPECTED
                pieces.append(Piece(word, end, self.now))
            else:
                pieces[-1] = Piece(word, pieces[-1].begin, self.now)
        return pieces

    def _shown(self, pieces: list[Piece]) -> list[dict]:
        return [
            {**_shown(piece), "service_ran": self.own.ran_during(piece.begin, piece.end)}
            if piece.word == spans.NOT_HEARD else _shown(piece)
            for piece in pieces[-PIECES_AT_MOST:]
        ]


def _shown(piece: Piece) -> dict:
    return {"state": piece.word, "from": piece.begin.isoformat(), "until": piece.end.isoformat()}


def _says(name: str) -> str:
    if name.startswith(ENGINE):
        return "an engine that asks this service for its commands"
    return RECORD_KINDS.get(name, "a watcher that calls this service")


def _periods(name: str, said: list[WatchersExpected], now: datetime) -> list[Period]:
    """What was asked of one watcher over all time, in periods that touch."""
    out = [Period(BEGINNING, said[0].said_at if said else now, None, BEGINNING)]
    for number, row in enumerate(said):
        end = said[number + 1].said_at if number + 1 < len(said) else now
        one = next((one for one in row.watchers if one["watcher"] == name), None)
        if one is None:
            out.append(Period(row.said_at, end, None, row.said_at))
        else:
            every = timedelta(minutes=one["every_minutes"])
            out.append(Period(row.said_at, end, every, datetime.fromisoformat(one["since"])))
    return out
