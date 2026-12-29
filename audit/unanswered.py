"""What the gateway does with a request it got no decision for, counted and said.

:class:`audit.middleware.DefenderMiddleware` asks the engine about every request that is not
a stop, and lets a request go on when it gets no decision. It wrote that to the log and
nowhere else: nobody who ran this backend could see how many requests had gone on unjudged,
of what kind, or for how long, and an answer that said neither yes nor no was counted as a
healthy one.

"No decision" is one thing here, with seven reasons (:data:`REASONS`). Every request that
goes on without one is counted, by the hour, by its reason and by the class
:mod:`safety.degraded` gives its route, and :func:`mark` says it in the answer to somebody
who is signed in. Beside it stands whether the request would have waited, had this gateway
been told to hold what it cannot judge: a request that changes something would, a read and an
assessment would not (:func:`would_wait`). Which requests are held is chosen by route, beforehand
(:mod:`audit.gateway_routes`), and none is until somebody has chosen it. A held one is counted
apart (:func:`hold`) and is in no count of what went on.

The delay is measured on every request that was put to the engine, from where the gateway takes it
up to where it has its answer or gives up. :meth:`Ledger.last_hour` says the middle and the worst of
the last hour, and on how many requests each rests.

A stop never reaches it: the gateway leads a stop past itself before it asks anything
(:mod:`safety.stops`), and no module of a stop imports this one
(``tests/test_a_request_without_a_decision_is_counted_and_said.py``). Nor does a way to a stop
(``safety.stops.WAYS_TO_A_STOP``: the sign-in and the reads that show what to stop): it is put
to the engine on a thread of its own and waits for no decision, so it is in no count here, and
what became of its question is in the log alone.

The counts are this process's own, in memory, for the last :data:`HOURS_KEPT` hours. Every
worker has its own, and a restart begins them again; the read says both.
"""

from __future__ import annotations

import math
import random
import threading
import time
from collections import Counter, deque
from collections.abc import Callable
from datetime import datetime, timezone

from django.http import JsonResponse

from safety import degraded
from safety.stops import view_name

#: The connection was never made, or it was cut before an answer began.
NO_ANSWER = "no_answer"
#: No whole answer by the gateway's deadline.
LATE = "late"
#: An HTTP status that is not 200.
ERROR_CODE = "error_code"
#: An answer that is not a decision: not JSON, not an object, too long, broken off, or one
#: whose engine says it inspected nothing of the request.
UNREADABLE = "unreadable"
#: An object that says neither yes nor no.
SAYS_NEITHER = "says_neither"
#: Every engine call this process may have under way at once was under way.
NO_FREE_CALL = "no_free_call"
#: The question could not be put: this gateway's own fault.
NOT_ASKED = "not_asked"

REASONS: tuple[str, ...] = (NO_ANSWER, LATE, ERROR_CODE, UNREADABLE, SAYS_NEITHER, NO_FREE_CALL, NOT_ASKED)

#: How the gateway's own words for a failure begin, and the reason each is. Words that begin
#: like none of these are about an answer that came and could not be used.
_BEGINS = (
    ("engine unreachable", NO_ANSWER),
    ("engine gave no decision within", LATE),
    ("engine refused the operator key", ERROR_CODE),
    ("engine returned HTTP", ERROR_CODE),
)

#: Changes by their class that never wait for a decision. Signing in is how a person reaches
#: a stop, so a silent engine must not stand before it: with a password, or by the identity
#: provider's statement, which is the one way in to an account whose password was removed.
NEVER_WAITS = frozenset({"token_obtain_pair", "accounts:provider-sign-in", "accounts:saml-start", "accounts:saml-sign-in"})

#: The class of a request whose path is no route of this backend.
NO_ROUTE = "no_route"

HOURS_KEPT = 48
DELAYS_KEPT = 2048
#: The delays kept of one minute for the middle of the last hour. Of a fuller minute a random
#: choice of so many is kept, and the longest always.
DELAYS_KEPT_A_MINUTE = 1000

#: What the answer to a request that went on unjudged carries, for somebody signed in.
HEADER = "X-Athena-Gateway"

_ALLOWS = frozenset({"allow", "throttle"})


class NoDecision:
    """What the gateway holds in place of a decision: why there is none. It is false, as the
    ``None`` it stands for was."""

    __slots__ = ("reason",)

    def __init__(self, reason: str) -> None:
        self.reason = reason

    def __bool__(self) -> bool:
        return False


def reason_of(problem: str) -> str:
    """The reason the gateway's words for a failed call come to."""
    return next((reason for begins, reason in _BEGINS if problem.startswith(begins)), UNREADABLE)


def says_yes_or_no(decision: dict, refusals) -> bool:
    """Whether an engine's answer decides anything: a word that refuses (``refusals``), or
    ``allow`` as a boolean, or an action that lets a request through. ``allow`` as anything
    but a boolean decides nothing, whatever the action beside it says."""
    action = str(decision.get("action", "")).strip().lower()
    if action in refusals:
        return True
    if "allow" in decision:
        return isinstance(decision["allow"], bool)
    return action in _ALLOWS


def would_wait(name: str | None, klass: str) -> bool:
    """Whether a request without a decision would wait, by its route's class alone."""
    return klass == degraded.EFFECT and name not in NEVER_WAITS


class _Minute:
    """The delays of one minute: how many were measured, the longest, and those kept."""

    __slots__ = ("measured", "longest", "kept")

    def __init__(self) -> None:
        self.measured, self.longest, self.kept = 0, 0.0, []

    def add(self, seconds: float) -> None:
        self.measured += 1
        self.longest = max(self.longest, seconds)
        if len(self.kept) < DELAYS_KEPT_A_MINUTE:
            self.kept.append(seconds)
        elif (place := random.randrange(self.measured)) < DELAYS_KEPT_A_MINUTE:  # noqa: S311 - a fair choice, no secret
            self.kept[place] = seconds


class Ledger:
    """The counts of one process. Its lock is held for a few additions and taken by nothing
    that serves a stop."""

    def __init__(self, clock=time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._since = clock()
        self._hour = 0
        self._went_on: dict[int, Counter] = {}
        self._asked: Counter = Counter()
        self._delays: deque[float] = deque(maxlen=DELAYS_KEPT)
        self._minutes: dict[int, _Minute] = {}
        self._held: dict[int, Counter] = {}
        #: Asks whether this gateway acts on a refusal or only watches, at each read: a person
        #: may have turned blocking off since. None before the gateway is built.
        self.blocks: Callable[[], bool] | None = None

    def asked(self, seconds: float) -> None:
        """One request was put to the engine, and that took ``seconds`` of its time."""
        with self._lock:
            self._asked[self._this_hour()] += 1
            self._delays.append(seconds)
            minute = int(self._clock() // 60)
            if minute not in self._minutes:
                for old in [m for m in self._minutes if m <= minute - 60]:
                    del self._minutes[old]
                self._minutes[minute] = _Minute()
            self._minutes[minute].add(seconds)

    def last_hour(self) -> dict:
        """What this gateway added to the requests of the last hour, in milliseconds: the middle
        one and the worst. None of either where nothing was measured."""
        with self._lock:
            now = int(self._clock() // 60)
            minutes = [(m.measured, m.longest, list(m.kept)) for at, m in self._minutes.items() if at > now - 60]
        measured = sum(count for count, _longest, _kept in minutes)
        # A fuller minute kept a part of its requests, so each kept one stands for as many as it should.
        weighed = sorted((seconds, count / len(kept)) for count, _longest, kept in minutes for seconds in kept)
        middle, reached = None, 0.0
        for seconds, weight in weighed:
            reached += weight
            if reached >= measured / 2:
                middle = seconds
                break
        return {
            "requests": measured, "middle_rests_on": len(weighed),
            "middle_ms": None if middle is None else round(middle * 1000, 2),
            "worst_ms": round(max(longest for _count, longest, _kept in minutes) * 1000, 2) if minutes else None,
            "reads": "measured" if minutes else "not known: no request was put to the engine in the last hour",
        }

    def held(self, reason: str, route: str, method: str) -> None:
        """One request without a decision is refused for now, as was chosen for its route."""
        with self._lock:
            self._held.setdefault(self._this_hour(), Counter())[(reason, route, method)] += 1

    def went_on(self, reason: str, klass: str, waits: bool) -> None:
        """One request goes on without a decision."""
        with self._lock:
            self._went_on.setdefault(self._this_hour(), Counter())[(reason, klass, waits)] += 1

    def _this_hour(self) -> int:
        """The hour now, with every hour that is kept no longer dropped at its first count."""
        hour = int(self._clock() // 3600)
        if hour != self._hour:
            self._hour = hour
            for kept in (self._went_on, self._asked, self._held):
                for old in [h for h in kept if h <= hour - HOURS_KEPT]:
                    del kept[old]
        return hour

    def read(self) -> dict:
        """The counts as the route serves them."""
        with self._lock:
            now, since = self._clock(), self._since
            hours = {hour: dict(counts) for hour, counts in self._went_on.items()}
            asked, delays = dict(self._asked), sorted(self._delays)
            held = {hour: dict(counts) for hour, counts in self._held.items()}
        oldest = int(now // 3600) - HOURS_KEPT
        rows = [
            {"hour": _iso(hour * 3600), "reason": reason, "operation_class": klass,
             "would_have_waited": waits, "requests": count}
            for hour, counts in sorted(hours.items(), reverse=True) if hour > oldest
            for (reason, klass, waits), count in sorted(counts.items())
        ]
        held_rows = [
            {"hour": _iso(hour * 3600), "reason": reason, "route": route, "method": method, "requests": count}
            for hour, counts in sorted(held.items(), reverse=True) if hour > oldest
            for (reason, route, method), count in sorted(counts.items())
        ]
        return {
            "counted_by": "this worker process alone; each worker has its own counts",
            "since": _iso(max(since, (oldest + 1) * 3600)),
            "read_at": _iso(now),
            "gateway": None if self.blocks is None else ("blocks" if self.blocks() else "watches"),
            "asked": sum(count for hour, count in asked.items() if hour > oldest),
            "went_on_without_a_decision": sum(row["requests"] for row in rows),
            "would_have_waited": sum(row["requests"] for row in rows if row["would_have_waited"]),
            "held": sum(row["requests"] for row in held_rows),
            "by_hour": rows,
            "held_by_hour": held_rows,
            "added_delay_ms": _delays_said(delays),
        }


def _iso(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).isoformat()


def _delays_said(ordered: list[float]) -> dict:
    """What asking the engine added to the last requests asked about. None before the first:
    a delay nobody measured is not zero."""
    def at(share: float) -> float | None:
        return round(ordered[math.ceil(share * len(ordered)) - 1] * 1000, 2) if ordered else None

    return {"requests": len(ordered), "half_within": at(0.5), "95_of_100_within": at(0.95), "longest": at(1.0)}


#: This process's counts.
LEDGER = Ledger()


def count(request, no_decision) -> str:
    """Count ``request``, which goes on without a decision, and return why there is none."""
    reason = getattr(no_decision, "reason", NOT_ASKED)
    name = view_name(request)
    klass = degraded.class_of(name, (request.method or "").upper()) or NO_ROUTE
    LEDGER.went_on(reason, klass, would_wait(name, klass))
    return reason


def hold(request, no_decision) -> JsonResponse:
    """Count ``request`` as held and refuse it for now. The answer says that nothing was done and
    when to send it again. It does not say that this gateway is blind: anybody may read it."""
    from .gateway_routes import RETRY_AFTER_SECONDS

    method = (request.method or "").upper()
    LEDGER.held(getattr(no_decision, "reason", NOT_ASKED), view_name(request) or NO_ROUTE, method)
    return JsonResponse(
        {"detail": "Not taken now. Nothing was done with this request. Send it again.", "code": "held_for_now"},
        status=503, headers={"Retry-After": str(RETRY_AFTER_SECONDS), "Cache-Control": "no-store"})


def mark(request, response, reason: str):
    """Say in ``response`` that its request was not judged, to somebody who is signed in. To
    nobody else: it would tell a stranger when this gateway is blind."""
    if getattr(getattr(request, "user", None), "is_authenticated", False):
        response[HEADER] = f"not-judged; reason={reason}"
    return response
