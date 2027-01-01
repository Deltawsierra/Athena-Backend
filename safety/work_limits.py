"""An allowance for costly work, set by the operator and counted before the work starts.

Some requests cost far more than others: a scan, a simulation, a printed report. The throttles
count requests, so a few dear ones pass where many cheap ones are refused. The operator writes
down what costly work may cost and how much of it may be done in a span of time, in the file
``ATHENA_LIMITS_FILE`` names::

    {"schema": "achilles.limits/1", "tenants": {"acme": {"limits": [
      {"id": "scans-an-hour", "actions": ["athena POST pentest:run_pentest_scan"],
       "per": ["tenant"], "window_s": 3600, "most": 40, "unit": "scan-units", "price": 4},
      {"id": "simulations-each", "actions": ["athena POST deployment-economics-scenario-simulate"],
       "per": ["caller"], "window_s": 3600, "most": 200000, "unit": "draws", "price": 1000,
       "size_at": "/action/arguments/draws", "price_at_most": 100000}]}}}

It is the gate's own file format, and may be the gate's own file. This service counts the
limits whose ``actions`` begin with ``athena``, each by its method and the name of its route,
one of :data:`COSTLY`. What else the file holds is the gate's.

* **Taken before the work, from every limit that covers it or from none.** ``tenant`` counts
  everybody together and ``caller`` each account apart, over every process of this service.
* **The operator sets the price, never the request.** It is ``price``, or ``price`` times the
  number ``size_at`` points to, rounded up, never below ``price`` and never above
  ``price_at_most``. It begins with ``/action/arguments/`` as the gate's do, and points from
  there into the request's body. A size that is missing or no number costs ``price_at_most``.
* **No span of** ``window_s`` **seconds holds more than** ``most``: the window before, this one
  and the new work are counted together.
* **What was taken stays taken**, when an answer is lost and when the work fails.

It watches first: a request over its allowance is served, logged and counted as over
(``manage.py work_limits`` shows both). With ``ATHENA_LIMITS_ENFORCE`` set to ``1`` it is
answered 429, with the limit's name, what was used, and when to ask again.

A count that cannot be read, and a file that cannot, are never read as zero. Watching, it is
logged and the request is served. Enforcing, costly work is answered 503 until it can be.

**No stop is counted, refused or asked about here.** The throttle that calls this lets every
stop (``safety.stops``) through before it looks at anything, and a limit that names a stop's
route is refused with the file it stands in. It ends no work that is running, and it does not
say who a caller is: an account, a program or an attacker.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import threading
import time
from dataclasses import dataclass

from django.db import transaction
from django.db.models import F
from rest_framework import exceptions, status

from . import stops

logger = logging.getLogger(__name__)

FILE_ENV, TENANT_ENV, ENFORCE_ENV = (
    "ATHENA_LIMITS_FILE", "ATHENA_LIMITS_TENANT", "ATHENA_LIMITS_ENFORCE",
)
SCHEMA = "achilles.limits/1"
OURS = "athena "
#: Where the gate's file has a request's arguments, and this service its body.
ARGUMENTS = "/action/arguments/"
#: The routes a limit may name: what costs this service, or an engine it drives, far more than
#: a page. A test holds each to a route that is served, is no stop and has the default throttle.
COSTLY = frozenset({
    "POST pentest:run_pentest_scan",
    "POST pentest:run_llm_pentest_scan",
    "GET pentest:download_scan_pdf",
    "GET pentest:download_scan_sarif",
    "POST pentest:resend_scan_email",
    "POST detection:defender-text-scan",
    "POST detection:defender-file-scan",
    "GET detection:cve-pdf",
    "POST deployment-economics-scenario-simulate",
    "POST deployment-economics-scenario-refresh",
    "POST deployment-economics-portfolio-simulate",
    "POST deployment-economics-mitigation-simulate",
    "POST deployment-economics-repairs-best",
    "GET deployment-economics-paths",
    "POST deployment-economics-measure-next",
    "GET deployment-economics-scenario-changes",
    "GET deployment-economics-report-board",
    "POST deployment-economics-forecasts",
})
TENANT, CALLER = "tenant", "caller"
MOST_BYTES = 1024 * 1024
MOST_LIMITS = 200
WINDOW_S = (60, 86_400)
#: The most one limit or one price may be: what a row can hold with room to add to.
MOST_UNITS = 10**15
#: The file is looked at again after this long, by the next request for costly work.
LOOK_AGAIN_S = 1.0

_OF_A_LIMIT = frozenset({
    "id", "actions", "per", "window_s", "most", "unit", "price", "size_at", "price_at_most",
})


class LimitsFileError(ValueError):
    """The file says something this service cannot hold anybody to."""


@dataclass(frozen=True)
class Limit:
    id: str
    actions: frozenset[str]
    per: str
    window_s: int
    most: int
    unit: str
    price: int
    size_at: str | None = None
    price_at_most: int | None = None

    def cost(self, request) -> int:
        """What one piece of work costs, by the operator's price alone."""
        if self.size_at is None:
            return self.price
        size = _number_at(request, self.size_at)
        if size is None:
            return self.price_at_most
        return min(self.price_at_most, max(self.price, math.ceil(self.price * size)))


def _number_at(request, pointer):
    """The number ``pointer`` names in the body of ``request``, or None: missing, no number, not
    finite, or a body that cannot be read."""
    try:
        found = request.data
        for part in pointer.removeprefix(ARGUMENTS).split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            found = found[int(part)] if isinstance(found, list) else found[part]
    except Exception:  # noqa: BLE001 - whatever is wrong with a size, the work costs the most
        return None
    if isinstance(found, bool) or not isinstance(found, int | float) or not math.isfinite(found):
        return None
    return found


# --------------------------------------------------------------------- the file
def _whole(raw, where, least=1, most=MOST_UNITS):
    if isinstance(raw, bool) or not isinstance(raw, int) or not least <= raw <= most:
        raise LimitsFileError(f"{where} must be a whole number from {least} to {most}")
    return raw


def _words(raw, where):
    if not isinstance(raw, str) or not raw.strip() or not raw.isprintable() or len(raw) > 200:
        raise LimitsFileError(f"{where} must be one line of text of at most 200 characters")
    return raw


def _limit(raw, where) -> Limit | None:
    """One limit, or None for one that is the gate's."""
    if not isinstance(raw, dict):
        raise LimitsFileError(f"{where} must be an object")
    actions = raw.get("actions")
    named = [a for a in actions if isinstance(a, str)] if isinstance(actions, list) else []
    ours = {a.removeprefix(OURS) for a in named if a.startswith(OURS)}
    if not ours:
        return None
    where = f"{where} ({raw.get('id')!r})"
    if len(ours) != len(actions):
        raise LimitsFileError(f"{where} names work of this service beside another's: write two limits")
    if unknown := sorted(set(raw) - _OF_A_LIMIT):
        raise LimitsFileError(f"{where} carries unknown field(s) {', '.join(unknown)}")
    if stopping := sorted(a for a in ours if a.split(" ", 1)[-1] in stops.EXEMPT_ROUTES):
        raise LimitsFileError(f"{where} names a stop's route ({', '.join(stopping)}): no stop is limited")
    if other := sorted(ours - COSTLY):
        raise LimitsFileError(f"{where} names {', '.join(other)}, which is no costly work of this service")
    if raw.get("per") not in ([TENANT], [CALLER]):
        raise LimitsFileError(f"{where}'s 'per' must be [{TENANT!r}] or [{CALLER!r}]")
    size_at, at_most = raw.get("size_at"), raw.get("price_at_most")
    price = _whole(raw.get("price"), f"{where}'s 'price'")
    if (size_at is None) != (at_most is None):
        raise LimitsFileError(f"{where} needs 'size_at' and 'price_at_most' together, or neither")
    if size_at is not None:
        if not _words(size_at, f"{where}'s 'size_at'").startswith(ARGUMENTS):
            raise LimitsFileError(f"{where}'s 'size_at' must begin with {ARGUMENTS!r}")
        _whole(at_most, f"{where}'s 'price_at_most'", least=price)
    return Limit(
        id=_words(raw.get("id"), f"{where}'s 'id'"),
        actions=frozenset(ours),
        per=raw["per"][0],
        window_s=_whole(raw.get("window_s"), f"{where}'s 'window_s'", *WINDOW_S),
        most=_whole(raw.get("most"), f"{where}'s 'most'"),
        unit=_words(raw.get("unit"), f"{where}'s 'unit'"),
        price=price,
        size_at=size_at,
        price_at_most=at_most,
    )


def _once(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise LimitsFileError("the limits file names one field twice")
    return found


def parse(raw: bytes, tenant: str | None = None) -> tuple[Limit, ...]:
    """The limits that are this service's, or :class:`LimitsFileError`: a file with one word
    nobody can be held to gives none, and never fewer than were written."""
    if len(raw) > MOST_BYTES:
        raise LimitsFileError(f"the limits file is larger than {MOST_BYTES} bytes")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_once)
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, LimitsFileError):
            raise
        raise LimitsFileError("the limits file is not JSON") from None
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise LimitsFileError(f"the limits file's 'schema' must be {SCHEMA!r}")
    tenants = document.get("tenants")
    if not isinstance(tenants, dict):
        raise LimitsFileError("the limits file's 'tenants' must be an object")
    if tenant is None:
        if len(tenants) != 1:
            raise LimitsFileError(f"the limits file names {len(tenants)} tenants: set {TENANT_ENV}")
        (tenant,) = tenants
    of_them = tenants.get(tenant)
    listed = of_them.get("limits", []) if isinstance(of_them, dict) else None
    if not isinstance(listed, list) or len(listed) > MOST_LIMITS:
        raise LimitsFileError(f"tenant {tenant!r} has no list of at most {MOST_LIMITS} 'limits'")
    ours = [limit for n, one in enumerate(listed) if (limit := _limit(one, f"limit {n}")) is not None]
    if len({limit.id for limit in ours}) != len(ours):
        raise LimitsFileError("the limits file names one limit id twice")
    return tuple(ours)


class LimitsFile:
    """The operator's file as it was last read. A change is in force within about a second."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._looked, self._stamp = -math.inf, None
        self._limits: tuple[Limit, ...] = ()
        self._why = ""

    def limits(self) -> tuple[Limit, ...]:
        """What is in force. Raises :class:`LimitsFileError` while the file cannot be read: which
        work it would hold is not known then."""
        path = os.environ.get(FILE_ENV, "").strip()
        if not path:
            return ()
        with self._lock:
            if time.monotonic() - self._looked >= LOOK_AGAIN_S:
                self._look(path)
                self._looked = time.monotonic()
            if self._why:
                raise LimitsFileError(self._why)
            return self._limits

    def _look(self, path) -> None:
        try:
            found = os.stat(path)
            stamp = (path, found.st_mtime_ns, found.st_size, found.st_ino, os.environ.get(TENANT_ENV))
            if stamp == self._stamp:
                return
            with open(path, "rb") as file:
                raw = file.read(MOST_BYTES + 1)
            self._limits, self._why = parse(raw, os.environ.get(TENANT_ENV) or None), ""
            logger.warning("work limits: %d limit(s) of this service in force", len(self._limits))
        except (OSError, LimitsFileError) as exc:
            why = str(exc) if isinstance(exc, LimitsFileError) else type(exc).__name__
            if why != self._why:
                logger.error("work limits: the limits file gives no limits: %s", why)
            self._why, stamp = why, None if isinstance(exc, OSError) else stamp
        self._stamp = stamp


FILE = LimitsFile()


# -------------------------------------------------------------------- the count
class Over(Exception):
    def __init__(self, limit: Limit, count: int, cost: int, wait: int | None) -> None:
        super().__init__(limit.id)
        self.limit, self.count, self.cost, self.wait = limit, count, cost, wait

    def said(self) -> dict:
        return {
            "id": self.limit.id, "per": [self.limit.per], "window_s": self.limit.window_s,
            "most": self.limit.most, "unit": self.limit.unit, "count": self.count,
            "requested": self.cost, "retry_after_s": self.wait,
        }


def _key(limit: Limit, who: str) -> str:
    return hashlib.sha256(f"{limit.id}\x00{limit.unit}\x00{limit.window_s}\x00{who}".encode()).hexdigest()


def _wait(limit: Limit, current: int, cost: int, now: float) -> int | None:
    """Seconds until this work would fit if nobody else took any; None if it never does."""
    if cost > limit.most:
        return None
    rest = limit.window_s - now % limit.window_s
    # From the next window this one is the window before, and from the one after it is gone.
    return math.ceil(rest if current + cost <= limit.most else rest + limit.window_s)


def _take(limit: Limit, who: str, cost: int, now: float, enforce: bool) -> Over | None:
    from .models import WorkTaken

    window, key = int(now // limit.window_s), _key(limit, who)
    rows = WorkTaken.objects.filter(key=key)

    def counted() -> tuple[int, int]:
        taken = dict(rows.filter(window__in=(window - 1, window)).values_list("window", "taken"))
        return taken.get(window - 1, 0), taken.get(window, 0)

    before, current = counted()
    if enforce and before + current + cost > limit.most:
        # Refused with a read and no write: a flood past the limit gives a stop nothing to wait for.
        return Over(limit, before + current, cost, _wait(limit, current, cost, now))
    WorkTaken.objects.bulk_create(
        [WorkTaken(key=key, limit=limit.id, who=who, window=window, until=(window + 2) * limit.window_s)],
        ignore_conflicts=True,
    )
    rows.filter(window=window).update(taken=F("taken") + cost)
    before, current = counted()  # again, after its own: that is what bounds a burst
    if before + current <= limit.most:
        return None
    if not enforce:
        rows.filter(window=window).update(over=F("over") + 1)
    return Over(limit, before + current - cost, cost, _wait(limit, current - cost, cost, now))


def take(request, action: str, caller) -> None:
    """Take the price of ``action`` from every limit that covers it, or from none of them and
    raise. Asked once for a request that is no stop, whose caller is known and may ask it."""
    if action not in COSTLY:
        return
    enforce = os.environ.get(ENFORCE_ENV, "").strip() == "1"
    try:
        covering = [limit for limit in FILE.limits() if action in limit.actions]
        now, over = time.time(), []
        if covering:
            with transaction.atomic():
                for limit in sorted(covering, key=lambda each: each.id):
                    who = "everybody" if limit.per == TENANT else f"account {caller.pk}"
                    if (found := _take(limit, who, limit.cost(request), now, enforce)) is not None:
                        over.append(found)
                        if enforce:
                            raise found  # and what the others had counted is not
    except Over as reached:
        logger.warning("work limits: refused %s by limit %r", action, reached.limit.id)
        raise WorkLimitReached(reached) from None
    except Exception as exc:  # noqa: BLE001 - whatever hides the count, it is never read as zero
        logger.exception("work limits: what %s may take could not be counted", action)
        if enforce:
            raise WorkNotCounted(exc) from None
        return
    for each in over:
        logger.warning(
            "work limits: %s would have been refused by limit %r (%d %s taken of %d, %d asked)",
            action, each.limit.id, each.count, each.limit.unit, each.limit.most, each.cost,
        )


class WorkLimitReached(exceptions.Throttled):
    """429, with the limit and when to ask again."""

    def __init__(self, over: Over) -> None:
        super().__init__(wait=over.wait)
        when = (
            "One piece of this work costs more than the limit allows: ask the operator."
            if over.wait is None else f"Ask again in {over.wait} s."
        )
        self.detail = {
            "detail": f"The operator's limit {over.limit.id!r} is reached: {over.count} of "
                      f"{over.limit.most} {over.limit.unit} are taken and this asks for {over.cost}. "
                      f"Nothing was started. {when}",
            "field": "limit",
            "limit": over.said(),
        }


class WorkNotCounted(exceptions.APIException):
    """503: how much was taken is not known."""

    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    #: DRF's exception handler sends this as Retry-After.
    wait = 5

    def __init__(self, exc: Exception) -> None:
        super().__init__()
        why = str(exc) if isinstance(exc, LimitsFileError) else "the count could not be read"
        self.detail = {
            "detail": f"How much costly work was done already is not known ({why}), so none is "
                      "started. Nothing was done. Ask again in 5 s.",
            "field": "limit",
            "label": "incomplete-evidence",
        }


def action_of(request) -> str:
    """How a limit names ``request``: its method and the name of its route."""
    return f"{request.method} {stops.view_name(request)}"
