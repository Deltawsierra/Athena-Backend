"""The record of what was heard, and its two writers.

:func:`hear` writes that a watcher of a deployment was heard at an instant of THIS service's clock.
It is called by the route a watcher calls, and by :func:`note`, which ``manage.py
note_who_was_watching`` runs every minute. ``note`` reads what had already arrived: the signed records
of :mod:`assurance.watched`, by the instant this service took each in, and the last poll of an engine,
for each deployment whose people named that engine (``engine:<its name>``). No record ties a poll to a
deployment, so where nobody named the engine its polls are written for none.

**No request that brings a record waits for this, and no poll does.** Nothing here is called while one is
answered, so a revocation that arrives, or an engine that asks for its stop orders, costs what it did.

**The size.** Instants no more than five minutes apart are one row, whose end moves forward; a row
begins at most once in each five minutes of the clock. So a watcher heard every minute costs one row
for as long as it is never silent, and none can cost more than 288 rows a day. A deployment has at most
:data:`WATCHERS_AT_MOST` watchers that call, and a row is deleted :data:`KEPT_DAYS` days after its end.

Each write is one short statement of its own. No lock is held between two of them."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator
from datetime import datetime, timedelta

import requests
from django.apps import apps
from django.db.models import Max, Q
from django.utils import timezone

from assurance import composition, identity_evidence, observed_effects
from assurance.watched import KINDS
from safety import outbound

from .models import HeardSpan, OwnSpan, WatchersExpected
from .spans import JOINED, Span, merged

KEPT_DAYS = 40
WATCHERS_AT_MOST = 20
ENGINE = "engine:"
#: The names of the kinds of record: written from the records, and by their own collector alone.
RECORD_KINDS = {kind: says for kind, says, _read in KINDS}

#: A span whose end is younger than this is not written again: the record is right to half a minute.
_NOT_AGAIN_WITHIN = timedelta(seconds=30)
#: How far back a run reads again, for a record whose transaction ended after the last run had read.
_READ_AGAIN = timedelta(minutes=10)
_ROWS_AT_ONCE = 2000
_ASK_SECONDS = 5


def own_kind(auth: object) -> str | None:
    """The one kind of record that ``request.auth`` may write, where it is a collector's credential."""
    if isinstance(auth, observed_effects.ObservedEffectServiceCredential):
        return "carried_out_action"
    if isinstance(auth, identity_evidence.ServiceCredential):
        return {identity_evidence.AUTHENTICATION: "sign_in", identity_evidence.DELEGATION: "right_given"}.get(auth.kind)
    return None


class TooManyWatchers(ValueError):
    """The deployment already has as many names as it may."""


def hear(deployment_id: int, watcher: str, first: datetime, last: datetime | None = None) -> None:
    """``watcher`` was heard from ``first`` to ``last`` (one instant, where ``last`` is left out)."""
    of = HeardSpan._base_manager.filter(deployment_id=deployment_id, watcher=watcher)
    _span(of, HeardSpan(deployment_id=deployment_id, watcher=watcher), first, last or first)


def beat(deployment_id: int, watcher: str) -> datetime:
    """A watcher called: the instant, by this service's clock."""
    now = timezone.now()
    since = now - timedelta(days=KEPT_DAYS)
    called = HeardSpan.objects.filter(deployment_id=deployment_id, heard_until__gte=since).order_by()
    if watcher not in RECORD_KINDS and not called.filter(watcher=watcher).exists():
        called = called.exclude(watcher__in=RECORD_KINDS).exclude(watcher__startswith=ENGINE)
        if called.values("watcher").distinct().count() >= WATCHERS_AT_MOST:
            raise TooManyWatchers(f"{WATCHERS_AT_MOST} other watchers of this deployment called in the last {KEPT_DAYS} days")
    hear(deployment_id, watcher, now)
    return now


def _span(of, row, first: datetime, last: datetime) -> None:
    """Move the end of the row that ``first`` joins, or begin one. The statement that moves it says
    itself that it only moves forward, so of two at once the later end stands."""
    written = last - _NOT_AGAIN_WITHIN if first == last else last
    if of.filter(heard_from__lte=first, heard_until__gte=written).exists():
        return
    if of.filter(heard_from__lte=first, heard_until__gte=first - JOINED, heard_until__lt=last).update(heard_until=last):
        return
    row.heard_from, row.heard_until, row.slot = first, last, int(first.timestamp() // JOINED.total_seconds())
    type(row).objects.bulk_create([row], ignore_conflicts=True)
    # Where another had begun the row of these five minutes a moment before, that one is it.
    of.filter(slot=row.slot, heard_until__lt=last).update(heard_until=last)


# --------------------------------------------------------------------------- the command


def note(ask: str = "") -> dict:
    """One run of the command: ask this service whether it answers, where ``ask`` is its address, write
    who was heard since the last run, and delete what is too old. What it did, in counts."""
    now = timezone.now()
    oldest = now - timedelta(days=KEPT_DAYS)
    own = OwnSpan._base_manager
    if ask:
        what = OwnSpan.ANSWERED if _answers(ask) else OwnSpan.SILENT
        _span(own.filter(what=what), OwnSpan(what=what), now, now)
    before = own.filter(what=OwnSpan.RAN).aggregate(at=Max("heard_until"))["at"]
    since = max(oldest, before - _READ_AGAIN) if before else oldest
    spans = 0
    for watcher, deployment_id, heard in _arrived(since):
        for first, last in heard:
            hear(deployment_id, watcher, first, last)
            spans += 1
    engines = _engines(oldest)
    # Last, and only when all of the above was read: until when the records were read is read from it.
    _span(own.filter(what=OwnSpan.RAN), OwnSpan(what=OwnSpan.RAN), now, now)
    old = Q(heard_until__lt=oldest)
    gone = HeardSpan._base_manager.filter(old).delete()[0] + own.filter(old).delete()[0]
    return {"spans": spans, "engines": engines, "deleted": gone, "answered": what == OwnSpan.ANSWERED if ask else None}


def _answers(address: str) -> bool:
    try:
        said = outbound.get(address, timeout=(_ASK_SECONDS, _ASK_SECONDS), total=_ASK_SECONDS, limit=64 * 1024)
    except requests.exceptions.RequestException:
        return False
    return said.status_code == 200


def _engines(oldest: datetime) -> int:
    """The last poll of each engine that the people of a deployment named."""
    newest = WatchersExpected.objects.order_by().values("deployment_id").annotate(newest=Max("id")).values("newest")
    wanted = [
        (deployment_id, one["watcher"])
        for deployment_id, watchers in WatchersExpected.objects.filter(id__in=newest).values_list("deployment_id", "watchers")
        for one in watchers if one["watcher"].startswith(ENGINE)
    ]
    polled = dict(
        apps.get_model("pentest", "PollingEngine").objects.filter(
            engine_id__in={watcher.removeprefix(ENGINE) for _, watcher in wanted}, last_polled_at__gte=oldest,
        ).values_list("engine_id", "last_polled_at")
    )
    heard = 0
    for deployment_id, watcher in wanted:
        at = polled.get(watcher.removeprefix(ENGINE))
        if at is not None:
            hear(deployment_id, watcher, at)
            heard += 1
    return heard


def _arrived(since: datetime) -> Iterator[tuple[str, int, list[Span]]]:
    """Which kind of record arrived for which deployment since ``since``, as joined spans, from the
    same rows :data:`assurance.watched.KINDS` counts."""
    outcome = ("WorkflowChainOutcome", "created_at", ("observer_engine", "outcome_id"))
    identity = ("IdentityEvidence", "recorded_at", ("kind",))
    yield from _of("gate_decision", since, (*outcome, lambda engine, number: engine == "achilles" and number is not None))
    yield from _of(
        "carried_out_action", since,
        (*outcome, lambda engine, number: engine == "achilles-effect" and number is not None),
        ("EffectReconciliationReceipt", "recorded_at", (), lambda: True),
    )
    yield from _of("sign_in", since, (*identity, lambda kind: kind == composition.EVIDENCE_AUTHENTICATION))
    yield from _of("right_given", since, (*identity, lambda kind: kind == composition.EVIDENCE_DELEGATION))
    yield from _of("assistant_test", since, ("AchillesScanResult", "recorded_at", (), lambda: True))
    yield from _of("retest", since, ("RetestCheck", "collected_at", (), lambda: True), deployment="finding__deployment_id")
    # A deployment keeps its last scan alone, so of two between two runs one is written.
    scans = apps.get_model("assurance", "Deployment").objects.filter(
        Q(last_complete_scan_at__gte=since) | Q(check_coverage_at__gte=since)
    ).order_by().values_list("pk", "last_complete_scan_at", "check_coverage_at")
    for pk, complete, coverage in scans:
        yield "site_scan", pk, merged(((at, at) for at in (complete, coverage) if at and at >= since), JOINED)


def _of(kind: str, since: datetime, *tables, deployment: str = "deployment_id") -> Iterator[tuple[str, int, list[Span]]]:
    """The arrivals of one kind. ``tables``: a model, its column of the arrival, further columns, and
    whether a row with those is of this kind.

    The newest rows are read first, by the key, and the reading ends where they are older than
    ``since``: no table has an index on when a row arrived. For the same reason the kind is asked of
    the row here and not in the statement, which for a kind that went quiet would read the whole table."""
    #: The first and the last instant in each minute, so that a busy hour is sixty entries.
    minutes: dict[int, dict[int, Span]] = defaultdict(dict)
    for model, arrived, columns, is_one in tables:
        rows, below = apps.get_model("assurance", model).objects.order_by("-pk"), None
        while True:
            page = rows if below is None else rows.filter(pk__lt=below)
            found = list(page.values_list("pk", deployment, arrived, *columns)[:_ROWS_AT_ONCE])
            for _pk, deployment_id, at, *holds in found:
                if at >= since and is_one(*holds):
                    minute = int(at.timestamp() // 60)
                    first, last = minutes[deployment_id].get(minute, (at, at))
                    minutes[deployment_id][minute] = (min(first, at), max(last, at))
            if len(found) < _ROWS_AT_ONCE or found[-1][2] < since:
                break
            below = found[-1][0]
    for deployment_id, spans in minutes.items():
        yield kind, deployment_id, merged(spans.values(), JOINED)
