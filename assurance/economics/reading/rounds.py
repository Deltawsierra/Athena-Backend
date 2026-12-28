"""One round through the list, one source after another (:func:`run`).

**Each source by itself.** Whether it may be read is asked right before it
(:func:`.desk.standing`). It has its own time and its own size: every request goes through
the feeds' one way out (:class:`assurance.economics.feeds.OutboundTransport`) with what is
left of the source's time, and never more requests than the source has left that day. What it
came to is one line: ``read``, ``unchanged``, ``refused`` (nothing was sent) or ``failed``
(nothing of the answer was kept, unless the line says ``not_recorded``). Whatever goes wrong
with one, the next one is read.

**The lane is the way through the code.** A source that goes straight in is read by
:func:`assurance.economics.feeds.fetch`, which registers a version of it at trust tier
``unverified``, and its own rules decide what a run may use. A listing is read by
:func:`_listing`, which knows no such door: it writes :class:`.models.OutsideRecord` and
nothing else, as a proposal that waits or as something to read only. A source that is one
answer (:func:`_facts`: the exploited holes, a status history) is one record, and its facts
stand beside it.

**Append-only.** The same content again is a sighting of the record there is. An item the
publisher changed is a new record that follows the old one.

**One round at a time.** A round that has not ended keeps a second one from beginning
(:class:`RoundRunning`), until it lapses (:data:`ROUND_SECONDS` and a margin), so one whose
process was killed does not hold the desk for ever. A round past its time reads no further
source and says so for each.

**Near a stop.** No request is in flight inside a transaction, and many rows are written in
short transactions with gaps between them (:mod:`assurance.short_writes`), so a stop never
waits for a round. Nothing here schedules one.
"""

from __future__ import annotations

import email.utils
import hashlib
import json
import logging
import time
from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta
from datetime import time as clock
from datetime import timezone as dt_timezone

from django.db import DatabaseError, IntegrityError, transaction
from django.utils import timezone

from assurance.advisories import packing
from assurance.economics import feeds
from assurance.economics.engine import catalogs
from assurance.economics.engine import feeds as engine
from assurance.economics.engine.money import MoneyRefused
from assurance.short_writes import in_short_writes

from . import desk, exploited, outages, published_figures, text
from . import sources as listing
from .models import (
    ALLOWED,
    FAILED,
    PROPOSAL,
    READ,
    REFUSED,
    STRAIGHT,
    UNCHANGED,
    WAITING,
    OutsideContents,
    OutsideRecord,
    OutsideRound,
    OutsideRoundEnd,
    OutsideRoundLine,
    OutsideSighting,
)

logger = logging.getLogger(__name__)

#: How long a round goes on beginning with further sources, and how much longer it counts as
#: running at most: the longest a source may take, and what writing it may.
ROUND_SECONDS = 1800
MARGIN_SECONDS = 600


class RoundRunning(RuntimeError):
    """Another round has not ended."""


@dataclass
class _Found:
    """What one source came to, before it is written as a line."""

    outcome: str
    code: str = ""
    new: int = 0
    changed: int = 0
    seen_again: int = 0
    left_out: int = 0


class _Bounded:
    """The transport one source is read with: its time, its requests and its size, over the
    feeds' own transport. It keeps the digest of the bytes as they came, and their beginning."""

    def __init__(self, source: listing.OutsideSource, requests_left: int, inner=None):
        self.ends = time.monotonic() + source.most_seconds
        self.left = requests_left
        self.most_bytes = source.most_bytes
        self.inner = inner
        self.sent = self.read = 0
        self.beginning = b""
        self._digest = hashlib.sha256()

    @property
    def digest(self) -> str:
        return "sha256:" + self._digest.hexdigest() if self.read else ""

    def send(self, request: engine.FeedRequest, key: str) -> bytes:
        seconds = self.ends - time.monotonic()
        if seconds <= 0:
            raise feeds.TransportFailed("fetch_deadline_exceeded")
        if self.sent >= self.left:
            raise feeds.TransportFailed("feed_over_limit")
        self.sent += 1
        request = replace(request, max_bytes=min(request.max_bytes, self.most_bytes))
        raw = (self.inner or feeds.OutboundTransport(seconds)).send(request, key)
        if len(raw) > request.max_bytes:
            raise feeds.TransportFailed("response_too_large")
        self.read += 1
        self._digest.update(raw)
        self.beginning = self.beginning or raw[: 4 * text.EXTRACT_MAX]
        return raw


# -------------------------------------------------------------------- a round


def _begin(now: datetime) -> OutsideRound:
    last = OutsideRound.objects.order_by("-number").first()
    if last is not None and now < last.lapses_at and not OutsideRoundEnd.objects.filter(round=last).exists():
        raise RoundRunning(f"round {last.number} has not ended; it counts as running until {last.lapses_at.isoformat()}")
    row = OutsideRound(
        number=last.number + 1 if last else 1, begun_at=now,
        lapses_at=now + timedelta(seconds=ROUND_SECONDS + MARGIN_SECONDS),
    )
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RoundRunning("another round began at the same moment") from None
    return row


def run(transport=None) -> OutsideRound:
    """Go through the list once. ``transport`` is a test's: recorded answers in place of the
    network."""
    row = _begin(timezone.now())
    whole, without_line = False, 0
    try:
        for source in listing.SOURCES:
            without_line += not _one(row, source, transport)
        whole = True
    finally:
        OutsideRoundEnd(round=row, ended_at=timezone.now(), whole=whole, without_line=without_line).save()
    return row


def _one(row: OutsideRound, source: listing.OutsideSource, transport) -> bool:
    """Read ``source``, or say why not, and write its line. Whether the line was written."""
    begun, bounded = timezone.now(), None
    try:
        if begun >= row.begun_at + timedelta(seconds=ROUND_SECONDS):
            found = _Found(REFUSED, "round_out_of_time")
        else:
            now = desk.standing(source, begun)
            if now.reasons:
                found = _Found(REFUSED, now.reasons[0])
            else:
                bounded = _Bounded(source, now.requests_left, transport)
                read = _straight if source.lane == STRAIGHT else _facts if source.form in listing.WHOLE else _listing
                found = read(row, source, now.review, bounded)
    except feeds.TransportFailed as failed:
        found = _Found(FAILED, failed.code)
    except (engine.FeedRefused, MoneyRefused) as refused:
        found = _Found(FAILED, refused.code)
    except DatabaseError as error:
        logger.error("reading %s: the database did not take it (%s)", source.key, type(error).__name__)
        found = _Found(FAILED, "not_recorded")
    except Exception as error:  # noqa: BLE001 - whatever one source does, the next one is read
        # Its kind alone: an error's text can quote the answer.
        logger.error("reading %s: unexpected (%s)", source.key, type(error).__name__)
        found = _Found(FAILED, "unexpected")
    line = OutsideRoundLine(
        round=row, source_key=source.key, lane=source.lane, begun_at=begun, ended_at=timezone.now(),
        requests=bounded.sent if bounded else 0, answer_digest=bounded.digest if bounded else "",
        outcome=found.outcome, code=found.code, new=found.new, changed=found.changed,
        seen_again=found.seen_again, left_out=found.left_out,
    )
    try:
        line.save()
    except DatabaseError as error:
        logger.error("reading %s: its line was not written (%s)", source.key, type(error).__name__)
        return False
    return True


# ---------------------------------------------------------- what an item becomes


@dataclass(frozen=True)
class _Item:
    """One item as the publisher sent it: what names it, what it says, its date, its link."""

    identity: str
    says: str
    published_at: datetime | None = None
    link: str = ""
    #: The digest of what it says, where the answer has one of its own.
    digest: str = ""


def _sha256(*parts: str) -> str:
    whole = json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return "sha256:" + hashlib.sha256(whole).hexdigest()


def _keep(row, source, review, bounded, items, *, kept_as="") -> _Found:
    """Write what is new or changed among ``items``, and that the rest was seen again."""
    met: dict[str, _Item] = {}
    for item in items:
        met.setdefault(_sha256(item.identity), item)
    held: dict[str, tuple[int, str] | None] = dict.fromkeys(met)
    now_says = OutsideRecord.objects.filter(source_key=source.key).exclude(
        pk__in=OutsideRecord.objects.filter(source_key=source.key, follows__isnull=False).values("follows")
    )
    for pk, item_digest, content_digest in now_says.values_list("pk", "item_digest", "content_digest"):
        if item_digest in held:
            held[item_digest] = (pk, content_digest)
    records, sightings, changed = [], [], 0
    for item_digest, item in met.items():
        before = held[item_digest]
        content = item.digest or _sha256(item.says, item.link, item.published_at.isoformat() if item.published_at else "")
        if before is not None and before[1] == content:
            sightings.append(OutsideSighting(round=row, record_id=before[0]))
            continue
        changed += before is not None
        says, hidden = text.clean(item.says)
        link, hidden_in_link = text.clean(item.link)
        kept, cut = text.extract(says, review.extract_limit)
        records.append(OutsideRecord(
            round=row, source_key=source.key, lane=source.lane, address=source.address, read_at=timezone.now(),
            published_at=item.published_at, licence_state=ALLOWED, licence_review=review, answer_digest=bounded.digest,
            content_digest=content, item_digest=item_digest, link=link[: text.LINK_MAX], extract=kept, extract_cut=cut,
            invisible_removed=hidden + hidden_in_link, looks_like_instruction=text.looks_like_instruction(says),
            state=WAITING if source.lane == PROPOSAL else "", kept_as=kept_as,
            follows_id=before[0] if before else None,
        ))
    in_short_writes(records, OutsideRecord.objects.bulk_create)
    in_short_writes(sightings, OutsideSighting.objects.bulk_create)
    return _Found(
        READ if records else UNCHANGED, new=len(records) - changed, changed=changed, seen_again=len(sightings),
    )


# ------------------------------------------------------------------ straight in


def _straight(row, source, review, bounded) -> _Found:
    """An official source, read by the feeds' own fetch. The figures are the source version
    it registers; the record here says where they came from."""
    outcome = feeds.fetch(source.key, transport=bounded)
    if outcome.code is not None:
        return _Found(FAILED if bounded.sent else REFUSED, outcome.code)
    answer = _Item(
        identity=source.key, says=bounded.beginning.decode("utf-8", errors="ignore"), digest=outcome.payload_hash,
    )
    return _keep(row, source, review, bounded, [answer], kept_as=str(outcome.version.uuid))


# -------------------------------------------------- a proposal, or to read only


def _listing(row, source, review, bounded) -> _Found:
    """A listing, read whole or not at all: a proposal, or something to read only."""
    raw = bounded.send(engine.FeedRequest("GET", source.address, max_bytes=source.most_bytes), "")
    items = _csv_items(source, raw) if source.form == listing.CSV else _rss_items(raw)
    if not items:
        raise engine.FeedRefused("feed_empty")
    # The newest first; one with no date the desk can read is kept before any that has one.
    items.sort(key=lambda item: item.published_at or datetime.max.replace(tzinfo=dt_timezone.utc), reverse=True)
    kept = items[: source.most_items]
    found = _keep(row, source, review, bounded, kept)
    found.left_out = len(items) - found.new - found.changed - found.seen_again
    return found


def _facts(row, source, review, bounded) -> _Found:
    """One answer read whole into its facts, or refused whole. The facts are written after
    their record; a record that has none yet, because the database did not take them, gets
    them when the same answer is read again."""
    raw = bounded.send(engine.FeedRequest("GET", source.address, max_bytes=source.most_bytes), "")
    if source.form == exploited.FORM:
        facts = exploited.read(raw)
        made_at, total = datetime.fromisoformat(facts["made_at"]), len(facts["holes"])
        says = f"catalogue {facts['version']}, made {facts['made_at']}: {total} holes that are being exploited"
    elif source.form in published_figures.FORMS:
        facts = published_figures.read(source.form, raw)
        made_at = datetime.fromisoformat(facts["made_at"]) if facts["made_at"] else None
        total = len(facts["values"])
        says = f"{facts['name']}: {total} published figures"
    else:
        facts = outages.read(source.form, raw)
        made_at, total = None, len(facts["entries"])
        says = f"{total} entries, the oldest of {facts['entries'][-1]['began']}. {outages.OWN_WORD}"
    try:
        packed, digest = packing.pack(facts), packing.digest_of(facts)
    except packing.TooLarge:
        raise engine.FeedRefused("feed_over_limit", "more facts than one row holds") from None
    item = _Item(identity=source.key, says=says, published_at=made_at, digest=digest)
    found = _keep(row, source, review, bounded, [item])
    record = OutsideRecord.objects.filter(source_key=source.key).order_by("-id").first()
    if not OutsideContents.objects.filter(record=record).exists():
        OutsideContents(
            record=record, form=source.form, made_at=made_at, total=total, packed=packed, digest=digest
        ).save()
    return found


def _rss_items(raw: bytes) -> list[_Item]:
    return [
        _Item(
            identity=item["guid"] or item["link"] or item["title"],
            says=" | ".join(part for part in (item["title"], item["description"]) if part),
            published_at=_rss_date(item["pubDate"]),
            link=item["link"] or "",
        )
        for item in catalogs._rss_items(raw)
    ]


def _rss_date(stated: str | None) -> datetime | None:
    """The date as an instant, or ``None``: none stated, none that can be read, or one that
    names no offset."""
    try:
        read = email.utils.parsedate_to_datetime(stated or "")
        return read.astimezone(dt_timezone.utc) if read.tzinfo is not None else None
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def _day(stated: str, column: str) -> date:
    """A day as a CSV listing writes it: MM/DD/YYYY, or YYYY-MM-DD with a time or without."""
    try:
        return datetime.fromisoformat(stated).date()
    except ValueError:
        return catalogs._us_date(stated, column)


def _csv_items(source: listing.OutsideSource, raw: bytes) -> list[_Item]:
    header, *lines = engine._csv(raw)
    if tuple(header) != source.columns:
        raise engine.FeedRefused("feed_malformed")
    items = []
    for line in lines:
        if len(line) != len(header):
            raise engine.FeedRefused("feed_partial")
        cell = {name: value.strip() for name, value in zip(header, line, strict=True)}
        try:
            day = _day(cell[source.dated], source.dated)
        except engine.FeedRefused:
            day = None
        items.append(_Item(
            identity=json.dumps([cell[name] for name in source.identity]),
            says="; ".join(f"{name}: {value}" for name, value in cell.items() if value and name != source.linked),
            published_at=datetime.combine(day, clock(), tzinfo=dt_timezone.utc) if day else None,
            link=cell[source.linked] if source.linked else "",
        ))
    return items
