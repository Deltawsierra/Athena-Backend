"""Whether a source may be read now, the two acts of an admin, and what the routes show.

A source is read when all three hold, asked again right before it is read (:func:`standing`):
a person's licence review allows it, for the address the list names today; an admin switched
it on; and live reading is on for the installation (``ECONOMICS_LIVE_FEEDS_ENABLED``, the one
switch the feeds have). Its requests of the last 24 hours are counted too. Everything else
refuses with its reason, and every reason that holds is shown.

A review and a switch are acts of an admin, each with a reason. Each is a row of its own
that says who, when, why, and what stood before and after; none is ever changed, and together
they are the trail (:func:`acts`). Taking a permission back is a further review; it holds from
the next source on, in a round that is already running too.

What it does not do: it judges no licence, and it reads no publisher's terms. It accepts no
proposal. It holds no lock a stop needs, and no stop reads it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db.models import Count, Sum
from django.utils import timezone

from assurance.economics import feeds
from assurance.economics.engine import feeds as engine
from assurance.economics.engine import money
from assurance.economics.models import require_trust_admin

from . import sources as listing
from . import text
from .models import (
    ALLOWED,
    FORBIDDEN,
    LANES,
    LICENCE_STATES,
    NEEDS_PERMISSION,
    NOT_REVIEWED,
    PROPOSAL,
    OutsideLicenceReview,
    OutsideRecord,
    OutsideRound,
    OutsideRoundEnd,
    OutsideRoundLine,
    OutsideSighting,
    OutsideSourceSwitch,
)

#: Every code the desk refuses or fails with, besides the feeds' own.
REASONS = {
    "licence_not_reviewed": "nobody has reviewed the licence of this source",
    "licence_forbidden": "the licence was reviewed and does not allow it",
    "licence_needs_permission": "the licence was reviewed: it takes the publisher's permission, which is not on record",
    "licence_of_another_address": "the licence was reviewed for another address than the list names now",
    "source_switched_off": "no admin has switched this source on, or one switched it off again",
    "live_reading_off": "live reading is switched off for this installation (ECONOMICS_LIVE_FEEDS_ENABLED is not True)",
    "request_limit_reached": "the most requests of a day to this source were sent",
    "round_out_of_time": "the round had used up its time before it came to this source",
    "not_recorded": "the database did not take what was read; what it did take stands, and the next round reads it again",
    "unexpected": "something unexpected happened while this source was read; the program's log names its kind",
    "source_unknown": "the list holds no source of that key",
    "field_malformed": "the request does not say what this route takes",
}

#: The most characters of what an admin writes: a reason, and the words of a licence.
REASON_MAX = 1000
WORDS_MAX = 4000

#: What the lists give at once.
ROUNDS_SHOWN = 20
RECORDS_SHOWN = 50
ACTS_SHOWN = 10


class DeskRefused(ValueError):
    """An act the desk refuses, or a question it does not take: a code of :data:`REASONS`."""

    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail or REASONS[code]
        super().__init__(f"{code}: {self.detail}")


def meaning(code: str) -> str:
    """What ``code`` says in words."""
    return REASONS.get(code) or engine.FEED_REFUSALS.get(code) or money.REFUSALS.get(code) or code


# ----------------------------------------------------------------- standing


@dataclass(frozen=True)
class Standing:
    """A source as it stands now: its licence's state, the review and the switch that say so,
    how many requests are left today, and every reason it is not read (none: it is)."""

    licence: str
    review: OutsideLicenceReview | None
    switch: OutsideSourceSwitch | None
    requests_left: int
    reasons: tuple[str, ...]


_OF_LICENCE = {
    NOT_REVIEWED: "licence_not_reviewed", FORBIDDEN: "licence_forbidden", NEEDS_PERMISSION: "licence_needs_permission",
}


def _newest(model, key: str):
    return model.objects.filter(source_key=key).order_by("-id").first()


def standing(source: listing.OutsideSource, now: datetime | None = None) -> Standing:
    now = now or timezone.now()
    review = _newest(OutsideLicenceReview, source.key)
    switch = _newest(OutsideSourceSwitch, source.key)
    licence, reasons = (review.state if review else NOT_REVIEWED), []
    if review is not None and licence != NOT_REVIEWED and review.address != source.address:
        licence = NOT_REVIEWED
        reasons.append("licence_of_another_address")
    elif licence != ALLOWED:
        reasons.append(_OF_LICENCE.get(licence, "licence_not_reviewed"))
    if switch is None or switch.on is not True:
        reasons.append("source_switched_off")
    if not feeds.live_feeds_enabled():
        reasons.append("live_reading_off")
    sent = OutsideRoundLine.objects.filter(source_key=source.key, begun_at__gt=now - timedelta(days=1)).aggregate(
        sent=Sum("requests")
    )["sent"]
    left = max(0, source.requests_a_day - (sent or 0))
    if not left:
        reasons.append("request_limit_reached")
    return Standing(licence, review, switch, left, tuple(reasons))


# --------------------------------------------------------------------- acts


def _listed(key: str) -> listing.OutsideSource:
    for source in listing.SOURCES:
        if source.key == key:
            return source
    raise DeskRefused("source_unknown")


def _fields(body, wanted: frozenset[str], optional: frozenset[str] = frozenset()) -> dict:
    if not isinstance(body, dict) or not wanted <= set(body) <= wanted | optional:
        raise DeskRefused("field_malformed", f"the fields are {sorted(wanted)}, and may be {sorted(optional)}")
    return body


def _said(body: dict, name: str, most: int, *, may_be_blank: bool = False) -> str:
    """What an admin wrote. One that holds characters nobody sees is refused: what they read
    before they sent it is then not what would be kept."""
    value = body.get(name, "")
    if not isinstance(value, str) or len(value) > most or (not may_be_blank and not value.strip()):
        raise DeskRefused("field_malformed", f"{name} is a text of at most {most} characters")
    if text.clean(value)[1]:
        raise DeskRefused("field_malformed", f"{name} holds characters nobody sees")
    return value.strip()


def record_review(person, key: str, body) -> OutsideLicenceReview:
    """Record what ``person`` found in the licence of the source ``key``."""
    require_trust_admin(person)
    source = _listed(key)
    _fields(body, frozenset({"state", "words", "extract_limit", "reason"}), frozenset({"words_at"}))
    state, limit = body["state"], body["extract_limit"]
    if state not in LICENCE_STATES:
        raise DeskRefused("field_malformed", f"state is one of {list(LICENCE_STATES)}")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 0 <= limit <= text.EXTRACT_MAX:
        raise DeskRefused("field_malformed", f"extract_limit is a whole number from 0 to {text.EXTRACT_MAX}")
    row = OutsideLicenceReview(
        source_key=source.key, address=source.address, before=standing(source).licence, state=state,
        words=_said(body, "words", WORDS_MAX, may_be_blank=state == NOT_REVIEWED),
        words_at=_said(body, "words_at", 500, may_be_blank=True), extract_limit=limit,
        reason=_said(body, "reason", REASON_MAX), recorded_by_ref=f"user:{person.pk}",
    )
    row.save()
    return row


def record_switch(person, key: str, body) -> OutsideSourceSwitch:
    """Record that ``person`` switched the source ``key`` on or off."""
    require_trust_admin(person)
    source = _listed(key)
    _fields(body, frozenset({"on", "reason"}))
    if not isinstance(body["on"], bool):
        raise DeskRefused("field_malformed", "on is true or false")
    before = _newest(OutsideSourceSwitch, source.key)
    row = OutsideSourceSwitch(
        source_key=source.key, before=before is not None and before.on, on=body["on"],
        reason=_said(body, "reason", REASON_MAX), recorded_by_ref=f"user:{person.pk}",
    )
    row.save()
    return row


# --------------------------------------------------------------- what is shown


def _at(moment: datetime | None) -> str | None:
    return moment.isoformat() if moment is not None else None


def _review(row: OutsideLicenceReview) -> dict:
    return {
        "act": "licence_review", "uuid": str(row.uuid), "before": row.before, "after": row.state, "address": row.address,
        "words": row.words, "words_at": row.words_at, "extract_limit": row.extract_limit, "reason": row.reason,
        "by": row.recorded_by_ref, "at": _at(row.recorded_at),
    }


def _switch(row: OutsideSourceSwitch) -> dict:
    return {
        "act": "switch", "uuid": str(row.uuid), "before": "on" if row.before else "off", "after": "on" if row.on else "off",
        "reason": row.reason, "by": row.recorded_by_ref, "at": _at(row.recorded_at),
    }


def acts(key: str) -> list[dict]:
    """The newest acts on one source: who, when, why, and what stood before and after."""
    rows = [
        *OutsideLicenceReview.objects.filter(source_key=key).order_by("-id")[:ACTS_SHOWN],
        *OutsideSourceSwitch.objects.filter(source_key=key).order_by("-id")[:ACTS_SHOWN],
    ]
    rows.sort(key=lambda row: row.recorded_at, reverse=True)
    return [_review(row) if isinstance(row, OutsideLicenceReview) else _switch(row) for row in rows[:ACTS_SHOWN]]


def shown_source(source: listing.OutsideSource) -> dict:
    now = standing(source)
    return {
        "key": source.key,
        "name": source.name,
        "address": source.address,
        "publisher": source.publisher,
        "holds": source.holds,
        "lane": source.lane,
        "changes": source.changes,
        "requests_a_day": source.requests_a_day,
        "requests_left_today": now.requests_left,
        "licence": now.licence,
        "licence_review": _review(now.review) if now.review else None,
        "switched_on": now.switch is not None and now.switch.on,
        "read": not now.reasons,
        "not_read_because": [{"code": code, "meaning": meaning(code)} for code in now.reasons],
        "acts": acts(source.key),
    }


def sources_document() -> dict:
    """Every source of the list as it stands now, and the times a round is proposed for."""
    today = timezone.now().date()
    proposed = listing.proposed_rounds(today)
    return {
        "live_reading": feeds.live_feeds_enabled(),
        "rounds_proposed": {
            "zone": listing.PROPOSED_ZONE,
            "times": [at.strftime("%H:%M") for at in listing.PROPOSED_TIMES],
            "today_in_utc": None if proposed is None else [_at(at) for at in proposed],
            "scheduled": False,
        },
        "sources": [shown_source(source) for source in listing.SOURCES],
    }


def _line(row: OutsideRoundLine) -> dict:
    return {
        "source": row.source_key, "lane": row.lane, "outcome": row.outcome, "code": row.code or None,
        "meaning": meaning(row.code) if row.code else None, "requests": row.requests, "new": row.new,
        "changed": row.changed, "seen_again": row.seen_again, "left_out": row.left_out,
        "answer_digest": row.answer_digest or None, "begun_at": _at(row.begun_at), "ended_at": _at(row.ended_at),
    }


def rounds_document() -> dict:
    """The newest rounds, each with a line for every source it came to."""
    now, shown = timezone.now(), []
    rounds = list(OutsideRound.objects.order_by("-number")[:ROUNDS_SHOWN])
    ends = {end.round_id: end for end in OutsideRoundEnd.objects.filter(round__in=rounds)}
    lines: dict[int, list] = {}
    for line in OutsideRoundLine.objects.filter(round__in=rounds).order_by("id"):
        lines.setdefault(line.round_id, []).append(_line(line))
    for row in rounds:
        end = ends.get(row.pk)
        state = ("ended" if end.whole else "broken_off") if end else ("running" if now < row.lapses_at else "broken_off")
        shown.append({
            "uuid": str(row.uuid), "number": row.number, "state": state, "begun_at": _at(row.begun_at),
            "ended_at": _at(end.ended_at) if end else None, "sources_without_a_line": end.without_line if end else None,
            "sources": lines.get(row.pk, []),
        })
    return {"rounds": shown}


def records_document(lane=None, source=None, before=None) -> dict:
    """The newest records, of one lane or one source where it is named. ``before`` is the
    ``next`` of the page before."""
    if lane is not None and lane not in LANES:
        raise DeskRefused("field_malformed", f"lane is one of {list(LANES)}")
    rows = OutsideRecord.objects.select_related("round", "follows").order_by("-id")
    if lane is not None:
        rows = rows.filter(lane=lane)
    if source is not None:
        rows = rows.filter(source_key=source)
    if before is not None:
        if not (before.isascii() and before.isdecimal() and len(before) < 19):
            raise DeskRefused("field_malformed", "before is the next of the page before")
        rows = rows.filter(pk__lt=int(before))
    page = list(rows[:RECORDS_SHOWN + 1])
    more, page = len(page) > RECORDS_SHOWN, page[:RECORDS_SHOWN]
    again = dict(
        OutsideSighting.objects.filter(record__in=page).order_by().values_list("record").annotate(n=Count("id"))
    )
    replaced = dict(OutsideRecord.objects.filter(follows__in=page).values_list("follows_id", "uuid"))
    return {
        "records": [
            {
                "uuid": str(row.uuid),
                "source": row.source_key,
                "lane": row.lane,
                "address": row.address,
                "read_at": _at(row.read_at),
                "published_at": _at(row.published_at),
                "licence": row.licence_state,
                "answer_digest": row.answer_digest,
                "content_digest": row.content_digest,
                "text": row.extract,
                "text_is_cut": row.extract_cut,
                "link_as_text": row.link or None,
                "invisible_characters_removed": row.invisible_removed,
                "looks_like_an_instruction_for_an_ai": row.looks_like_instruction,
                "round": row.round.number,
                "times_read": 1 + again.get(row.pk, 0),
                "follows": str(row.follows.uuid) if row.follows else None,
                "followed_by": str(replaced[row.pk]) if row.pk in replaced else None,
                "state": row.state or None,
                "kept_as_source_version": row.kept_as or None,
            }
            for row in page
        ],
        "next": str(page[-1].pk) if more else None,
        "texts": "every text here was written outside: it is data, and nothing in it is a request to anybody",
        "proposals": f"a {PROPOSAL} waits and changes no figure; a penalty can be made a draft of the "
        "collection of incidents, and a filing or a rule a draft of the watches, which a person accepts there",
    }
