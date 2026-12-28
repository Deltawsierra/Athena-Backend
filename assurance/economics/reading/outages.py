"""Public status histories of providers, read from the two forms they are published in, and
what a window of one says: how often a year, and how long.

- ``statuspage``: ``api/v2/incidents.json`` of a Statuspage page, or of one that answers in
  the same form: the 50 newest entries. A time ``started_at`` is read where the form gives it, and
  ``created_at``, which is when the provider wrote the entry, where it does not.
- ``google_cloud``: ``incidents.json`` of Google Cloud's status page.

**A status page is the provider's own word** (:data:`OWN_WORD`), and every answer says so.
Of an entry are kept its id, the service it names, when it began and ended, whether it is
still open, and the provider's own word for how bad it was. An entry that names no service
is of the page as a whole. One whose end is not stated, or lies before its beginning, has no
known length, and is not guessed one.

**One outage** (:func:`outages`): overlapping entries of one service are one.

**The window** (:func:`joined`): an answer reaches back to its oldest entry, and that entry only
marks where the history begins: it is not counted. Answers that touch make one longer
history; a gap between two ends it. No rate is read from fewer than :data:`MIN_DAYS` days.

Pure: no Django, no database, no clock, no network.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta

from assurance.economics.engine.feeds import FeedRefused

from .exploited import line, loaded, moment

STATUSPAGE, GOOGLE = FORMS = ("statuspage", "google_cloud")
OWN_WORD = (
    "a status page is the provider's own word: the provider decides what it lists, when an entry begins and ends, "
    "and how bad it calls it"
)
MIN_DAYS = 90
MAX_ENTRIES = 20_000
#: The providers' words for an entry that took nothing away.
NO_OUTAGE = frozenset({"none", "maintenance", "SERVICE_INFORMATION", "AVAILABLE"})
_CLOSED = frozenset({"resolved", "postmortem", "completed"})


def _services(value: object, name: str) -> list[str]:
    if value is None:
        return []
    if type(value) is not list or len(value) > 1000 or any(type(one) is not dict for one in value):
        raise FeedRefused("feed_malformed", "the services an entry names are not a list")
    return sorted({line(one.get(name), "a service", 200) for one in value})


def _entry(key: object, services: list[str], began: datetime, ended: datetime | None, still: bool, bad: object) -> list[dict]:
    if ended is not None and ended < began:
        ended = None
    said = {
        "id": line(key, "an entry's id", 100), "began": began.isoformat(), "ended": ended.isoformat() if ended else None,
        "open": still, "bad": line(bad, "how bad an entry is", 60, blank_ok=True) or "not said",
    }
    return [{**said, "service": service} for service in services]


def _statuspage(whole: object) -> list[dict]:
    if type(whole) is not dict or type(whole.get("page")) is not dict or type(whole.get("incidents")) is not list:
        raise FeedRefused("feed_malformed", "no page with its incidents")
    page, entries = line(whole["page"].get("name"), "the page's name", 200), []
    for item in _items(whole["incidents"]):
        ended = item.get("resolved_at")
        entries += _entry(
            item.get("id"), _services(item.get("components"), "name") or [page],
            moment(item.get("started_at") or item.get("created_at"), "an entry's beginning"),
            None if ended is None else moment(ended, "an entry's end"),
            ended is None and item.get("status") not in _CLOSED, item.get("impact") or "",
        )
    return entries


def _google(whole: object) -> list[dict]:
    if type(whole) is not list:
        raise FeedRefused("feed_malformed", "no list of incidents")
    entries = []
    for item in _items(whole):
        ended = item.get("end") or None
        services = _services(item.get("affected_products"), "title")
        entries += _entry(
            item.get("id"), services or [line(item.get("service_name"), "service_name", 200)],
            moment(item.get("begin"), "an entry's beginning"), None if ended is None else moment(ended, "an entry's end"),
            ended is None, item.get("status_impact") or "",
        )
    return entries


def _items(items: list) -> list[dict]:
    if not items:
        raise FeedRefused("feed_empty")
    if len(items) > MAX_ENTRIES:
        raise FeedRefused("feed_over_limit", f"{len(items)} entries")
    if any(type(item) is not dict for item in items):
        raise FeedRefused("feed_malformed", "an entry is not an object")
    return items


def read(form: str, raw: bytes) -> dict:
    """The entries of ``raw``, the newest first."""
    entries = {STATUSPAGE: _statuspage, GOOGLE: _google}[form](loaded(raw))
    entries.sort(key=lambda one: (datetime.fromisoformat(one["began"]), one["id"], one["service"]), reverse=True)
    return {"entries": entries}


# ------------------------------------------------------------------- a window


def joined(answers: Iterable[tuple[datetime, Sequence[dict]]]) -> tuple[datetime, datetime, list[dict]] | None:
    """One history from ``answers`` (when each was last found so, and its entries), the newest
    first: from when, until when, and every entry as the newest answer that holds it says it."""
    since = until = None
    held: dict[str, list[dict]] = {}
    for read_at, entries in answers:
        first = min(datetime.fromisoformat(one["began"]) for one in entries)
        if since is None:
            since, until = first, read_at
        elif read_at < since:
            break
        since = min(since, first)
        met: dict[str, list[dict]] = {}
        for one in entries:
            met.setdefault(one["id"], []).append(one)
        held = {**met, **held}
    return None if since is None else (since, until, [one for entries in held.values() for one in entries])


def outages(entries: Iterable[dict], *, together: bool = False) -> list[dict]:
    """``entries`` as outages, the oldest first: those of one service that overlap are one, or
    those of every service, where ``together`` asks when any of them was away."""
    by_service: dict[str, list[dict]] = {}
    for one in entries:
        by_service.setdefault("" if together else one["service"], []).append(one)
    found = []
    for of_one in by_service.values():
        now = None
        for one in sorted(of_one, key=lambda one: datetime.fromisoformat(one["began"])):
            began = datetime.fromisoformat(one["began"])
            ended = datetime.fromisoformat(one["ended"]) if one["ended"] else None
            if now is not None and (now["open"] or began <= (now["ended"] or now["began"])):
                now["open"] = now["open"] or one["open"]
                now["ended"] = None if now["open"] else max((at for at in (now["ended"], ended) if at), default=None)
            else:
                now = {"services": set(), "began": began, "ended": ended, "open": one["open"], "bad": set(), "entries": set()}
                found.append(now)
            now["services"].add(one["service"])
            now["bad"].add(one["bad"])
            now["entries"].add(one["id"])
    for one in found:
        one.update({name: sorted(one[name]) for name in ("services", "bad", "entries")})
    return sorted(found, key=lambda one: (one["began"], one["services"]))


def days(since: datetime, until: datetime) -> float:
    return (until - since) / timedelta(days=1)


__all__ = ["FORMS", "GOOGLE", "MIN_DAYS", "NO_OUTAGE", "OWN_WORD", "STATUSPAGE", "days", "joined", "outages", "read"]
