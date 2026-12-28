"""The fixed list of what the reading desk may read, in code.

Every address here is one the feeds of :mod:`assurance.economics.feeds` already know: it is
taken from their registry and written nowhere twice. No page was fetched to fill the list,
and none of the publishers' terms was read: every source begins as not reviewed, which is no
row at all, and a review is a record a person makes (:func:`.desk.record_review`).

A source's lane is checked against that registry when the list is made (:func:`listed`), so a
label alone moves nothing:

- *straight in* only a feed whose figures a run or a customer's own estimate may already rest
  on. It is read by :func:`assurance.economics.feeds.fetch` and by nothing else;
- *proposal* and *to read only* never one of those.

No source is to read only yet: no address of news or of market data stands in this repository.

How many requests a source is sent in a day, and the limits of one reading, are this desk's
own. What a publisher allows is for the licence review to find out.

The two times a round is proposed for (:func:`proposed_rounds`) are a proposal. Nothing here
starts one.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, time
from datetime import timezone as dt_timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from assurance.economics import feeds
from assurance.economics.engine import catalogs
from assurance.economics.engine import feeds as engine

from .models import LANES, PROPOSAL, STRAIGHT

#: When a round is proposed: 7 in the morning and 5 in the afternoon in US Eastern time,
#: named by its zone so that summer time is right.
PROPOSED_ZONE = "America/New_York"
PROPOSED_TIMES = (time(7, 0), time(17, 0))

#: How a listing is read: an RSS 2.0 channel, or a CSV export with a stated header.
RSS, CSV = "rss", "csv"


@dataclass(frozen=True)
class OutsideSource:
    """One source: what it is, where it is read, on which lane, and within what limits. Its
    licence and its switch are not here: they are records."""

    key: str
    name: str
    address: str
    publisher: str
    holds: str
    lane: str
    #: How often the publisher changes it.
    changes: str
    #: The most requests the desk sends it in any 24 hours.
    requests_a_day: int = 4
    #: How long one reading may take in all, and how large its answer may be.
    most_seconds: float = 60.0
    most_bytes: int = engine.MAX_RESPONSE_BYTES
    #: How many items of a listing are kept from one answer, the newest first.
    most_items: int = 500
    #: How a listing is read; "" for a source that goes straight in.
    form: str = RSS
    #: A CSV listing's header and the columns that identify, date and link a line.
    columns: tuple[str, ...] = ()
    identity: tuple[str, ...] = ()
    dated: str = ""
    linked: str = ""


def _figures(feed: engine.FeedSource | None) -> bool:
    """Whether a run, or a customer's own estimate, may rest on ``feed``."""
    return feed is not None and feed.use != catalogs.CONTEXT


def listed(*sources: OutsideSource) -> tuple[OutsideSource, ...]:
    """``sources`` as a list the desk may read, or ``ValueError``: each key once, each address
    over TLS, and each lane one the feeds' own registry bears out."""
    if len({source.key for source in sources}) != len(sources):
        raise ValueError("a source is listed once")
    for source in sources:
        feed = feeds.known_source(source.key)
        if source.lane not in LANES or not source.address.startswith("https://"):
            raise ValueError(f"{source.key}: a lane of {LANES} and an https address")
        if (source.lane == STRAIGHT) != _figures(feed):
            raise ValueError(f"{source.key}: only a feed a figure may rest on goes straight in, and it goes nowhere else")
        if source.lane == STRAIGHT and source.address != feed.endpoint:
            raise ValueError(f"{source.key}: goes where its feed goes")
    return sources


def _official(key: str, name: str, publisher: str) -> OutsideSource:
    """A source that goes straight in: the feed ``key``, read as it is read today."""
    feed = feeds.known_source(key)
    pages = int(feed.config.get("max_pages", 1))
    catalog = key in catalogs.CATALOG_REGISTRY
    return OutsideSource(
        key=key, name=name, address=feed.endpoint, publisher=publisher, holds=feed.dataset, lane=STRAIGHT,
        changes=feed.cadence, requests_a_day=4 * pages, most_seconds=180.0 if catalog else 60.0,
        most_bytes=int(feed.config.get("max_bytes", engine.MAX_RESPONSE_BYTES)), form="",
    )


def _penalties(key: str, name: str, publisher: str) -> OutsideSource:
    """A regulator's own listing of what it enforced, as proposals."""
    feed = feeds.known_source(key)
    config = feed.config
    shared = {
        "key": key, "name": name, "address": feed.endpoint, "publisher": publisher, "holds": feed.dataset,
        "lane": PROPOSAL, "changes": feed.cadence,
    }
    if feed.adapter == "rss":
        return OutsideSource(**shared)
    identity = [config["record_id"], config["action"], config["date"], *config["respondent"], config["url"]]
    return OutsideSource(
        **shared, form=CSV, columns=tuple(config["header"]), identity=tuple(c for c in identity if c),
        dated=config["date"], linked=config["url"],
    )


SOURCES: tuple[OutsideSource, ...] = listed(
    _official("ecb-eur-reference-rates", "Euro reference rates", "European Central Bank"),
    _official("fed-h10-daily-rates", "H.10 exchange rates", "Federal Reserve Board (US)"),
    _official("fred-cpiaucsl", "US consumer prices", "Federal Reserve Bank of St. Louis"),
    _official("bls-ppi-final-demand", "US producer prices", "Bureau of Labor Statistics (US)"),
    _official("bls-ahe-total-private", "US hourly earnings", "Bureau of Labor Statistics (US)"),
    _official("aws-price-list-s3-us-east-1", "AWS storage prices", "Amazon Web Services"),
    _official("azure-retail-prices-site-recovery-eastus", "Azure recovery prices", "Microsoft"),
    _official("gcp-billing-catalog-cloud-storage", "Google Cloud storage prices", "Google"),
    _penalties("cfpb-enforcement-actions", "Consumer finance enforcement", "Consumer Financial Protection Bureau (US)"),
    _penalties("ftc-privacy-security-cases", "Privacy and security cases", "Federal Trade Commission (US)"),
    _penalties("sec-litigation-releases", "Litigation releases", "Securities and Exchange Commission (US)"),
    _penalties("hhs-ocr-hipaa-enforcement", "Health privacy enforcement", "HHS Office for Civil Rights (US)"),
    _penalties("occ-enforcement-actions", "National bank enforcement", "Office of the Comptroller of the Currency (US)"),
    _penalties("fdic-enforcement-orders", "Bank enforcement orders", "Federal Deposit Insurance Corporation (US)"),
    _penalties("frb-enforcement-actions", "Federal Reserve enforcement", "Federal Reserve Board (US)"),
)


def proposed_rounds(day: date) -> list[datetime] | None:
    """The proposed times of ``day`` in UTC, or ``None`` where this machine does not know the
    zone: an unknown is said, and not guessed from an offset."""
    try:
        zone = ZoneInfo(PROPOSED_ZONE)
    except ZoneInfoNotFoundError:
        return None
    return [datetime.combine(day, at, tzinfo=zone).astimezone(dt_timezone.utc) for at in PROPOSED_TIMES]
