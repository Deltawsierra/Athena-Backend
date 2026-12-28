"""The fixed list of what the reading desk may read, in code.

An address the feeds of :mod:`assurance.economics.feeds` know is taken from their registry
and written nowhere twice. The five that are to read only stand here alone: their address and
their form were looked up once, on 28 December 2026, in what each publisher says of them. So
were those of the five listings at the end, for the watches (:mod:`.watches`) and the
collection of incidents: each was read once that day and had the form stated here. No
publisher's terms were judged: every source begins as not reviewed, which is no row at all,
and a review is a record a person makes (:func:`.desk.record_review`).

A source's lane is checked against that registry when the list is made (:func:`listed`), so a
label alone moves nothing:

- *straight in* only a feed whose figures a run or a customer's own estimate may already rest
  on. It is read by :func:`assurance.economics.feeds.fetch` and by nothing else;
- *proposal* and *to read only* never one of those.

Of insurers' changes one official listing was found: the filings Texas publishes as open data,
which hold a filing's name, number, days and state and not its wording. Left out: the filing
system most US states share (no open interface), standard forms (they belong to who wrote
them), and the largest private list of GDPR fines (its licence excludes commercial use).

To read only are the catalogue of holes that are being exploited (:mod:`.exploited`) and the
status histories of providers (:mod:`.outages`). Each is one answer, read whole or refused, and
kept as facts beside its record; no figure reads one. Left out, because no published
machine-readable history was confirmed: AWS and Azure.

To read only as well are four statements of published figures (:mod:`.published_figures`): two
price indices, what an hour of work costs by country, and the prices one provider states for AI
models. Their addresses were read once on 28 December 2026 and answered without a key. A person
takes a value over from what was read (:mod:`.outside_values`); no figure of a scenario reads one.
Of the providers looked at, only Microsoft states its prices in a form for programs. OpenAI and
Anthropic state theirs on pages for people, so a person types those in.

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

from . import exploited, outages, published_figures
from .models import LANES, PROPOSAL, READ_ONLY, STRAIGHT

#: When a round is proposed: 7 in the morning and 5 in the afternoon in US Eastern time,
#: named by its zone so that summer time is right.
PROPOSED_ZONE = "America/New_York"
PROPOSED_TIMES = (time(7, 0), time(17, 0))

#: How a listing is read: an RSS 2.0 channel, or a CSV export with a stated header.
RSS, CSV = "rss", "csv"
#: The forms that are one answer, read whole into facts.
WHOLE = (exploited.FORM, *outages.FORMS, *published_figures.FORMS)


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
    #: A status history: the names a deployment may declare its provider by.
    providers: tuple[str, ...] = ()


def _figures(feed: engine.FeedSource | None) -> bool:
    """Whether a run, or a customer's own estimate, may rest on ``feed``."""
    return feed is not None and feed.use != catalogs.CONTEXT


def listed(*sources: OutsideSource) -> tuple[OutsideSource, ...]:
    """``sources`` as a list the desk may read, or ``ValueError``: each key once, each address
    over TLS, and each lane one the feeds' own registry bears out."""
    if len({source.key for source in sources}) != len(sources):
        raise ValueError("a source is listed once")
    for source in sources:
        if source.form in WHOLE and source.lane != READ_ONLY:
            raise ValueError(f"{source.key}: what is kept as facts is to read only")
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


def _status(key: str, name: str, address: str, form: str, *providers: str, most_bytes: int = engine.MAX_RESPONSE_BYTES):
    """A provider's public status history: its own word, to read only."""
    return OutsideSource(
        key=key, name=name, address=address, publisher=providers[0], holds="the provider's own list of its outages",
        lane=READ_ONLY, changes="when the provider writes an entry", form=form, most_bytes=most_bytes, providers=providers,
    )


def _news(key: str, name: str, address: str, publisher: str, holds: str, changes: str) -> OutsideSource:
    """A publisher's own RSS listing that no feed knows, as proposals."""
    return OutsideSource(key=key, name=name, address=address, publisher=publisher, holds=holds, lane=PROPOSAL, changes=changes)


def _figures_of(key: str, name: str, address: str, publisher: str, holds: str, changes: str, form: str) -> OutsideSource:
    """A publisher's own figures, read whole, to read only."""
    return OutsideSource(
        key=key, name=name, address=address, publisher=publisher, holds=holds, lane=READ_ONLY, changes=changes, form=form)


_EUROSTAT = "https://ec.europa.eu/eurostat/api/dissemination/statistics/1.0/data/"
_TDI_COLUMNS = (
    "company_name", "received_date", "state_type_of_insurance", "state_subtype_of_insurance", "product_name", "serff_id",
    "effective_date_new_business", "effective_date_renewal", "status", "closed_type",
)
_TDI_ADDRESS = (
    "https://data.texas.gov/resource/ittv-5xew.csv?$select=" + ",".join(_TDI_COLUMNS)
    + "&$where=upper(product_name)%20like%20%27%25GENERATIVE%25%27"
    "%20or%20upper(product_name)%20like%20%27%25ARTIFICIAL%20INTEL%25%27&$order=received_date%20DESC&$limit=500"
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
    OutsideSource(
        key="cisa-known-exploited", name="Known exploited vulnerabilities",
        address="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        publisher="Cybersecurity and Infrastructure Security Agency (US)",
        holds="holes the agency knows to be exploited, by CVE number", lane=READ_ONLY,
        changes="on working days, when an entry is new or changed", form=exploited.FORM,
    ),
    _status(
        "openai-status", "OpenAI status history", "https://status.openai.com/api/v2/incidents.json", outages.STATUSPAGE,
        "OpenAI",
    ),
    _status(
        "claude-status", "Claude status history", "https://status.claude.com/api/v2/incidents.json", outages.STATUSPAGE,
        "Anthropic", "Claude",
    ),
    _status(
        "cloudflare-status", "Cloudflare status history", "https://www.cloudflarestatus.com/api/v2/incidents.json",
        outages.STATUSPAGE, "Cloudflare",
    ),
    _status(
        "google-cloud-status", "Google Cloud status history", "https://status.cloud.google.com/incidents.json",
        outages.GOOGLE, "Google Cloud", "Google Cloud Platform", "GCP", "Google Vertex AI", "Vertex AI",
        most_bytes=16 * 1024 * 1024,
    ),
    _figures_of(
        "eurostat-hicp-euro-area", "Consumer prices in the euro area", _EUROSTAT + "prc_hicp_minr?format=JSON&lang=EN&unit=I15"
        "&coicop18=TOTAL&geo=EA", "Eurostat", "the harmonised index of consumer prices, by month", "monthly",
        published_figures.HICP,
    ),
    _figures_of(
        "eurostat-hourly-labour-cost", "Cost of an hour of work by country", _EUROSTAT + "lc_lci_lev?format=JSON&lang=EN"
        "&unit=EUR&lcstruct=D1_D4_MD5&nace_r2=B-S_X_O&sinceTimePeriod=2020", "Eurostat",
        "what an hour of work costs an employer, by country and year, in euro", "yearly", published_figures.HOURLY,
    ),
    _figures_of(
        "bls-cpi-u", "US consumer prices, without a key", "https://api.bls.gov/publicAPI/v1/timeseries/data/CUUR0000SA0",
        "Bureau of Labor Statistics (US)", "the consumer price index of the last three years, by month", "monthly",
        published_figures.BLS_CPI,
    ),
    _figures_of(
        "azure-openai-prices", "Prices of OpenAI models at Microsoft Azure",
        "https://prices.azure.com/api/retail/prices?$filter=serviceName%20eq%20%27Foundry%20Models%27%20and%20"
        "armRegionName%20eq%20%27eastus%27%20and%20productName%20eq%20%27Azure%20OpenAI%20GPT5%27%20and%20"
        "contains(meterName,%20%271M%20Tokens%27)", "Microsoft",
        "what a million tokens cost by meter, in one region, before any discount", "when the provider changes a price",
        published_figures.AZURE,
    ),
    OutsideSource(
        key="tdi-ai-filings", name="Insurance filings in Texas that name AI", address=_TDI_ADDRESS,
        publisher="Texas Department of Insurance (US)",
        holds="property and casualty filings whose product name speaks of generative or artificial intelligence",
        lane=PROPOSAL, changes="daily", form=CSV, columns=_TDI_COLUMNS, identity=("serff_id", "company_name", "product_name"),
        dated="received_date",
    ),
    _news(
        "edpb-news", "Fines and decisions on personal data in the EU", "https://www.edpb.europa.eu/feed/news_en",
        "European Data Protection Board", "its news, with the national authorities' fines", "several times a month",
    ),
    _news(
        "federal-register-cyber-incident", "US rules that speak of a cyber incident",
        "https://www.federalregister.gov/api/v1/documents.rss?conditions%5Bterm%5D=%22cyber+incident%22"
        "&conditions%5Btype%5D%5B%5D=RULE&conditions%5Btype%5D%5B%5D=PRORULE",
        "Office of the Federal Register (US)", "rules and proposed rules of the last month", "on working days",
    ),
    _news(
        "eur-lex-parliament-council", "EU acts", "https://eur-lex.europa.eu/EN/display-feed.rss?rssId=162",
        "Publications Office of the European Union", "the newest acts of the Parliament and the Council, by title", "daily",
    ),
    _news(
        "ec-digital-strategy", "EU digital rules, news", "https://digital-strategy.ec.europa.eu/en/rss.xml",
        "European Commission", "news on the EU's rules for AI, data and online services", "several times a month",
    ),
)


def proposed_rounds(day: date) -> list[datetime] | None:
    """The proposed times of ``day`` in UTC, or ``None`` where this machine does not know the
    zone: an unknown is said, and not guessed from an offset."""
    try:
        zone = ZoneInfo(PROPOSED_ZONE)
    except ZoneInfoNotFoundError:
        return None
    return [datetime.combine(day, at, tzinfo=zone).astimezone(dt_timezone.utc) for at in PROPOSED_TIMES]
