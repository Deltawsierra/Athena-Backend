"""Four publishers' own figures, each answer read whole or refused whole.

- :data:`HICP`: Eurostat's harmonised index of consumer prices for the euro area, by month;
- :data:`HOURLY`: Eurostat's cost of an hour of work, by country and year, in euro;
- :data:`BLS_CPI`: the consumer price index of the US Bureau of Labor Statistics, by month, with the
  year's average where the bureau gives one;
- :data:`AZURE`: what Microsoft Azure states a million tokens of a model cost, by its own meters.

:func:`read` gives the facts: ``holds`` (which kind of value), a name, when the publisher says it was
made, and ``values``. A number is kept as the text the publisher wrote it with. A value the publisher
marks as missing is left out and counted (``missing``); one it calls provisional says so. An answer
for another series, region or unit than the one asked for is refused, and so is one that says there
is a further page: half a list would read as a whole one.

Nothing is reckoned, converted or filled in here, and no figure of a scenario reads any of it: a
person takes a value over (:mod:`.outside_values`).

Pure: no Django, no database, no clock, no network.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from math import prod

from assurance.economics.engine.feeds import FeedRefused

from .exploited import line, loaded, moment

HICP, HOURLY, BLS_CPI, AZURE = (
    "eurostat_index",
    "eurostat_hourly",
    "bls_index",
    "azure_ai_price",
)
FORMS = (HICP, HOURLY, BLS_CPI, AZURE)
PRICE_INDEX, HOURLY_COST, AI_PRICE = "price_index", "hourly_cost", "ai_price"
BLS_SERIES = "CUUR0000SA0"
MOST_CELLS = 100_000
_MONTH = re.compile(r"[0-9]{4}-(0[1-9]|1[0-2])")
_YEAR = re.compile(r"[0-9]{4}")
_COUNTRY = re.compile(r"[A-Z]{2}")
#: Two countries that Eurostat codes otherwise than ISO 3166-1.
_ISO = {"EL": "GR", "UK": "GB"}


def _malformed(what: str) -> FeedRefused:
    return FeedRefused("feed_malformed", what)


def _number(value: object, what: str) -> str:
    """A number above nought as plain text."""
    if type(value) in (int, float, Decimal) or (
        type(value) is str and len(value) <= 30
    ):
        try:
            read = Decimal(str(value))
            if read.is_finite() and 0 < read < Decimal(10) ** 12:
                return format(read, "f")
        except InvalidOperation:
            pass
    raise FeedRefused("feed_value_malformed", f"{what} is no number above nought")


def _cells(whole: object) -> tuple[dict, list[tuple[dict[str, str], str, str]]]:
    """A JSON-stat dataset: its labels by dimension, and each cell as its codes, its number and its flag."""
    if (
        type(whole) is not dict
        or whole.get("class") != "dataset"
        or whole.get("source") != "ESTAT"
    ):
        raise _malformed("no dataset of Eurostat")
    names, size, dimension, values = (
        whole.get(key) for key in ("id", "size", "dimension", "value")
    )
    flags = whole.get("status", {})
    if (
        type(names) is not list
        or type(size) is not list
        or len(names) != len(size)
        or type(values) is not dict
        or type(dimension) is not dict
        or type(flags) is not dict
        or any(type(n) is not int or n < 1 for n in size)
    ):
        raise _malformed("the dataset does not say how it is laid out")
    if prod(size) > MOST_CELLS:
        raise FeedRefused("feed_over_limit", f"{prod(size)} cells")
    codes, labels = [], {}
    for name, count in zip(names, size, strict=True):
        try:
            category = dimension[name]["category"]
            at = {place: code for code, place in category["index"].items()}
            labels[name] = category["label"]
        except (KeyError, TypeError, AttributeError):
            raise _malformed("a dimension has no codes") from None
        if set(at) != set(range(count)):
            raise FeedRefused("feed_partial", f"{name} does not name each of its codes")
        codes.append([at[place] for place in range(count)])
    found = []
    for place, value in values.items():
        if not place.isdecimal() or int(place) >= prod(size):
            raise _malformed("a value stands at no place")
        rest, cell = int(place), {}
        for name, held in reversed(list(zip(names, codes, strict=True))):
            rest, at = divmod(rest, len(held))
            cell[name] = held[at]
        found.append((cell, _number(value, "a value"), str(flags.get(place, ""))[:10]))
    if not found:
        raise FeedRefused("feed_empty")
    return labels, found


def _only(cells: list, **wanted: str) -> None:
    for name, code in wanted.items():
        if {cell.get(name) for cell, _, _ in cells} != {code}:
            raise _malformed(f"{name} is not {code} throughout")


def _hicp(whole: object) -> dict:
    _, cells = _cells(whole)
    _only(cells, unit="I15", geo="EA", coicop18="TOTAL", freq="M")
    values = {cell["time"]: value for cell, value, _ in cells}
    if any(not _MONTH.fullmatch(month) for month in values):
        raise _malformed("a time is no month")
    return {
        "holds": PRICE_INDEX,
        "name": "Harmonised index of consumer prices, all items",
        "area": "euro area",
        "currency": "EUR",
        "base": "2015=100",
        "values": dict(sorted(values.items())),
        "missing": 0,
    }


def _hourly(whole: object) -> dict:
    labels, cells = _cells(whole)
    _only(cells, unit="EUR", lcstruct="D1_D4_MD5", nace_r2="B-S_X_O", freq="A")
    rows, other = [], 0
    for cell, value, flag in cells:
        if not _YEAR.fullmatch(cell["time"]):
            raise _malformed("a time is no year")
        if not _COUNTRY.fullmatch(cell["geo"]):  # a group of countries
            other += 1
            continue
        rows.append(
            {
                "country": _ISO.get(cell["geo"], cell["geo"]),
                "name": line(labels["geo"].get(cell["geo"]), "a country's name", 200),
                "year": cell["time"],
                "an_hour": value,
                "provisional": "p" in flag,
            }
        )
    if not rows:
        raise FeedRefused("feed_empty")
    return {
        "holds": HOURLY_COST,
        "name": "Cost of an hour of work",
        "currency": "EUR",
        "covers": line(labels["lcstruct"].get("D1_D4_MD5"), "what it covers", 300)
        + "; "
        + line(labels["nace_r2"].get("B-S_X_O"), "whom it covers", 300),
        "values": sorted(rows, key=lambda row: (row["country"], row["year"])),
        "missing": 0,
        "groups_left_out": other,
    }


def _bls(whole: object) -> dict:
    try:
        said, (series,) = whole["status"], whole["Results"]["series"]
        if said != "REQUEST_SUCCEEDED" or series["seriesID"] != BLS_SERIES:
            raise _malformed("another series, or no answer")
        values, missing = {}, 0
        for one in series["data"]:
            year, period, value = one["year"], one["period"], one["value"]
            if not _YEAR.fullmatch(year) or not re.fullmatch(
                r"M(0[1-9]|1[0-3])", period
            ):
                raise _malformed("a period is no month")
            if value == "-":
                missing += 1
                continue
            values[year if period == "M13" else f"{year}-{period[1:]}"] = _number(
                value, "a value"
            )
    except (KeyError, TypeError, ValueError) as error:
        if isinstance(error, FeedRefused):
            raise
        raise _malformed("no answer of the bureau's form") from None
    if not values:
        raise FeedRefused("feed_empty")
    return {
        "holds": PRICE_INDEX,
        "name": "Consumer price index for all urban consumers, all items, not seasonally adjusted",
        "area": "United States",
        "currency": "USD",
        "base": "1982-84=100",
        "values": dict(sorted(values.items())),
        "missing": missing,
    }


def _azure(whole: object) -> dict:
    if (
        type(whole) is not dict
        or type(whole.get("Items")) is not list
        or "NextPageLink" not in whole
    ):
        raise _malformed("no list of prices")
    if whole["NextPageLink"]:
        raise FeedRefused("feed_partial", "the list has a further page")
    meters, regions = {}, set()
    for item in whole["Items"]:
        if (
            type(item) is not dict
            or item.get("currencyCode") != "USD"
            or item.get("unitOfMeasure") != "1M"
        ):
            raise _malformed("a price is not in US dollars for a million")
        if item.get("type") != "Consumption" or item.get("tierMinimumUnits") != 0:
            raise _malformed("a price is not the list price of any amount used")
        name = line(item.get("meterName"), "meterName", 200)
        if name in meters:
            raise _malformed("a meter stands in the list twice")
        regions.add(line(item.get("armRegionName"), "armRegionName", 60))
        meters[name] = {
            "meter": name,
            "price": _number(item.get("unitPrice"), "unitPrice"),
            "from": moment(item.get("effectiveStartDate"), "effectiveStartDate")
            .date()
            .isoformat(),
        }
    if not meters or len(regions) != 1:
        raise FeedRefused(
            "feed_empty" if not meters else "feed_malformed",
            "one region, with its prices",
        )
    return {
        "holds": AI_PRICE,
        "name": "Azure OpenAI GPT5, list prices for a million tokens",
        "provider": "Microsoft Azure",
        "region": regions.pop(),
        "currency": "USD",
        "values": [meters[name] for name in sorted(meters)],
        "missing": 0,
    }


_READERS = {HICP: _hicp, HOURLY: _hourly, BLS_CPI: _bls, AZURE: _azure}


def read(form: str, raw: bytes) -> dict:
    """The facts of one answer of the form ``form``."""
    whole = loaded(raw)
    facts = _READERS[form](whole)
    made = whole.get("updated") if form in (HICP, HOURLY) else None
    return {**facts, "made_at": _updated(made) if made is not None else None}


def _updated(stated: object) -> str:
    """Eurostat writes its offset without a colon, as +0100."""
    return moment(stated, "updated").isoformat()


__all__ = [
    "AI_PRICE",
    "AZURE",
    "BLS_CPI",
    "FORMS",
    "HICP",
    "HOURLY",
    "HOURLY_COST",
    "PRICE_INDEX",
    "read",
]
