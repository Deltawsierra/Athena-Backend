"""How a customer's business went on during an outage, from the orders they counted themselves.
PURE: plain data in, plain data out, with no database, clock, network or file.

**What is handed in** (:func:`check`, :func:`rows_of_file`). One row is one hour by one route: the
hour's beginning, the route (:data:`ROUTES`) and how many orders were taken. A row of 0 is an hour
somebody counted and found nothing in. An hour with no row was NOT COUNTED: it is never read as 0,
neither in the outage nor on a day before it. A row holds those three things and nothing else, so no
name and nothing of an order can come in with it.

**What is answered** (:func:`answer`), for the hours the outage touches:

- *done*, by route, over the hours that were counted. It is a count, so it has no range;
- *usual*: the same hours of the same weekdays in the weeks before, by the customer's own time zone.
  Each week gives one total. What is usual is the middle one, from the lowest to the highest. A week
  counts only where every one of those hours was counted and no day of it was named as out of the
  ordinary. Under :data:`LEAST_DAYS` such weeks it reads "not known" and gives no number;
- *missing*: usual less done, over the same counted hours, with the same range;
- *back to usual*: how long after the outage ended :data:`IN_A_ROW` hours in a row first reached the
  lowest count of the same hour in the weeks before;
- *value*: what is missing at the customer's own value for one order, where they gave one.

**What it does not say.** Not that the outage caused the difference: it fell in it. Not what the
outage cost: some of the orders came later. No calendar is read here, so a holiday, a sale or
growth moves what is usual unless the customer names the day. Each of these is served as a limit.

No stop, pause, revoke or withdrawal reads this or waits for it.
"""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, date, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from statistics import median
from zoneinfo import ZoneInfo

NOT_KNOWN = "not known"
NORMAL, FALLBACK, UNKNOWN = "normal", "fallback", "unknown"
#: How an order came in. ``unknown`` is an order nobody can say the route of: it counts as done.
ROUTES = (NORMAL, FALLBACK, UNKNOWN)
COLUMNS = ("time", "route", "count")

#: The fewest comparable weeks a usual figure is given for, and the most it rests on (first
#: version: a choice, not a measurement).
LEAST_DAYS = 4
MOST_DAYS = 8
#: How many weeks back one that can be compared is looked for.
WEEKS_BACK = 16
#: The longest outage measured: past a week, one week before would hold part of the outage.
MOST_HOURS = 7 * 24
#: How long after the end, and for how many hours in a row, a usual count is looked for.
HOURS_AFTER = 14 * 24
IN_A_ROW = 3

MAX_ROWS = 10_000
MAX_FILE_BYTES = 1024 * 1024
MAX_NAMED_DAYS = 100
MAX_COUNT = 10**7
#: No hour before it is read: a time zone has no whole hours far enough back.
FIRST_YEAR = 2000

METHOD = (
    f"The same hours of the same weekdays in the weeks before, in the customer's time zone: the middle week, from the "
    f"lowest to the highest, over the newest {MOST_DAYS} weeks at most in which every one of those hours was counted."
)
WHOSE = "the customer's own counts, not reviewed here"
VALUE_IS = (
    "What is missing, at the value the customer gave for one order. That value is theirs and was not checked. It is not "
    "what the outage cost: some of these orders may have come later."
)

WHY = {
    "outage_times_unstated": "nobody stated from when to when the outage was",
    "outage_too_long": "the outage touches more than seven days, so a week before it would hold part of it",
    "no_hour_counted": "no hour of the outage was counted",
    "too_few_comparable_days": f"fewer than {LEAST_DAYS} weeks before it can be compared",
    "nothing_counted_after": "no hour after the outage was counted that can be compared",
    "not_seen_by_the_end": "it was not seen by the end of what was counted",
    "usual_is_none": "no order at all was taken in one of the weeks before",
}

LIMITS = {
    "fell_in_it": "What is missing fell in the outage. Nothing here says that the outage caused it.",
    "may_come_later": "Orders made up for after the outage are not taken off what is missing.",
    "ordinary_unless_named": "No calendar is read. A holiday, a sale or an earlier outage in the weeks before counts as an "
    "ordinary day unless the customer named it.",
    "an_unusual_day": "The outage fell on a day the customer named as out of the ordinary, so the weeks before say little of it.",
    "rising": "The weeks before were rising. What is usual may be set too low, and too little shown as missing.",
    "falling": "The weeks before were falling. What is usual may be set too high, and too much shown as missing.",
    "hours_not_counted": "Some hours of the outage were not counted. Nothing is said of what was done in them, and none is "
    "read as an hour with no order.",
    "fallback_not_counted": "In some counted hours nobody counted the fallback route, so more may have been done than is shown.",
    "normal_not_counted": "In some counted hours nobody counted the normal route, so more may have been done than is shown.",
    "fallback_before": "Orders came in by the fallback route in the weeks before too, so one of them may hold an outage.",
}


class OrdersRefused(ValueError):
    """Counted orders that cannot be read, and why. It names a row by its place, never by what it holds."""


# ------------------------------------------------------------------------------ reading

_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.0{1,6})?)?(?:Z|[+-][0-9]{2}:[0-9]{2})?")
_ZONE = re.compile(r"[A-Za-z][A-Za-z0-9_+-]{0,31}(?:/[A-Za-z0-9_+-]{1,32}){0,2}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_COUNT = re.compile(r"[0-9]{1,8}")
_AMOUNT = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,4})?")
_HOUR = timedelta(hours=1)


def zone(value: object) -> ZoneInfo:
    if not isinstance(value, str) or _ZONE.fullmatch(value) is None:
        raise OrdersRefused("time_zone is the name of a time zone, as Europe/Berlin")
    try:
        return ZoneInfo(value)
    except (ValueError, OSError, LookupError):
        raise OrdersRefused("time_zone is not one that is known here") from None


def _in_zone(naive: datetime, tz: ZoneInfo) -> list[datetime]:
    """The moments ``naive`` was in ``tz``: none where the clock skipped it, two where it came twice."""
    found = []
    for fold in (0, 1):
        at = naive.replace(tzinfo=tz, fold=fold).astimezone(UTC)
        if at.astimezone(tz).replace(tzinfo=None, fold=0) == naive and at not in found:
            found.append(at)
    return found


def _hour(value: object, tz: ZoneInfo, place: str) -> datetime:
    if not isinstance(value, str) or _TIME.fullmatch(value) is None:
        raise OrdersRefused(f"{place}: time is the hour's beginning, as 2026-12-01T08:00")
    try:
        at = datetime.fromisoformat(value)
        moments = _in_zone(at, tz) if at.tzinfo is None else [at.astimezone(UTC)]
        local = moments[0].astimezone(tz) if moments else None
    except (ValueError, OverflowError):
        raise OrdersRefused(f"{place}: time is no moment there was") from None
    if len(moments) == 2:
        raise OrdersRefused(f"{place}: that hour came twice that day, so it is written with its offset, as +01:00")
    if local is None:
        raise OrdersRefused(f"{place}: the clock skipped that hour that day")
    if local.year < FIRST_YEAR:
        raise OrdersRefused(f"{place}: no hour before the year {FIRST_YEAR} is read")
    if local.minute or local.second:
        raise OrdersRefused(f"{place}: a row is a whole hour, so its time is a full hour in the time zone")
    return moments[0]


def _whole(value: object, place: str) -> int:
    if isinstance(value, str) and _COUNT.fullmatch(value):
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_COUNT:
        raise OrdersRefused(f"{place}: count is a whole number from 0 to {MAX_COUNT}")
    return value


def _rows(given: Iterable, tz: ZoneInfo, now: datetime, first: int, word: str) -> list[list]:
    """``given`` as ``[hour in UTC, route, count]``, by hour. ``first`` and ``word`` name a row by its place."""
    held: dict[tuple[str, str], int] = {}
    for at, row in enumerate(given, first):
        place = f"{word} {at}"
        if not isinstance(row, Mapping) or set(row) != set(COLUMNS):
            raise OrdersRefused(f"{place}: a row has exactly {', '.join(COLUMNS)}")
        hour = _hour(row["time"], tz, place)
        if row["route"] not in ROUTES:
            raise OrdersRefused(f"{place}: route is one of {', '.join(ROUTES)}")
        if hour + _HOUR > now:
            raise OrdersRefused(f"{place}: that hour is not over yet")
        key = (hour.strftime("%Y-%m-%dT%H:%MZ"), row["route"])
        if key in held:
            raise OrdersRefused(f"{place}: that hour and route is given twice: one row holds the whole hour")
        held[key] = _whole(row["count"], place)
        if len(held) > MAX_ROWS:
            raise OrdersRefused(f"more than {MAX_ROWS} rows are not read: part of them would not be the whole")
    if not held:
        raise OrdersRefused("no row was given")
    return [[hour, route, count] for (hour, route), count in sorted(held.items())]


def rows_of_file(raw: bytes) -> Iterable[dict]:
    """The rows of a CSV file whose first line names the three columns, in any order. A file with
    any other column is refused whole, so nothing else of an order is read or kept."""
    if len(raw) > MAX_FILE_BYTES:
        raise OrdersRefused(f"a file is at most {MAX_FILE_BYTES} bytes")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise OrdersRefused("the file is not text in UTF-8") from None
    if "\0" in text:
        raise OrdersRefused("the file is not text in UTF-8")
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    try:
        head = [name.strip() for name in next(reader, [])]
        if sorted(head) != sorted(COLUMNS):
            raise OrdersRefused(f"the first line names exactly {', '.join(COLUMNS)}: a file with any other column is not read")
        rows = []
        for cells in reader:
            if not cells:
                continue
            if len(cells) != len(head):
                raise OrdersRefused(f"line {reader.line_num}: it has not one value for each column")
            rows.append(dict(zip(head, (cell.strip() for cell in cells), strict=True)))
            if len(rows) > MAX_ROWS:
                raise OrdersRefused(f"more than {MAX_ROWS} rows are not read: part of them would not be the whole")
    except csv.Error:
        raise OrdersRefused(f"line {reader.line_num}: it cannot be read as CSV") from None
    return rows


def _named_days(value: object) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_NAMED_DAYS:
        raise OrdersRefused(f"not_ordinary is a list of at most {MAX_NAMED_DAYS} days")
    for day in value:
        try:
            read = isinstance(day, str) and _DAY.fullmatch(day) and date.fromisoformat(day)
        except ValueError:
            read = None
        if not read:
            raise OrdersRefused("a day of not_ordinary is written as 2026-12-24")
    return sorted(set(value))


def _value(value: object) -> dict | None:
    from mythos_core.currency import REPORTABLE_MINOR_UNITS
    from mythos_core.measures import MeasureError, Money

    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"amount", "currency"}:
        raise OrdersRefused("value_per_order has exactly amount and currency")
    amount, currency = value["amount"], value["currency"]
    if not isinstance(amount, str) or _AMOUNT.fullmatch(amount) is None or not isinstance(currency, str):
        raise OrdersRefused('value_per_order is an amount written as "45.00", with its currency as "EUR"')
    try:
        unit = Decimal(1).scaleb(-REPORTABLE_MINOR_UNITS.get(currency, 0))
        money = Money(Decimal(amount).quantize(unit), currency)
    except (MeasureError, InvalidOperation):
        raise OrdersRefused("value_per_order names no currency an amount is reported in") from None
    if money.amount != Decimal(amount):
        raise OrdersRefused("value_per_order has more decimals than its currency")
    return {"amount": format(money.amount, "f"), "currency": currency}


FIELDS = ("time_zone", "not_ordinary", "value_per_order")


def check(said: Mapping, rows: object, now: datetime, *, from_file: bool) -> dict:
    """What is kept of the orders handed in: ``said`` and ``rows``, each checked."""
    tz = zone(said.get("time_zone"))
    if not isinstance(rows, list):
        raise OrdersRefused("orders is a list of rows")
    return {
        "time_zone": tz.key, "not_ordinary": _named_days(said.get("not_ordinary", [])),
        "value_per_order": _value(said.get("value_per_order")),
        "rows": _rows(rows, tz, now, 2 if from_file else 1, "line" if from_file else "row")}


# ---------------------------------------------------------------------------- answering

Held = dict[datetime, dict[str, int]]


def by_hour(rows: Iterable) -> Held:
    held: Held = {}
    for hour, route, count in rows:
        held.setdefault(datetime.fromisoformat(hour), {})[route] = count
    return held


def _floor(at: datetime, tz: ZoneInfo) -> datetime:
    local = at.astimezone(tz)
    return at.astimezone(UTC) - timedelta(minutes=local.minute, seconds=local.second, microseconds=local.microsecond)


class _Before:
    """The weeks before the hour ``first``, which may be compared with it."""

    def __init__(self, held: Held, tz: ZoneInfo, first: datetime, not_ordinary: Iterable[str]) -> None:
        self.held, self.tz, self.first = held, tz, first
        self.left_out = {date.fromisoformat(day) for day in not_ordinary}

    def _same_hour(self, hour: datetime, weeks: int) -> datetime | None:
        """``hour``, so many weeks earlier by the clock on the wall. None where there was none that day."""
        local = hour.astimezone(self.tz)
        moments = _in_zone(local.replace(tzinfo=None, fold=0) - timedelta(weeks=weeks), self.tz)
        return None if not moments else moments[min(local.fold, len(moments) - 1)]

    def weeks(self, hours: list[datetime]) -> tuple[list[dict], dict]:
        """The newest weeks in which every one of ``hours`` was counted, the oldest first, and
        how many were left out, by why."""
        found, left = [], {"not_ordinary": 0, "not_all_hours_counted": 0}
        for back in range(1, WEEKS_BACK + 1):
            if len(found) == MOST_DAYS or not hours:
                break
            then = [self._same_hour(hour, back) for hour in hours]
            counted = [at for at in then if at is not None and at < self.first and at in self.held]
            if not counted:
                continue
            if any(at is not None and at.astimezone(self.tz).date() in self.left_out for at in then):
                left["not_ordinary"] += 1
            elif len(counted) < len(hours):
                left["not_all_hours_counted"] += 1
            else:
                found.append({
                    "from": counted[0].astimezone(self.tz).isoformat(), "orders": sum(sum(self.held[at].values()) for at in counted),
                    "by_fallback": sum(self.held[at].get(FALLBACK, 0) for at in counted)})
        return found[::-1], left


def _number(value: float) -> int | float:
    return int(value) if value == int(value) else value


def _usual(weeks: list[dict], left_out: dict) -> dict:
    totals = [week["orders"] for week in weeks]
    said = {"comparable_days": len(totals), "days": weeks, "left_out": left_out, "method": METHOD}
    if len(totals) < LEAST_DAYS:
        return {"low": None, "middle": None, "high": None, "reads": NOT_KNOWN, "why": "too_few_comparable_days", **said}
    low, middle, high = min(totals), _number(median(totals)), max(totals)
    return {"low": low, "middle": middle, "high": high,
            "reads": f"{middle} orders, from {low} to {high}, over {len(totals)} comparable weeks", "why": None, **said}


def _nothing(why: str) -> dict:
    return {"low": None, "middle": None, "high": None, "reads": NOT_KNOWN, "why": why}


def _missing(usual: dict, done: int) -> dict:
    if usual["why"] is not None:
        return _nothing(usual["why"])
    low, middle, high = usual["low"] - done, _number(usual["middle"] - done), usual["high"] - done
    if low > 0:
        reads = f"{middle} orders fewer than usual, from {low} to {high}"
    elif high < 0:
        reads = f"none is missing: {-middle} orders more than usual, from {-high} to {-low}"
    else:
        reads = f"no difference is shown: from {high} fewer to {-low} more than usual"
    return {"low": low, "middle": middle, "high": high, "reads": reads, "why": None}


def _kept(usual: dict, done: int) -> dict:
    """What was done, of every 100 usual orders: rounded outward, one digit after the point."""
    if usual["why"] is not None:
        return _nothing(usual["why"])
    if not usual["low"]:
        return _nothing("usual_is_none")
    thousand = done * 1000
    low, high = thousand // usual["high"] / 10, -(-thousand // usual["low"]) / 10
    middle = round(thousand / usual["middle"]) / 10
    return {"low": low, "middle": middle, "high": high, "why": None,
            "reads": f"{done} orders done, which is {middle} in every 100 usual ones, from {low} to {high}"}


def _worth(per_order: dict | None, missing: dict) -> dict | None:
    if per_order is None:
        return None
    figures = dict.fromkeys(("low", "middle", "high"))
    if missing["why"] is None:
        # Fewer than none is not an amount somebody lost: it reads 0.
        each = Decimal(per_order["amount"])
        figures = {name: format((max(Decimal(0), Decimal(str(missing[name]))) * each).quantize(each, ROUND_HALF_UP), "f")
                   for name in figures}
    return {**figures, "currency": per_order["currency"], "per_order": per_order["amount"], "says": VALUE_IS, "why": missing["why"],
            "whose": "the customer's own value for one order",
            "reads": NOT_KNOWN if missing["why"] else
            f"{figures['middle']} {per_order['currency']}, from {figures['low']} to {figures['high']}, at {per_order['amount']} an order"}


def _hours(value: timedelta) -> float:
    return round(value / _HOUR, 1)


def _back(before: _Before, ended: datetime, last_of_it: datetime) -> dict:
    """How long after ``ended`` the counts first read as usual again, as the span it fell in."""
    below = first = None
    streak = compared = 0
    for n in range(1, HOURS_AFTER + 1):
        hour = last_of_it + n * _HOUR
        if hour not in before.held:
            streak = 0  # not counted: whether it was usual is not known
            continue
        weeks, _left = before.weeks([hour])
        if len(weeks) < LEAST_DAYS:
            streak = 0
            continue
        lowest = min(week["orders"] for week in weeks)
        if lowest == 0:
            continue  # an hour in which no order at all is usual tells nothing
        compared += 1
        if sum(before.held[hour].values()) < lowest:
            below, streak = hour, 0
            continue
        streak += 1
        first = hour if streak == 1 else first
        if streak == IN_A_ROW:
            break
    at_least = 0.0 if below is None else _hours(below + _HOUR - ended)
    said = {"at_least_hours": at_least if compared else None, "at_most_hours": None, "reads": NOT_KNOWN, "hours_compared": compared,
            "method": f"The first of {IN_A_ROW} hours in a row that each reached the lowest count of the same hour in the weeks "
            "before. An hour in which no order is usual is passed over."}
    if streak == IN_A_ROW and first is not None:
        at_most = _hours(first + _HOUR - ended)
        return {**said, "at_most_hours": at_most, "why": None, "reads": f"between {at_least} and {at_most} hours after the outage ended"}
    if not compared:
        return {**said, "why": "nothing_counted_after"}
    return {**said, "why": "not_seen_by_the_end", "reads": f"{NOT_KNOWN}: it was not seen by the end of what was counted"
            + (f", and not in the first {at_least} hours" if at_least else "")}


def _route(held: Held, counted: list[datetime], route: str) -> dict:
    of = [held[hour][route] for hour in counted if route in held[hour]]
    return {"orders": sum(of) if of else None, "hours_counted": len(of),
            "reads": f"{sum(of)} orders in {len(of)} counted hours" if of else NOT_KNOWN}


def _direction(weeks: list[dict]) -> str | None:
    """Whether every one of the later weeks was above, or below, every one of the earlier."""
    totals = [week["orders"] for week in weeks]
    half = len(totals) // 2
    if len(totals) < LEAST_DAYS:
        return None
    if min(totals[-half:]) > max(totals[:half]):
        return "rising"
    return "falling" if max(totals[-half:]) < min(totals[:half]) else None


def answer(began_at: str | None, ended_at: str | None, orders: Mapping) -> dict:
    """What ``orders`` say of the outage from ``began_at`` to ``ended_at``, as its owner stated it."""
    rows = orders["rows"]
    head = {
        "standing": WHOSE, "time_zone": orders["time_zone"], "not_ordinary": orders["not_ordinary"],
        "value_per_order": orders["value_per_order"], "rows": len(rows), "counted_from": rows[0][0], "counted_to": rows[-1][0]}

    def nothing(why: str) -> dict:
        return {**head, "because": why, "says": f"Not known: {WHY[why]}.", "hours": None, "done": None, "usual": None, "missing": None,
                "kept_going": None, "usual_in_hours_not_counted": None, "back_to_usual": None, "value_of_what_is_missing": None,
                "limits": [], "why_in_words": WHY}

    if began_at is None or ended_at is None:
        return nothing("outage_times_unstated")
    tz, began, ended = ZoneInfo(orders["time_zone"]), datetime.fromisoformat(began_at), datetime.fromisoformat(ended_at)
    if began.year < FIRST_YEAR:
        return nothing("no_hour_counted")
    first, touched = _floor(began, tz), []
    while first + len(touched) * _HOUR < ended:
        if len(touched) == MOST_HOURS:
            return nothing("outage_too_long")
        touched.append(first + len(touched) * _HOUR)
    held = by_hour(rows)
    counted, not_counted = [h for h in touched if h in held], [h for h in touched if h not in held]
    before = _Before(held, tz, first, orders["not_ordinary"])
    hours = {
        "touched": len(touched), "counted": len(counted), "not_counted": len(not_counted),
        "with_an_order": sum(any(held[hour].values()) for hour in counted) if counted else None}
    usual_elsewhere = None if not not_counted else _usual(*before.weeks(not_counted))
    if not counted:
        return {**nothing("no_hour_counted"), "hours": hours, "usual_in_hours_not_counted": usual_elsewhere,
                "back_to_usual": _back(before, ended, touched[-1]),
                "limits": [{"key": key, "says": LIMITS[key]} for key in ("ordinary_unless_named", "hours_not_counted")]}
    done = {route: _route(held, counted, route) for route in ROUTES}
    total = sum(one["orders"] or 0 for one in done.values())
    weeks, left_out = before.weeks(counted)
    usual = _usual(weeks, left_out)
    missing = _missing(usual, total)
    named = {date.fromisoformat(day) for day in orders["not_ordinary"]}
    applies = {
        "an_unusual_day": any(hour.astimezone(tz).date() in named for hour in touched),
        **{way: _direction(weeks) == way for way in ("rising", "falling")},
        "hours_not_counted": bool(not_counted),
        "fallback_not_counted": done[FALLBACK]["hours_counted"] < len(counted),
        "normal_not_counted": done[NORMAL]["hours_counted"] < len(counted),
        "fallback_before": any(week["by_fallback"] for week in weeks)}
    limits = ["fell_in_it", "may_come_later", "ordinary_unless_named", *(key for key, holds in applies.items() if holds)]
    kept = _kept(usual, total)
    return {
        **head, "because": None, "hours": hours, "done": {**done, "all": total}, "usual": usual, "missing": missing, "kept_going": kept,
        "usual_in_hours_not_counted": usual_elsewhere, "back_to_usual": _back(before, ended, touched[-1]),
        "value_of_what_is_missing": _worth(orders["value_per_order"], missing),
        "limits": [{"key": key, "says": LIMITS[key]} for key in limits], "why_in_words": WHY,
        "says": f"In {len(counted)} counted hours of the outage {total} orders were done. Usual for those hours: {usual['reads']}. "
                f"Missing: {missing['reads']}."}
