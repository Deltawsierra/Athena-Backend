"""What a device is set to, in four answers that are never taken for one another. PURE:
plain data in, plain data out, with no database, clock, network or file.

THE DESIGN, IN TEN LINES.

1. A device is a cooling controller or the like. Its sheet says what each setting should be,
   who owns the open questions, and by when they are looked at again.
2. What somebody read at the device is a report of its own, with who read it, when and how.
   So is a test of its alarm. A person or a tool of the customer hands both in: nothing
   here asks a device, a gateway or a maker's cloud.
3. The four answers: what it should be set to; what it was read as; who read it and when;
   and whether an alarm apart from the device would sound.
4. That a value was sent to a device is not a reading, and there is no field to say it in.
5. Nobody read it, or the last reading is older than the sheet allows: ``not known``.
6. An alarm counts only when it was heard in a test AND does not depend on the device. One
   that is part of the device would fall silent with it, so it answers ``no``.
7. A password or a code is never recorded: only whether it is as it was set.
8. For each setting the latest reading counts, by the time it was read; of two at the same
   time, the one recorded later. So a mistake is put right by another report.
9. A device is ``closed`` only when every setting was read as it should be and an alarm of
   its own would sound. One open question holds it open, and names its owner and its day.
10. A report or sheet that is not as it was recorded makes its answers unknown, never fine.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from assurance.days import latest as not_over_yet

from .fixed_lists import NAME
from .suppliers import SheetRefused, a_day, an_object, digest_of, line

SHEET = "mythos.device-sheet/v1"
REPORT = "mythos.device-report/v1"

READING = "reading"
ALARM_TEST = "alarm_test"
KINDS = (READING, ALARM_TEST)

AS_SET = "as it should be"
DIFFERENT = "different"
NOT_KNOWN = "not known"
YES, NO = "yes", "no"

MAX_SETTINGS = 100
MAX_VALUE = 200
MAX_DAYS = 3650

#: What a reading may say of a setting that is a password or a code.
SECRET_READ = {"as_set": AS_SET, "not_as_set": DIFFERENT}

BASIS = "This is what a person or a tool of yours handed in. Nothing here asked the device."

_NUMBER = re.compile(r"[+-]?[0-9]{1,15}(?:\.[0-9]{1,9})?")
#: Words that say a setting is a password or a code, so that its value is never asked for.
_SECRET = re.compile(
    r"passw|kennwort|secret|credential|token|passcode|passphrase|(?<![a-z])(?:pin|pwd|psk)(?![a-z])"
    r"|(?:api|access|private|wifi|network)[ _.-]?key", re.IGNORECASE)


@dataclass(frozen=True, kw_only=True)
class Sheet:
    """One version of a device's sheet, as its row holds it."""

    deployment: str
    key: str
    version: int
    supersedes: str | None
    said: Mapping
    content_digest: str = ""


@dataclass(frozen=True, kw_only=True)
class Report:
    """One report of a device: what was read at it, or a test of its alarm."""

    deployment: str
    device: str
    kind: str
    at: datetime
    said: Mapping
    content_digest: str = ""


def sheet_of(value: object) -> dict:
    """``value`` as what a sheet says, or refused."""
    given = an_object(value, "a device's sheet", {"name", "settings", "owner", "review_by"}, {"place", "fresh_days"})
    settings, seen = [], set()
    if not isinstance(given["settings"], list) or not 1 <= len(given["settings"]) <= MAX_SETTINGS:
        raise SheetRefused(f"settings are a list of 1 to {MAX_SETTINGS}")
    for place, one in enumerate(given["settings"], 1):
        what = f"setting {place}"
        one = an_object(one, what, {"id", "what"}, {"should_be", "unit", "secret"})
        if type(one["id"]) is not str or NAME.fullmatch(one["id"]) is None:
            raise SheetRefused(f"the id of {what} is 1 to 64 of a-z, 0-9, dot, dash and underscore")
        if one["id"] in seen:
            raise SheetRefused(f"{what} has the id of another")
        seen.add(one["id"])
        named, secret = line(one["what"], f"the what of {what}"), one.get("secret", False)
        if type(secret) is not bool:
            raise SheetRefused(f"the secret of {what} is true or false")
        if not secret and (_SECRET.search(one["id"]) or _SECRET.search(named)):
            raise SheetRefused(f"{what} reads like a password or a code. Mark it with secret: true and leave its value out")
        if secret and (one.get("should_be") is not None or one.get("unit") is not None):
            raise SheetRefused(f"{what} is secret, so its value is not recorded: leave out should_be and unit")
        if not secret and one.get("should_be") is None:
            raise SheetRefused(f"{what} needs should_be: what it should be set to")
        settings.append({
            "id": one["id"], "what": named, "secret": secret,
            "should_be": None if secret else line(one["should_be"], f"the should_be of {what}", MAX_VALUE),
            "unit": None if one.get("unit") is None else line(one["unit"], f"the unit of {what}", 20),
        })
    days = given.get("fresh_days")
    if days is not None and (type(days) is not int or not 1 <= days <= MAX_DAYS):
        raise SheetRefused(f"fresh_days is a whole number from 1 to {MAX_DAYS}, or null where a reading does not age")
    return {
        "name": line(given["name"], "the name", 120),
        "place": None if given.get("place") is None else line(given["place"], "the place"),
        "settings": settings, "owner": line(given["owner"], "the owner", 120),
        "review_by": a_day(given["review_by"], "the review_by"), "fresh_days": days,
    }


def report_of(kind: object, value: object, settings: Mapping[str, Mapping]) -> dict:
    """``value`` as what a report of ``kind`` says of a device with ``settings``, or refused."""
    if kind == READING:
        given = an_object(value, "a reading", {"values", "read_by", "how"}, set())
        values = given["values"]
        if not isinstance(values, dict) or not values:
            raise SheetRefused("values are one object: each setting that was read, by its id, with what it was read as")
        if set(values) - set(settings):
            raise SheetRefused("values name a setting that is not on the device's sheet")
        read = {}
        for name in sorted(values):
            if settings[name]["secret"]:
                if type(values[name]) is not str or values[name] not in SECRET_READ:
                    raise SheetRefused(
                        f"the setting {name} is secret: say {' or '.join(SECRET_READ)}, and never what it was read as")
                read[name] = values[name]
            else:
                read[name] = line(values[name], f"what {name} was read as", MAX_VALUE)
        return {"values": read, "hidden": [name for name in read if settings[name]["secret"]], "read_by": line(given["read_by"], "the read_by", 120), "how": line(given["how"], "the how")}
    if kind == ALARM_TEST:
        given = an_object(value, "an alarm test", {"alarm", "sounded", "separate", "tested_by", "how"}, set())
        if given["sounded"] not in (YES, NO) or given["separate"] not in (YES, NO, NOT_KNOWN):
            raise SheetRefused("sounded is yes or no, and separate is yes, no or not known")
        return {
            "alarm": line(given["alarm"], "the alarm", 120), "sounded": given["sounded"], "separate": given["separate"],
            "tested_by": line(given["tested_by"], "the tested_by", 120), "how": line(given["how"], "the how"),
        }
    raise SheetRefused(f"a report's kind is one of {', '.join(KINDS)}")


def sheet_digest(sheet: Sheet) -> str:
    return digest_of({"schema": SHEET, "deployment": sheet.deployment, "key": sheet.key, "version": sheet.version,
                      "supersedes": sheet.supersedes, "said": sheet.said})


def report_digest(report: Report) -> str:
    return digest_of({"schema": REPORT, "deployment": report.deployment, "device": report.device, "kind": report.kind,
                      "at": report.at.astimezone(UTC).isoformat(), "said": report.said})


def _held(made, thing) -> bool:
    try:
        return made(thing) == thing.content_digest
    except (TypeError, ValueError):
        return False


def _same(should_be: str, read: str) -> bool:
    """Two numbers are one when they are equal, as 4 and 4.0 are; any other words must be
    the same words."""
    if _NUMBER.fullmatch(should_be) and _NUMBER.fullmatch(read):
        return Decimal(should_be) == Decimal(read)
    return should_be.strip() == read.strip()


def _aged(at: datetime, now: datetime, days: int | None) -> str | None:
    if days is None or now - at <= timedelta(days=days):
        return None
    return f"last seen on {at.date().isoformat()}, and the sheet allows {days} days"


def _setting(one: Mapping, readings: Iterable[Report], now: datetime, days: int | None) -> dict:
    row = {**one, "read": None, "reads": NOT_KNOWN, "read_by": None, "read_at": None, "how": None,
           "because": "nobody has read it"}
    latest = next((report for report in readings if one["id"] in report.said["values"]), None)
    if latest is None:
        return row
    read, aged = latest.said["values"][one["id"]], _aged(latest.at, now, days)
    if one["secret"] != (one["id"] in latest.said["hidden"]):
        return {**row, "because": "it was read before the sheet was changed on whether it is secret"}
    reads = SECRET_READ[read] if one["secret"] else (AS_SET if _same(one["should_be"], read) else DIFFERENT)
    return {**row, "read": read, "reads": NOT_KNOWN if aged else reads, "read_by": latest.said["read_by"],
            "read_at": latest.at.isoformat(), "how": latest.said["how"], "because": aged}


def _alarm(tests: Iterable[Report], now: datetime, days: int | None) -> dict:
    """Whether an alarm apart from the device would sound, from the latest test of each."""
    latest: dict[str, Report] = {}
    for test in tests:
        latest.setdefault(test.said["alarm"], test)
    rows = []
    for name in sorted(latest):
        test = latest[name]
        aged, said = _aged(test.at, now, days), test.said
        if said["sounded"] == NO:
            answer, because = NO, "it did not sound in its test"
        elif said["separate"] == NO:
            answer, because = NO, "it is part of the device, and would fall silent with it"
        elif said["separate"] == NOT_KNOWN:
            answer, because = NOT_KNOWN, "nobody has said whether it depends on the device"
        else:
            answer, because = YES, None
        rows.append({"alarm": name, "would_sound": NOT_KNOWN if aged else answer, "because": aged or because,
                     "sounded": said["sounded"], "separate": said["separate"], "tested_by": said["tested_by"],
                     "tested_at": test.at.isoformat(), "how": said["how"]})
    if not rows:
        return {"would_sound": NOT_KNOWN, "because": "no alarm of this device has been tested", "tests": []}
    said = {row["would_sound"] for row in rows}
    if YES in said:
        return {"would_sound": YES, "because": None, "tests": rows}
    if said == {NO}:
        return {"would_sound": NO, "because": "no alarm that was tested sounds apart from the device", "tests": rows}
    return {"would_sound": NOT_KNOWN, "because": "no test shows an alarm that sounds apart from the device", "tests": rows}


def read(sheet: Sheet, reports: Iterable[Report], *, now: datetime, more: bool = False) -> dict:
    """The four answers for one device. ``reports`` are its reports, the latest first, and
    ``more`` is whether there are older ones than were given."""
    if not _held(sheet_digest, sheet):
        return {"readable": False, "because": "its sheet is not as it was recorded", "basis": BASIS, "settings": None,
                "alarm": None, "different": None, "not_known": None, "closed": False, "owner": None, "review_by": None,
                "overdue": None, "older_reports_not_read": more}
    said, reports = sheet.said, list(reports)
    whole = all(_held(report_digest, report) for report in reports)
    held = reports if whole else []
    days = said["fresh_days"]
    settings = [_setting(one, [r for r in held if r.kind == READING], now, days) for one in said["settings"]]
    alarm = _alarm([r for r in held if r.kind == ALARM_TEST], now, days)
    because = None
    if not whole:
        because = "a report of this device is not as it was recorded, so none of them is read"
        settings = [{**one, "because": because} for one in settings]
        alarm = {**alarm, "because": because}
    unknown = sum(one["reads"] == NOT_KNOWN for one in settings) + (alarm["would_sound"] == NOT_KNOWN)
    different = sum(one["reads"] == DIFFERENT for one in settings) + (alarm["would_sound"] == NO)
    closed = unknown == 0 and different == 0
    return {
        "readable": True, "because": because, "basis": BASIS, "settings": settings, "alarm": alarm,
        "different": different, "not_known": unknown, "closed": closed, "owner": said["owner"],
        "review_by": said["review_by"], "overdue": not closed and said["review_by"] < not_over_yet(now).isoformat(),
        "older_reports_not_read": more,
    }
