"""The ready-made reports of section 50, each filled from what is recorded and from nothing else.

- ``eu-ict-costs``: the yearly costs and losses from major ICT-related incidents, in the fields of
  the template of the European supervisors' joint guidelines (JC/GL/2024/34).
- ``us-materiality``: a worksheet for judging whether an incident is material (Form 8-K, Item 1.05).
- ``insurer``: what a broker asks at a renewal.
- ``board``: one page for the board.

Each is a draft for a person to check. A field nothing here is recorded for stays OPEN and says
"to be filled in by you": never guessed, never a nought. What can only be said by a person stays
open whatever is recorded: whether an incident is material, what the board decides. Whether one was
classified as major is told only where the ledger holds it, with the role that did. A form's total stays open while one of its rows is.

Every report names the runs it rests on with their digests, the pages it was drawn up from with the
day they were read, and carries its own digest. Only rows of the one deployment are read, which the
caller was already let see; no name of a person who entered something is given on. It records
nothing, sends nothing and files nothing. Nothing here is on a stop path.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import date
from decimal import Decimal

from django.db.models import Min

from assurance.models import (
    AchillesScanResult,
    ApprovalVersion,
    Deployment,
    RetestCheck,
)
from pentest.models import EngagementStop

from . import exposure_report, insurance_check, losses
from .engine.money import decimal_text
from .engine.stated import UNKNOWN, ends
from .engine.taxonomy import FAMILIES, LossFamily
from .models import FinancialScenario
from .report import digest_of
from .typed_text import without_credentials

SCHEMA = "mythos.economics.ready-report/v1"
DRAFT = "A draft for a person to check. Not legal advice, not a filing."
TO_FILL_IN = "to be filled in by you"
EU, US, INSURER, BOARD = "eu-ict-costs", "us-materiality", "insurer", "board"
NAMES = (EU, US, INSURER)
MOST_ROWS = 50
#: The day the pages below were read; a page may have changed since.
READ_ON = "2026-12-28"


class ReportRefused(ValueError):
    """A question a report cannot be made for: ``code`` and ``detail``."""

    def __init__(self, code: str, detail: str):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}")


def _source(title: str, address: str, note: str) -> dict:
    return {"title": title, "address": address, "read_on": READ_ON, "note": note}


SOURCES: Mapping[str, tuple[dict, ...]] = {
    EU: (
        _source(
            "Joint Guidelines on the estimation of aggregated annual costs and losses caused by major ICT-related "
            "incidents, JC/GL/2024/34, with the template in the annex",
            "https://www.eiopa.europa.eu/publications/joint-guidelines-estimation-aggregated-annual-costs-and-losses-"
            "caused-major-ict-related-incidents_en",
            "They apply from 19 May 2025. No newer text was found on the day of reading. The list of authorities that "
            "comply is of 2 February 2026. The wording was read in the English final report.",
        ),
        _source(
            "Commission Delegated Regulation (EU) 2024/1772, Article 7: which costs and losses count",
            "https://www.springlex.eu/en/packages/dora/rts-ic-regulation/article-7/",
            "Read in a reprint; the text in the Official Journal is the one that counts.",
        ),
        _source(
            "Circular C799 of the Cyprus supervisor, 8 September 2026, as an example of a national rule",
            "https://salvusfunds.com/2026/09/09/circular-c799-joint-guidelines-on-costs-losses-from-major-ict-related-"
            "incidents-under-dora/",
            "Read in a summary. There the report is due by 30 June of the following year. Ask your own supervisor "
            "when and how it wants the report.",
        ),
    ),
    US: (
        _source(
            "Form 8-K, Item 1.05 and its instructions (SEC 873, 02-25)",
            "https://www.sec.gov/files/form8-k.pdf",
            "The form as served on the day of reading.",
        ),
        _source(
            "Statement of the Director of the Division of Corporation Finance, 21 May 2024",
            "https://www.sec.gov/newsroom/speeches-statements/gerding-cybersecurity-incidents-05212024",
            "A staff statement: it says of itself that it has no legal force.",
        ),
        _source(
            "Petition of May 2025 to rescind Item 1.05",
            "https://www.sec.gov/rules-regulations/2025/05/joint-petition-rulemaking-amend-sec-cybersecurity-risk-"
            "management-strategy-governance-incident",
            "Asked for by industry groups. No proposal of the Commission to change or end Item 1.05 was found on the day "
            "of reading. Have counsel check that this still holds.",
        ),
        _source(
            "A guide to Item 1.05, 2 October 2026",
            "https://mdrdetect.com/sec-cybersecurity-disclosure/",
            "A vendor's guide, not official. It says that no change was proposed by October 2026, and gives the test of "
            "materiality in the words used here.",
        ),
    ),
    INSURER: (
        _source(
            "Questions on a cyber insurance application in 2026",
            "https://efros-site.pages.dev/insurance-renewal/application-cheat-sheet/",
            "A service provider's page. Every insurer has its own form: answer that form, not this page.",
        ),
        _source(
            "Six questions insurers ask at a renewal, 21 April 2026",
            "https://robbtech-site.pages.dev/blog/cyber-insurance-renewal-questions/",
            "A service provider's page.",
        ),
    ),
    BOARD: (),
}
#: What counts, and what does not, under Article 7 of Delegated Regulation (EU) 2024/1772, in short.
COUNTS = (
    "money or assets taken that you are liable for",
    "replacing or moving software, hardware or infrastructure",
    "staff: replacing, extra staff, overtime, lost skills",
    "fees for not keeping a contract",
    "redress and compensation to customers",
    "income forgone",
    "communication inside and outside",
    "advice: legal, forensic and repair services",
)
COUNTS_NOT = (
    "ordinary upkeep of systems and skills",
    "improvements after the incident",
    "insurance premiums",
)


# --------------------------------------------------------------------- the parts of a report


def opened(note: str | None = None) -> dict:
    """A field nobody recorded: it stays open."""
    return {"open": True, "value": None, "note": note}


def filled(value, note: str | None = None) -> dict:
    return {"open": False, "value": value, "note": note}


def _field(value, note: str | None = None) -> dict:
    return opened(note) if value is None or value == "" else filled(value, note)


def _count_open(value) -> int:
    if isinstance(value, Mapping):
        if value.get("open") is True:
            return 1
        return sum(_count_open(one) for one in value.values())
    return (
        sum(_count_open(one) for one in value) if isinstance(value, list | tuple) else 0
    )


def _run(built: Mapping) -> dict:
    simulation = built["simulation"]
    return {
        key: simulation[key]
        for key in ("uuid", "recorded_at", "input_digest", "result_digest")
    } | {"run": simulation["uuid"]}


def _made(
    name: str,
    title: str,
    deployment: Deployment,
    today: date,
    sections: list[dict],
    runs: list[dict],
    **more,
) -> dict:
    document = {
        "schema": SCHEMA,
        "report": name,
        "title": title,
        "standing": DRAFT,
        "deployment": str(deployment.uuid),
        "made_on": today.isoformat(),
        "sections": sections,
        "open_fields": _count_open(sections),
        "rests_on": list(
            {
                one["run"]: {
                    k: one[k]
                    for k in ("run", "recorded_at", "input_digest", "result_digest")
                }
                for one in runs
            }.values()
        ),
        "sources": list(SOURCES[name]),
        "changes_a_figure": False,
        **more,
    }
    document = without_credentials(document)
    document["digest"] = digest_of(document)
    return document


def _amounts(said: Mapping, name: str) -> dict[str, list[Decimal]] | None:
    """What was stated under ``name`` by currency, least and most; ``None`` where it is not known."""
    if said[name] == UNKNOWN:
        return None
    held: dict[str, list[Decimal]] = {}
    for amount in said[name] if isinstance(said[name], list) else ():
        low, high = held.setdefault(amount["currency"], [Decimal(0), Decimal(0)])
        least, most = ends(amount)
        held[amount["currency"]] = [low + least, high + most]
    return held


def _money(code: str, value: str | None) -> str:
    """An amount as a report served it, with its thousands apart; or that it is not known."""
    return "not known" if value is None else f"{code} {Decimal(value):,}"


def _between(ends_: list[Decimal], currency: str) -> str:
    low, high = (f"{Decimal(losses._shown(value, currency)):,}" for value in ends_)
    return f"{currency} {low}" if low == high else f"{currency} {low} to {high}"


def _kind(kind: str) -> str:
    return FAMILIES[LossFamily(kind)].label


# --------------------------------------------------------------------- 1. the EU form


def _thousands(value: Decimal) -> str:
    return decimal_text(value / 1000)


def eu_costs(deployment: Deployment, today: date, *, first: date, last: date) -> dict:
    """The template of the annex for the reference year ``first`` to ``last``."""
    _rows, _second, stands = losses.walk(deployment)
    listed, earlier, left = [], [], {}
    for row, why in stands:
        if why in (losses.NOT_VERIFIED, losses.NOT_CONFIRMED):
            left[why] = left.get(why, 0) + 1
            continue
        happened = date.fromisoformat(row.said["happened_on"])
        if row.said["near_miss"] or happened > last:
            continue
        (listed if happened >= first else earlier).append((row, why))
    currencies = {
        code
        for row, _ in listed
        for name in ("costs", "recovered")
        for code in (_amounts(row.said, name) or {})
    }
    currency = next(iter(currencies)) if len(currencies) == 1 else None

    def is_major(row) -> bool | None:
        """How the incident was classified; ``None`` where the ledger does not say."""
        held = row.said.get("classified")
        return None if held is None else held["major"]

    sums: dict[str, Decimal | None] = {"costs": Decimal(0), "recovered": Decimal(0)}

    calendar = first.isoformat() == f"{first.year}-01-01" and last.isoformat() == f"{first.year}-12-31"

    def in_the_year(row, why, name: str) -> dict | None:
        """What the ledger holds of this very year for the row, where it holds years and the
        reference year is a calendar year. ``None`` where it does not say."""
        years = row.said.get("cost_by_year")
        if not years or not calendar:
            return None
        mine = [one for one in years if one["year"] == str(first.year)]
        values = [one["cost" if name == "costs" else "recovered"] for one in mine]
        if len(mine) > 1:
            return opened("recorded in more than one currency for this year, none is converted here: " + ", ".join(
                f"{value} {one['currency']}" for value, one in zip(values, mine, strict=True)))
        if why == losses.STILL_OPEN:
            return opened(f"the incident is still open; {', '.join(f'{value} for this year' for value in values) or 'nothing of this year'} is recorded so far")
        if mine and values[0] == losses.UNKNOWN:
            return opened("recorded as not known for this year")
        if mine and currency is None:
            return opened(f"recorded as {values[0]} {mine[0]['currency']}: the entries of the year are in more than one currency")
        return filled(_thousands(Decimal(values[0]) if mine else Decimal(0)),
                      "as recorded for this year" if mine else "the ledger holds its years, and none of its cost is of this one")

    def amount(row, why, name: str) -> dict:
        of_year = in_the_year(row, why, name)
        counts = is_major(row) is not False
        if of_year is not None:
            if of_year["open"]:
                sums[name] = None if counts else sums[name]
            elif counts and sums[name] is not None:
                mine = [one for one in row.said["cost_by_year"] if one["year"] == str(first.year)]
                sums[name] += sum((Decimal(one["cost" if name == "costs" else "recovered"]) for one in mine), Decimal(0))
            return of_year
        held, period = _amounts(row.said, name), row.said["period"]
        cell = None
        if held is None:
            cell = opened("recorded as not known")
        elif len(held) > 1 or (held and currency is None):
            cell = opened(
                "recorded in more than one currency, none is converted here: "
                + ", ".join(_between(both, code) for code, both in sorted(held.items()))
            )
        else:
            (low, high), code = (
                (next(iter(held.values())), next(iter(held)))
                if held
                else ((Decimal(0), Decimal(0)), "")
            )
            recorded = _between([low, high], code) if held else "nothing"
            if period is not None and not (
                first.isoformat() <= period["from"] and period["to"] <= last.isoformat()
            ):
                cell = opened(
                    f"it reaches beyond the year; {recorded} is recorded for all of it"
                )
            elif why == losses.STILL_OPEN:
                cell = opened(
                    f"the incident is still open; {recorded} is recorded so far"
                )
            elif low != high:
                cell = opened(f"recorded as a range: {recorded}")
        if cell is not None:
            sums[name] = None if counts else sums[name]
            return cell
        if counts and sums[name] is not None:
            sums[name] += low
        return filled(_thousands(low))

    table = []
    for at, (row, why) in enumerate(reversed(listed), 1):
        table.append(
            [
                str(at),
                row.said["happened_on"],
                f"{_kind(row.said['kind'])}: {row.said['what']}",
                opened("yes or no") if is_major(row) is None
                else filled("yes" if is_major(row) else "no: strike it out", f"by {row.said['classified']['by']}"),
                opened(),
                _field(row.said.get("report_reference"), None if row.said.get("report_reference") else "the one used in the final report"),
                amount(row, why, "costs"),
                amount(row, why, "recovered"),
            ]
        )

    unsaid = sum(is_major(row) is None for row, _ in listed)
    struck = sum(is_major(row) is False for row, _ in listed)
    major_so = "if every row above is a major incident" if not struck else (
        f"without the {struck} classified as not major, and if every other row is a major incident" if unsaid
        else f"without the {struck} classified as not major, each other one")

    def total(name: str) -> dict:
        if not listed:
            return opened("no confirmed incident is recorded for the year")
        return opened(
            "one of the rows is open"
            if sums[name] is None
            else f"{major_so} with its final report in: {_thousands(sums[name])}"
        )

    table.append(
        [
            "Total for the reference year",
            "",
            "",
            "",
            "",
            "",
            total("costs"),
            total("recovered"),
        ]
    )
    corrected = [row for row, _ in listed + earlier if row.corrects_id is not None]
    sections = [
        {
            "heading": "The entity and the year",
            "rows": [
                (
                    "Name of the financial entity",
                    opened(
                        f"this installation knows only the system's name: {deployment.name}"
                    ),
                ),
                ("Legal Entity Identifier", opened()),
                (
                    "Start and end date of the reference year",
                    filled(
                        f"{first.isoformat()} to {last.isoformat()}", "as asked for"
                    ),
                ),
                (
                    "The year is",
                    opened(
                        "the calendar year or your accounting year; the choice then holds for later years"
                    ),
                ),
                (
                    "Currency",
                    _field(
                        currency,
                        None if currency else "the entries name none, or more than one",
                    ),
                ),
            ],
            "text": [
                "A supervisor asks for this report; some ask for it every year by a fixed day. Ask yours."
            ]
            + (
                []
                if last < today
                else ["The year is not over. The guidelines ask for a completed year."]
            ),
        },
        {
            "heading": "Costs, losses and recoveries of each incident",
            "table": {
                "columns": [
                    "Number",
                    "Happened on",
                    "Incident, as recorded",
                    "Classified as major",
                    "Final report submitted on",
                    "Incident reference number",
                    "Gross costs and losses in the year (thousands)",
                    "Recoveries in the year (thousands)",
                ],
                "rows": table,
            },
            "text": [
                ("Only incidents classified as major belong in the form, and that is recorded nowhere here: strike out the "
                 "others." if unsaid == len(listed) else
                 "Only incidents classified as major belong in the form: strike out the others."
                 + (f" For {unsaid} of {len(listed)} the ledger does not say it." if unsaid else ""))
                + " The second, third and fourth columns are not in the form.",
                "The amounts are those a second person confirmed. The guidelines take what stands in your financial "
                "statements, provisions with it: hold each amount against them.",
            ]
            + (
                [f"For {plans} of {len(listed)} the ledger also holds what is planned to be spent. It is in no column and in no total."]
                if (plans := sum(1 for row, _why in listed if row.said.get("planned")))
                else []
            ),
        },
        {
            "heading": "Earlier incidents that may have cost something in this year",
            "table": {
                "columns": [
                    "Happened on",
                    "Incident, as recorded",
                    "Its cost in this year",
                    "Its recoveries in this year",
                ],
                "rows": [
                    [
                        row.said["happened_on"],
                        f"{_kind(row.said['kind'])}: {row.said['what']}",
                        in_the_year(row, why, "costs") or opened(),
                        in_the_year(row, why, "recovered") or opened(),
                    ]
                    for row, why in earlier[:MOST_ROWS]
                ],
            },
            "text": [
                f"{len(earlier)} earlier incidents are recorded; a final report of an earlier year with a cost in this one belongs "
                "in the form."
            ],
        }
        if earlier
        else {
            "heading": "Earlier incidents that may have cost something in this year",
            "text": ["None is recorded here."],
        },
        {
            "heading": "Adjustments to a figure of an earlier year",
            "rows": [
                (
                    "Adjustments",
                    opened(
                        f"{len(corrected)} of the entries above correct an earlier one: "
                        f"{', '.join(row.said['happened_on'] for row in corrected[:MOST_ROWS])}"
                        if corrected
                        else "no entry above corrects an earlier one"
                    ),
                )
            ],
        },
        {
            "heading": "Which costs count",
            "rows": [
                ("Counted, before any recovery", "; ".join(COUNTS)),
                ("Not counted", "; ".join(COUNTS_NOT)),
            ],
        },
        {
            "heading": "Not listed above",
            "text": [f"{n} entries: {why}" for why, n in sorted(left.items())]
            or ["Every entry on record was read."],
        },
    ]
    return _made(
        EU,
        "Costs and losses from major ICT-related incidents in one year (EU, DORA)",
        deployment,
        today,
        sections,
        [],
        reference_year={"from": first.isoformat(), "to": last.isoformat()},
    )


# --------------------------------------------------------------------- 2. the US worksheet

#: The questions; the answers are counsel's and the board's.
QUANTITY = (
    "What part of a year's revenue, income and cash is the cost so far, and the cost still to come?",
    "What is not known yet, and how large could it be?",
    "Does it touch a target, a covenant or a figure already told to investors?",
)
QUALITY = (
    "Does it harm your reputation, your relations with customers or suppliers, or your place in the market?",
    "Could it bring a lawsuit, an investigation or an act of an authority, in the United States or elsewhere?",
    "What was taken, changed or out of reach: personal data, secrets of the business, money, a service people rely on?",
    "Is it one of a series of related events that together weigh more than each alone?",
    "Did it happen on a system of a supplier that you use? That counts as yours.",
    "Would it surprise an investor who knows what you have said about your security?",
)


def us_materiality(deployment: Deployment, today: date, *, incident=None) -> dict:
    """The worksheet for one recorded incident: the one named, or the newest that is no near miss."""
    _rows, _second, stands = losses.walk(deployment)
    readable = [
        (row, why)
        for row, why in stands
        if why != losses.NOT_VERIFIED and not row.said["near_miss"]
    ]
    if incident is not None:
        readable = [(row, why) for row, why in readable if row.uuid == incident]
        if not readable:
            raise ReportRefused(
                "report_incident_unknown",
                "no incident of this deployment that stands has this id",
            )
    row, why = (
        max(readable, key=lambda one: (one[0].said["happened_on"], one[0].pk))
        if readable
        else (None, None)
    )
    said = None if row is None else row.said
    runs: list[dict] = []

    def money(name: str) -> dict:
        held = None if said is None else _amounts(said, name)
        if said is None or held is None:
            return opened(None if said is None else "recorded as not known")
        return filled(
            "; ".join(_between(both, code) for code, both in sorted(held.items()))
            or "nothing came back",
            "as recorded",
        )

    planned = _amounts(said, "planned") if said and "planned" in said else {}
    still_to_come = (
        "; ".join(_between(both, code) for code, both in sorted(planned.items()))
        + " is planned in all, by what was entered, and is in no sum: how much of it is still to be spent is not recorded"
        if planned
        else None
    )
    modelled: list[tuple] = []
    if row is not None and row.scenario_id is not None:
        built, not_read = exposure_report.read_version(row.scenario)
        if built is None:
            modelled = [
                ("The model's figures for this scenario", f"not shown: {not_read}")
            ]
        else:
            runs = [_run(built)]
            modelled = [
                (f"The model's {label}", value) for label, value in _modelled(built)
            ]
    sections = [
        {
            "heading": "The question",
            "text": [
                "Is this incident material: is it substantially likely that a reasonable investor would find it important, or that it "
                "changes the whole of what is known about the company? This sheet gathers what is recorded. It gives no answer."
            ],
            "rows": [
                ("Material", opened("yes or no: counsel and the board")),
                ("Why", opened()),
                ("Decided by", opened()),
            ],
        },
        {
            "heading": "The clock",
            "rows": [
                (
                    "What starts it",
                    "the day the company decides that the incident is material, not the day it was found",
                ),
                (
                    "How long",
                    "four business days from that day, for Form 8-K under Item 1.05",
                ),
                (
                    "The decision itself",
                    "is to be made without unreasonable delay after the incident was found",
                ),
                (
                    "Found on",
                    _field(
                        said and said.get("found_on"),
                        None if said and said.get("found_on") else "the day it happened is below; the day it was found is not recorded here",
                    ),
                ),
                ("Decided to be material on", opened()),
                ("Last day to file", opened("count with counsel: business days only")),
                (
                    "What may delay it",
                    "a written notice of the US Attorney General to the Commission that disclosure is a substantial "
                    "risk to national security or public safety; there is a separate rule for some telecom "
                    "carriers",
                ),
                (
                    "What is still unknown when it is filed",
                    "is named as unknown, and added within four business days of being known",
                ),
                (
                    "Not material, or not decided yet",
                    "the Commission's staff asks for another item, such as 8.01, for a voluntary "
                    "notice",
                ),
            ],
        },
        {
            "heading": "The facts recorded",
            "rows": [
                ("Incident", None if said is None else filled(said["what"]))
                if said
                else ("Incident", opened("none is recorded")),
                ("Kind", _field(said and _kind(said["kind"]))),
                ("Happened on", _field(said and said["happened_on"])),
                (
                    "Lasted",
                    _field(
                        said
                        and said["period"]
                        and f"{said['period']['from']} to {said['period']['to']}"
                    ),
                ),
                ("State", _field(said and said["state"])),
                (
                    "Standing of the entry",
                    _field(said and (why or "confirmed by a second person, and final")),
                ),
                ("Classified as major", _field(said and said.get("classified") and (
                    f"{'yes' if said['classified']['major'] else 'no'}, by {said['classified']['by']}"),
                    "a classification under other rules: it does not answer whether the incident is material" if said and said.get("classified") else None)),
                ("Reference number of its report", _field(said and said.get("report_reference"))),
                ("Systems and data concerned", opened()),
                ("Is it still going on", opened()),
            ],
        },
        {
            "heading": "The sums",
            "rows": [
                ("Cost so far", money("costs")),
                ("Came back", money("recovered")),
                *modelled,
                ("Cost still to come", opened(still_to_come)),
                ("Revenue of the last year", opened()),
                ("Income of the last year", opened()),
                ("Market value before it was known", opened()),
            ],
            "text": [
                "The model's figures are of a year of such incidents, not of this one."
            ]
            if modelled
            else [],
        },
        {
            "heading": "Questions of quantity",
            "rows": [(one, opened()) for one in QUANTITY],
        },
        {
            "heading": "Questions of quality",
            "rows": [(one, opened()) for one in QUALITY],
        },
        {
            "heading": "What a filing describes, if it comes to one",
            "text": [
                "The material aspects of the nature, the scope and the timing of the incident, and its material impact or reasonably "
                "likely material impact, on the financial condition and the results of operations among others. Technical detail that "
                "would hinder the response is not asked for."
            ],
        },
    ]
    return _made(
        US,
        "Is this incident material? A worksheet (US, Form 8-K Item 1.05)",
        deployment,
        today,
        sections,
        runs,
        incident=None
        if row is None
        else {"entry": str(row.uuid), "digest": row.content_digest},
    )


# --------------------------------------------------------------------- 3. the insurer


def _modelled(built: Mapping) -> list[tuple[str, str]]:
    """A run's figures as its report shows them, before and after insurance."""
    code, rows = built["currency"]["code"], []
    severe = 100 - Decimal(built["simulation"]["severe_percentile"])
    for line, words in (
        ("gross_cash", "before insurance"),
        ("retained_cash", "after insurance"),
    ):
        block = built["summary"]["lines"][line]
        if "p50" not in block:
            rows.append(
                (f"loss in a year, {words}", f"not reported: {block['not_reported']}")
            )
            continue
        rows += [
            (f"average year, {words}", _money(code, block["expected_annual_loss"])),
            (
                f"usual range of a year, {words}",
                f"{_money(code, block['p10'])} to {_money(code, block['p90'])} (8 years "
                f"in 10), half of all years below {_money(code, block['p50'])}",
            ),
            (
                f"bad year, {words}",
                f"{_money(code, block['severe_plausible'])} (passed in {decimal_text(severe)} of 100 years)",
            ),
        ]
    return rows


def _since(deployment: Deployment) -> list[list]:
    """What this installation holds records of, how many, and since when."""
    rows = []

    def add(what: str, held, field: str) -> None:
        first = held.order_by().aggregate(first=Min(field))["first"]
        if first is not None:
            rows.append([what, first.date().isoformat(), str(held.count())])

    add(
        "Which workflows were approved",
        ApprovalVersion.objects.filter(deployment=deployment),
        "recorded_at",
    )
    add(
        "What the action gate decided about an agent's action",
        deployment.chain_outcomes.filter(
            outcome_id__isnull=False, observer_engine="achilles"
        ),
        "created_at",
    )
    add(
        "Tests of the assistants",
        AchillesScanResult.objects.filter(deployment=deployment),
        "recorded_at",
    )
    add(
        "Retests of what was found",
        RetestCheck.objects.filter(finding__deployment=deployment),
        "collected_at",
    )
    if deployment.engagement_id is not None:
        add(
            "Stops that were asked for",
            EngagementStop.objects.filter(engagement_ref=str(deployment.engagement_id)),
            "asked_at",
        )
    return rows


#: What insurers ask and nothing here records: a person answers, with the proof beside it.
ASKED = (
    (
        "A second proof of identity for administrators, remote access and mail",
        "since when, and for whom not yet",
    ),
    (
        "Detection and response on every computer and server",
        "the product, and the share covered",
    ),
    (
        "Backups that cannot be changed, and the last restore that was tested",
        "the day, and how long it took",
    ),
    ("Somebody who watches day and night", "your own people or a provider"),
    ("How fast critical holes are closed", "in days"),
    ("A written plan for incidents, and its last exercise", "the day"),
    ("Training of the staff", "how often"),
    (
        "Every AI tool that works on customers' data, and the contract with its provider",
        "a list with its date",
    ),
    ("Who watches what the AI does, and what it may not do alone", None),
)


def insurer(deployment: Deployment, today: date) -> dict:
    selected, passed_over = exposure_report.select(deployment)
    ledger, check = losses.ledger(deployment), insurance_check.check(deployment, today)
    runs, modelled = (
        [],
        {"heading": "The modelled range", "text": [exposure_report.NONE_SELECTED]},
    )
    if selected is not None:
        version, built = selected
        runs = [_run(built)]
        rows = [
            ("Scenario", filled(version.title)),
            *((label, filled(value)) for label, value in _modelled(built)),
        ]
        oversight = (built.get("occurrence") or {}).get("oversight")
        if oversight is not None:
            rows.append(
                (
                    "How much the AI may do alone",
                    filled(
                        "; ".join(
                            one["words"] for one in oversight["levels"] if one["chosen"]
                        )
                    ),
                )
            )
        modelled = {
            "heading": "The modelled range",
            "rows": rows,
            "text": [
                "A model's figures of one scenario, not a measurement and not a promise."
            ]
            + (
                [f"{built['banner']}: {built['banner_reason']}"]
                if built["banner"]
                else []
            ),
        }
    since = _since(deployment)

    def ends_of(one: Mapping, name: str) -> str:
        return _between(
            [Decimal(one[name]["least"]), Decimal(one[name]["most"])], one["currency"]
        )

    sums = [
        [
            one["year"],
            one["kind_label"],
            str(one["entries"]),
            ends_of(one, "cost"),
            opened(one["not_known"])
            if one["recovered"] is None
            else filled(ends_of(one, "recovered")),
        ]
        for one in ledger["sums"]
    ]
    left = [
        f"Not in the sums: {one['entries']} of {one['year']}, {one['why']}."
        for one in ledger["left_out"]
    ]
    planned = [
        [
            one["year"],
            one["kind_label"],
            str(one["entries"]),
            ends_of(one, "planned"),
            *(
                [opened(one["not_known"])] * 2
                if both is None
                else [
                    filled(ends_of({**both, "currency": one["currency"]}, name), None if one["not_known"] is None else (
                        f"for {both['entries']} of {one['entries']} entries, whose plan was "
                        f"{ends_of({**both, 'currency': one['currency']}, 'planned')}"))
                    for name in ("spent", "difference")
                ]
            ),
        ]
        for one in ledger["planned"]
        for both in (one["both_known"],)
    ]
    near = sum(one["entries"] for one in ledger["near_misses"])
    sections = [
        {
            "heading": "The system",
            "rows": [
                ("Name", filled(deployment.name)),
                ("Where it runs", filled(deployment.get_environment_display())),
                ("What it does, and for whom", opened()),
                ("Share of the turnover that rests on it", opened()),
                ("The insured company", opened()),
            ],
        },
        {
            "heading": "Controls with records here, and since when",
            **(
                {
                    "table": {
                        "columns": ["What is recorded", "First record", "Records"],
                        "rows": since,
                    }
                }
                if since
                else {}
            ),
            "text": ["That records exist does not say that a control always held."]
            if since
            else ["None is recorded here."],
        },
        {
            "heading": "Controls an insurer asks for that are not recorded here",
            "rows": [(what, opened(note)) for what, note in ASKED],
        },
        {
            "heading": "Losses recorded",
            **(
                {
                    "table": {
                        "columns": ["Year", "Kind", "Incidents", "Cost", "Came back"],
                        "rows": sums,
                    }
                }
                if sums
                else {}
            ),
            "text": (
                []
                if sums
                else [
                    "No confirmed and final loss is recorded here. That is not the same as no loss."
                ]
            )
            + left
            + ([f"Near misses: {near}."] if near else []),
            "rows": [
                (
                    "Incidents and claims not recorded here",
                    opened("an insurer compares your answer with public registers"),
                )
            ],
        },
        *(
            [
                {
                    "heading": "Planned, and what was spent beside it",
                    "table": {
                        "columns": ["Year", "Kind", "Incidents", "Planned", "Spent", "Spent less planned"],
                        "rows": planned,
                    },
                    "text": [ledger["planned_rule"]],
                }
            ]
            if planned
            else []
        ),
        modelled,
        {
            "heading": "Your policies",
            "table": {
                "columns": ["Policy", "Renews on", "Its wording on AI"],
                "rows": [
                    [
                        one["policy"],
                        _field(one["look_again"]["on"]),
                        opened("nobody has entered it")
                        if one["entry"] is None
                        else filled(f"entered on {one['entry']['on']}", one["note"]),
                    ]
                    for one in check["policies"]
                ],
            },
        }
        if check["policies"]
        else {
            "heading": "Your policies",
            "rows": [("Policies", opened("none is stated here"))],
        },
        {
            "heading": "Open questions for the insurer or the broker",
            "table": {
                "columns": ["Question", "What hangs on it", "Answer"],
                "rows": [
                    [one["question"], one.get("at_stake"), opened()]
                    for one in check["questions"][:MOST_ROWS]
                ],
            },
        }
        if check["questions"]
        else {
            "heading": "Open questions for the insurer or the broker",
            "text": ["The check of the insurance found none."],
        },
    ]
    if passed_over:
        sections[4].setdefault("text", []).append(
            f"{len(passed_over)} newer scenario versions are not shown: not approved, or "
            "without a run that verifies."
        )
    return _made(
        INSURER,
        "For the insurer: what a broker asks at a renewal",
        deployment,
        today,
        sections,
        runs,
    )


# --------------------------------------------------------------------- 4. the board


def _risks(deployment: Deployment) -> tuple[list[tuple[FinancialScenario, dict]], int]:
    """The current scenarios that may be shown, the largest average year first within a currency
    (the bad year where there is no average), and how many may not be."""
    shown, hidden = [], 0
    for version in FinancialScenario.objects.filter(
        deployment=deployment, superseded_by__isnull=True
    ).order_by("id"):
        built, _why = exposure_report.read_version(version)
        if built is None:
            hidden += 1
        else:
            shown.append((version, built))

    def size(one) -> tuple:
        block = _kept(one[1])[0]
        value = block["expected_annual_loss"]
        return (
            one[1]["currency"]["code"],
            value is not None,
            -Decimal(value or block["severe_plausible"]),
        )

    return sorted(shown, key=size), hidden


def _kept(built: Mapping) -> tuple[Mapping, str]:
    lines = built["summary"]["lines"]
    return (
        (lines["retained_cash"], "after insurance")
        if "p50" in lines["retained_cash"]
        else (lines["gross_cash"], "before insurance")
    )


def board(
    deployment: Deployment,
    today: date,
    changed: Callable[[FinancialScenario, dict], tuple[dict | None, str | None]],
) -> dict:
    """The board's page. ``changed`` gives the comparison with the run before the one shown, or
    why there is none."""
    from . import ready_pages

    selected, _passed = exposure_report.select(deployment)
    risks, hidden = _risks(deployment)
    runs = [_run(built) for _version, built in risks[:3]]
    sections = []
    if selected is None:
        sections += [
            {"heading": "Where we stand", "text": [exposure_report.NONE_SELECTED]},
            {
                "heading": "What changed",
                "text": ["There is no figure that may be shown, so none to compare."],
            },
        ]
        put = "no approved figure is on record"
        comparison = None
    else:
        version, built = selected
        runs.insert(0, _run(built))
        block, words = _kept(built)
        code, lines = built["currency"]["code"], built["tolerance"].get("lines") or []
        sections.append(
            {
                "heading": "Where we stand",
                "rows": [
                    ("Scenario", filled(version.title)),
                    (
                        f"The average year, {words}",
                        filled(_money(code, block["expected_annual_loss"])),
                    ),
                    (
                        f"A bad year, {words}",
                        filled(_money(code, block["severe_plausible"])),
                    ),
                    *(
                        (
                            f"The accepted line: {line['verdict']}",
                            filled(line["sentence"]),
                        )
                        for line in lines
                    ),
                ],
                "text": (
                    []
                    if lines
                    else [
                        "No accepted line is in force, so nothing says whether this is too much."
                    ]
                )
                + (
                    [f"{built['banner']}: {built['banner_reason']}"]
                    if built["banner"]
                    else []
                ),
            }
        )
        comparison, why = changed(version, built)
        if comparison is None:
            sections.append({"heading": "What changed", "text": [f"Not shown: {why}."]})
        else:
            runs.append(
                {
                    key: comparison["older"][key]
                    for key in ("run", "recorded_at", "input_digest", "result_digest")
                }
            )
            sections.append(
                {
                    "heading": f"What changed since {comparison['older']['recorded_at'][:10]}",
                    "text": comparison["sentences"],
                    "table": ready_pages.changed_table(comparison),
                }
            )
        verdicts = {line["verdict"] for line in lines}
        put = (
            "the figure is over an accepted line: lower the loss, insure more of it, or accept a higher line"
            if "over" in verdicts
            else "no line says how much is accepted: name one"
            if not lines
            else "the figure is under every accepted line"
            if verdicts == {"under"}
            else "it cannot be said whether the accepted line is kept"
        )
    table = []
    for version, built in risks[:3]:
        block, words = _kept(built)
        code = built["currency"]["code"]
        table.append(
            [
                version.title,
                _money(code, block["expected_annual_loss"]),
                _money(code, block["severe_plausible"]),
                words,
                built["grade"] or "not graded",
            ]
        )
    text = (
        [
            f"{hidden} current scenarios are not in this list: not approved, or without a run that verifies."
        ]
        if hidden
        else []
    )
    if len({built["currency"]["code"] for _version, built in risks}) > 1:
        text.append(
            "The scenarios are in more than one currency; none is converted, so they are ranked within each."
        )
    sections.append(
        {
            "heading": "The largest risks",
            **(
                {
                    "table": {
                        "columns": [
                            "Scenario",
                            "Average year",
                            "Bad year",
                            "Measured",
                            "Grade of the evidence",
                        ],
                        "rows": table,
                    }
                }
                if table
                else {}
            ),
            "text": text or ([] if table else ["None may be shown."]),
        }
    )
    sections.append(
        {
            "heading": "The decision asked for",
            "rows": [
                ("What the figures put to you", filled(put)),
                ("Decision", opened()),
                ("By whom, and by when", opened()),
            ],
        }
    )
    return _made(
        BOARD,
        f"For the board: {deployment.name}",
        deployment,
        today,
        sections,
        runs,
        what_changed=None if comparison is None else comparison["digest"],
    )


__all__ = [
    "BOARD",
    "DRAFT",
    "EU",
    "INSURER",
    "NAMES",
    "SCHEMA",
    "SOURCES",
    "TO_FILL_IN",
    "US",
    "ReportRefused",
    "board",
    "eu_costs",
    "insurer",
    "opened",
    "us_materiality",
]
