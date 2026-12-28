"""The pages to print of section 50: "what changed" and the ready-made reports, as HTML.

A page is a title, a line that says what it is, and sections of rows and tables, made from the JSON
document and from nothing else. Every text is escaped: what a person recorded is shown as text. No
script, no picture, nothing loaded from elsewhere; it prints as it is shown. It is laid out as the
exposure report is (:mod:`.exposure_report`), with that report's own style.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from decimal import Decimal

from . import what_changed
from .exposure_report import _STYLE, _e
from .ready_reports import TO_FILL_IN

_MORE = (
    "p.draft{border:1px solid #111;padding:.4em .6em;font-weight:600}table.wide{border-collapse:collapse;width:100%}"
    "table.wide th,table.wide td{border:1px solid #999;padding:.25em .5em}td.open{font-style:italic;background:#eee}"
    "td{overflow-wrap:anywhere}@media print{body{margin:0;max-width:none}h2{break-after:avoid}tr{break-inside:avoid}"
    "td.open{background:none;border-bottom:1px solid #111}}"
)


def _cell(value) -> str:
    """One value: an open field says that somebody fills it in; ``None`` is not recorded."""
    if isinstance(value, Mapping) and "open" in value:
        note = f" ({value['note']})" if value.get("note") else ""
        if value["open"]:
            return f'<td class="open">{_e(TO_FILL_IN + note)}</td>'
        return f"<td>{_e(str(value['value']) + note)}</td>"
    return f"<td>{_e('not recorded' if value is None else value)}</td>"


def page(title: str, draft: str, sections: Sequence[Mapping]) -> str:
    """``sections``: each a ``heading``, and any of ``text`` (lines), ``rows`` (a label and a value)
    and ``table`` (``columns`` and ``rows``)."""
    parts = [
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{_e(title)}</title>'
        f'<style>{_STYLE}{_MORE}</style></head><body><h1>{_e(title)}</h1><p class="draft">{_e(draft)}</p>'
    ]
    for section in sections:
        parts.append(f"<h2>{_e(section['heading'])}</h2>")
        parts.extend(f"<p>{_e(line)}</p>" for line in section.get("text", ()))
        if section.get("rows"):
            parts.append("<table>")
            parts.extend(
                f"<tr><th>{_e(label)}</th>{_cell(value)}</tr>"
                for label, value in section["rows"]
            )
            parts.append("</table>")
        table = section.get("table")
        if table:
            parts.append(
                '<table class="wide"><tr>'
                + "".join(f"<th>{_e(name)}</th>" for name in table["columns"])
                + "</tr>"
            )
            parts.extend(
                "<tr>" + "".join(_cell(value) for value in row) + "</tr>"
                for row in table["rows"]
            )
            parts.append("</table>")
    parts.append("</body></html>")
    return "".join(parts)


# --------------------------------------------------------------------- what changed


def _share(cell: Mapping | None, name: str, code: str) -> str:
    if cell is None:
        return "not known"
    if cell.get("reads") == what_changed.MOVES_NOTHING:
        return what_changed.MOVES_NOTHING
    if not Decimal(cell["value"]):
        return cell.get("reads") or "none"
    sign = "-" if cell["value"].startswith("-") else "+"
    amount = f"{sign} {what_changed.shown(cell['value'], name, code)}"
    return f"{cell['reads']} ({amount})" if cell.get("reads") else amount


def changed_table(document: Mapping) -> dict:
    """Each cause with its share of each figure, the rest, and the whole."""
    code, names = document["currency"], list(document["figures"])
    rows = [
        [row["name"], *(_share(row["shares"][name], name, code) for name in names)]
        for row in document["causes"]
    ]
    rows.append(
        [
            "The rest",
            *(
                "not known"
                if document["rest"][name] is None
                else _share(document["rest"][name], name, code)
                + (
                    f": {document['rest'][name]['why']}"
                    if Decimal(document["rest"][name]["value"])
                    else ""
                )
                for name in names
            ),
        ]
    )
    rows.append(
        [
            "Together",
            *(
                "not known"
                if (held := document["figures"][name])["change"] is None
                else _share(
                    {
                        "value": held["change"],
                        "reads": None if held["told"] else what_changed.NO_DIFFERENCE,
                    },
                    name,
                    code,
                )
                for name in names
            ),
        ]
    )
    return {
        "columns": [
            "What moved it",
            *(document["figures"][name]["name"] for name in names),
        ],
        "rows": rows,
    }


def changed_page(document: Mapping) -> str:
    inputs = [
        [
            row["name"],
            one["what"]
            + (f" ({'; '.join(one['findings'])})" if one.get("findings") else ""),
            one["older"],
            one["newer"],
        ]
        for row in document["causes"]
        for one in row["changes"]
    ]
    runs = [
        [
            name,
            run["recorded_at"],
            f"{run['title']} ({run['scenario']})",
            run["run"],
            run["input_digest"],
        ]
        for name, run in (("then", document["older"]), ("now", document["newer"]))
    ]
    line, how = document["accepted_line"], document["how"]
    sections = [
        {"heading": "In short", "text": document["sentences"]},
        {
            "heading": "What moved it",
            "table": changed_table(document),
            "text": [one for one in (document["told_together"],) if one],
        },
        {
            "heading": "What you can do",
            "text": [
                f"{one['says']} ({one['method']} {one['link']})"
                for one in document["what_to_do"]
            ],
        },
        {
            "heading": "What was read differently",
            "table": {"columns": ["Cause", "What", "Then", "Now"], "rows": inputs},
        }
        if inputs
        else {"heading": "What was read differently", "text": ["Nothing."]},
        {
            "heading": "How this was worked out",
            "rows": [
                ("Measured", document["measured"]["statement"]),
                ("The bad year", document["bad_year_is"]),
                (
                    "The accepted line",
                    document["figures"]["chance_over_the_line"]["why"]
                    if line is None
                    else line["sentence"],
                ),
                ("Shares", how["shares"]),
                ("Orders", how["orders"]),
                ("Noise", how["noise"]),
                (
                    "Drawn",
                    f"{how['combinations']} combinations of {how['years']} simulated years each, seed {how['seed']}",
                ),
            ],
        },
        {
            "heading": "What it rests on",
            "table": {
                "columns": ["", "Recorded", "Scenario", "Run", "Digest of its inputs"],
                "rows": runs,
            },
            "text": [f"Digest of this comparison: {document['digest']}"],
        },
        {"heading": "Read it with this in mind", "text": document["limits"]},
    ]
    return page(
        f"What changed since last time: {document['title']}",
        "Worked out from two recorded runs; no figure is changed",
        sections,
    )


# --------------------------------------------------------------------- a ready-made report


def report_page(document: Mapping) -> str:
    sections = [dict(section) for section in document["sections"]]
    rests = document["rests_on"]
    sections.append(
        {
            "heading": "What it rests on",
            "rows": [
                ("Made on", document["made_on"]),
                ("Deployment", document["deployment"]),
                ("Open fields", f"{document['open_fields']} to be filled in by you"),
                ("Digest of this report", document["digest"]),
            ],
            "table": {
                "columns": [
                    "Run",
                    "Recorded",
                    "Digest of its inputs",
                    "Digest of its result",
                ],
                "rows": [
                    [
                        one["run"],
                        one["recorded_at"],
                        one["input_digest"],
                        one["result_digest"],
                    ]
                    for one in rests
                ],
            }
            if rests
            else None,
        }
    )
    if document["sources"]:
        sections.append(
            {
                "heading": "Sources",
                "table": {
                    "columns": ["What", "Where", "Read on", "Note"],
                    "rows": [
                        [one["title"], one["address"], one["read_on"], one["note"]]
                        for one in document["sources"]
                    ],
                },
            }
        )
    return page(document["title"], document["standing"], sections)


__all__ = ["changed_page", "changed_table", "page", "report_page"]
