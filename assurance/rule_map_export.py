"""The rule map as a document an administrator can take away: PDF or JSON.

Every PDF page carries the notice at its head, and at its foot each rule's version, when it
was last read and its state, the map's version and digest, and the page's number. In the
JSON every row carries the notice, its rule's version and state, what kind of text the rule is
and whom it binds, so a row copied out of the file keeps them. There is no spreadsheet: a copied cell keeps nothing.

The rows of a rule that is out of date are left out, and the sentence that says why stands
in their place.

Pure functions of :func:`assurance.rule_map.served`'s answer; no clock, file or database.
"""

from __future__ import annotations

import io
import json
import textwrap
from xml.sax.saxutils import escape

from .rule_map import NOTHING_OF_OURS, OUT_OF_DATE, READ_BY_COUNSEL

EXPORT_SCHEMA = "mythos.rule-map-export/v1"
TITLE = "Evidence beside the rules"
LEFT_OUT = "The rows of this rule are left out of this document."
NOT_SIGNED = "This map is not signed."

STATE_WORDS = {
    OUT_OF_DATE: "out of date",
    "not_checked": "not checked in time",
    "draft": "draft",
    READ_BY_COUNSEL: "read by counsel",
}


def file_stem(served: dict) -> str:
    """The download's name. It begins with DRAFT until every rule was read by counsel."""
    draft = any(rule["state"] != READ_BY_COUNSEL for rule in served["rules"])
    return f"{'DRAFT-' if draft else ''}evidence-beside-the-rules-v{served['map_version']}"


def json_document(served: dict) -> dict:
    rules = {rule["id"]: rule for rule in served["rules"]}

    def carried(row: dict) -> dict:
        rule = rules[row["rule"]]
        return {"notice": served["notice"], "rule_name": rule["name"], "rule_version": rule["version"],
                "rule_kind": rule["kind"], "rule_binds": rule["binds"], **row}

    def kept(rows: list[dict]) -> list[dict]:
        return [carried(row) for row in rows if rules[row["rule"]]["state"] != OUT_OF_DATE]

    return {
        "schema": EXPORT_SCHEMA,
        "notice": served["notice"],
        "map_version": served["map_version"],
        "digest": served["digest"],
        "written_on": served["written_on"],
        "signed": served["signed"],
        "rules": [
            {**rule, "left_out": f"{rule['why']} {LEFT_OUT}" if rule["state"] == OUT_OF_DATE else None}
            for rule in served["rules"]
        ],
        "rows": kept(served["rows"]),
        "periods": kept(served["periods"]),
    }


def json_bytes(served: dict) -> bytes:
    return json.dumps(json_document(served), ensure_ascii=False, indent=2, sort_keys=False).encode("utf-8")


def _drawn(text: str) -> str:
    """``text`` as the PDF's built-in fonts can draw it. A letter they have no shape for is
    written as its code point: seen, and never dropped in silence."""
    return "".join(ch if ch.encode("cp1252", "ignore") else f"[U+{ord(ch):04X}]" for ch in text)


def _e(text: str) -> str:
    return escape(_drawn(str(text)))


def page_foot(served: dict) -> list[str]:
    """The lines at the foot of every page, before the page's number."""
    lines = [
        f"{rule['name']}: {rule['version']}. Read {rule['last_read_on']}. State: {STATE_WORDS[rule['state']]}."
        for rule in served["rules"]
    ]
    lines.append(f"Map version {served['map_version']}, {served['digest'][:23]}, written {served['written_on']}. "
                 f"{NOT_SIGNED}")
    return lines


def render_pdf(served: dict) -> bytes:
    """The document as a PDF, the same bytes for the same answer (``invariant``)."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    width, height = A4
    side = 18 * mm
    head = textwrap.wrap(_drawn(served["notice"]), 104)
    # The foot names every rule on every page, so a long map gets smaller letters and not less said.
    size, step, wide = (7, 8.5, 128) if len(served["rules"]) <= 6 else (5.5, 6.6, 168)
    foot = [line for text in page_foot(served) for line in textwrap.wrap(_drawn(text), wide)]

    def every_page(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica-Bold", 9)
        for i, line in enumerate(head):
            canvas.drawString(side, height - 10 * mm - i * 11, line)
        canvas.setFont("Helvetica", size)
        for i, line in enumerate(reversed([*foot, f"Page {doc.page}"])):
            canvas.drawString(side, 8 * mm + i * step, line)
        canvas.restoreState()

    styles = getSampleStyleSheet()
    normal, title, heading, small = styles["BodyText"], styles["Title"], styles["Heading2"], styles["Heading4"]
    flow = [Paragraph(_e(TITLE), title), Paragraph(f"<b>{_e(served['notice'])}</b>", normal)]

    def line(label: str, text: str):
        flow.append(Paragraph(f"<b>{_e(label)}</b> {_e(text)}", normal))

    for rule in served["rules"]:
        flow.append(Paragraph(_e(rule["name"]), heading))
        line("What it is:", rule["kind_says"] + ("" if rule["kind"] is None else "."))
        if rule["binds"] is not None:
            line("Whom it binds:", rule["binds"])
        line("Version:", rule["version"])
        line("In force since:", rule["in_force_since"])
        line("Read at:", ", ".join(rule["addresses"]))
        line("State:", rule["why"])
        for item in rule["coming"]:
            line(f"On its way ({item['kind'].replace('_', ' ')}):",
                 f"{item['what']} {item['address']}" + (f" Date: {item['date']}." if item["date"] else ""))
        if rule["state"] == OUT_OF_DATE:
            flow.append(Paragraph(f"<b>{_e(LEFT_OUT)}</b>", normal))
            continue
        if rule["no_evidence"]:
            flow.append(Paragraph(f"<b>{_e(rule['no_evidence'])}</b>", normal))
        for row in (one for one in served["rows"] if one["rule"] == rule["id"]):
            flow.append(Paragraph(_e(row["number"] if row["title"] is None else f"{row['number']}: {row['title']}"), small))
            if row["read_at_source"] is not None:
                flow.append(Paragraph(f"<i>{_e(row['read_at_source'])}</i>", normal))
            line("What it asks:", row["asks"])
            if row["nothing_of_ours"]:
                line("Our records:", NOTHING_OF_OURS)
            for record in row["records"]:
                line("Could be evidence for a part of it:", f"{record['what']} How to get it: {record['how_to_get_it']}")
            for one in row["not_shown"]:
                line("Not shown:", one)
            line("What the customer does:", row["customer_does"])
        periods = [one for one in served["periods"] if one["rule"] == rule["id"]]
        if periods:
            flow.append(Paragraph("How long records are kept", small))
        for period in periods:
            line(f"{period['number']}:", f"The rule says: {period['the_rule_says']} We keep: {period['we_keep']}")
        flow.append(Spacer(1, 4 * mm))

    buffer = io.BytesIO()
    SimpleDocTemplate(
        buffer, invariant=1, pageCompression=0, pagesize=A4, title=f"{TITLE}. {served['notice']}",
        leftMargin=side, rightMargin=side, topMargin=14 * mm + len(head) * 11,
        bottomMargin=12 * mm + (len(foot) + 1) * step,
    ).build(flow, onFirstPage=every_page, onLaterPages=every_page)
    return buffer.getvalue()
