"""A package on one workflow as a page to read and to print, in HTML. PURE: made from what
:func:`assurance.records.workflow_packages.whole` serves, and from nothing else.

Every text is escaped, so what somebody recorded is shown as text. The page has no script, no picture
and no font of its own, loads nothing from anywhere, and says so to the browser as well. It is laid
out for US Letter: a section's head stays with what follows it, a row is never cut in two, and the
foot of every sheet names the package and its digest.

It adds nothing. What it says of the package is the document's, and what changed since and what was
decided stand apart from it, each with its own date.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from html import escape

from .package_rules import CANNOT_SAY, GO_ON, NOT_YET, WITH_LIMITS

_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December")
#: What may be loaded by the page: nothing. The style is in it.
POLICY = "default-src 'none'; style-src 'unsafe-inline'"
#: A cell of at most this many characters, a date among them, is kept on one line.
_SHORT = 14
_TONES = {GO_ON: "go", WITH_LIMITS: "limits", NOT_YET: "stop", CANNOT_SAY: "open"}

_STYLE = """
:root{--ink:#17202b;--soft:#52606d;--rule:#cbd2d9;--pale:#f4f6f8;--navy:#14365c;--go:#1d6b46;--limits:#8a5a00;--stop:#9b1c1c;--open:#4a5568}
*{box-sizing:border-box}
html{background:#e6e9ed}
body{margin:28px auto;max-width:8.5in;padding:.8in .85in;background:#fff;color:var(--ink);font:10.5pt/1.5 "Helvetica Neue",Helvetica,Arial,sans-serif;box-shadow:0 1px 5px rgba(20,40,60,.18)}
h1,h2{font-family:Georgia,"Times New Roman",serif;font-weight:400;color:var(--navy);line-height:1.2}
h1{font-size:27pt;margin:.04in 0 .06in}
h2{font-size:15.5pt;margin:.42in 0 .06in;padding-top:.12in;border-top:1.5px solid var(--navy)}
h3{font-size:10pt;margin:.2in 0 .06in;color:var(--ink)}
p{margin:.05in 0}
.kind{font-size:8.5pt;letter-spacing:.09em;text-transform:uppercase;color:var(--soft);margin:0}
.soft{color:var(--soft)}
.small{font-size:9pt}
.facts{display:grid;grid-template-columns:1.35in 1fr;gap:.03in .15in;margin:.16in 0 .26in;font-size:9.5pt}
.facts dt{color:var(--soft)}.facts dd{margin:0;overflow-wrap:anywhere}
.three{display:grid;grid-template-columns:1fr 1fr 1fr;border:1px solid var(--rule);margin:.1in 0 .16in}
.three>div{padding:.13in .16in .15in;border-left:1px solid var(--rule)}
.three>div:first-child{border-left:0}
.three .word{font-family:Georgia,"Times New Roman",serif;font-size:15pt;line-height:1.25;margin:.04in 0}
.three .kind{font-size:7.5pt}
.go{color:var(--go)}.limits{color:var(--limits)}.stop{color:var(--stop)}.open{color:var(--open)}
table{border-collapse:collapse;width:100%;margin:.05in 0 .12in;font-size:9pt;line-height:1.4}
th{text-align:left;font-weight:600;color:var(--soft);border-bottom:1px solid var(--ink);padding:.04in .1in .04in 0;vertical-align:bottom}
td{border-bottom:1px solid var(--rule);padding:.055in .1in .055in 0;vertical-align:top;overflow-wrap:anywhere}
th:last-child,td:last-child{padding-right:0}
.counts{table-layout:fixed}.counts th:nth-child(1){width:31%}.counts th:nth-child(2){width:22%}.counts th:nth-child(3){width:14%}.counts th:nth-child(5){width:12%}
td.short{white-space:nowrap}
td.n{font-weight:600}
.none{font-style:italic;color:var(--soft)}
.old{color:var(--limits)}
.notshow{border-left:3px solid var(--rule);padding:.02in 0 .02in .12in;color:var(--soft);font-size:9.5pt}
ul{margin:.05in 0 .1in;padding-left:.2in}li{margin:.03in 0}
.said{border:1px solid var(--rule);padding:.12in .16in;margin:.1in 0;background:var(--pale)}
.said p{white-space:pre-line}
.form{border:1px solid var(--ink);padding:.14in .18in .2in;margin:.1in 0}
.box{display:inline-block;width:.13in;height:.13in;border:1px solid var(--ink);margin-right:.08in;vertical-align:-.01in}
.line{display:flex;gap:.25in;margin-top:.3in}.line span{flex:1;border-top:1px solid var(--ink);padding-top:.03in;font-size:8.5pt;color:var(--soft)}
.write{border-bottom:1px solid var(--rule);height:.27in}
code{font:8.5pt/1.4 Consolas,Menlo,monospace;overflow-wrap:anywhere}
@page{size:letter;margin:.8in .8in .85in;@bottom-left{content:"FOOT";font:7.5pt Helvetica,Arial,sans-serif;color:#52606d}@bottom-right{content:"Page " counter(page) " of " counter(pages);font:7.5pt Helvetica,Arial,sans-serif;color:#52606d}}
@media print{html{background:none}body{margin:0;max-width:none;padding:0;box-shadow:none;font-size:10pt}h2,h3{break-after:avoid}tr,ul,.three,.said,.form,.notshow{break-inside:avoid}.notshow{break-before:avoid}h2{margin-top:.3in}thead{display:table-header-group}.said{background:none}}
@media (max-width:640px){body{margin:0;padding:.3in .22in}.three{grid-template-columns:1fr}.three>div{border-left:0;border-top:1px solid var(--rule)}.three>div:first-child{border-top:0}.facts{grid-template-columns:1fr}.facts dd{margin-bottom:.05in}.wide{overflow-x:auto}}
"""


def _e(value: object) -> str:
    return escape("" if value is None else str(value), quote=True)


def _moment(value: str) -> str:
    at = datetime.fromisoformat(value).astimezone(UTC)
    return f"{_MONTHS[at.month - 1]} {at.day}, {at.year}, {at:%H:%M} UTC"


def _day(value: str) -> str:
    return _moment(value).rsplit(",", 1)[0]


def _short_day(value: str) -> str:
    month, rest = _day(value).split(" ", 1)
    return f"{month[:3]} {rest}"


def _table(columns: Iterable[str], rows: Iterable[str], kind: str = "plain") -> str:
    head = "".join(f'<th scope="col">{_e(name)}</th>' for name in columns)
    return f'<div class="wide"><table class="{kind}"><thead><tr>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'


def _cell(text: str) -> str:
    short = ' class="short"' if len(text) <= _SHORT else ""
    return f"<td{short}>{_e(text)}</td>"


def _list(lines: Iterable[object]) -> str:
    return f"<ul>{''.join(f'<li>{_e(one)}</li>' for one in lines)}</ul>"


def _figures(figures: list[Mapping]) -> str:
    rows = []
    for one in figures:
        old = f'<br><span class="old">Old. {_e(one["old"])}</span>' if one["old"] else ""
        rows.append(
            f'<tr><td>{_e(one["what"])}</td>'
            f'<td class="{"none" if one["count"] is None and not one["unknown"] else "n"}">{_e(one["reads"])}</td>'
            f'<td>{_e(one["place_reads"])}</td><td>{_e(one["rests_on"])}</td>'
            f'<td>{_e(_short_day(one["as_of"]) if one["as_of"] else "no date")}{old}</td></tr>')
    return _table(("What was counted", "How many of how many", "Where", "Whose word it rests on", "As of"), rows, "counts")


def _part(number: int, part: Mapping) -> str:
    out = [f'<section><h2>{number}. {_e(part["title"])}</h2><p>{_e(part["asks"])}</p>']
    if part["reads"] != "on record":
        out.append(f'<p class="none">{_e(part["reads"].capitalize())}. That does not mean that there is none.</p>')
    if part["figures"]:
        out.append(_figures(part["figures"]))
    for one in part["tables"]:
        out.append(f'<h3>{_e(one["title"])}</h3>')
        if not one["rows"]:
            out.append(f'<p class="none">{_e(one["reads"])}</p>')
            continue
        out.append(_table(one["columns"], (f'<tr>{"".join(map(_cell, row))}</tr>' for row in one["rows"])))
        if one["not_shown"]:
            out.append(f'<p class="small soft">{len(one["rows"])} of {one["count"]} are shown.</p>')
    if part["notes"]:
        out.append("<h3>To be said beside it</h3>" + _list(part["notes"]))
    out.append(f'<p class="notshow"><strong>What this does not show.</strong> {_e(part["does_not_show"])}</p></section>')
    return "".join(out)


def _decision(one: Mapping) -> str:
    limits = f"<p>Limits:</p>{_list(one['limits'])}" if one["limits"] else ""
    replaced = "" if one["newest"] else '<p class="soft">A later decision on this same package replaced this one.</p>'
    same = '<p class="small soft">The person who decided is the person who had the package made.</p>' if one["same_person"] else ""
    return (
        f'<div class="said"><p><strong>{_e(one["reads"])}</strong></p>'
        + (f'<p>{_e(one["reason"])}</p>' if one["reason"] else "") + limits
        + f'<p class="small soft">{_e(one["by"])}, {_e(_moment(one["at"]))}, on the package with the digest printed on this page.</p>{same}{replaced}</div>')


_FORM = (
    '<div class="form"><p>Nobody has recorded a decision on this package yet.</p>'
    '<p><span class="box"></span>Accept</p><p><span class="box"></span>Accept with these limits, until the day named below</p>'
    '<p><span class="box"></span>Refuse</p><p class="small soft" style="margin-top:.14in">Reason, and limits where there are any</p>'
    '<div class="write"></div><div class="write"></div><div class="write"></div>'
    '<div class="line"><span>Name and role</span><span>Date</span></div><div class="line"><span>Signature</span><span>Limits end on</span></div></div>'
    '<p class="small soft">A decision counts in the service once it is recorded there, by a person with the right to it.</p>')


def _since(since: Mapping) -> str:
    how = f', {since["read"]["says"]}' if since["read"] else ""
    out = [f'<section><h2>What has changed since</h2><p>{_e(since["says"])} <span class="soft">Read again on {_e(_moment(since["as_of"]) + how)}.</span></p>']
    for name, title in (("recommendation", "The recommendation"), ("release_decision", "The release decision"), ("tested_under", "What it says of the agreement")):
        moved = since.get(name)
        if moved:
            out.append(f'<p>{title} was "{_e(moved["was"])}" and would now read "{_e(moved["reads"])}".</p>')
    for one in since["parts"]:
        out.append(f'<h3>{_e(one["title"])}</h3>{_list(one["says"])}')
    return "".join(out) + "</section>"


def _tested_under(document: Mapping) -> str:
    """The agreement, line by line. A package made before agreements were recorded has none to show."""
    lines = document.get("tested_under", {}).get("lines", [])
    return f'<div class="said">{"".join(f"<p>{_e(one)}</p>" for one in lines)}</div>' if lines else ""


def render(served: Mapping) -> str:
    """The page of one readable package, as :func:`~assurance.records.workflow_packages.whole` serves it."""
    document, digest = served["document"], served["digest"]
    advice, release, decisions = document["recommendation"], document["release_decision"], served["decisions"]
    period, scope = document["scope"]["period"], document["scope"]
    title = document["workflow"]["title"]
    foot = f"Package {served['uuid']}  |  {digest[:23]}..."
    decided = decisions[0]["reads"] if decisions else "Not decided yet"
    in_it = ", ".join(one["name"] for one in scope["workflows"]) or "none named"
    tools = ", ".join(one["name"] for one in scope["tools"]) or "nothing recorded"
    out = [
        '<!doctype html><html lang="en-US"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        f'<meta http-equiv="Content-Security-Policy" content="{_e(POLICY)}"><title>{_e(title)}: assurance package</title>'
        f'<style>{_STYLE.replace("FOOT", foot)}</style></head><body><header><p class="kind">Assurance package on one workflow</p><h1>{_e(title)}</h1>{_tested_under(document)}'
        f'<p class="soft">{_e(document["system"]["name"])}, {_e(document["system"]["environment"])}</p><dl class="facts">'
        f'<dt>Period</dt><dd>{_e(_day(period["from"]))} to {_e(_day(period["to"]))}</dd>'
        f'<dt>Read at</dt><dd>{_e(_moment(document["read_at"]))}, {_e(document["read"]["says"])}</dd>'
        f'<dt>Approved workflows</dt><dd>{_e(in_it)}</dd><dt>Tools</dt><dd>{_e(tools)}</dd>'
        f'<dt>Test runs</dt><dd>{_e(", ".join(scope["families"]) or "none named")}</dd>'
        f'<dt>Made by</dt><dd>{_e(document["made_by"]["name"])}</dd><dt>Digest</dt><dd><code>{_e(digest)}</code></dd></dl></header>']
    if served["newer"]:
        out.append(f'<div class="said"><p>{_e(served["newer"]["says"])} It was read at {_e(_moment(served["newer"]["read_at"]))}.</p></div>')
    out.append(
        f'<div class="three"><div><p class="kind">Recommendation</p><p class="word {_TONES[advice["word"]]}">{_e(advice["reads"])}</p>'
        f'<p class="small soft">By written rules, for this workflow.</p></div>'
        f'<div><p class="kind">Release decision</p><p class="word">{_e(release["reads"])}</p><p class="small soft">For the whole system, by rules of its own.</p></div>'
        f'<div><p class="kind">The customer\'s decision</p><p class="word">{_e(decided)}</p>'
        f'<p class="small soft">{_e("By " + decisions[0]["by"] + ", on this package." if decisions else "It is written on the page below.")}</p></div></div>')
    out.append(f"<p>{_e(release['says'])}</p>" if release["differs"] else "")
    out.append(f"<p>{_e(document['says'])}</p>")
    out.append('<section><h2>Why it is recommended</h2>')
    if advice["because"]:
        # Only what led to the word stands first; the rest is said, and marked as such.
        led = [one for one in advice["because"] if one["leads_to"] == advice["word"]]
        rest = [one for one in advice["because"] if one["leads_to"] != advice["word"]]
        titles = {one["part"]: f"{number}. {one['title']}" for number, one in enumerate(document["parts"], 1)}
        for heading, some in ((f'What leads to "{advice["reads"]}"', led), ("What was found besides", rest)):
            if some:
                out.append(f"<h3>{_e(heading)}</h3>" + _table(("Found", "In part"), (
                    f'<tr><td>{_e(one["says"])}</td><td style="width:30%">{_e(titles[one["part"]])}</td></tr>' for one in some)))
    else:
        out.append(f"<p>{_e(advice['because_nothing'])}</p>")
    if advice["limits"]:
        out.append(f"<h3>{'Limits to go on with' if advice['word'] == WITH_LIMITS else 'Limits that would hold in any case'}</h3>"
                   + _list(one["asks"] for one in advice["limits"]))
    out.append(f'<p class="notshow">{_e(advice["is_not"])}</p></section><section><h2>The customer\'s decision</h2>')
    out.append("".join(_decision(one) for one in decisions) if decisions else _FORM)
    out.append("</section>")
    out.extend(_part(number, part) for number, part in enumerate(document["parts"], 1))
    out.append(f"<section><h2>What this package leaves aside</h2>{_list(document['left_aside'])}</section>")
    if served["since"]:
        out.append(_since(served["since"]))
    out.append('<section><h2>The rules</h2><p>The first word below that any rule leads to is the one that is recommended: do not go on yet, '
               'cannot say, go on with limits. Where no rule applies it is: go on.</p>')
    words = {NOT_YET: "Do not go on yet", CANNOT_SAY: "Cannot say", WITH_LIMITS: "Go on, with limits"}
    out.append(_table(("Rule", "Leads to", "Applies"), (
        f'<tr><td>{_e(one["when"])}</td><td style="width:20%">{words[one["leads_to"]]}</td><td style="width:10%">{"yes" if one["applies"] else "no"}</td></tr>'
        for one in advice["rules"])))
    out.append(f'</section><section><h2>How to check this package</h2><p>{_e(served["signature"]["reads"])}</p>'
               f'<p>The same package can be had as a JSON file. {_e(served["how_to_check"])}</p><p><code>{_e(digest)}</code></p></section></body></html>')
    return "".join(out)
