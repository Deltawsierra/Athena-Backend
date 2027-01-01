"""The client scan report prints what the scan's record knows, and nothing it does not.

Found while rendering a sample report with ``pentest/report_mythos.py`` (the served
"obsidian" edition, ``render_scan_pdf_bytes_html(scan)`` with no context, as the
routes call it):

1. a blank page: the "Detailed Findings" heading stood alone on its page because
   every finding card was ``break-inside: avoid`` and the first one did not fit
   below it;
2. finding titles were the scanner's raw type run through ``str.title()``
   ("Prompt_Injection", "Cors"), and three different header findings were all
   "Header_Scanner";
3. an "Aligned" badge beside OWASP Top 10, ASVS, CVSS and CWE, whatever the scan
   found, while the print edition says the report does not claim conformance; and
   two sentences that claimed the same of every report ("evidence-backed and
   reproducible", "with confidence");
4. "Prepared For —" on the cover: no route passes a client, and the scan's own
   engagement, which names one, was never read;
5. the cover's target line drawn with the wrong glyphs (see
   test_no_inter_text_is_set_at_the_fonts_default_instance).

weasyprint is stubbed through ``sys.modules``, as the other report tests do: the
stub keeps the one HTML document the renderer builds, so both editions are
assembled without rendering a PDF.
"""

from __future__ import annotations

import importlib
import re
import sys
import types

import pytest

import pentest

#: The attestation's first two sentences, exactly as the served edition prints them.
ATTESTATION = ("This assessment was performed automatically by the Athena Autonomous\n"
               "          Security Platform. Assessment run-1, generated 2026-11-27.")
#: Words the report never says of itself (common rules: client-facing copy).
REASSURANCE = ("secure", "safe", "clean", "guaranteed", "with confidence", "evidence-backed", "reproducible")


@pytest.fixture
def report(monkeypatch):
    captured: dict[str, str] = {}

    class _HTML:
        def __init__(self, string=None, base_url=None):
            captured["doc"] = string

        def write_pdf(self):
            return b"%PDF-1.4 stub"

    stub = types.ModuleType("weasyprint")
    stub.HTML = _HTML
    monkeypatch.setitem(sys.modules, "weasyprint", stub)
    # Set before it is taken out, so that what is put back afterwards is what was there: the
    # real module, or none. A stubbed one left loaded drew every later test's report.
    monkeypatch.setattr(pentest, "report_mythos", None, raising=False)
    monkeypatch.setitem(sys.modules, "pentest.report_mythos", None)
    monkeypatch.delitem(sys.modules, "pentest.report_mythos")
    mod = importlib.import_module("pentest.report_mythos")
    mod._captured = captured
    return mod


def _finding(type_, message, severity="medium", **more):
    return {"type": type_, "severity": severity, "message": message,
            "signature_description": f"{message}.", **more}


FINDINGS = [
    _finding("prompt_injection", "The assistant followed an instruction hidden in a calendar invite", "high"),
    _finding("cors", "Any Origin is reflected with credentials allowed"),
    _finding("header_scanner", "Session cookie set without the SameSite attribute"),
    _finding("header_scanner", "Responses carry no Content-Security-Policy header", "low"),
    _finding("header_scanner", "The Server header names the web server and its version", "info"),
    _finding("sql_injection", "The id parameter is injectable", "high"),
    _finding("a_check_this_report_has_no_name_for", "Something the engine named"),
]


def _scan(findings=FINDINGS, engagement=None, **more):
    return types.SimpleNamespace(
        engine_response={"scan_id": "run-1", "findings": findings}, target_shown="https://app.example.test",
        status="completed", created_at="2026-11-27", uuid="b-1", engagement=engagement, **more)


def _doc(report, scan, context=None):
    report.render_scan_pdf_bytes_html(scan, context)
    return report._captured["doc"]


def _css_rule(css, selector):
    match = re.search(r"(?m)^\s*" + re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert match, f"no rule for {selector}"
    return match.group(1)


# --- 1. No page holds only a part heading ------------------------------------------------------------------


def test_a_finding_card_may_continue_on_the_next_page_but_never_leaves_its_title_behind(report):
    """The card was ``break-inside: avoid``: a card taller than the room left below
    the "Detailed Findings" heading went whole to the next page, and the heading's
    page was left blank. A card now flows on, its rows each kept whole; its head
    (number and title) stays with what follows it, and the part heading stays with
    the first card."""
    css = report._css()
    card = _css_rule(css, ".finding")
    assert "break-inside: avoid" not in card, card
    assert "break-after: avoid" in _css_rule(css, ".finding-head")
    assert "break-inside: avoid" in _css_rule(css, ".finding-head")
    assert "break-inside: avoid" in _css_rule(css, ".frow")
    assert "break-after: avoid" in _css_rule(css, ".phead")


# --- 2. Titles a customer can read --------------------------------------------------------------------------


def test_no_title_is_a_raw_scanner_type(report):
    doc = _doc(report, _scan())
    for raw in ("Prompt_Injection", "Header_Scanner", "Sql_Injection", "A_Check_This_Report_Has_No_Name_For",
                ">Cors<"):
        assert raw not in doc, raw


@pytest.mark.parametrize("type_,name", [
    ("prompt_injection", "Prompt Injection"), ("cors", "CORS"), ("sql_injection", "SQL Injection"),
    ("header_scanner", "Security Headers"), ("a_check_this_report_has_no_name_for", "A Check This Report Has No Name For"),
    ("weak_security_header", "Security Header Present, but Its Value Does Not Protect"),
    ("", "Finding"), (None, "Finding"),
])
def test_a_type_is_named_as_the_coverage_panel_names_its_check(report, type_, name):
    """The same words the report's coverage panel already uses for the engine's check
    names (``_check_label``); the one scanner named for its tool rather than what it
    finds reads as what it finds. A type with no name is printed readably, never
    given a meaning."""
    assert report._finding_name({"type": type_}) == name


def test_findings_that_would_share_a_title_each_carry_their_own_message(report):
    names = report._finding_titles(FINDINGS)
    assert len(set(names)) == len(names), names
    header = [n for f, n in zip(FINDINGS, names) if f["type"] == "header_scanner"]
    assert header == [f"Security Headers: {f['message']}" for f in FINDINGS if f["type"] == "header_scanner"]
    assert names[0] == "Prompt Injection" and names[1] == "CORS", names


def test_a_finding_title_of_its_own_is_used_before_its_message(report):
    findings = [_finding("cors", "m1", title="Reflected Origin with credentials"), _finding("cors", "m2")]
    assert report._finding_titles(findings) == ["CORS: Reflected Origin with credentials", "CORS: m2"]


def test_every_place_a_finding_is_named_uses_the_same_title(report):
    doc = _doc(report, _scan())
    for title in ("Security Headers: Session cookie set without the SameSite attribute", "Prompt Injection"):
        assert doc.count(f'<div class="finding-title">{title}</div>') == 1, title
        assert f'<td class="rem-find">{title}</td>' in doc, title
    printed = _doc(report, _scan(), {"variant": "print"})
    assert "Header_Scanner" not in printed and "Security Headers: The Server header" in printed


# --- 3. No conformance claimed, no claim about every report -----------------------------------------------


def test_the_served_edition_claims_no_alignment_and_says_what_the_references_are(report):
    doc = _doc(report, _scan())
    assert "st_aligned.png" not in doc and "Aligned" not in doc
    assert report.REFERENCED_NOTE in doc
    page = doc[doc.index('<table class="fw-table">'):]
    page = page[:page.index("</table>")]
    for name in ("OWASP Top 10 (2021)", "OWASP ASVS 4.0.3", "CWE"):
        row = page[page.index(f'<td class="fw-name">{name}</td>'):]
        assert row[:row.index("</tr>")].count(report.REFERENCED) == 1, name
    cvss = page[page.index('<td class="fw-name">CVSS v3.1</td>'):]
    assert "Applied" in cvss[:cvss.index("</tr>")]


@pytest.mark.parametrize("variant", ["obsidian", "print"])
def test_the_report_makes_no_claim_about_itself_and_keeps_its_attestation(report, variant):
    doc = _doc(report, _scan(), {"variant": variant} if variant == "print" else None)
    words = re.sub(r"<[^>]+>", " ", doc[doc.index("<body"):]).lower()
    for word in REASSURANCE:
        assert not re.search(rf"\b{re.escape(word)}\b", words), (variant, word)
    assert "!" not in words.replace("<!", "")
    if variant == "obsidian":
        assert ATTESTATION in doc


# --- 4. Prepared For --------------------------------------------------------------------------------------


def test_the_cover_names_the_client_the_scans_engagement_records(report):
    engagement = types.SimpleNamespace(client_name="Example Client Ltd", name="Q4 assessment")
    doc = _doc(report, _scan(engagement=engagement))
    assert '<div class="cm-k">Prepared For</div><div class="cm-v">Example Client Ltd</div>' in doc


def test_with_no_client_recorded_the_engagements_name_is_printed(report):
    engagement = types.SimpleNamespace(client_name="", name="Q4 <assessment>")
    doc = _doc(report, _scan(engagement=engagement))
    assert '<div class="cm-v">Q4 &lt;assessment&gt;</div>' in doc


@pytest.mark.parametrize("engagement", [None, types.SimpleNamespace(client_name=None, name="  ")])
def test_with_nothing_recorded_the_cover_says_so_and_never_prints_a_dash(report, engagement):
    doc = _doc(report, _scan(engagement=engagement))
    assert '<div class="cm-k">Prepared For</div><div class="cm-v">Not recorded</div>' in doc
    assert '<div class="cm-v">—</div>' not in doc
    printed = _doc(report, _scan(engagement=engagement), {"variant": "print"})
    assert "Confidential Engagement" in printed and "Not recorded" not in printed


def test_a_client_the_caller_names_comes_first(report):
    engagement = types.SimpleNamespace(client_name="Example Client Ltd", name="n")
    doc = _doc(report, _scan(engagement=engagement), {"client": "Named By Caller"})
    assert '<div class="cm-v">Named By Caller</div>' in doc


# --- 5. The cover's target line ---------------------------------------------------------------------------


@pytest.mark.parametrize("css", ["_css", "_css_print"])
def test_no_inter_text_is_set_at_the_fonts_default_instance(report, css):
    """Inter is a variable font (opsz 14-32, wght 100-900) whose default instance is
    opsz 14, wght 400: 10.5pt (14 px) at the regular weight. Pango describes text at
    that instance with no variations, and WeasyPrint 66.0 (pinned when this was found)
    embeds that face, beside the instanced faces the other sizes use, under glyph
    ids that do not match the ones it writes: the cover's target line was drawn as
    other glyphs while its text layer read correctly. Alone on a page it rendered
    correctly; with any other Inter size beside it, it did not. Each 10.5pt Inter
    rule names its optical size, which keeps the size and the look and takes the
    instanced path every other Inter text takes."""
    for selector, rule in re.findall(r"(?m)^\s*([.#\w\- ,:]+)\{([^}]*)\}", getattr(report, css)()):
        if "Inter" in rule and re.search(r"font-size:\s*(10\.5pt|14px)", rule) and "font-weight" not in rule:
            assert "font-variation-settings: \"opsz\" 14" in rule, selector.strip()
    if css == "_css":
        assert "font-size: 10.5pt" in _css_rule(getattr(report, css)(), ".cover-target")
