"""A scan's PDF report draws a part of a fixed size, and says what it left out and where it is.

The report drew every finding the engine answered with and every character of each, so how
long it took to build, and to read, was the answer's to say. It draws the most severe
findings, a bounded length of each text and a bounded number of lines in all; what is left
out is counted in words where it would have stood, and the reader is told where the whole
is. The counts are of every finding, and the scan's record is not touched. Both renderers
draw the same part. SYNTHETIC.
"""

from __future__ import annotations

import copy
import html
import re
import types

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from pentest import report_bounds as bounds
from pentest import utils
from pentest.models import PentestScan
from tests.pdf_text import read_pdf
from tests.test_the_scan_report_prints_what_it_knows import report  # noqa: F401 - a fixture, used by name

RECORD = "the scan's record (GET /api/pentest/scans/b-1/)"


def _scan(findings, **engine):
    return types.SimpleNamespace(
        engine_response={"scan_id": "run-1", "findings": findings, **engine}, target_shown="https://app.example.test",
        status="completed", created_at="2026-12-25", uuid="b-1", engagement=None)


def _finding(n, severity="low", **more):
    return {"type": f"check_{n}", "severity": severity, "message": f"message {n}", **more}


def _doc(report, scan, **context):  # noqa: F811 - the fixture, by name
    report.render_scan_pdf_bytes_html(scan, context)
    return html.unescape(report._captured["doc"])


#: More findings than are drawn, the most severe of them last.
MANY = [*(_finding(n) for n in range(159)), _finding(159, "critical")]
#: Every text of a finding, each longer than is drawn in both ways.
LONG = "a line of an answer\n" * 5_000
FULL = {field: LONG for field in bounds.TEXTS}


# ------------------------------------------------------------------- the findings


def test_the_most_severe_findings_are_drawn_and_the_rest_are_counted_in_words(report):  # noqa: F811
    doc = _doc(report, _scan(MANY))
    assert doc.count('<article class="finding"') == bounds.MAX_FINDINGS == 100
    assert "message 159" in doc and "message 98<" in doc and "message 99<" not in doc.split("Raw Engine Response")[0]
    assert (f"100 of 160 findings are shown here, the most severe first. The other 60 are not in this list: every "
            f"finding is in {RECORD}.") in doc
    # Every count is of all of them.
    assert re.search(r'class="sp-num">160<', doc)


def test_a_table_that_lists_the_first_few_says_how_many_it_leaves_out(report):  # noqa: F811
    for context, listed in (({}, (12,)), ({"variant": "print"}, (8, 6))):
        doc = _doc(report, _scan(MANY), **context)
        for n in listed:
            assert f"{n} of 160 findings are shown here, the most severe first. The other {160 - n} are" in doc
        doc = _doc(report, _scan(MANY[:5]), **context)
        assert "are shown here" not in doc


def test_a_report_that_holds_everything_says_nothing_is_left_out(report):  # noqa: F811
    doc = _doc(report, _scan([_finding(1, details="one line\nand another", payload="p")]))
    assert '<div class="left-out">' not in doc and "one line\nand another" in doc


# ------------------------------------------------------------------- the texts of one


@pytest.mark.parametrize("field", bounds.TEXTS)
def test_a_text_is_cut_to_its_lines_and_characters_and_the_rest_is_counted(report, field):  # noqa: F811
    doc = _doc(report, _scan([_finding(1, **{field: LONG})])).split("Raw Engine Response")[0]
    card = doc.split('<article class="finding"')[1].split("</article>")[0]
    assert card.count("a line of an answer") == bounds.MAX_LINES
    left = len(LONG) - bounds.MAX_LINES * 20
    assert f"{left:,} more characters, on 4,961 more lines, left out here" in doc
    assert f"Of this finding's texts, 1 cut short. Each is whole in {RECORD}." in doc

    doc = _doc(report, _scan([_finding(1, **{field: "w" * 9_000})])).split("Raw Engine Response")[0]
    assert "7,000 more characters left out here" in doc and "w" * 2_001 not in doc


def test_cut_says_exactly_what_is_left():
    assert bounds.cut("a\nb") == ("a\nb", "")
    assert bounds.cut("abcd", chars=3) == ("abc", "1 more character left out here")
    assert bounds.cut("a\nb\nc\n", lines=2) == ("a\nb\n", "2 more characters, on 2 more lines, left out here")
    for text in ("x" * 5_000, "x\n" * 5_000, "x\r\n" * 3_000, "\u2028" * 3_000):
        kept, said = bounds.cut(text)
        assert text.startswith(kept) and len(kept) <= bounds.MAX_CHARS and len(kept.splitlines()) <= bounds.MAX_LINES
        assert said.startswith(f"{len(text) - len(kept):,} more characters")


def test_the_lines_of_all_the_texts_are_bounded_and_go_to_the_most_severe(report):  # noqa: F811
    findings = [_finding(n, "critical" if n == 99 else "low", **FULL) for n in range(120)]
    shown, left_out = bounds.drawn(findings, lambda f: 0 if f["severity"] == "critical" else 1)
    assert (len(shown), left_out) == (100, 20)
    drawn_lines = sum(bounds._takes(f[field]) for f in shown for field in bounds.TEXTS if field in f)
    assert drawn_lines <= bounds.MAX_REPORT_LINES
    (critical,) = [f for f in shown if f["severity"] == "critical"]
    assert critical["texts_left_out"] == 0 and len(critical["left_out"]) == len(bounds.TEXTS)
    assert shown[-1]["severity"] == "critical", "the findings drawn keep the engine's order"
    doc = _doc(report, _scan(findings))
    assert f"Of this finding's texts, {len(bounds.TEXTS)} not shown. Each is whole in {RECORD}." in doc


def test_names_ids_and_the_coverage_panel_are_bounded_too(report):  # noqa: F811
    big = "n" * 50_000
    finding = _finding(1, type=big, title=big, signature_id=big, cvss_vector=big, cvss_score=big, retest_status=big,
                       detector_measurement={"false_positive_rate": 0.1, "corpus_size": {"negatives": big}})
    checks = [{"check": f"check_{n}", "state": "performed"} for n in range(500)]
    checks += [{"check": f"other_{n}", "state": "not_performed", "detail": big} for n in range(500)]
    for variant in ("obsidian", "print"):
        doc = _doc(report, _scan([finding], coverage={"checks": checks, "notes": [big] * 500}, mode=big, scope=big),
                   variant=variant).split("Raw Engine Response")[0]
        assert len(doc) < 200_000 and "n" * 400 not in doc.replace("n" * 600, "", 1)
        assert "Performed (500):" in doc
        assert f"420 more checks that were performed are in {RECORD}" in doc
        assert f"460 more checks that did not run in full are in {RECORD}" in doc


def test_the_appendix_quotes_a_bounded_start_and_says_so(report):  # noqa: F811
    doc = _doc(report, _scan([], numbers=list(range(100_000))))
    quoted = doc.split('<pre class="codeblock json">')[1].split("</pre>")[0]
    assert len(quoted) <= bounds.MAX_RAW_CHARS and quoted.count("\n") <= bounds.MAX_RAW_LINES
    assert f"the first 8,000 characters or 320 lines; the whole of it is in {RECORD}" in doc


# ------------------------------------------------------------------- the whole is kept


def test_drawing_a_report_changes_nothing_of_the_scans_record(report):  # noqa: F811
    scan = _scan([{**f, **FULL} for f in MANY])
    before = copy.deepcopy(scan.engine_response)
    _doc(report, scan)
    utils._render_scan_pdf_bytes_reportlab(scan)
    assert scan.engine_response == before


@pytest.mark.django_db
def test_the_route_a_report_names_holds_every_finding_whole():
    """No renderer is stubbed here: the routes load what they draw with."""
    owner = get_user_model().objects.create_user(username="ana", password="x", role="analyst")
    scan = PentestScan.objects.create(
        user=owner, target_url="https://app.example.test/", consent=True, status=PentestScan.STATUS_COMPLETED,
        engine_response={"findings": [{**f, **FULL} for f in MANY]})
    route = re.fullmatch(r"the scan's record \(GET (/api/pentest/scans/[^)]*)\)", bounds.where(scan)).group(1)
    client = APIClient()
    client.force_authenticate(user=owner)
    answered = client.get(route)
    assert answered.status_code == 200
    assert scan.engine_response in answered.json().values(), "the route does not hold the whole answer"


# ------------------------------------------------------------------- the built documents

#: The longest report there is: every list and every text past its bound.
WORST = [_finding(n, **FULL) for n in range(400)]


def test_the_plainer_renderer_draws_the_same_part_and_says_the_same():
    text = " ".join(read_pdf(utils._render_scan_pdf_bytes_reportlab(_scan(WORST))).lines.split())
    assert "100 of 400 findings are shown here, the most severe first." in text
    assert "Each is whole in the scan's record" in text
    assert text.count("Finding ") >= 100


def test_the_longest_report_there_is_has_a_bounded_number_of_pages(monkeypatch):
    """Laid out for real, and counted as it is laid out."""
    weasyprint = pytest.importorskip("weasyprint")
    from pentest import report_mythos

    pages = []

    class Counted(weasyprint.HTML):
        def write_pdf(self):
            laid_out = self.render()
            pages.append(len(laid_out.pages))
            return b"%PDF-"

    monkeypatch.setattr(report_mythos, "HTML", Counted)
    report_mythos.render_scan_pdf_bytes_html(_scan(WORST, coverage={"checks": [
        {"check": f"c{n}", "state": "not_performed", "detail": LONG} for n in range(400)]}))
    assert len(pages) == 1 and 5 < pages[0] <= 80, pages
