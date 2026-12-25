"""The scan report's wording is the owner's (1 Dec), in both editions.

- The cover motto is "What was tested, what was found, what was not tested".
- The outcome line is "A finding is closed when its retest fails and ordinary work still
  succeeds".
- The three reassurance wordings that still stood are gone: "A safer tomorrow builds
  confidence today" (both editions), the print edition's "Reduced risk ... a more trusted
  system" outcome, and the print edition's other mottos ("A safer tomorrow builds human
  potential", "Due diligence builds trust", "Same higher ground. A safer tomorrow.").
- The print edition's evidence page was headed "Verified. Documented. Trusted.", whatever
  its table held, and also when it said that no evidence was recorded. Its heading now names
  what the page shows.

weasyprint is stubbed through ``sys.modules`` as the other report tests do: both editions
are assembled without rendering a PDF.
"""

from __future__ import annotations

import re

import pytest

from tests.test_the_scan_report_prints_what_it_knows import FINDINGS, _doc, _scan, report  # noqa: F401 (fixture)

COVER_MOTTO = "What was tested, what was found, what was not tested"
OUTCOME = "A finding is closed when its retest fails and ordinary work still succeeds."
GONE = (
    "a safer tomorrow builds confidence today",
    "reduced risk, stronger compliance, and a more trusted system ready for scaled deployment",
    "a safer tomorrow builds human potential",
    "due diligence builds trust",
    "build a safer tomorrow",
)
PRINT_ONLY_GONE = ("same higher ground. a safer tomorrow.", "verified. documented. trusted.")


def _words(doc: str) -> str:
    """The page's text as a reader sees it: tags dropped, whitespace run together."""
    text = re.sub(r"<[^>]+>", " ", doc[doc.index("<body"):])
    return re.sub(r"\s+", " ", text).replace(" .", ".").replace(" ,", ",").strip()


def _edition(report, variant):  # noqa: F811 (the fixture)
    return _doc(report, _scan(), {"variant": variant} if variant == "print" else None)


@pytest.mark.parametrize("variant", ["obsidian", "print"])
def test_the_cover_motto_and_the_outcome_line_are_the_owner_s(report, variant):  # noqa: F811
    words = _words(_edition(report, variant))

    assert COVER_MOTTO in words, variant
    assert OUTCOME in words, variant


@pytest.mark.parametrize("variant", ["obsidian", "print"])
def test_no_reassurance_wording_still_stands(report, variant):  # noqa: F811
    words = _words(_edition(report, variant)).lower()

    for wording in GONE + (PRINT_ONLY_GONE if variant == "print" else ()):
        assert wording not in words, (variant, wording)
    assert "!" not in words


def test_the_print_edition_carries_no_motto_but_the_cover_s(report):  # noqa: F811
    doc = _edition(report, "print")

    for kept_out in ('class="pc-vert"', 'class="outcome-motto"', 'class="seal-txt"', 'class="cl-words"'):
        assert kept_out not in doc, kept_out
    assert doc.count(COVER_MOTTO) == 1


@pytest.mark.parametrize("findings", [FINDINGS, []])
def test_the_evidence_page_is_headed_by_what_it_shows(report, findings):  # noqa: F811
    doc = _doc(report, _scan(findings), {"variant": "print"})
    start = doc.index("Evidence &amp; Approvals")
    page = doc[start:doc.index("ev-table", start)]

    assert re.findall(r'class="sec-title">([^<]*)<', page) == ["Evidence on Record"]
    assert not re.search(r"trusted|verified", page, re.IGNORECASE)
    assert "print_evidence" not in report.CITED, "a sentence no page prints is still cited"
