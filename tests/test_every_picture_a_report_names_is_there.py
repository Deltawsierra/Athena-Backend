"""Every picture, drawing and font a scan report names is in the repository.

The report is drawn by weasyprint, which leaves out a picture it cannot find and says so in
its log alone: a report with a hole in it is still a report, and no other test here draws one.
So the names are held to the files, in both editions and for each worst severity, and in
every branch of the module that no sample below reaches.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

import pytest

from tests.test_the_scan_report_prints_what_it_knows import _finding, _scan, report  # noqa: F401 - a fixture

NAMED = re.compile(r"file://([^\"')]+)")
PEOPLE = {"reviewers": [{"name": "Reviewer One", "title": "Reviewer"}], "client": "Example Client"}


@pytest.mark.parametrize("variant", ["obsidian", "print"])
@pytest.mark.parametrize("worst", ["critical", "high", "medium", "low", "info", None])
def test_a_report_names_no_picture_that_is_not_there(report, variant, worst):  # noqa: F811
    findings = [] if worst is None else [_finding("cors", "Any Origin is reflected", worst)]
    report.render_scan_pdf_bytes_html(_scan(findings), {**PEOPLE, "variant": variant})
    named = {unquote(name) for name in NAMED.findall(report._captured["doc"])}
    assert len(named) > 5, "read no names: the search looks for the wrong thing"
    assert sorted(name for name in named if not Path(name).is_file()) == []


def test_no_line_of_the_report_names_a_picture_that_is_not_there(report):  # noqa: F811
    source = Path(report.__file__).read_text(encoding="utf-8")
    literals = set(re.findall(r"""["']([\w/ -]+\.(?:png|svg|ttf))["']""", source))
    assert len(literals) > 40, "read too few names: the search looks for the wrong thing"
    folders = (report.IMG_DIR, report.SVG_DIR, report.FONT_DIR)
    assert sorted(name for name in literals if not any((folder / name).is_file() for folder in folders)) == []
