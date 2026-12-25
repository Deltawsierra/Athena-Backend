"""A report's fixed sentences about the product are citations of the claims file.

``pentest/report_mythos.py`` and ``assurance/economics/exposure_report.py`` each hold their
sentences in ``CITED``: the text, the line it cites, the level, and a plain fallback. The
core's check decides which is printed (``claimsfile.said``; docs/claims-file/record.md,
section 6). A claims file changes a report's words at most: it never fails the report, and
with none on record the report is the one it always was.
"""

from __future__ import annotations

import copy
import json
import logging
import re
import sys

import pytest
from django.contrib.auth import get_user_model
from mythos_core import claims_file as cf

import claimsfile
from assurance.economics import exposure_report
from assurance.models import Deployment
from claimsfile import reading
from pentest import utils
from tests import claims_files as given
from tests.test_the_scan_report_prints_what_it_knows import FINDINGS, _scan
from tests.test_the_scan_report_prints_what_it_knows import report as scan_report  # noqa: F401

SAID = "The sample report counts each figure once."
FALLBACK = "The report counts figures."
BESIDE = "The sample report names each figure it left out."
EVIDENCE = {
    "planned": [("plan", given.PLAN)],
    "built": [("change", given.CHANGE), ("plan", given.PLAN)],
    "tested": [("change", given.CHANGE), ("plan", given.PLAN), ("test", given.TEST)],
}


@pytest.fixture(autouse=True)
def keys(settings):
    settings.CLAIMS_FILE_KEYRING = given.published()


@pytest.fixture
def report(scan_report):  # noqa: F811
    """The scan report through a stub of its renderer, and out of the way afterwards: no
    later test renders through the stub."""
    yield scan_report
    sys.modules.pop("pentest.report_mythos", None)


def _line(id, text, level="tested", **fields):
    evidence = [{"kind": kind, "id": name} for kind, name in EVIDENCE[level]]
    return given.line(id, text, level=level, evidence=evidence, **fields)


def _sentence(text=SAID, cites="sample.counts", level="built", block=1, fallback=FALLBACK):
    return {"text": text, "cites": cites, "level": level, "block": block, "fallback": fallback}


def _recorded(*lines, **fields):
    by = get_user_model().objects.create_user("signer@example.com", "signer@example.com", "pw")
    return given.put_on_record(given.file(lines=sorted(lines, key=lambda each: each["id"]), **fields), by)


def _one(**fields):
    return claimsfile.said({"one": _sentence(**fields)})["one"]


# ---------------------------------------------------------------- which one is said


@pytest.mark.django_db
def test_a_sentence_whose_line_holds_it_is_said():
    _recorded(_line("sample.counts", SAID))
    assert _one() == SAID
    # Line breaks are the page's own.
    assert _one(text=SAID.replace(" each", "\n    each")) == SAID.replace(" each", "\n    each")


@pytest.mark.django_db
def test_a_report_sentence_whose_line_is_planned_is_shown_as_its_plain_fallback():
    _recorded(_line("sample.counts", SAID, level="planned"))
    assert claimsfile.read("product").state == "current"
    assert _one() == FALLBACK


@pytest.mark.django_db
@pytest.mark.parametrize("fields", [
    {"cites": "sample.no-such-line"},
    {"level": "audited"},
    {"text": "The sample report counts each figure twice."},
])
def test_a_sentence_its_line_does_not_hold_is_shown_as_its_fallback(fields):
    _recorded(_line("sample.counts", SAID))
    assert _one(**fields) == FALLBACK


@pytest.mark.django_db
def test_a_sentence_is_shown_as_its_fallback_in_every_state_but_current(settings):
    assert _one() == FALLBACK  # nothing on record
    row = _recorded(_line("sample.counts", SAID, expires_at=None))
    assert _one() == SAID
    settings.CLAIMS_FILE_KEYRING = given.published(status="revoked")
    assert claimsfile.read("product").state != "current"
    assert _one() == FALLBACK
    settings.CLAIMS_FILE_KEYRING = given.published()
    type(row).objects.filter(pk=row.pk)._raw_delete(using="default")
    assert _one() == FALLBACK


@pytest.mark.django_db
def test_a_sentence_whose_companion_is_not_said_beside_it_is_not_said_either():
    _recorded(_line("sample.counts", SAID, travels_with=["sample.names"]), _line("sample.names", BESIDE, level="built"))

    def both(**beside):
        said = claimsfile.said(
            {"one": _sentence(), "two": _sentence(text=BESIDE, cites="sample.names", fallback="b") | beside}
        )
        return said["one"], said["two"]

    assert both() == (SAID, BESIDE)
    assert both(level="tested") == (FALLBACK, "b")  # the companion fell, and took the other with it
    assert both(block=2) == (FALLBACK, BESIDE)  # said elsewhere is not said beside it


@pytest.mark.django_db
def test_nothing_is_said_while_the_file_lists_wording_only_a_person_can_judge():
    person = given.phrase() | {"id": "forbid.tone", "match": "review_only", "text": "a tone that promises"}
    _recorded(_line("sample.counts", SAID), forbidden=[person])
    assert claimsfile.read("product").state == "current"
    assert _one() == FALLBACK


@pytest.mark.django_db
def test_a_read_or_a_check_that_raises_leaves_every_fallback_and_is_logged(monkeypatch, caplog):
    _recorded(_line("sample.counts", SAID))

    def broken(*args, **kwargs):
        raise RuntimeError("no reading")

    for module, name in ((claimsfile, "read"), (cf, "check")):
        caplog.clear()
        with monkeypatch.context() as patched, caplog.at_level(logging.ERROR, logger="claimsfile"):
            patched.setattr(module, name, broken)
            assert _one() == FALLBACK
        assert "says their fallbacks" in caplog.text


# ------------------------------------------------------------------ the two reports


def test_the_scan_report_says_its_fallbacks_where_its_caller_hands_it_no_check(report):
    assert report._said({}) == {name: each["fallback"] for name, each in report.CITED.items()}


def _tables(report):
    return {"scan": report.CITED, "exposure": exposure_report.CITED}


def _file_of(cited, level="tested"):
    """A product file whose lines are exactly the sentences ``cited`` holds."""
    texts: dict[str, list] = {}
    for each in cited.values():
        texts.setdefault(each["cites"], []).append(" ".join(each["text"].split()))
    return [
        _line(name, words[0], level=level, variants=sorted(set(words) - {words[0]})) for name, words in texts.items()
    ]


@pytest.mark.django_db
@pytest.mark.parametrize("which", ["scan", "exposure"])
def test_every_cited_sentence_can_be_a_line_and_is_then_said_as_it_stands(report, which):
    cited = _tables(report)[which]
    changed = {name: {**each, "fallback": "-"} for name, each in cited.items()}
    assert set(claimsfile.said(changed).values()) == {"-"}
    _recorded(*_file_of(cited))
    assert claimsfile.said(changed) == {name: each["text"] for name, each in cited.items()}


def test_every_fallback_is_the_sentence_itself_today(report):
    """So the report reads the same whatever the file says. A weaker fallback changes what a
    customer reads: it is agreed first, and this test changes with it."""
    for cited in _tables(report).values():
        assert cited and all(each["fallback"] == each["text"] for each in cited.values())


def _marked(monkeypatch, module):
    """``module``'s sentences with a fallback that shows where each is printed."""
    marked = copy.deepcopy(module.CITED)
    for name, each in marked.items():
        each["fallback"] = f"[{name}]"
    monkeypatch.setattr(module, "CITED", marked)
    return marked


def _scan_page(report, edition):
    """As the routes and the mailing ask for it."""
    report._captured.clear()
    utils.render_scan_pdf_bytes(_scan(FINDINGS), context={"variant": edition})
    return report._captured["doc"]


#: What each edition prints where the scan carries no coverage of its own.
SERVED = {"standards_note", "owasp_top_ten", "owasp_asvs", "cvss", "cwe", "injection", "access", "transport",
          "exposure", "automatic", "closes"}
PRINTED = {"standards_note", "owasp_top_ten", "owasp_asvs", "cvss", "cwe", "headers", "print_injection",
           "print_access", "print_transport", "print_exposure", "print_automatic", "print_closes", "print_evidence"}


@pytest.mark.django_db
@pytest.mark.parametrize(("edition", "expected"), [("obsidian", SERVED), ("print", PRINTED)])
def test_the_scan_report_prints_a_fallback_for_a_planned_line_and_the_sentence_for_a_tested_one(
    report, monkeypatch, edition, expected
):
    cited = _marked(monkeypatch, report)
    row = _recorded(*_file_of(cited, level="planned"))
    page = _scan_page(report, edition)
    shown = set(re.findall(r"\[([a-z_]+)\]", page))
    assert expected <= shown and shown - expected <= {"scope", "integrity"}, shown ^ expected

    type(row).objects.filter(pk=row.pk)._raw_delete(using="default")
    given.put_on_record(given.file(lines=sorted(_file_of(cited), key=lambda each: each["id"])), _by())
    page = _scan_page(report, edition)
    assert not [name for name in cited if f"[{name}]" in page]
    assert all(cited[name]["text"] in page for name in expected)


def _by():
    return get_user_model().objects.first()


@pytest.mark.django_db
def test_the_exposure_report_prints_a_fallback_for_a_planned_line(monkeypatch):
    cited = _marked(monkeypatch, exposure_report)
    _recorded(*_file_of(cited, level="planned"))
    dep = Deployment.objects.create(name="payments-agent", owner=_by())
    page = exposure_report.render_html(exposure_report.document(dep))
    assert "[selection]" in page and "[total]" in page
    assert exposure_report.SELECTION_RULE not in page


def _exposures(dep):
    served = exposure_report.document(dep)
    return (exposure_report.render_html(served), exposure_report.render_pdf(served),
            json.dumps(exposure_report.json_document(served), sort_keys=True, default=str))


@pytest.mark.django_db
def test_both_reports_render_the_same_bytes_with_no_claims_file_a_planned_one_and_a_broken_read(report, monkeypatch):
    dep = Deployment.objects.create(name="payments-agent", owner=get_user_model().objects.create_user("o@example.com"))

    def every():
        pages = [_scan_page(report, edition) for edition in ("obsidian", "print")]
        return pages, _exposures(dep)

    with monkeypatch.context() as patched:
        # The report as it was before anything asked a claims file: its own words.
        for module in (report, exposure_report):
            patched.setattr(
                module, "_said", lambda *asked, module=module: {n: s["text"] for n, s in module.CITED.items()}
            )
        before = every()
    assert every() == before  # nothing on record

    row = _recorded(*_file_of(report.CITED | exposure_report.CITED, level="planned"))
    assert every() == before
    type(row).objects.filter(pk=row.pk)._raw_delete(using="default")
    given.put_on_record(
        given.file(lines=sorted(_file_of(report.CITED | exposure_report.CITED), key=lambda each: each["id"])), _by()
    )
    assert claimsfile.read("product").state == "current"
    assert every() == before

    def broken(*args, **kwargs):
        raise RuntimeError("no reading")

    monkeypatch.setattr(reading, "read_subject", broken)
    monkeypatch.setattr(claimsfile, "read", broken)
    assert every() == before


@pytest.mark.django_db
def test_each_report_reads_the_record_once(report, monkeypatch):
    """Once per report: what the read costs does not grow with what is laid out."""
    asked = []
    real = claimsfile.read
    monkeypatch.setattr(claimsfile, "read", lambda subject, **kwargs: asked.append(subject) or real(subject, **kwargs))
    dep = Deployment.objects.create(name="payments-agent", owner=get_user_model().objects.create_user("o@example.com"))
    _scan_page(report, "obsidian")
    assert asked == ["product"]
    exposure_report.document(dep)
    assert asked == ["product", "product"]
