"""Every value the scan report prints from a scan, an engine or a caller is printed as text.

A scan's target, its status, its date and id, every field of every finding, the
coverage manifest, the evidence-pack summary, the engagement and anything a caller
passes are hostile input to the report's HTML: an engine relays what a target said,
and a target says what an attacker wrote. The cover printed the target, the status,
the date and the assessment id raw, and both attestations the id and the date; a
target of ``<img src=x onerror=...>`` was markup in the document WeasyPrint lays out.

Each field below is planted with a script tag, an img with onerror, an unclosed tag,
a quote and an ampersand, all marked with the field's name, and both editions are
assembled (weasyprint stubbed, as the other report tests do). None of the planted
markup may appear as markup; the fields each edition prints must appear as text.

Trusted markup, left as it is: the stylesheets (_css, _css_print), the fixed asset
images (_img, _svg, _icon: paths built from names in this module), the severity
chips and colours (the severity is one of SEVERITY_ORDER, _sev_of), and the
module's own constant copy (RISK_LABELS, RISK_BLURB, DEPLOY, CK_*, the integrity
block's status words). None of them carries a value from a scan, an engine or a
caller.
"""

from __future__ import annotations

import importlib
import sys
import types

import pytest


def _plain(field: str) -> str:
    """The field's marker: no underscore, which a type or check name is split on."""
    return field.replace("_", "")


def _payload(field: str) -> str:
    field = _plain(field)
    return f'<script>xs{field}</script><img src=x onerror=xo{field}><i xu{field} "xq{field}" at&txa{field}'


def _raw_markers(field: str) -> list[str]:
    """The planted markup, as it would read if it were not escaped (lower case:
    some fields are re-cased for display)."""
    field = _plain(field)
    return [f"<script>xs{field}", f"<img src=x onerror=xo{field}", f"<i xu{field}", f"at&txa{field}"]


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
    monkeypatch.delitem(sys.modules, "pentest.report_mythos", raising=False)
    mod = importlib.import_module("pentest.report_mythos")
    mod._captured = captured
    return mod


FINDING_FIELDS = ("type", "title", "message", "signature_description", "details", "explanation", "payload",
                  "signature_recommendation", "autofix_summary", "autofix_example", "narrative", "signature_id",
                  "cvss_score", "cvss_vector", "retest_status")
SCAN_FIELDS = ("target_shown", "status", "created_at", "uuid")
ENGINE_FIELDS = ("mode", "scope")
COVERAGE_FIELDS = ("check", "detail", "note")
CONTEXT_FIELDS = ("system_name", "version", "client_tier", "tagline", "reviewer_name", "reviewer_title")


def _engine(with_scan_id: bool):
    finding = {name: _payload(f"f_{name}") for name in FINDING_FIELDS}
    finding["severity"] = "high"
    finding["detector_measurement"] = {"false_positive_rate": 0.01, "corpus_size": {"negatives": _payload("f_neg")}}
    second = dict(finding, type="other_type")  # two findings: one carries a title of its own
    engine = {
        "findings": [finding, second],
        "coverage": {"checks": [
            {"check": _payload("c_check"), "state": "not_performed", "detail": _payload("c_detail")},
            {"check": "sql_injection", "state": "performed"}],
            "notes": [_payload("c_note")]},
        "evidence_pack": {"signed": False, "signed_reason": _payload("i_reason")},
        **{name: _payload(f"e_{name}") for name in ENGINE_FIELDS},
    }
    if with_scan_id:
        engine["scan_id"] = _payload("e_scan_id")
    return engine


def _scan(with_scan_id=True):
    return types.SimpleNamespace(
        engine_response=_engine(with_scan_id),
        engagement=types.SimpleNamespace(client_name=_payload("g_client"), name="n"),
        **{name: _payload(f"s_{name}") for name in SCAN_FIELDS})


def _context(variant):
    ctx = {name: _payload(f"x_{name}") for name in CONTEXT_FIELDS if not name.startswith("reviewer")}
    ctx["evidence_integrity"] = {"signed": False, "signed_reason": _payload("x_reason")}
    if variant == "print":
        ctx["variant"] = "print"
    return ctx


def _doc(report, scan, context):
    report.render_scan_pdf_bytes_html(scan, context)
    return report._captured["doc"].lower()


ALL = ([f"f_{n}" for n in FINDING_FIELDS] + ["f_neg"] + [f"s_{n}" for n in SCAN_FIELDS]
       + [f"e_{n}" for n in ENGINE_FIELDS] + ["e_scan_id", "c_check", "c_detail", "c_note", "i_reason",
                                              "g_client", "x_reason"]
       + [f"x_{n}" for n in CONTEXT_FIELDS])


@pytest.mark.parametrize("variant", ["obsidian", "print"])
@pytest.mark.parametrize("with_context", [False, True], ids=["as the routes call it", "with a caller's context"])
@pytest.mark.parametrize("with_scan_id", [True, False], ids=["engine scan id", "scan uuid"])
def test_no_planted_markup_is_markup_in_either_edition(report, variant, with_context, with_scan_id):
    context = _context(variant) if with_context else ({"variant": "print"} if variant == "print" else None)
    if with_context:
        context["reviewers"] = [{"name": _payload("x_reviewer_name"), "title": _payload("x_reviewer_title")}]
    doc = _doc(report, _scan(with_scan_id), context)
    found = [(field, marker) for field in ALL for marker in _raw_markers(field) if marker in doc]
    assert not found, found


#: Fields each edition prints, as the routes call it: each must be there, as text.
SHOWN = {
    "obsidian": ["s_target_shown", "s_status", "s_created_at", "e_scan_id", "e_mode", "e_scope", "g_client",
                 "f_message", "f_payload", "f_signature_id", "f_narrative", "c_check", "c_detail", "c_note"],
    "print": ["s_target_shown", "s_status", "s_created_at", "e_scan_id", "e_mode", "g_client", "f_signature_id", "f_signature_description",
              "c_check", "c_note"],
}


@pytest.mark.parametrize("variant", ["obsidian", "print"])
def test_the_values_each_edition_prints_are_there_as_text(report, variant):
    doc = _doc(report, _scan(), {"variant": "print"} if variant == "print" else None)
    for field in SHOWN[variant]:
        assert f"&lt;script&gt;xs{_plain(field)}" in doc, field
