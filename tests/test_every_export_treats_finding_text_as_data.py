"""Every export and rendered document treats finding text as data (item 55, backend half).

A finding's title, a target's name, an engine's message are text a target or an engine
chose. Every export writes them as text (``assurance.inert_export``):

- a spreadsheet cell that would be a formula is written as text, every cell is quoted,
  and no value adds a row or a column;
- a download is named from ids, never from finding text, and a header that says a text
  says it on one line, so no target name adds a header;
- JSON carries text as text.

The inventory below lists every export in this backend -- every place that names a
download, renders a document, writes CSV or sends a mail -- with the test that feeds it
hostile input, and fails for one with none. The PDF scan report is #247's
(``tests/test_the_scan_report_prints_every_value_as_text.py``), listed, not redone.
"""

from __future__ import annotations

import ast
import csv
import html
import importlib
import io
import json
import types
import uuid
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.core import mail
from rest_framework.test import APIClient

from assurance import inert_export as ie

REPO = Path(__file__).resolve().parent.parent
User = get_user_model()

HOSTILE_CELLS = [
    '=HYPERLINK("http://evil.test","x")', "+1+1", "-2+3", "@SUM(A1:A9)", "\t=1", "\r=1", "  =1+1", " @x",
    "a,b,c", 'say "hi", then', "line one\nline two", "row\r\n=1,2,3", "plain", "", None, 42, "café ☕",
]
HOSTILE_TEXT = '<script>alert("x")</script>\r\nBcc: someone@evil.test\n=1+1;\u2028X-Injected: 1\x00'


# ------------------------------------------------------------------ a spreadsheet cell


@pytest.mark.parametrize("value", HOSTILE_CELLS, ids=repr)
def test_a_cell_that_would_be_a_formula_is_written_as_text(value):
    cell = ie.csv_cell(value)
    text = "" if value is None else str(value)
    assert cell in (text, "'" + text)
    assert not cell.startswith(ie.FORMULA_LEADS) and not cell.lstrip(" ").startswith(ie.FORMULA_LEADS)
    assert cell == ("'" + text if text.lstrip(" ").startswith(ie.FORMULA_LEADS) else text)


def test_no_value_adds_a_row_or_a_column():
    header = ["title", "target", "message"]
    rows = [[value, value, "x"] for value in HOSTILE_CELLS]
    document = ie.write_csv(header, rows)
    read = list(csv.reader(io.StringIO(document, newline="")))
    assert len(read) == len(rows) + 1
    assert all(len(row) == 3 for row in read)
    assert read[0] == header
    assert [row[:2] for row in read[1:]] == [[ie.csv_cell(v), ie.csv_cell(v)] for v in HOSTILE_CELLS]
    # Every cell quoted, every record ended CRLF.
    assert document.startswith('"title","target","message"\r\n')


def test_a_row_of_the_wrong_width_is_refused():
    with pytest.raises(ValueError):
        ie.write_csv(["a", "b"], [["1", "2", "3"]])


# --------------------------------------------------------- file names and headers


@pytest.mark.parametrize("stem", [
    HOSTILE_TEXT, '"; filename=evil.exe', "../../etc/passwd", "a\r\nSet-Cookie: x=1", "", None, "ok-id_1.2",
])
def test_a_download_is_named_in_safe_characters_whatever_it_is_given(stem):
    value = ie.disposition(stem, "pdf")
    name = value.removeprefix('attachment; filename="').removesuffix('"')
    assert value == f'attachment; filename="{name}"'
    assert name.endswith(".pdf") and set(name) <= set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
    assert not name.startswith(".")
    assert ie.disposition("ok-id_1.2", "pdf") == 'attachment; filename="ok-id_1.2.pdf"'


def test_a_header_text_is_one_line():
    line = ie.header_text(HOSTILE_TEXT)
    assert "\r" not in line and "\n" not in line and "\u2028" not in line and "\x00" not in line
    assert line.startswith('<script>alert("x")</script>  Bcc: someone@evil.test')
    assert len(ie.header_text("x" * 500)) == ie.MAX_HEADER


def test_a_target_name_adds_no_header_to_the_report_mail(settings):
    from pentest.utils import send_pentest_scan_email

    settings.EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
    scan = types.SimpleNamespace(uuid=uuid.uuid4(), target_shown="https://shop.test/\r\nBcc: someone@evil.test")
    send_pentest_scan_email(scan, b"%PDF-1.4", "owner@customer.test", from_email="reports@platform.test")
    (sent,) = mail.outbox
    assert "\n" not in sent.subject and "\r" not in sent.subject
    assert sent.bcc == [] and sent.to == ["owner@customer.test"]
    assert sent.attachments[0][0] == f"pentest_scan_{scan.uuid}.pdf"
    # The body says the target as given; the headers carry it on one line, and add none.
    message = sent.message()
    assert message["Bcc"] is None and "\n" not in message["Subject"]
    assert sorted(set(message.keys())) == ["Content-Type", "Date", "From", "MIME-Version", "Message-ID", "Subject", "To"]


# ------------------------------------------------------------- documents and JSON


@pytest.mark.django_db
def test_the_cve_pdf_is_named_by_its_id_and_draws_hostile_text_as_text():
    from detection.models import CVEClassifyResult

    user = User.objects.create_user(username="cve-reader", password="x")
    cve = CVEClassifyResult.objects.create(
        input_text=HOSTILE_TEXT, engine_response={"title": HOSTILE_TEXT}, owner=user
    )
    client = APIClient()
    client.force_authenticate(user=user)
    response = client.get(f"/api/detection/cve/{cve.pk}/pdf/")
    assert response.status_code == 200
    assert response["Content-Disposition"] == f'attachment; filename="cve_{cve.pk}.pdf"'
    body = response.content
    assert body.startswith(b"%PDF")
    # Text, never an action: no script, launch or open action anywhere in the document.
    for name in (b"/JavaScript", b"/JS ", b"/Launch", b"/OpenAction", b"/AA "):
        assert name not in body, name


@pytest.mark.django_db
def test_the_stop_trail_document_escapes_every_value(monkeypatch):
    from audit import views as audit_views
    from failsafe.models import FailsafeAuditEvent, FailsafeCommand
    from failsafe.signing import make_draft

    class _Rendered:
        def __init__(self, string):
            self.string = string

        def write_pdf(self):
            return self.string.encode()

    monkeypatch.setattr(audit_views, "HTML", _Rendered)
    command = FailsafeCommand.objects.create(**make_draft("pause", HOSTILE_TEXT, HOSTILE_TEXT, 600), required_signatures=1)
    FailsafeAuditEvent.objects.create(
        command=command, event="signed", actor_name=HOSTILE_TEXT[:150],
        detail={"key_id": HOSTILE_TEXT, "why": HOSTILE_TEXT, "reason": HOSTILE_TEXT, "ip_address": HOSTILE_TEXT})
    admin = User.objects.create_user(username="auditor", password="x", role=User.Roles.ADMIN)
    client = APIClient()
    client.force_authenticate(user=admin)
    response = client.get("/api/audit/export-pdf/")
    assert response.status_code == 200, response.content[:200]
    page = response.content.decode()
    assert "<script" not in page and html.escape('<script>alert("x")</script>', quote=True) in page
    assert response["Content-Disposition"] == 'inline; filename="stop_trail.pdf"'


@pytest.mark.django_db
def test_a_finding_s_text_is_text_in_the_json_it_is_served_as():
    from assurance.models import Deployment, Finding

    owner = User.objects.create_user(username="json-owner", password="x", role=User.Roles.ADMIN)
    dep = Deployment.objects.create(name=HOSTILE_TEXT[:100], owner=owner)
    finding = Finding.objects.create(
        deployment=dep, fingerprint="fp-hostile", finding_type="xss", title=HOSTILE_TEXT, severity="high",
        recommendation=HOSTILE_TEXT,
    )
    client = APIClient()
    client.force_authenticate(user=owner)
    response = client.get(f"/api/assurance/findings/{finding.uuid}/")
    assert response.status_code == 200
    assert response["Content-Type"].startswith("application/json")
    body = json.loads(response.content)
    assert body["title"] == HOSTILE_TEXT and body["recommendation"] == HOSTILE_TEXT


@pytest.mark.django_db
def test_the_exposure_report_json_carries_hostile_text_as_text():
    from assurance.economics.models import FinancialScenario
    from assurance.models import Deployment
    from tests.test_economics_exposure_report import HOSTILE, _client, _url, _version

    people = {
        "owner": User.objects.create_user(username="xo", password="x", role="admin"),
        "analyst": User.objects.create_user(username="xa", password="x", role="analyst"),
    }
    deployment = Deployment.objects.create(name="<i>dep</i>", owner=people["owner"])
    scenario, _ = _version(deployment, people["analyst"], approve=True)
    FinancialScenario._base_manager.filter(pk=scenario.pk).update(title=HOSTILE)
    response = _client(people["owner"]).get(_url(deployment, "?output=json"))
    assert response.status_code == 200, response.content[:300]
    raw = response.content.decode()
    assert any(HOSTILE in text for text in _strings(json.loads(raw)))
    assert "&lt;" not in raw and "&amp;" not in raw  # text, never markup made of it


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for one in value.values():
            yield from _strings(one)
    elif isinstance(value, list):
        for one in value:
            yield from _strings(one)


# ------------------------------------------------------------------- the inventory


#: Every export in this backend -- ``path::function`` of each place that names a download,
#: renders a document (PDF or HTML), writes CSV or sends a mail -- and the test that feeds
#: it hostile input: ``(test module, test function)``.
EXPORTS = {
    "pentest/views.py::download_scan_pdf": (
        "tests.test_the_scan_report_prints_every_value_as_text", "test_no_planted_markup_is_markup_in_either_edition",
    ),
    "pentest/views.py::download_scan_sarif": (
        "tests.test_a_scan_leaves_as_a_sarif_log", "test_no_secret_leaves_and_a_finding_s_text_is_only_text",
    ),
    "pentest/utils.py::send_pentest_scan_email": (
        "tests.test_every_export_treats_finding_text_as_data", "test_a_target_name_adds_no_header_to_the_report_mail",
    ),
    "detection/views.py::CVEPDFAPIView.get": (
        "tests.test_every_export_treats_finding_text_as_data",
        "test_the_cve_pdf_is_named_by_its_id_and_draws_hostile_text_as_text",
    ),
    "audit/views.py::StopTrailPDFView.get": (
        "tests.test_every_export_treats_finding_text_as_data", "test_the_stop_trail_document_escapes_every_value",
    ),
    "assurance/economics/report_api.py::ReceiptView.get": (
        "tests.test_every_export_treats_finding_text_as_data",
        "test_a_download_is_named_in_safe_characters_whatever_it_is_given",
    ),
    "assurance/economics/report_api.py::ExposureReportView.get": (
        "tests.test_economics_exposure_report", "test_every_text_is_escaped_in_the_html_and_the_pdf",
    ),
    "assurance/economics/ready_reports_api.py::_PageView._answer": (
        "tests.test_what_changed_between_two_runs_adds_up", "test_the_shares_add_up_and_name_what_moved_the_loss",
    ),
    "assurance/records/api.py::WorkflowPackageFileView.get": (
        "tests.test_a_package_on_one_workflow_is_read_from_one_moment_and_kept_as_made",
        "test_what_somebody_recorded_is_text_on_the_page_and_nothing_is_loaded",
    ),
    "assurance/records/api.py::WorkflowPackagePageView.get": (
        "tests.test_a_package_on_one_workflow_is_read_from_one_moment_and_kept_as_made",
        "test_what_somebody_recorded_is_text_on_the_page_and_nothing_is_loaded",
    ),
    "assurance/rule_map_api.py::RuleMapExportView.get": (
        "tests.test_the_rule_map_says_what_it_leaves_out", "test_every_text_is_text_in_both_documents",
    ),
    "assurance/inert_export.py::write_csv": (
        "tests.test_every_export_treats_finding_text_as_data", "test_no_value_adds_a_row_or_a_column",
    ),
}

#: What marks an export: a download's name, a document or CSV media type, a CSV writer,
#: or a mail.
_MARKS = ("Content-Disposition", "application/pdf", "text/html", "text/csv", "spreadsheet")
_CALLS = ("writer", "DictWriter", "EmailMessage", "EmailMultiAlternatives", "send_mail")
_PACKAGES = ("accounts", "ai_engine", "assurance", "audit", "claimsfile", "detection", "failsafe", "idempotency",
             "pentest", "safety", "tools")


def _sites(tree: ast.AST, path: str) -> set[str]:
    found: set[str] = set()

    def visit(node, scope):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.Expr) and isinstance(child.value, ast.Constant):
                continue  # a docstring describes; it exports nothing
            inner = scope
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                inner = [*scope, child.name]
            marked = (isinstance(child, ast.Constant) and isinstance(child.value, str)
                      and any(mark in child.value for mark in _MARKS)) or (
                isinstance(child, ast.Call) and (
                    (isinstance(child.func, ast.Attribute) and child.func.attr in _CALLS
                     and not (child.func.attr == "writer" and ast.unparse(child.func.value) != "csv"))
                    or (isinstance(child.func, ast.Name) and child.func.id in _CALLS[2:])
                ))
            if marked and scope:
                found.add(f"{path}::{'.'.join(scope)}")
            visit(child, inner)

    visit(tree, [])
    return found


def test_every_export_is_listed_with_a_hostile_input_test():
    found: set[str] = set()
    for package in _PACKAGES:
        for source in sorted((REPO / package).rglob("*.py")):
            parts = source.relative_to(REPO).parts
            if "migrations" in parts or any("settings" in part.lower() for part in parts):
                continue
            path = "/".join(parts)
            found |= _sites(ast.parse(source.read_text(encoding="utf-8")), path)
    assert found == set(EXPORTS), sorted(found ^ set(EXPORTS))
    for site, (module, test) in EXPORTS.items():
        assert callable(getattr(importlib.import_module(module), test, None)), (site, module, test)


def test_the_inventory_finds_what_it_looks_for():
    planted = ast.parse(
        "def export(rows):\n    import csv\n    w = csv.writer(out)\n"
        "def name(r):\n    r['Content-Disposition'] = 'x'\n"
        "class V:\n    def get(self):\n        return HttpResponse(b'', content_type='text/csv')\n"
        "def mail():\n    EmailMessage(subject='s')\n"
        "def other():\n    return 'nothing here'\n"
    )
    assert _sites(planted, "p.py") == {"p.py::export", "p.py::name", "p.py::V.get", "p.py::mail"}


def test_nothing_but_the_one_writer_writes_csv():
    writers = set()
    for package in _PACKAGES:
        for source in sorted((REPO / package).rglob("*.py")):
            parts = source.relative_to(REPO).parts
            if "migrations" in parts or any("settings" in part.lower() for part in parts):
                continue
            text = source.read_text(encoding="utf-8")
            if "csv.writer" in text or "csv.DictWriter" in text:
                writers.add("/".join(parts))
    assert writers == {"assurance/inert_export.py"}
