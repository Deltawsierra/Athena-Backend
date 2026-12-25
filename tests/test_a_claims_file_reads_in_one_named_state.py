"""A recorded claims file reads in one named state, and only ``current`` hands it over
(``claimsfile.reading``; docs/claims-file/record.md).

None of the other states reads as "nothing stands in the way": each is given to the
core's outward check here, which refuses a sentence that cites a line in every one.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.db import connection, transaction
from mythos_core import claims_file as cf
from rest_framework.test import APIClient

import claimsfile
from assurance.models import Deployment
from claimsfile import recording
from claimsfile.models import ClaimsFileVersion
from tests import claims_files as given

pytestmark = pytest.mark.django_db

User = get_user_model()
BASE = "/api/claims-files"


@pytest.fixture(autouse=True)
def keys(settings):
    settings.CLAIMS_FILE_KEYRING = given.published()


@pytest.fixture
def admin():
    return User.objects.create_user(username="recorder", password="x", role=User.Roles.ADMIN)


@pytest.fixture
def client(admin):
    signed_in = APIClient()
    signed_in.force_authenticate(user=admin)
    return signed_in


def _record(document, by):
    return recording.record(document["subject"], given.signed(document), by=by)


def _altered(row, **columns):
    """The stored row changed underneath the app, past every refusal of a rewrite."""
    ClaimsFileVersion._base_manager.filter(pk=row.pk).update(**columns)


def _reads(reading, state, *reasons):
    assert (reading.state, reading.reasons) == (state, reasons)
    assert (reading.file is not None) == (state == "current")
    assert cf.STATES and state in cf.STATES
    # What a reader does with it: a sentence that cites a line is admitted only by current.
    said = given.line()["text"]
    report = cf.check([cf.Sentence(said, (cf.Citation("sample.retention", "planned"),))], reading,
                      surface="report", subject="product")
    codes = {finding.code for finding in report.refusals}
    assert codes == ({"not_yet_claimable"} if state == "current" else {state})


# ------------------------------------------------------------------ the states


def test_the_newest_version_that_verifies_reads_current(admin):
    first = given.file()
    _record(first, admin)
    second = given.after(first)
    _record(second, admin)
    reading = claimsfile.read("product")
    _reads(reading, "current")
    assert (reading.file.version, reading.digest) == (2, cf.digest(second))


def test_nothing_recorded_reads_missing():
    _reads(claimsfile.read("product"), "missing", "nothing_recorded")
    _reads(claimsfile.read("deployment:not-a-uuid"), "missing", "nothing_recorded")


def test_a_version_older_than_the_caller_accepts_reads_behind(admin):
    _record(given.file(), admin)
    _reads(claimsfile.read("product", at_least=1), "current")
    _reads(claimsfile.read("product", at_least=2), "behind", "older_than_expected")


def test_an_envelope_with_no_signature_reads_unsigned(admin):
    row = _record(given.file(), admin)
    _altered(row, envelope=json.dumps({**json.loads(row.envelope), "signatures": []}))
    _reads(claimsfile.read("product"), "unsigned", "no_signature")


def test_a_signature_this_service_cannot_vouch_for_reads_not_verified(admin, settings):
    row = _record(given.file(), admin)
    settings.CLAIMS_FILE_KEYRING = given.published(signer=given.STRANGER)
    _reads(claimsfile.read("product"), "not_verified", "unknown_key")
    settings.CLAIMS_FILE_KEYRING = given.published(signer=given.STRANGER, release=given.SIGNER)
    _reads(claimsfile.read("product"), "not_verified", "wrong_role")
    settings.CLAIMS_FILE_KEYRING = given.published()
    other = json.loads(given.signed(given.file(issued_at="2026-12-21T10:00:00.000000Z")))
    _altered(row, envelope=json.dumps({**json.loads(row.envelope), "signatures": other["signatures"]}))
    _reads(claimsfile.read("product"), "not_verified", "forged")


def test_with_no_key_configured_a_recorded_file_never_reads_current(admin, settings):
    _record(given.file(), admin)
    del settings.CLAIMS_FILE_KEYRING
    _reads(claimsfile.read("product"), "not_verified", "unknown_key")
    settings.CLAIMS_FILE_KEYRING = {"roles": "none"}
    _reads(claimsfile.read("product"), "unreadable", "keyring_unreadable")


@pytest.mark.parametrize("column", ["payload", "digest", "version", "subject", "supersedes", "envelope"])
def test_a_stored_row_changed_in_any_column_reads_unreadable(admin, column):
    first = given.file()
    _record(first, admin)
    row = _record(given.after(first), admin)
    changed = {
        "payload": cf.canonical(first),
        "digest": "sha256:" + "0" * 64,
        "version": 7,
        "subject": "deployment:altered",
        "supersedes": "sha256:" + "0" * 64,
        # Signed, and by the right key: another version than the row says.
        "envelope": given.signed(given.after(first, issued_at="2026-12-21T10:00:00.000000Z")).decode(),
    }[column]
    _altered(row, **{column: changed})
    subject = "deployment:altered" if column == "subject" else "product"
    reading = claimsfile.read(subject)
    _reads(reading, "unreadable", "not_as_recorded")


def test_an_envelope_that_cannot_be_parsed_reads_unreadable(admin):
    row = _record(given.file(), admin)
    _altered(row, envelope="{")
    _reads(claimsfile.read("product"), "unreadable", "not_json")


def test_a_version_todays_word_list_refuses_reads_unreadable_and_never_current(admin, monkeypatch, client):
    from mythos_core.persona import lint

    _record(given.file(lines=[given.line(variants=["Each log line stays for a fortnight."])]), admin)
    _reads(claimsfile.read("product"), "current")
    real, hit = lint.forbidden_words, lint.forbidden_words("guaranteed")[:1]
    assert hit
    monkeypatch.setattr(lint, "forbidden_words", lambda text: [*real(text), *(hit if "fortnight" in text else [])])
    _reads(claimsfile.read("product"), "unreadable", "line_text_forbidden")
    served = client.get(f"{BASE}/product/versions/1").json()
    assert (served["state"], served["reasons"], served["version"]) == ("unreadable", ["line_text_forbidden"], 1)


def test_a_deployments_file_reads_moved_once_the_products_file_changes(admin):
    dep = Deployment.objects.create(name="site", owner=admin)
    product = given.file()
    _record(product, admin)
    beside = given.for_deployment(dep.uuid, product)
    _record(beside, admin)
    assert claimsfile.read(beside["subject"]).state == "current"
    _record(given.after(product), admin)
    _reads(claimsfile.read(beside["subject"]), "product_file_moved", "product_file_changed")


# ------------------------------------------------------------------ never raises


def test_a_failure_while_reading_is_a_state_and_leaves_the_callers_transaction_usable(admin, monkeypatch):
    from claimsfile import reading as module

    _record(given.file(), admin)

    def broken_statement(subject):
        with connection.cursor() as cursor:
            cursor.execute("SELECT nothing FROM no_such_table")

    for fault in (broken_statement, lambda subject: 1 / 0):
        with monkeypatch.context() as patched, transaction.atomic():
            patched.setattr(module, "head_of", fault)
            _reads(claimsfile.read("product"), "unreadable", "record_not_read")
            assert ClaimsFileVersion.objects.count() == 1


# ------------------------------------------------------------------ the routes


def test_current_serves_the_envelope_with_the_state_it_reads_in(admin, client):
    nothing = client.get(f"{BASE}/product/current")
    assert nothing.status_code == 200
    assert (nothing.json()["state"], nothing.json()["envelope"]) == ("missing", None)
    document = given.file()
    _record(document, admin)
    answer = client.get(f"{BASE}/product/current")
    assert answer["Cache-Control"] == "no-store"
    body = answer.json()
    assert (body["state"], body["reasons"], body["version"]) == ("current", [], 1)
    assert (body["digest"], body["recorded_by"]) == (cf.digest(document), "recorder")
    assert body["envelope"] == json.loads(given.signed(document))


def test_an_earlier_version_is_served_as_recorded_and_reads_behind(admin, client):
    first = given.file()
    _record(first, admin)
    _record(given.after(first), admin)
    older = client.get(f"{BASE}/product/versions/1").json()
    assert (older["state"], older["digest"]) == ("behind", cf.digest(first))
    assert older["envelope"] == json.loads(given.signed(first))
    assert client.get(f"{BASE}/product/versions/2").json()["state"] == "current"


def test_a_version_or_a_subject_that_is_not_here_is_not_found(client):
    for path, code in (
        ("product/versions/1", "version_not_recorded"),
        ("products/current", "subject_unknown"),
        ("deployment:11111111-2222-4333-8444-555555555555/current", "deployment_unknown"),
    ):
        answer = client.get(f"{BASE}/{path}")
        assert (answer.status_code, answer.json()["code"]) == (404, code), path
    assert client.get(f"{BASE}/product/versions/{10**30}").status_code == 404


# ------------------------------------------------------------------ the page


def test_the_page_names_every_refusal_code_and_every_state():
    page = (Path(__file__).resolve().parent.parent / "docs" / "claims-file" / "record.md").read_text(encoding="utf-8")
    codes = {*recording.CODES, *cf.UNSIGNED_CODES, *cf.ENVELOPE_CODES, *cf.REFUSALS, *cf.MOVE_REFUSALS,
             *cf.PRODUCT_REFUSALS, *(set(cf.VERDICTS) - {cf.AUTHENTIC, cf.MALFORMED, cf.UNSIGNED})}
    assert sorted(code for code in codes if f"`{code}`" not in page) == []
    assert sorted(state for state in cf.STATES if f"| `{state}` |" not in page) == []
    for code, status in recording.CODES.items():
        assert f"| `{code}` | {status} |" in page, code
