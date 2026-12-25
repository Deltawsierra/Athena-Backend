"""A signed claims-file version is recorded whole, or refused by its own code with nothing
recorded (``claimsfile.recording``; docs/claims-file/record.md).

Every key is made for the run (``tests/claims_files.py``), and every line is invented.
"""

from __future__ import annotations

import base64
import io
import json
import uuid

import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError, connection, transaction
from django.db.models import ProtectedError
from mythos_core import claims_file as cf
from mythos_core.outcome import canonical_bytes, key_id_for, pae, raw_public_key
from rest_framework.test import APIClient

from assurance.models import Deployment
from claimsfile import recording
from claimsfile.management.commands import record_claims_file
from claimsfile.models import ClaimsFileRewriteRefused, ClaimsFileVersion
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


def _post(client, raw, subject="product"):
    return client.generic("POST", f"{BASE}/{subject}/versions", raw, content_type="application/json")


def _record(document, by, **handed):
    return recording.record(document["subject"], given.signed(document), by=by, **handed)


def _refused(document_or_raw, by, subject="product", **handed):
    """The code a version is refused with, once nothing is seen to have been recorded."""
    raw = document_or_raw if isinstance(document_or_raw, bytes) else given.signed(document_or_raw)
    before = ClaimsFileVersion.objects.count()
    with pytest.raises(recording.ClaimsFileRefused) as refused:
        recording.record(subject, raw, by=by, **handed)
    assert ClaimsFileVersion.objects.count() == before
    return refused.value


def _signed_as_it_stands(document) -> bytes:
    """An envelope over a document no signer of the core's would sign."""
    payload = canonical_bytes(document)
    return json.dumps(
        {
            "payloadType": cf.PAYLOAD_TYPE,
            "payload": base64.b64encode(payload).decode(),
            "signatures": [
                {
                    "keyid": key_id_for(raw_public_key(given.SIGNER)),
                    "sig": base64.b64encode(given.SIGNER.sign(pae(cf.PAYLOAD_TYPE, payload))).decode(),
                }
            ],
        }
    ).encode()


# ------------------------------------------------------------- what is recorded


def test_a_signed_version_is_recorded_as_it_was_signed(client, admin):
    document = given.file()
    answer = _post(client, given.signed(document))
    assert answer.status_code == 201, answer.content
    assert answer.json() == {"recorded": True, "subject": "product", "version": 1, "digest": cf.digest(document)}
    assert answer["Cache-Control"] == "no-store"
    row = ClaimsFileVersion.objects.get()
    assert bytes(row.payload) == cf.canonical(document)
    assert json.loads(row.envelope) == json.loads(given.signed(document))
    assert (row.subject, row.deployment, row.version, row.supersedes) == ("product", None, 1, None)
    assert row.key_id == key_id_for(raw_public_key(given.SIGNER))
    assert (row.recorded_by_pk, row.recorded_by_username) == (admin.pk, "recorder")


def test_the_next_version_follows_the_one_on_record(client, admin):
    first = given.file()
    entered = {"from": None, "by": "reviewer-one", "at": "2026-12-21T09:00:00.000000Z", "why": "entered-from-plan"}
    zone = given.line("sample.zone", "The sample service runs in two zones.", moved=entered)
    second = given.after(first, issued_at="2026-12-22T10:00:00.000000Z", lines=[given.line(), zone])
    assert _post(client, given.signed(first)).status_code == 201
    assert _post(client, given.signed(second)).status_code == 201
    assert list(ClaimsFileVersion.objects.values_list("version", "supersedes")) == [(1, None), (2, cf.digest(first))]


def test_the_route_takes_a_file_close_to_the_largest_the_format_allows(client):
    lines = [
        given.line(f"sample.line-{n:03d}", f"The sample service keeps log number {n} for thirty days.",
                   variants=[f"Log number {n} is kept for {months} months by this service, on every plan it offers."
                             for months in range(10, 28)])
        for n in range(cf.MAX_LINES)
    ]
    document = given.file(lines=lines)
    assert 0.5 * cf.MAX_PAYLOAD_BYTES < len(cf.canonical(document)) < cf.MAX_PAYLOAD_BYTES
    assert _post(client, given.signed(document)).status_code == 201


def test_only_an_admin_records_or_reads_a_claims_file():
    raw = given.signed(given.file())
    for role, status in ((None, 401), (User.Roles.VIEWER, 403), (User.Roles.ANALYST, 403)):
        someone = APIClient()
        if role is not None:
            someone.force_authenticate(user=User.objects.create_user(username=role, password="x", role=role))
        assert _post(someone, raw).status_code == status
        for path in ("current", "versions/1"):
            assert someone.get(f"{BASE}/product/{path}").status_code == status, (role, path)
    assert not ClaimsFileVersion.objects.exists()


# ------------------------------------------------------- refused: the envelope


def test_an_envelope_nobody_can_vouch_for_is_refused_by_its_own_code(admin):
    good = json.loads(given.signed(given.file()))
    changed = {**good, "payload": base64.b64encode(canonical_bytes(given.file(issued_at="2026-12-21T10:00:00.000000Z"))).decode()}
    cases = {
        "not_json": b"{",
        "duplicate_key": b'{"payload": 1, "payload": 2}',
        "no_envelope": json.dumps(given.file()).encode(),
        "no_signature": json.dumps({**good, "signatures": []}).encode(),
        "signature_count": json.dumps({**good, "signatures": good["signatures"] * 2}).encode(),
        "envelope_malformed": json.dumps({**good, "note": "x"}).encode(),
        "wrong_type": json.dumps({**good, "payloadType": cf.AUDIT_PAYLOAD_TYPE}).encode(),
        "forged": json.dumps(changed).encode(),
        "unknown_key": given.signed(given.file(), given.STRANGER),
        "wrong_role": given.signed(given.file(), given.AUDITOR),
        "envelope_too_large": b" " * (cf.MAX_ENVELOPE_BYTES + 1),
        "missing_field": _signed_as_it_stands({k: v for k, v in given.file().items() if k != "forbidden"}),
        "line_text_forbidden": _signed_as_it_stands(given.file(forbidden=[given.phrase(text="keeps each log line")])),
    }
    assert {code: _refused(raw, admin).code for code, raw in cases.items()} == {code: code for code in cases}


def test_without_a_configured_key_no_version_is_recorded(admin, settings):
    del settings.CLAIMS_FILE_KEYRING
    assert _refused(given.file(), admin).code == "unknown_key"
    settings.CLAIMS_FILE_KEYRING = {"roles": {"claims-signer": {"keys": {"k1": {"status": "active"}}}}}
    refused = _refused(given.file(), admin)
    assert (refused.code, refused.status) == ("keyring_unreadable", 503)


def test_a_retired_signers_key_still_verifies_and_a_revoked_one_does_not(admin, settings):
    settings.CLAIMS_FILE_KEYRING = given.published(status="revoked")
    assert _refused(given.file(), admin).code == "unknown_key"
    settings.CLAIMS_FILE_KEYRING = given.published(status="retired")
    assert _record(given.file(), admin).version == 1


def test_the_route_answers_a_refusal_with_its_code_and_every_reason(client):
    raw = given.signed(given.file(lines=[
        given.line(level="built", evidence=[{"kind": "change", "id": given.CHANGE}, {"kind": "plan", "id": given.PLAN}])
    ]))
    answer = _post(client, raw)
    assert answer.status_code == 400
    body = answer.json()
    assert (body["code"], body["recorded"]) == ("evidence_unverifiable", False)
    assert body["refusals"] and all(set(each) == {"code", "field", "reason"} for each in body["refusals"])
    too_large = client.generic("POST", f"{BASE}/product/versions", b" " * (cf.MAX_ENVELOPE_BYTES + 1),
                               content_type="application/json")
    assert (too_large.status_code, too_large.json()["code"]) == (413, "envelope_too_large")
    assert client.post(f"{BASE}/product/versions", {"a": "b"}, format="multipart").status_code == 415
    empty = _post(client, b"")
    assert (empty.status_code, empty.json()["code"]) == (400, "not_json")


# ----------------------------------------------------- refused: its place in the history


def test_a_version_out_of_its_place_is_refused(admin):
    first = given.file()
    assert _refused(given.after(first), admin).code == "version_not_next"
    _record(first, admin)
    again = _refused(first, admin)
    assert (again.code, again.status) == ("already_recorded", 409)
    assert _refused(given.file(issued_at="2026-12-21T10:00:00.000000Z"), admin).code == "version_not_next"
    assert _refused(given.after(given.after(first)), admin).code == "version_not_next"
    elsewhere = given.after(given.file(issued_at="2026-12-21T10:00:00.000000Z"))
    assert _refused(elsewhere, admin).code == "supersedes_not_head"


def test_an_id_taken_out_of_the_file_never_comes_back(admin):
    zone = given.line("sample.zone", "The sample service runs in two zones.")
    first = given.file(lines=[given.line(), zone])
    second = given.after(first, lines=[given.line()])
    third = given.after(second, lines=[given.line()])
    for document in (first, second, third):
        _record(document, admin)
    refused = _refused(given.after(third, lines=[given.line(), zone]), admin)
    assert (refused.code, refused.refusals[0]["field"]) == ("removed_id_reused", "lines[1].id")
    # An id that never left is not a returning one.
    assert _record(given.after(third), admin).version == 4


def test_a_version_that_loses_the_race_is_refused_and_changes_nothing(admin, monkeypatch):
    first = given.file()
    _record(first, admin)
    real = recording.head_of
    # The head another writer replaced after this one looked.
    monkeypatch.setattr(recording, "head_of", lambda subject: None)
    refused = _refused(given.file(issued_at="2026-12-21T10:00:00.000000Z"), admin)
    assert (refused.code, refused.status) == ("head_moved", 409)
    monkeypatch.setattr(recording, "head_of", real)
    assert recording.head_of("product").digest == cf.digest(first)


def test_a_previous_version_that_does_not_verify_holds_the_next_one_back(admin, settings):
    first = given.file()
    _record(first, admin)
    settings.CLAIMS_FILE_KEYRING = given.published(signer=given.STRANGER)
    refused = _refused(given.signed(given.after(first), given.STRANGER), admin)
    assert refused.code == "previous_not_readable"


def test_a_word_forbidden_since_never_freezes_the_file_that_used_it(admin, monkeypatch):
    """The version on record used a wording today's list refuses. The version that takes it
    out is recorded; one that keeps it is refused."""
    worded = given.line(text="The sample service keeps each log line for a fortnight.")
    first = given.file(lines=[worded])
    _record(first, admin)
    keeps = given.signed(given.after(first))
    drops = given.signed(given.after(first, lines=[given.line()]))
    _forbid(monkeypatch, "fortnight")
    assert _refused(keeps, admin).code == "line_text_forbidden"
    assert recording.record("product", drops, by=admin).version == 2


#: Rules of the format that can be made stricter after a file was signed, each by the bound it
#: turns on, and the code a file that breaks it is then refused with.
STRICTER = [("MAX_PATTERN", 3, "pattern_too_long"), ("MIN_EXAMPLES", 9, "too_few_examples")]


@pytest.mark.parametrize(("bound", "now", "code"), STRICTER, ids=[code for *_, code in STRICTER])
def test_a_rule_made_stricter_since_never_freezes_the_file_that_broke_it(admin, client, monkeypatch, bound, now, code):
    """The version on record holds a pattern the format no longer takes. It is not read as
    current, and says what to do. The version that takes the pattern out is recorded, and one
    that keeps it is refused for its own pattern, not for the one before it."""
    from mythos_core import claims_file as cf

    first = given.file(forbidden=[given.pattern()])
    _record(first, admin)
    keeps, drops = given.signed(given.after(first)), given.signed(given.after(first, forbidden=[]))
    monkeypatch.setattr(cf, bound, now)
    served = client.get("/api/claims-files/product/current").json()
    assert (served["state"], served["reasons"]) == ("unreadable", [code])
    assert served["way_out"] == cf.WAYS_OUT[code]
    assert _refused(keeps, admin).code == code
    assert recording.record("product", drops, by=admin).version == 2
    served = client.get("/api/claims-files/product/current").json()
    assert (served["state"], served["way_out"]) == ("current", None)


def test_a_rule_made_stricter_does_not_let_a_changed_row_stand_for_what_was_signed(admin, monkeypatch):
    """The version before still has to be the one that was signed, digest and row alike."""
    from mythos_core import claims_file as cf

    first = given.file(forbidden=[given.pattern()])
    _record(first, admin)
    drops = given.signed(given.after(first, forbidden=[]))
    monkeypatch.setattr(cf, "MAX_PATTERN", 3)
    monkeypatch.setattr(recording, "stored_as_recorded", lambda row, digest: False)
    assert _refused(drops, admin).code == "previous_not_readable"


def _forbid(monkeypatch, word):
    """The core's own word list as it would read with ``word`` added to it."""
    from mythos_core.persona import lint

    real = lint.forbidden_words
    probe = real("The sample service is secure.") or real("guaranteed")
    assert probe, "the core's list caught neither word this borrows a hit from"
    monkeypatch.setattr(lint, "forbidden_words", lambda text: [*real(text), *(probe[:1] if word in text else [])])


# ------------------------------------------------------- refused: what it rests on


@pytest.mark.parametrize(
    ("level", "kinds"), [("built", {"change": given.CHANGE}), ("tested", {"change": given.CHANGE, "test": given.TEST})]
)
def test_the_record_cannot_tell_that_a_change_merged_or_a_test_passed(admin, level, kinds):
    """This service has no checkout and no test report, so it admits no line on either,
    whoever signed the file, in a first version and in a later one."""
    evidence = [{"kind": kind, "id": id} for kind, id in sorted({**kinds, "plan": given.PLAN}.items())]
    first = given.file(lines=[given.line(level=level, evidence=evidence)])
    assert _refused(first, admin).code == "evidence_unverifiable"
    planned = given.file()
    _record(planned, admin)
    moved = {"from": "planned", "by": "reviewer-one", "at": "2026-12-22T09:00:00.000000Z", "why": "change-merged"}
    later = given.after(planned, issued_at="2026-12-23T10:00:00.000000Z",
                        lines=[given.line(level=level, evidence=evidence, moved=moved)])
    refused = _refused(later, admin)
    assert {each["code"] for each in refused.refusals} == {"evidence_unverifiable"}


def test_a_new_change_id_beside_a_planned_line_is_refused_too(admin):
    evidence = [{"kind": "change", "id": given.CHANGE}, {"kind": "plan", "id": given.PLAN}]
    assert _refused(given.file(lines=[given.line(evidence=evidence)]), admin).code == "evidence_unverifiable"


def test_a_record_and_an_audit_are_read_from_what_was_handed_in(admin):
    """A signed id is asked of the core's own resolvers: one never handed in cannot be
    told, and one handed in is read by its signature."""
    dep = Deployment.objects.create(name="records", owner=admin)
    product = given.file()
    _record(product, admin)
    evidence = [{"kind": "plan", "id": given.PLAN}, {"kind": "record", "id": given.RECORD}]
    document = given.for_deployment(dep.uuid, product)
    document["lines"][0]["evidence"] = evidence
    assert _refused(document, admin, subject=document["subject"]).code == "evidence_unverifiable"
    audit = cf.sign_audit(
        {"schema": cf.AUDIT_SCHEMA, "file": cf.digest(product), "line": "sample.retention", "auditor": "auditor-one",
         "audited_at": "2026-12-21T10:00:00.000000Z", "finding": "not_earned"},
        given.AUDITOR,
    )
    named = cf.audit_id(json.loads(base64.b64decode(audit["payload"])))
    with_audit = given.after(
        product, lines=[given.line(evidence=[{"kind": "audit", "id": named}, {"kind": "plan", "id": given.PLAN}])]
    )
    assert _refused(with_audit, admin).code == "evidence_unverifiable"
    assert _refused(with_audit, admin, audits=[audit]).code == "evidence_unresolved"


# ---------------------------------------------------------- refused: a deployment's file


def test_a_deployments_file_names_the_product_file_that_is_current(admin):
    dep = Deployment.objects.create(name="site", owner=admin)
    subject = f"deployment:{dep.uuid}"
    product = given.file(forbidden=[given.phrase()])
    beside = given.for_deployment(dep.uuid, product)
    assert _refused(beside, admin, subject).code == "product_file_not_recorded"
    _record(product, admin)
    assert _refused({**beside, "product_file": None}, admin, subject).code == "product_file_required"
    assert _refused({**beside, "forbidden": []}, admin, subject).code == "forbidden_entry_dropped"
    row = _record(beside, admin)
    assert (row.subject, row.deployment) == (subject, dep)
    newer = given.after(product)
    _record(newer, admin)
    assert _refused(given.after(beside), admin, subject).code == "product_file_not_current"
    assert _record(given.after(beside, product_file=cf.digest(newer)), admin).version == 2


def test_a_deployments_file_waits_for_a_product_file_that_verifies(admin):
    dep = Deployment.objects.create(name="site", owner=admin)
    product = given.file()
    row = _record(product, admin)
    ClaimsFileVersion._base_manager.filter(pk=row.pk).update(envelope="{}")
    beside = given.for_deployment(dep.uuid, product)
    assert _refused(beside, admin, beside["subject"]).code == "product_file_not_verified"


def test_a_subject_that_is_not_one_of_this_services_is_refused(admin):
    nobody = given.for_deployment(uuid.uuid4(), given.file())
    assert _refused(nobody, admin, nobody["subject"]).code == "deployment_unknown"
    assert _refused(nobody, admin, None).code == "deployment_unknown"
    assert _refused(nobody, admin, "product").code == "subject_mismatch"
    for subject in ("products", "deployment:1", "product\n", f"deployment:{uuid.uuid4()}\n"):
        refused = _refused(given.file(), admin, subject)
        assert (refused.code, refused.status) == ("subject_unknown", 404), subject


# ------------------------------------------------------------------ history


def test_a_recorded_version_is_never_rewritten_or_deleted(admin):
    row = _record(given.file(), admin)
    with pytest.raises(ClaimsFileRewriteRefused):
        row.save()
    with pytest.raises(ClaimsFileRewriteRefused):
        row.delete()
    for change in (
        lambda: ClaimsFileVersion.objects.update(version=9),
        lambda: ClaimsFileVersion.objects.all().delete(),
        lambda: ClaimsFileVersion.objects.bulk_update([row], ["version"]),
        lambda: ClaimsFileVersion.objects.bulk_create(
            [row], update_conflicts=True, unique_fields=["id"], update_fields=["version"]
        ),
    ):
        with pytest.raises(ClaimsFileRewriteRefused):
            change()
    forged = ClaimsFileVersion(pk=row.pk, subject="product", version=9, digest="x", payload=b"", recorded_by_pk=1)
    with pytest.raises(IntegrityError), transaction.atomic():
        forged.save()
    assert ClaimsFileVersion.objects.get().version == 1


def test_a_deployments_history_outlives_the_wish_to_remove_it(admin):
    dep = Deployment.objects.create(name="retired", owner=admin)
    product = given.file()
    _record(product, admin)
    _record(given.for_deployment(dep.uuid, product), admin)
    with pytest.raises(ProtectedError):
        dep.delete()
    assert ClaimsFileVersion.objects.filter(deployment=dep).count() == 1


def test_removing_who_recorded_a_version_reads_and_writes_no_claims_file(admin, client):
    """Removing an operator is a stop."""
    from django.test.utils import CaptureQueriesContext

    leaver = User.objects.create_user(username="leaver", password="x", role=User.Roles.ADMIN)
    _record(given.file(), leaver)
    with CaptureQueriesContext(connection) as queries:
        assert client.delete(f"/api/accounts/users/{leaver.pk}/").status_code == 204
    assert not [q for q in queries if ClaimsFileVersion._meta.db_table in q["sql"]]
    assert ClaimsFileVersion.objects.get().recorded_by_username == "leaver"


@pytest.mark.django_db(transaction=True)
def test_a_version_is_never_recorded_inside_a_callers_transaction(admin):
    with pytest.raises(RuntimeError), transaction.atomic():
        _record(given.file(), admin)
    assert not ClaimsFileVersion.objects.exists()


# ------------------------------------------------------------------ the command


def _command(monkeypatch, path, account):
    """The command run with ``account`` having typed its password."""
    monkeypatch.setattr(record_claims_file, "_typed_password", lambda username: "x")
    out = io.StringIO()
    call_command("record_claims_file", str(path), "--as", account.username, stdout=out)
    return out.getvalue()


def test_the_command_records_the_same_file_from_disk(admin, monkeypatch, tmp_path):
    document = given.file()
    path = tmp_path / "file.json"
    path.write_bytes(given.signed(document))
    assert _command(monkeypatch, path, admin) == f"recorded product version 1, {cf.digest(document)}\n"
    assert ClaimsFileVersion.objects.get().recorded_by_username == "recorder"
    with pytest.raises(CommandError, match="already_recorded"):
        _command(monkeypatch, path, admin)


def test_the_command_records_nothing_for_anyone_but_an_admin(monkeypatch, tmp_path):
    path = tmp_path / "file.json"
    path.write_bytes(given.signed(given.file()))
    analyst = User.objects.create_user(username="analyst", password="x", role=User.Roles.ANALYST)
    with pytest.raises(CommandError, match="only an admin"):
        _command(monkeypatch, path, analyst)
    with pytest.raises(CommandError, match="could not be read"):
        _command(monkeypatch, tmp_path / "absent.json", analyst)
    assert not ClaimsFileVersion.objects.exists()
