"""After an emergency update: which running copies it reached, as they were seen.

``assurance/records/copies.py`` reads (pure), ``collected.py`` is the one writer of what a
collector saw, ``receipts.py`` reads the receipt. Held here:

- a copy reads as the last signed sighting of it says, and as unknown where there is none
  since the update began, or the last one is too old, or its signature does not verify now;
- nobody types a sighting or an answer, and a statement that the update finished has nowhere
  to be said;
- a copy that is on no list is named, and holds the receipt while it runs anything else;
- the update reached every listed copy only where each was seen to run it or to be gone;
- a deployment the caller cannot see is 404, and only an admin writes.
"""

from __future__ import annotations

import ast
import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.contrib.auth import get_user_model
from django.db import IntegrityError, connection, transaction
from mythos_core import outcome as oc
from rest_framework.test import APIClient

from assurance import observed_outcomes
from assurance.models import Deployment, WorkflowChainOutcome
from assurance.records import collected, copies, lists, receipts
from assurance.records import fixed_lists as fl
from assurance.records.models import AssuranceRecordRewriteRefused, CollectedRecord, FixedList
from assurance.records.refusals import RecordRefused
from tests import assurance_record_rows as given
from tests.assurance_record_rows import NEW, OLD, at, collected_body, sighting, signed

NOW = datetime(2026, 1, 10, 12, tzinfo=UTC)
BEGAN = NOW - timedelta(hours=6)
OTHER_KEY = Ed25519PrivateKey.generate()


def _spelled(when):
    return when.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _terms(**over):
    return {"update": "Payments fix 7", "software": "payments-api", "artifact": NEW, "began_at": at(-60),
            "listed_from": "the cluster's own inventory", "max_age_hours": 24, **over}


def _items(*names):
    return [{"id": name, "text": f"The copy {name}"} for name in names]


def _fixed(*names, **terms):
    fixed = fl.Fixed(
        deployment="d", finding="", purpose=fl.RUNNING_COPIES, key="fix-7", version=1, supersedes=None,
        terms=_terms(**{"began_at": _spelled(BEGAN), **terms}), items=_items(*names), template_version="")
    return fl.Fixed(**{**fixed.__dict__, "content_digest": fl.digest(fixed)})


def _seen(copy, artifact=NEW, *, hours=1.0, stands=True, event=None):
    return copies.Sighting(
        copy=copy, event=event or (copies.GONE if artifact is None else copies.RUNNING), artifact=artifact,
        seen_at=NOW - timedelta(hours=hours), ref=f"{copy}-{hours}", stands=stands, signer=given.SIGNER)


def _read(*sightings, names=("copy-1", "copy-2"), all_read=True, **terms):
    return copies.read(_fixed(*names, **terms), sightings, now=NOW, all_read=all_read)


def _states(read):
    return {row["copy"]: (row["state"], row["because"]) for row in read["copies"]}


# ------------------------------------------------------------------ the pure reader


def test_the_update_reached_every_listed_copy_only_where_each_was_seen_to_run_it_or_to_be_gone():
    read = _read(_seen("copy-1"), _seen("copy-2", None))
    assert (read["release"], read["listed"], read["committed"], read["gone"], read["unlisted"]) == ("PASS", 2, 1, 1, [])
    assert read["reads"] == (
        "the update was seen on every listed copy that still runs. "
        "2 copies listed: 1 run the update, 0 run something else, 0 not known, 1 gone")
    assert {row["basis"] for row in read["copies"]} == {"observed"}
    # Where nothing runs any more, the update was seen on nothing.
    assert _read(_seen("copy-1", None), _seen("copy-2", None))["release"] == "AUDIT_INCOMPLETE"


def test_a_copy_nobody_saw_after_the_update_reads_unknown():
    read = _read(_seen("copy-1"))
    assert _states(read) == {"copy-1": ("committed", None), "copy-2": ("unknown", copies.NEVER_SEEN)}
    assert read["release"] == "AUDIT_INCOMPLETE" and read["unknown"] == 1
    # One that ran these very bytes before the update began has not been seen since.
    assert _states(_read(_seen("copy-1"), _seen("copy-2", hours=7)))["copy-2"] == ("unknown", copies.BEFORE)
    nothing = _read()
    assert nothing["release"] == "NOT_RUN" and nothing["reads"].startswith("no copy has been seen since the update began")
    assert _read(_seen("copy-1", OLD, hours=7))["release"] == "NOT_RUN"


def test_a_sighting_counts_no_longer_than_the_list_lets_it():
    assert _states(_read(_seen("copy-1", hours=3), names=("copy-1",), max_age_hours=3))["copy-1"] == ("committed", None)
    assert _states(_read(_seen("copy-1", hours=3.01), names=("copy-1",), max_age_hours=3))["copy-1"] == (
        "unknown", copies.TOO_OLD)
    # What is gone stays gone until it is seen again.
    assert _states(_read(_seen("copy-1", None, hours=5), names=("copy-1",), max_age_hours=1))["copy-1"] == ("gone", None)


def test_the_last_sighting_of_a_copy_is_the_one_that_counts():
    rolled_back = _read(_seen("copy-1", NEW, hours=3), _seen("copy-1", OLD, hours=1), names=("copy-1",))
    assert rolled_back["release"] == "FAIL" and rolled_back["copies"][0]["artifact"] == OLD
    # Whatever order they came in.
    assert _read(_seen("copy-1", NEW, hours=1), _seen("copy-1", OLD, hours=3), names=("copy-1",))["release"] == "PASS"
    assert _read(_seen("copy-1", None, hours=3), _seen("copy-1", OLD, hours=1), names=("copy-1",))["release"] == "FAIL"
    for pair in ((NEW, OLD), (OLD, NEW)):
        read = _read(*(_seen("copy-1", one) for one in pair), names=("copy-1",))
        assert _states(read)["copy-1"] == ("unknown", copies.AT_ODDS)


def test_a_sighting_whose_signature_does_not_verify_moves_no_copy():
    read = _read(_seen("copy-1", hours=3), _seen("copy-1", hours=1, stands=False), names=("copy-1",))
    assert _states(read)["copy-1"] == ("unknown", copies.NOT_VERIFIED) and read["release"] == "AUDIT_INCOMPLETE"


def test_an_unlisted_copy_running_the_old_version_is_named_and_holds_the_receipt():
    both = (_seen("copy-1"), _seen("copy-2"))
    assert _read(*both)["release"] == "PASS"
    held = _read(*both, _seen("copy-9", OLD))
    assert held["release"] == "FAIL" and [(row["copy"], row["state"]) for row in held["unlisted"]] == [("copy-9", "failed")]
    assert held["reads"].endswith("; 1 copy on no list does not show the update")
    # One seen shortly before the update and never since is the copy a list forgets.
    forgotten = _read(*both, _seen("copy-9", OLD, hours=8))
    assert forgotten["release"] == "AUDIT_INCOMPLETE" and forgotten["unlisted"][0]["because"] == copies.BEFORE
    # One that runs the update holds nothing, and is named; one gone before the update is no copy of it.
    fine = _read(*both, _seen("copy-9"), _seen("copy-8", None, hours=8))
    assert fine["release"] == "PASS" and [row["copy"] for row in fine["unlisted"]] == ["copy-9"]
    assert _read(*both, _seen("copy-8", None, hours=8, stands=False))["release"] == "AUDIT_INCOMPLETE"


def test_where_a_copy_may_have_been_left_out_the_update_never_reads_as_having_reached_them_all():
    read = _read(_seen("copy-1"), _seen("copy-2"), all_read=False)
    assert read["release"] == "AUDIT_INCOMPLETE" and "more copies on no list were seen" in read["reads"]
    assert read["all_seen_copies_read"] is False


def test_a_list_that_is_not_as_it_was_fixed_is_unreadable_and_counts_nothing():
    fixed = _fixed("copy-1")
    moved = fl.Fixed(**{**fixed.__dict__, "terms": {**fixed.terms, "artifact": OLD}})
    read = copies.read(moved, [_seen("copy-1", OLD)], now=NOW)
    assert (read["readable"], read["release"], read["committed"], read["copies"]) == (False, "AUDIT_INCOMPLETE", None, None)


def test_the_reader_of_the_copies_is_pure():
    tree = ast.parse(Path(copies.__file__).read_text(encoding="utf-8"))
    named = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    named |= {node.module or "." for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert named == {"__future__", "collections.abc", "dataclasses", "datetime", "mythos_core.status", "."}
    called = {node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)}
    assert not called & {"now", "utcnow", "today", "open", "read_text"}


# ---------------------------------------------------------------------- the routes


@pytest.fixture
def people(db):
    User = get_user_model()
    return {
        name: User.objects.create_user(name, password=None, role=role)
        for name, role in (("ada", "admin"), ("ann", "analyst"), ("vic", "viewer"), ("oto", "viewer"))
    }


@pytest.fixture
def deployment(people):
    return Deployment.objects.create(name="payments-agent", owner=people["vic"])


@pytest.fixture
def keyring(tmp_path, monkeypatch):
    """The collector's key and a measuring one, in the file this service trusts. Returns a
    function that writes it again with the collector's left out."""
    path = tmp_path / "keyring.json"

    def write(*, collector=True):
        filed = {"athena-measure": OTHER_KEY, **({given.SIGNER: given.COLLECTOR} if collector else {})}
        path.write_text(json.dumps([
            {"engine": name, "public_key": base64.b64encode(oc.raw_public_key(key)).decode("ascii")}
            for name, key in filed.items()]), encoding="utf-8")

    write()
    monkeypatch.setenv(observed_outcomes.KEYRING_ENV, str(path))
    return write


def _client(user=None):
    client = APIClient()
    if user is not None:
        client.force_authenticate(user)
    return client


def _base(deployment):
    return f"/api/assurance/deployments/{deployment.uuid}/"


def _fix(user, deployment, *names, terms=None, **over):
    body = {"purpose": "running_copies", "key": "fix-7", "items": _items(*names), "terms": terms or _terms(), **over}
    return _client(user).post(_base(deployment) + "fixed-lists/", body, format="json")


def _collect(user, deployment, document, /, **over):
    return _client(user).post(_base(deployment) + "collected-records/", collected_body(document, **over), format="json")


def _receipt(user, deployment, fixed):
    return _client(user).get(f"{_base(deployment)}remediation-receipts/{fixed}/")


def _refused(response, code, status=400):
    assert (response.status_code, response.json()["code"]) == (status, code), response.content
    assert response.json()["recorded"] is False


def test_the_receipt_names_every_copy_and_what_it_was_last_seen_to_run(people, deployment, keyring):
    ada = people["ada"]
    fixed = _fix(ada, deployment, "copy-1", "copy-2", "copy-3")
    assert fixed.status_code == 201, fixed.content
    listed = fixed.json()["list"]
    # A page of lists says where the copies are read, and claims nothing of them.
    assert listed["reading"]["release"] is None and "in its receipt" in listed["reading"]["reads"]
    first = _receipt(ada, deployment, listed["uuid"]).json()
    assert (first["release"], first["listed"], first["unknown"], first["signed"]) == ("NOT_RUN", 3, 3, False)

    for document in (sighting(deployment, "copy-1", OLD, at(-30)), sighting(deployment, "copy-1", NEW, at(-10)),
                     sighting(deployment, "copy-2", OLD, at(-9)), sighting(deployment, "copy-7", OLD, at(-8))):
        recorded = _collect(ada, deployment, document)
        assert recorded.status_code == 201, recorded.content
        row = recorded.json()["collected_record"]
        assert (row["signature"], row["basis"], row["document"]) == ("verifies", "observed", document)

    for name in ("ada", "ann", "vic"):
        answer = _receipt(people[name], deployment, listed["uuid"])
        assert answer.status_code == 200 and answer["Cache-Control"] == "no-store"
        read = answer.json()
        assert [(row["copy"], row["state"]) for row in read["copies"]] == [
            ("copy-1", "committed"), ("copy-2", "failed"), ("copy-3", "unknown")]
        assert [(row["copy"], row["state"]) for row in read["unlisted"]] == [("copy-7", "failed")]
        assert (read["release"], read["listed"], read["listed_from"]) == ("FAIL", 3, "the cluster's own inventory")
        assert (read["update"], read["artifact"], read["schema"]) == ("Payments fix 7", NEW, copies.RECEIPT)
        assert read["list"]["in_force"] is True and read["list"]["content_digest"] == listed["content_digest"]

    for copy, artifact in (("copy-2", NEW), ("copy-3", None), ("copy-7", None)):
        assert _collect(ada, deployment, sighting(deployment, copy, artifact, at(-1))).status_code == 201
    done = _receipt(ada, deployment, listed["uuid"]).json()
    assert (done["release"], done["committed"], done["gone"], done["failed"], done["unknown"]) == ("PASS", 2, 1, 0, 0)
    # The list's own answers say the same.
    own = _client(ada).get(f"{_base(deployment)}fixed-lists/{listed['uuid']}/answers/").json()
    assert own["list"]["reading"]["release"] == "PASS" and own["answers"] == []


def test_a_statement_that_the_update_finished_moves_no_copy(people, deployment, keyring):
    ada = people["ada"]
    fixed = _fix(ada, deployment, "copy-1").json()["list"]["uuid"]
    before = _receipt(ada, deployment, fixed).json()
    said = _client(ada).post(
        f"{_base(deployment)}fixed-lists/{fixed}/answers/",
        {"item": "copy-1", "answer": "yes", "evidence": [{"kind": "evidence", "ref": str(deployment.uuid)}]}, format="json")
    _refused(said, "answers_are_computed", 409)
    # Nor may a sighting say more than what was seen, or come from a person.
    for document in (sighting(deployment, status="finished"), sighting(deployment, event="updated"),
                     sighting(deployment, artifact="7.0.1", event="running")):
        _refused(_collect(ada, deployment, document), "document_refused")
    typed = _client(ada).post(
        _base(deployment) + "collected-records/", {"kind": "running_copy", "document": sighting(deployment)}, format="json")
    _refused(typed, "field_missing")
    _refused(_collect(ada, deployment, sighting(deployment), key=Ed25519PrivateKey.generate()), "signature_refused")
    after = _receipt(ada, deployment, fixed).json()
    assert {**after, "read_at": None} == {**before, "read_at": None} and after["release"] == "NOT_RUN"
    assert not CollectedRecord.objects.exists()


@pytest.mark.parametrize("over, code", [
    ({"evidence_digest": "sha256:" + "0" * 64}, "not_what_was_signed"),
    ({"deployment": "another"}, "wrong_deployment"),
    ({"workflow": "measured-run"}, "signature_refused"),
    ({"status": "incomplete", "reason": "it was stopped"}, "signature_refused"),
    ({"observed_at": "2026-01-05T10:00:00.000000Z"}, "signature_refused"),
    ({"key": OTHER_KEY, "signer": "athena-measure"}, "wrong_signer"),
    ({"key": OTHER_KEY}, "signature_refused"),
])
def test_a_signature_that_does_not_carry_the_sighting_is_refused(people, deployment, keyring, over, code):
    _refused(_collect(people["ada"], deployment, sighting(deployment), **over), code)
    assert not CollectedRecord.objects.exists()


def test_a_sighting_is_refused_from_another_deployment_from_the_future_and_twice(people, deployment, keyring):
    ada, elsewhere = people["ada"], Deployment.objects.create(name="elsewhere", owner=people["oto"])
    _refused(_collect(ada, deployment, sighting(elsewhere)), "wrong_deployment")
    _refused(_collect(ada, deployment, sighting(deployment, seen_at=at(6))), "document_refused")
    once = sighting(deployment)
    assert _collect(ada, deployment, once).status_code == 201
    _refused(_collect(ada, deployment, once), "already_recorded", 409)
    unknown = {**collected_body(sighting(deployment)), "kind": "approval"}
    _refused(_client(ada).post(_base(deployment) + "collected-records/", unknown, format="json"), "kind_unknown")


def test_a_collector_whose_key_is_trusted_no_longer_moves_nothing(people, deployment, keyring):
    ada = people["ada"]
    fixed = _fix(ada, deployment, "copy-1").json()["list"]["uuid"]
    assert _collect(ada, deployment, sighting(deployment)).status_code == 201
    assert _receipt(ada, deployment, fixed).json()["release"] == "PASS"
    keyring(collector=False)
    read = _receipt(ada, deployment, fixed).json()
    assert (read["release"], read["copies"][0]["because"]) == ("AUDIT_INCOMPLETE", copies.NOT_VERIFIED)
    page = _client(ada).get(_base(deployment) + "collected-records/").json()["collected_records"]
    assert (page[0]["signature"], page[0]["basis"], page[0]["document"]) == ("does_not_verify", None, None)


def test_with_no_keys_to_check_a_sighting_is_refused(people, deployment, monkeypatch):
    monkeypatch.delenv(observed_outcomes.KEYRING_ENV, raising=False)
    _refused(_collect(people["ada"], deployment, sighting(deployment)), "keyring_unavailable", 503)


def test_a_collectors_envelope_is_no_chain_outcome(people, deployment, keyring):
    rows, refusals = observed_outcomes.ingest(deployment, [signed(sighting(deployment))])
    assert rows == [] and len(refusals) == 1 and "collected-records route" in refusals[0].reason
    assert not WorkflowChainOutcome.objects.exists()


def test_a_row_that_says_more_than_its_document_is_not_written_and_one_tampered_with_moves_nothing(people, deployment, keyring):
    ada = people["ada"]
    fixed = _fix(ada, deployment, "copy-1").json()["list"]["uuid"]
    assert _collect(ada, deployment, sighting(deployment, artifact=OLD)).status_code == 201
    row = CollectedRecord.objects.get()
    columns = {field.attname: getattr(row, field.attname) for field in row._meta.concrete_fields
               if field.name not in ("id", "uuid")}
    for name, value in (("subject", "copy-2"), ("event", "gone"), ("document_digest", "sha256:" + "0" * 64),
                        ("basis", "reported"), ("signer", "athena-measure"), ("envelope", None), ("kind", "approval")):
        with pytest.raises(RecordRefused):
            CollectedRecord(**{**columns, name: value}).save()
    with pytest.raises(AssuranceRecordRewriteRefused):
        row.save()
    # Past every guard, in the database: what the row now says was never signed.
    with connection.cursor() as cursor:
        cursor.execute(
            f"UPDATE {row._meta.db_table} SET document = %s", [json.dumps({**row.document, "artifact": NEW})])
    read = _receipt(ada, deployment, fixed).json()
    assert (read["committed"], read["copies"][0]["because"]) == (0, copies.NOT_VERIFIED)


def test_the_database_refuses_an_observed_record_nobody_signed(deployment):
    row = CollectedRecord(
        deployment=deployment, kind="running_copy", subject="copy-1", event="running", document={}, document_digest="x",
        basis="observed", observed_at=NOW, recorded_by_ref="user:1")
    with pytest.raises(IntegrityError), transaction.atomic():
        CollectedRecord.objects.bulk_create([row])


def test_nothing_is_written_before_what_checks_it_is_loaded(deployment, monkeypatch):
    monkeypatch.setattr(CollectedRecord, "check_row", None)
    with pytest.raises(AssuranceRecordRewriteRefused, match="which checks it"):
        CollectedRecord(deployment=deployment, kind="running_copy", observed_at=NOW).save()


@pytest.mark.parametrize("terms, items, code", [
    ({"began_at": at(30)}, None, "terms_refused"), ({"began_at": "yesterday"}, None, "terms_refused"),
    ({"artifact": "7.0.1"}, None, "terms_refused"), ({"max_age_hours": 0}, None, "terms_refused"),
    ({"max_age_hours": True}, None, "terms_refused"), ({"max_age_hours": copies.MAX_AGE_HOURS + 1}, None, "terms_refused"),
    ({"listed_from": " "}, None, "terms_refused"), ({"software": "Payments API"}, None, "terms_refused"),
    ({"update": "a\nb"}, None, "terms_refused"), ({"note": "x"}, None, "terms_refused"),
    ({}, [], "copies_refused"), ({}, [{"id": "copy-1", "text": "x", "state": "committed"}], "copies_refused"),
    ({}, [{"id": "copy-1", "text": "x"}] * 2, "copies_refused"),
])
def test_a_list_of_copies_that_does_not_say_what_it_must_is_refused(people, deployment, terms, items, code):
    body = {"terms": _terms(**terms), **({} if items is None else {"items": items})}
    _refused(_fix(people["ada"], deployment, "copy-1", **body), code)
    assert not FixedList.objects.exists()


def test_only_a_list_of_copies_has_terms_and_a_change_of_them_is_a_new_version(people, deployment, monkeypatch):
    ada = people["ada"]
    given.words(monkeypatch)
    checklist = {"purpose": "checklist", "key": "k", "template_version": "v1", "terms": {}}
    _refused(_client(ada).post(_base(deployment) + "fixed-lists/", checklist, format="json"), "terms_not_taken")
    terms = _terms()
    first = _fix(ada, deployment, "copy-1", terms=terms).json()["list"]
    again = {"supersedes": first["content_digest"]}
    _refused(_fix(ada, deployment, "copy-1", terms=terms, **again), "nothing_changed", 409)
    second = _fix(ada, deployment, "copy-1", terms={**terms, "max_age_hours": 48}, **again)
    assert second.status_code == 201 and second.json()["list"]["version"] == 2
    # The earlier one is still read, and says that it is in force no longer.
    assert _receipt(ada, deployment, first["uuid"]).json()["list"]["in_force"] is False


def test_a_list_holds_as_many_copies_as_it_says_and_each_is_read(people, deployment, keyring, monkeypatch):
    names = [f"copy-{n:03d}" for n in range(fl.MAX_COPIES)]
    items = [{"id": name, "text": "A copy"} for name in names]
    fixed = _fix(people["ada"], deployment, items=items)
    assert fixed.status_code == 201, fixed.content
    _refused(_fix(people["ada"], deployment, key="more", items=[*items, {"id": "one-more", "text": "A copy"}]), "copies_refused")
    for name in (*names[:3], names[-1]):
        assert _collect(people["ada"], deployment, sighting(deployment, name)).status_code == 201
    monkeypatch.setattr(receipts, "MAX_UNLISTED", 1)
    monkeypatch.setattr(receipts, "_AT_ONCE", 3)
    for n in range(2):
        read = _receipt(people["ada"], deployment, fixed.json()["list"]["uuid"]).json()
        assert (read["committed"], len(read["unlisted"]), read["all_seen_copies_read"]) == (4, min(n, 1), True)
        assert _collect(people["ada"], deployment, sighting(deployment, f"other-{n}")).status_code == 201
    read = _receipt(people["ada"], deployment, fixed.json()["list"]["uuid"]).json()
    assert (len(read["unlisted"]), read["all_seen_copies_read"], read["release"]) == (1, False, "AUDIT_INCOMPLETE")


def test_a_deployment_the_caller_cannot_see_is_404_and_only_an_admin_records(people, deployment, keyring):
    fixed = _fix(people["ada"], deployment, "copy-1").json()["list"]["uuid"]
    body = collected_body(sighting(deployment))
    records, receipt = _base(deployment) + "collected-records/", f"{_base(deployment)}remediation-receipts/{fixed}/"
    for path in (records, receipt):
        assert _client(people["oto"]).get(path).status_code == 404
        assert _client().get(path).status_code in (401, 403)
    assert _client(people["oto"]).post(records, body, format="json").status_code == 404
    for name in ("ann", "vic"):
        assert _client(people[name]).post(records, body, format="json").status_code == 403
        assert _client(people[name]).get(records).status_code == 200
    assert not CollectedRecord.objects.exists()
    # Another deployment's list is no list here, nor is a list that is of no copies.
    elsewhere = Deployment.objects.create(name="elsewhere", owner=people["vic"])
    assert _receipt(people["ada"], elsewhere, fixed).status_code == 404
    other = FixedList(deployment=deployment, purpose="checklist", key="k", version=1, items=_items("a"), fixed_by_ref="user:1")
    other.content_digest = fl.digest(lists.as_fixed(other, deployment))
    other.save()
    assert _receipt(people["ada"], deployment, other.uuid).status_code == 404
    assert _client(people["ada"]).post(receipt, {}, format="json").status_code == 405


def test_the_records_are_paged_and_narrowed(people, deployment, keyring):
    for name in ("copy-1", "copy-2"):
        assert _collect(people["ada"], deployment, sighting(deployment, name)).status_code == 201
    assert _collect(people["ada"], deployment, sighting(deployment, software="ledger")).status_code == 201
    get = _client(people["ada"]).get
    everything = get(_base(deployment) + "collected-records/").json()
    assert (everything["collected_record_count"], everything["kinds"]) == (3, ["running_copy", "stage_look"])
    assert get(_base(deployment) + "collected-records/?belongs_to=ledger").json()["collected_record_count"] == 1
    assert get(_base(deployment) + "collected-records/?subject=copy-1").json()["collected_record_count"] == 2
    assert get(_base(deployment) + "collected-records/?offset=2").json()["returned"] == 1
    assert get(_base(deployment) + "collected-records/?subject=Copy%201").status_code == 400
    # A sighting of other software is no sighting of this one's copies.
    fixed = _fix(people["ada"], deployment, "copy-1", "copy-2").json()["list"]["uuid"]
    assert _receipt(people["ada"], deployment, fixed).json()["release"] == "PASS"
    assert collected.KINDS == (collected.RUNNING_COPY, collected.STAGE_LOOK)
