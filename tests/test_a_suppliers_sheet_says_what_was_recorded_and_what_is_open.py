"""What a supplier holds of a deployment's customer data: recorded by an admin, read by
everyone who sees the deployment, and never more than was recorded
(``assurance.records.suppliers`` and ``.sheets``; ``tools/export_fields.py``)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from accounts.models import CustomUser
from assurance.models import Deployment
from assurance.records import sheets
from assurance.records import suppliers as su
from assurance.records.models import SupplierSheet
from tests.test_no_control_holds_back_a_stop import _client_for

TOOL = Path(__file__).resolve().parent.parent / "tools" / "export_fields.py"
SHA = "ab" * 32

LEDGER = {
    "id": "ledger", "what": "Nightly copy of the account ledger", "fields": ["account_id", "name", "birth_date", "phone"],
    "purpose": "Monthly statements", "receiver": "Print room", "kept": "90 days", "key_holder": "supplier",
    "export": {"name": "ledger.csv", "sha256": SHA, "rows": 12, "read_on": "2026-12-01"},
    "trials": [{"without": ["birth_date", "phone"], "work": "Monthly statements", "ran": "yes", "on": "2026-12-02"}],
}
BARE = {"id": "tickets", "what": "Support tickets", "fields": ["name", "email"]}


@pytest.fixture
def world(db):
    admin = CustomUser.objects.create_user("keeper", password=None, role="admin")
    owner = CustomUser.objects.create_user("owner", password=None, role="client")
    dep = Deployment.objects.create(name="ledger", owner=owner)
    return dep, _client_for(admin), _client_for(owner), f"/api/assurance/deployments/{dep.uuid}/"


def _post(client, base, copies, **more):
    return client.post(base + "supplier-sheets/", {"key": "printer", "supplier": "Example Print", "copies": copies, **more}, format="json")


def _said(**change):
    return {**copy.deepcopy(LEDGER), **change}


def test_a_sheet_names_each_copy_and_lists_as_open_what_nobody_recorded(world):
    _dep, admin, owner, base = world
    answer = _post(admin, base, [LEDGER, BARE])
    assert answer.status_code == 201, answer.content
    reading = owner.get(base + "supplier-sheets/").json()["supplier_sheets"][0]["reading"]
    ledger, tickets = reading["copies"]
    assert (ledger["open"], ledger["ran_without"]["without"]) == ([], ["birth_date", "phone"])
    assert tickets["open"] == list(su.QUESTIONS) and tickets["purpose"] is None and tickets["key_holder"] is None
    assert (reading["copy_count"], reading["field_count"], reading["open_count"]) == (2, 5, 6)
    assert "Nobody looked into the supplier's systems" in reading["basis"]


def test_the_page_for_a_person_says_every_gap_and_claims_no_look_at_the_supplier(world):
    _dep, admin, owner, base = world
    made = _post(admin, base, [LEDGER, BARE]).json()["supplier_sheet"]
    answer = owner.get(f"{base}supplier-sheets/{made['uuid']}/text/")
    page = answer.content.decode()
    assert answer["Content-Type"] == "text/plain; charset=utf-8" and answer["Cache-Control"] == "no-store"
    assert "What Example Print holds of your customers' data" in page and su.BASIS in page
    assert '"Monthly statements" ran without birth_date, phone (2026-12-02)' in page
    assert "Who holds the key: the supplier does" in page and "Who holds the key: not recorded" in page
    assert page.count("- Support tickets: ") == len(su.QUESTIONS)
    assert _post(admin, base, [BARE], supersedes=made["content_digest"]).status_code == 201
    assert "A newer version replaces it." in owner.get(f"{base}supplier-sheets/{made['uuid']}/text/").content.decode()


def test_which_supplier_holds_a_field_is_read_from_the_sheets_in_force_only(world):
    dep, admin, owner, base = world
    first = _post(admin, base, [LEDGER]).json()["supplier_sheet"]
    assert _post(admin, base, [BARE], key="desk", supplier="Example Desk").status_code == 201
    held = owner.get(base + "supplier-fields/").json()
    assert held["whole"] and [one["supplier"] for one in held["fields"]["name"]] == ["Example Desk", "Example Print"]
    # The printer keeps the phone number no longer: its next sheet says so, and the first stays on record.
    left = [name for name in LEDGER["fields"] if name != "phone"]
    assert _post(admin, base, [_said(fields=left, trials=[])], supersedes=first["content_digest"]).status_code == 201
    assert "phone" not in owner.get(base + "supplier-fields/").json()["fields"]
    assert SupplierSheet.objects.filter(deployment_id=dep.pk, key="printer").count() == 2


def test_a_sheet_that_is_not_as_it_was_recorded_reads_unknown_and_never_empty(world):
    dep, admin, _owner, base = world
    made = _post(admin, base, [LEDGER]).json()["supplier_sheet"]
    row = SupplierSheet.objects.get(uuid=made["uuid"])
    row.copies[0]["fields"].remove("phone")
    changed = sheets.as_sheet(row, dep)
    assert su.read(changed)["copy_count"] is None and su.read(changed)["readable"] is False
    held, unread = su.holders([changed])
    assert (held, unread) == ({}, ["printer"])
    assert "is unknown from it" in su.text(changed, in_force=True, recorded_on="2026-12-25").replace("\n", " ")
    assert sheets.fields(Deployment.objects.create(name="none", owner=dep.owner))["whole"] is False


def test_a_trial_speaks_for_its_own_fields_together_and_a_failed_one_counts_against_it():
    def trial(without, ran, work="Statements"):
        return {"without": without, "work": work, "ran": ran, "on": None if ran == "not_checked" else "2026-12-02"}

    def best(*trials):
        found = su.ran_without(su.copies_of([_said(trials=list(trials))])[0])
        return found and found["without"]

    # Two that ran are never added up to one without both fields.
    assert best(trial(["phone"], "yes"), trial(["name"], "yes")) == ["phone"]
    assert best(trial(["phone"], "yes"), trial(["phone", "name"], "yes")) == ["phone", "name"]
    # Other work did not run without the phone number: leaving it out breaks something.
    assert best(trial(["phone", "name"], "yes"), trial(["phone"], "no", "Call-backs")) is None
    assert best(trial(["phone"], "not_checked")) is None


@pytest.mark.parametrize("change, says", [
    ({"fields": ["account_id", "anna@example.org"]}, "number 2"),
    ({"fields": ["1990-01-31"]}, "number 1"),
    ({"fields": ["x12345678"]}, "number 1"),
    ({"fields": ["name", "name"]}, "twice"),
    ({"key_holder": "us"}, "key_holder"),
    ({"purpose": ""}, "purpose"),
    ({"trials": [{"without": ["salary"], "work": "Statements", "ran": "yes", "on": "2026-12-02"}]}, "does not have"),
    ({"trials": [{"without": ["phone"], "work": "Statements", "ran": "yes"}]}, "its day"),
    ({"note": "x"}, "takes only"),
])
def test_a_sheet_that_is_not_one_is_refused_without_repeating_what_it_held(world, change, says):
    _dep, admin, _owner, base = world
    answer = _post(admin, base, [_said(**change)])
    assert (answer.status_code, answer.json()["recorded"]) == (400, False)
    assert says in answer.json()["detail"]
    assert not any(value in answer.json()["detail"] for value in ("anna", "1990", "12345678"))
    assert not SupplierSheet.objects.exists()


def test_only_an_admin_records_a_sheet_and_nobody_reads_anothers(world):
    dep, admin, owner, base = world
    made = _post(admin, base, [LEDGER]).json()["supplier_sheet"]
    assert _post(owner, base, [BARE], key="desk").status_code == 403
    other = _client_for(CustomUser.objects.create_user("other", password=None, role="client"))
    for path in ("supplier-sheets/", "supplier-fields/", f"supplier-sheets/{made['uuid']}/text/"):
        assert other.get(base + path).status_code == 404
    # Nor is a sheet served under a deployment it is not of.
    mine = Deployment.objects.create(name="second", owner=dep.owner)
    assert owner.get(f"/api/assurance/deployments/{mine.uuid}/supplier-sheets/{made['uuid']}/text/").status_code == 404


def test_a_version_names_the_one_before_it_and_no_day_is_still_to_come(world):
    _dep, admin, _owner, base = world
    assert _post(admin, base, []).json()["code"] == "sheet_empty"
    first = _post(admin, base, [LEDGER]).json()["supplier_sheet"]
    assert _post(admin, base, [BARE]).json()["code"] == "supersedes_not_head"
    assert _post(admin, base, [LEDGER], supersedes=first["content_digest"]).json()["code"] == "nothing_changed"
    late = _said(export={**LEDGER["export"], "read_on": "2999-01-01"})
    assert _post(admin, base, [late], supersedes=first["content_digest"]).json()["code"] == "day_not_come"
    # A supplier that holds nothing any more: its next sheet has no copy, and says that much.
    last = _post(admin, base, [], supersedes=first["content_digest"])
    assert last.status_code == 201 and last.json()["supplier_sheet"]["reading"]["copy_count"] == 0


# ------------------------------------------------- the customer's own export, on their machine


def _run(path, *more):
    return subprocess.run([sys.executable, "-I", str(TOOL), str(path), *more], capture_output=True, text=True, check=False, encoding="utf-8")


@pytest.mark.parametrize("name, held, fields, rows", [
    ("a.csv", "account_id;full name;phone\n1;Anna Muster;555\n2;Ben Muster;556\n", ["account_id", "full name", "phone"], 2),
    ("a.json", '[{"id": 7, "home": {"city": "Ulm"}, "cards": [{"last4": "1111"}]}, {"id": 8, "note": "call Anna"}]',
     ["id", "home.city", "cards[].last4", "note"], 2),
    ("a.jsonl", '{"id": 7, "tags": ["vip"]}\n{"id": 8}\n', ["id", "tags"], 2),
])
def test_an_export_gives_its_names_and_asks_for_them_to_be_read_and_the_sheet_takes_them(world, tmp_path, name, held, fields, rows):
    path = tmp_path / name
    path.write_text(held, encoding="utf-8")
    ran = _run(path)
    assert ran.returncode == 0, ran.stderr
    said = json.loads(ran.stdout)
    assert (said["fields"], said["export"]["rows"], said["export"]["name"]) == (fields, rows, name)
    for value in ("Anna", "Ulm", "1111", "555", "vip"):
        assert value not in ran.stdout + ran.stderr
    assert ran.stderr.startswith("Read these names before you pass them on.")
    _dep, admin, _owner, base = world
    assert _post(admin, base, [{"id": "copy", "what": "A copy", **said}]).status_code == 201


@pytest.mark.parametrize("name, held", [
    ("a.csv", "Anna,anna@example.org,1990-01-31\nBen,ben@example.org,1991-02-28\n"),
    ("a.json", '[{"by_mail": {"anna@example.org": 3}}]'),
    ("a.json", '{"anna@example.org": 3'),
    ("a.json", '["anna@example.org"]'),
])
def test_a_file_whose_names_read_like_values_is_refused_without_showing_them(tmp_path, name, held):
    path = tmp_path / name
    path.write_text(held, encoding="utf-8")
    ran = _run(path)
    assert (ran.returncode, ran.stdout) == (1, "") and ran.stderr.startswith("Not read: ")
    assert not any(value in ran.stderr for value in ("Anna", "anna", "1990", "example.org"))


def test_the_tool_and_the_service_keep_one_rule_for_a_name():
    import runpy

    tool = runpy.run_path(str(TOOL))["names_a_field"]
    for name in ("a", "_id", "full name", "Straße", "cards[].last4", "", " a", "a@b", "1a", "x12345", "a" * 64, "a" * 65, "a\nb", 7, None):
        assert tool(name) is su.names_a_field(name), name
