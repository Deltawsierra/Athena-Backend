"""A customer's signed contract is recorded once and decides what a scan may do; what the customer takes back is in
force at once; and no stop reads any of it."""

from __future__ import annotations

import base64
import json

import pytest
from django.core.management import CommandError, call_command
from django.db import connection
from django.test.utils import CaptureQueriesContext

from assurance.contracts import standing
from assurance.contracts.models import ContractRecord, ContractRewriteRefused
from pentest.models import PentestScan
from tests.contracts_made_up import KEYS, READER, STRANGER, contract
from tests.test_a_launch_carries_its_signed_permissions import Signed
from tests.test_a_scan_may_do_what_its_permissions_say import ENGINE, HOST

pytestmark = pytest.mark.django_db
WRONG = {"wrong_passwords": {"on": True, "why": "They want to know"}}


class Recorded(Signed):
    def __init__(self, monkeypatch, settings):
        super().__init__(monkeypatch, settings)
        settings.CONTRACT_KEYS = KEYS

    def record(self, who=None, **said):
        return self.ask(who or self.boss, "post", "assurance/contracts/", {"record": contract(**{"hosts": [HOST], **said})})

    def take_back(self, who=None, **said):
        return self.ask(who or self.analyst, "post", "assurance/contracts/take-back/", {"customer": "Northwind", **said})

    def holds(self, box="wrong_passwords", host=HOST):
        return standing.holds(box, host).on


@pytest.fixture
def world(monkeypatch, settings, client):
    made = Recorded(monkeypatch, settings)
    made.client = client
    return made


def test_a_record_is_taken_in_once_signed_by_the_two_it_names_and_kept_as_it_was(world, settings):
    assert world.record(world.analyst).status_code == 403
    assert world.record(signers=(READER, STRANGER)).json()["code"] == "unknown_key"
    forged = contract(hosts=[HOST])
    forged["signatures"][0]["sig"], forged["signatures"][1]["sig"] = (one["sig"] for one in forged["signatures"][::-1])
    assert world.ask(world.boss, "post", "assurance/contracts/", {"record": forged}).json()["code"] == "forged"
    assert world.ask(world.boss, "post", "assurance/contracts/", {"record": "text"}).status_code == 400
    assert not ContractRecord.objects.exists()

    one = contract(hosts=[HOST], wrong_passwords=True)
    assert world.ask(world.boss, "post", "assurance/contracts/", {"record": one}).status_code == 201
    assert world.ask(world.boss, "post", "assurance/contracts/", {"record": one}).json()["code"] == "on_record"
    row = ContractRecord.objects.get()
    with pytest.raises(ContractRewriteRefused):
        row.save()
    assert world.ask(world.viewer, "get", "assurance/contracts/").status_code == 403
    shown = world.ask(world.analyst, "get", "assurance/contracts/").json()["contracts"][0]
    assert (shown["state"], shown["read_by"], shown["checked_by"]) == ("in_force", "reader-1", "checker-1")
    assert {box["id"] for box in shown["boxes"] if box["given"]} == {"wrong_passwords"}

    # Changed in the table afterwards, or its keys no longer enrolled: it covers nothing.
    assert world.holds()
    ContractRecord.objects.model._base_manager.update(envelope={**row.envelope, "payload": forged["payload"]})
    assert not world.holds()
    ContractRecord.objects.model._base_manager.update(envelope=row.envelope)
    settings.CONTRACT_KEYS = ""
    assert not world.holds() and world.record().json()["code"] == "no_keys"


def test_two_people_make_the_record_each_with_their_own_key(world, settings, tmp_path, capsys):
    ids, keys = {}, {}
    for part in ("readers", "checkers"):
        call_command("contract_record", new=str(tmp_path / part))
        line, key_id = capsys.readouterr().out.strip().splitlines()
        keys[part], ids[part] = json.loads("{" + line.replace("<person>", part) + "}"), key_id.removeprefix("key id: ")
    settings.CONTRACT_KEYS = json.dumps(keys)
    fields = json.loads(base64.b64decode(contract(hosts=[HOST], no_mark=True)["payload"]))
    file = tmp_path / "record.json"
    file.write_text(json.dumps({**fields, "read_by": ids["readers"], "checked_by": ids["checkers"]}))
    call_command("contract_record", sign=str(file), key=str(tmp_path / "readers"))
    with pytest.raises(CommandError):
        call_command("contract_record", sign=str(file), key=str(tmp_path / "readers"))
    call_command("contract_record", sign=str(file), key=str(tmp_path / "checkers"))
    assert world.ask(world.boss, "post", "assurance/contracts/", {"record": json.loads(file.read_text())}).status_code == 201
    assert world.holds("no_mark") and not world.holds()


def test_a_scan_tries_wrong_passwords_only_where_the_contract_in_force_holds_it(world):
    assert world.start(permissions=WRONG).json()["reason"] == "not_covered"
    world.record(no_mark=True)
    assert world.start(permissions=WRONG).json()["reason"] == "not_covered"
    assert world.default("wrong_passwords", on=True, why="x").json()["code"] == "cannot_be_turned_on"
    world.record(wrong_passwords=True)
    assert world.start(permissions=WRONG).status_code == 202
    assert world.sent[-1]["wrong_passwords"] is True and world.sent[-1]["no_mark"] is False
    scan = PentestScan.objects.latest("pk")
    assert world.told(world.sent[-1]["permissions"], scan.launch_key).may("wrong_passwords")
    said = {one["id"]: one["contract"] for one in world.panel(scan)["permissions"]}
    assert said["wrong_passwords"] == {"needed": True, "says": "The contract of northwind allows it."}
    assert said["email_report"]["needed"] is False
    # On for all scans is still off where no contract names the system.
    assert world.default("no_mark", on=True, why="Agreed with all").status_code == 200
    ContractRecord.objects.model._base_manager.all().delete()
    world.record(hosts=["another.invalid"], no_mark=True)
    world.start()
    assert world.sent[-1]["no_mark"] is False


def test_what_a_customer_takes_back_is_off_at_once_and_only_a_record_that_names_it_gives_it_back(world):
    world.record(wrong_passwords=True, no_mark=True)
    world.start(permissions=WRONG)
    scan = PentestScan.objects.get()
    assert world.take_back(world.viewer, boxes=["no_mark"]).status_code == 403
    assert world.take_back(boxes=["no_mark"]).status_code == 201
    assert (world.holds("no_mark"), world.holds()) == (False, True)
    told = world.take_back(everything=True, way="by_call", words="Their head of security called")
    assert [one["uuid"] for one in told.json()["still_running"]] == [str(scan.uuid)]
    # The run is told at its next question, and goes on: a taking back is no stop.
    newest = world.engine_asks(scan.launch_key, since=1).json()["set"]
    assert not world.told(newest, scan.launch_key).may("wrong_passwords")
    scan.refresh_from_db()
    assert scan.status == PentestScan.STATUS_PENDING

    world.record(wrong_passwords=True)
    assert not world.holds()
    given = sorted(ContractRecord.objects.filter(kind="taken_back").values_list("digest", flat=True))
    world.record(wrong_passwords=True, no_mark=True, given_back=given)
    assert world.holds() and world.holds("no_mark")
    # A host takes what stands under it along, and a customer nobody recorded can take back as well.
    world.take_back(hosts=["invalid"])
    assert not world.holds()
    assert world.take_back(customer="Nobody yet", everything=True).status_code == 201


@pytest.mark.parametrize("said", [{"from_now": (-9, -1)}, {"from_now": (2, 9)}, {"hosts": ["*.offline.invalid"]}])
def test_a_contract_that_has_ended_not_begun_or_names_another_system_covers_nothing(world, said):
    world.record(wrong_passwords=True, **said)
    assert not world.holds()


def test_a_later_record_replaces_and_two_customers_both_have_to_agree(world):
    world.record(wrong_passwords=True)
    world.record(customer="contoso", wrong_passwords=False)
    assert not world.holds()
    world.record(customer="contoso", wrong_passwords=True, epoch=1)
    assert world.holds()
    world.record(epoch=1)
    assert not world.holds()


def test_an_engagement_says_what_covers_it_and_is_asked_as_before(world):
    path = "assurance/contracts/engagements/"
    said = lambda: world.ask(world.boss, "get", path).json()["engagements"][str(world.engagement.pk)]  # noqa: E731
    assert said()["covered"] is False
    world.record()
    assert said()["covered"] is True and said()["customers"] == ["northwind"]
    world.engagement.status = "paused"
    world.engagement.save()
    assert world.start().status_code == 403


def test_no_stop_reads_or_waits_for_the_register_or_the_list(world, monkeypatch):
    world.record(wrong_passwords=True)
    world.start(permissions=WRONG)
    scan, stopped = PentestScan.objects.get(), []
    monkeypatch.setattr(f"{ENGINE}.abort_scan", lambda client, run, reason=None: stopped.append(run) or {"detail": "in force"})
    # Gone altogether: a statement that names one of them fails.
    with connection.cursor() as cursor:
        for table in ("contractrecord", "weakenedguardtold", "weakenedguardseen"):
            cursor.execute(f"DROP TABLE assurance_{table}")
    assert world.start(permissions=WRONG).json()["reason"] == "permissions_not_read"
    with CaptureQueriesContext(connection) as asked:
        assert world.ask(world.boss, "post", f"pentest/scans/{scan.uuid}/stop/").status_code == 200
        assert world.ask(world.boss, "patch", f"pentest/engagements/{world.engagement.pk}/", {"status": "paused"}).status_code == 200
        assert world.ask(world.boss, "post", "audit/gateway/watch/").status_code < 300
        for action in ("pause", "resume"):
            drafted = world.ask(world.boss, "post", "failsafe/commands/", {"engine_id": "engine-1", "action": action, "reason": "x"})
            assert drafted.status_code == 201, drafted.content
    assert stopped == [scan.engine_run_id]
    assert not [one["sql"] for one in asked.captured_queries if "contractrecord" in one["sql"] or "weakened" in one["sql"]]
