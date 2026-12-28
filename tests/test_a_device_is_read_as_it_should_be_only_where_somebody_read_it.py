"""What a device should be set to, what it was read as, who read it and when, and whether an
alarm apart from it would sound: four answers, none taken for another
(``assurance.records.devices`` and ``.equipment``)."""

from __future__ import annotations

import zipfile
from datetime import UTC, datetime, timedelta

import pytest

from accounts.models import CustomUser
from assurance.customer_data import evidence, holdings
from assurance.models import Deployment
from assurance.records import devices as dv
from assurance.records import equipment
from assurance.records.models import DeviceReport, DeviceSheet
from tests.test_no_control_holds_back_a_stop import _client_for

COOLER = {
    "key": "cooler-3", "name": "Cooler 3", "place": "Back store", "owner": "The store's manager", "review_by": "2999-01-01",
    "settings": [
        {"id": "target", "what": "Target temperature", "should_be": "4", "unit": "C"},
        {"id": "remote", "what": "Changes from outside", "should_be": "off"},
        {"id": "door-code", "what": "The controller's access code", "secret": True},
    ],
}
ALL_SET = {"target": "4.0", "remote": "off", "door-code": "as_set"}


@pytest.fixture
def world(db):
    admin = CustomUser.objects.create_user("keeper", password=None, role="admin")
    owner = CustomUser.objects.create_user("owner", password=None, role="client")
    dep = Deployment.objects.create(name="stores", owner=owner)
    return dep, _client_for(admin), _client_for(owner), f"/api/assurance/deployments/{dep.uuid}/devices/"


def _ago(**back) -> str:
    return (datetime.now(UTC) - timedelta(**back)).isoformat()


def _sheet(client, base, **change):
    return client.post(base, {**COOLER, **change}, format="json")


def _reading(client, base, values, at=None, by="Night shift"):
    return client.post(base + "cooler-3/reports/", {
        "kind": "reading", "at": at or _ago(hours=1),
        "said": {"values": values, "read_by": by, "how": "read off the panel"}}, format="json")


def _alarm(client, base, at=None, **change):
    said = {"alarm": "Room sensor", "sounded": "yes", "separate": "yes", "tested_by": "Night shift", "how": "warmed the sensor"}
    return client.post(
        base + "cooler-3/reports/", {"kind": "alarm_test", "at": at or _ago(hours=1), "said": {**said, **change}}, format="json")


def _read(client, base) -> dict:
    return client.get(base).json()["devices"][0]["reading"]


def test_what_it_should_be_set_to_is_never_read_as_what_it_is_set_to(world):
    _dep, admin, owner, base = world
    assert _sheet(admin, base).status_code == 201
    reading = _read(owner, base)
    assert [(one["should_be"], one["read"], one["reads"], one["because"]) for one in reading["settings"][:2]] == [
        ("4", None, "not known", "nobody has read it"), ("off", None, "not known", "nobody has read it")]
    assert reading["alarm"]["would_sound"] == "not known"
    assert (reading["not_known"], reading["different"], reading["closed"]) == (4, 0, False)
    assert reading["owner"] == "The store's manager" and "Nothing here asked the device" in reading["basis"]


def test_a_device_is_closed_only_when_all_was_read_and_an_alarm_of_its_own_was_heard(world):
    _dep, admin, owner, base = world
    _sheet(admin, base)
    assert _reading(admin, base, ALL_SET).status_code == 201
    reading = _read(owner, base)
    assert {one["reads"] for one in reading["settings"]} == {"as it should be"} and not reading["closed"]
    assert reading["settings"][0]["read_by"] == "Night shift" and reading["settings"][0]["read"] == "4.0"
    assert _alarm(admin, base).json()["device"]["reading"]["closed"] is True


@pytest.mark.parametrize("change, answer", [
    ({"separate": "no"}, "no"), ({"sounded": "no"}, "no"), ({"separate": "not known"}, "not known")])
def test_an_alarm_that_falls_silent_with_the_device_is_none(world, change, answer):
    _dep, admin, _owner, base = world
    _sheet(admin, base)
    _reading(admin, base, ALL_SET)
    alarm = _alarm(admin, base, **change).json()["device"]["reading"]
    assert (alarm["alarm"]["would_sound"], alarm["closed"]) == (answer, False)
    # Another alarm that does stand apart answers for the device; the first stays on the list.
    both = _alarm(admin, base, alarm="Guard's desk").json()["device"]["reading"]
    assert (both["alarm"]["would_sound"], len(both["alarm"]["tests"]), both["closed"]) == ("yes", 2, True)


def test_the_latest_reading_counts_and_a_mistake_is_put_right_by_another(world):
    _dep, admin, owner, base = world
    _sheet(admin, base)
    when = _ago(hours=2)
    _reading(admin, base, {"target": "9"}, at=when)
    assert _read(owner, base)["settings"][0]["reads"] == "different" and _read(owner, base)["different"] == 1
    _reading(admin, base, {"target": "4"}, at=_ago(hours=5))  # handed in later, read earlier
    assert _read(owner, base)["settings"][0]["read"] == "9"
    _reading(admin, base, {"target": "4"}, at=when)
    assert _read(owner, base)["settings"][0]["reads"] == "as it should be"
    assert owner.get(base + "cooler-3/reports/").json()["report_count"] == 3


def test_a_reading_older_than_the_sheet_allows_is_not_known_and_still_shown(world):
    _dep, admin, owner, base = world
    _sheet(admin, base, fresh_days=7, review_by="2020-01-01")
    _reading(admin, base, ALL_SET, at=_ago(days=8))
    _alarm(admin, base, at=_ago(days=8))
    reading = _read(owner, base)
    first = reading["settings"][0]
    assert (first["read"], first["reads"]) == ("4.0", "not known") and "the sheet allows 7 days" in first["because"]
    assert reading["alarm"]["would_sound"] == "not known" and reading["not_known"] == 4 and reading["overdue"] is True


def test_a_password_is_never_taken_and_never_shown(world):
    _dep, admin, owner, base = world
    plain = {"id": "wifi", "what": "Password of the network", "should_be": "swordfish"}
    refused = _sheet(admin, base, settings=[plain])
    assert refused.status_code == 400 and "secret: true" in refused.json()["detail"] and "swordfish" not in refused.content.decode()
    assert _sheet(admin, base).status_code == 201
    refused = _reading(admin, base, {"door-code": "swordfish"})
    assert refused.status_code == 400 and "swordfish" not in refused.content.decode()
    # A setting marked secret only later: what was read of it before is shown to nobody.
    before = _reading(admin, base, {"remote": "swordfish"})
    settings = [COOLER["settings"][0], {"id": "remote", "what": "Changes from outside", "secret": True}]
    assert _sheet(admin, base, settings=settings, supersedes=before.json()["device"]["content_digest"]).status_code == 201
    assert _read(owner, base)["settings"][1]["reads"] == "not known"
    for path in (base, base + "cooler-3/reports/"):
        assert "swordfish" not in owner.get(path).content.decode()


def test_the_customers_evidence_leaves_out_what_was_marked_secret_later(world, tmp_path):
    dep, admin, _owner, base = world
    remote = {"id": "remote", "what": "Changes from outside", "should_be": "swordfish"}
    _sheet(admin, base, settings=[COOLER["settings"][0], remote])
    before = _reading(admin, base, {"target": "4.25", "remote": "swordfish"}).json()["device"]["content_digest"]
    remote = {"id": "remote", "what": "Changes from outside", "secret": True}
    assert _sheet(admin, base, settings=[COOLER["settings"][0], remote], supersedes=before).status_code == 201
    evidence.take_out(holdings.find(systems=[str(dep.uuid)]), tmp_path / "out.zip")
    with zipfile.ZipFile(tmp_path / "out.zip") as taken:
        said = {name: taken.read(name).decode() for name in taken.namelist()}
    assert not [name for name, text in said.items() if "swordfish" in text]
    assert '"remote": null' in said["records/assurance.DeviceReport.jsonl"] and "4.25" in said["records/assurance.DeviceReport.jsonl"]
    # A later sheet that no longer names the setting says nothing about it: it stays left out.
    after = admin.get(base).json()["devices"][0]["content_digest"]
    assert _sheet(admin, base, settings=[COOLER["settings"][0]], supersedes=after).status_code == 201
    assert "swordfish" not in admin.get(base + "cooler-3/reports/").content.decode()
    evidence.take_out(holdings.find(systems=[str(dep.uuid)]), tmp_path / "later.zip")
    with zipfile.ZipFile(tmp_path / "later.zip") as taken:
        assert not [name for name in taken.namelist() if b"swordfish" in taken.read(name)]


def test_a_report_that_is_not_as_it_was_recorded_makes_every_answer_unknown(world):
    dep, admin, _owner, base = world
    _sheet(admin, base)
    _reading(admin, base, ALL_SET)
    _alarm(admin, base)
    sheet = equipment.as_sheet(DeviceSheet.objects.get(), dep)
    reports = [equipment.as_report(row, dep) for row in DeviceReport.objects.order_by("-at")]
    now = datetime.now(UTC)
    assert dv.read(sheet, reports, now=now)["closed"] is True
    reports[0].said["how"] = "changed"
    spoiled = dv.read(sheet, reports, now=now)
    assert (spoiled["closed"], spoiled["not_known"]) == (False, 4) and "not as it was recorded" in spoiled["because"]
    sheet.said["owner"] = "changed"
    assert dv.read(sheet, [], now=now)["readable"] is False


@pytest.mark.parametrize("body, code", [
    ({"kind": "sent", "at": "2026-12-01T10:00:00Z", "said": {}}, "report_refused"),
    ({"kind": "reading", "at": "2026-12-01T10:00:00", "said": {}}, "at_malformed"),
    ({"kind": "reading", "at": "2999-12-01T10:00:00Z", "said": {}}, "at_not_come"),
    ({"kind": "reading", "at": "2026-12-01T10:00:00Z", "said": {"values": {"fan": "on"}, "read_by": "x", "how": "x"}}, "report_refused"),
    ({"kind": "reading", "at": "2026-12-01T10:00:00Z", "said": {"values": {"target": "4"}, "how": "x"}}, "report_refused"),
])
def test_a_report_that_is_not_one_is_refused_with_nothing_recorded(world, body, code):
    _dep, admin, _owner, base = world
    _sheet(admin, base)
    answer = admin.post(base + "cooler-3/reports/", body, format="json")
    assert (answer.status_code, answer.json()["code"], answer.json()["recorded"]) == (400, code, False)
    assert not DeviceReport.objects.exists()


def test_only_an_admin_hands_in_and_nobody_reads_anothers_devices(world):
    dep, admin, owner, base = world
    first = _sheet(admin, base).json()["device"]
    assert _sheet(admin, base).json()["code"] == "supersedes_not_head"
    assert _sheet(admin, base, supersedes=first["content_digest"]).json()["code"] == "nothing_changed"
    assert _sheet(owner, base).status_code == 403 and _reading(owner, base, ALL_SET).status_code == 403
    other = _client_for(CustomUser.objects.create_user("other", password=None, role="client"))
    assert other.get(base).status_code == 404 and other.get(base + "cooler-3/reports/").status_code == 404
    # A device of another deployment is not found under this one, whatever its key.
    mine = Deployment.objects.create(name="second", owner=dep.owner)
    assert owner.get(f"/api/assurance/deployments/{mine.uuid}/devices/cooler-3/reports/").status_code == 404
