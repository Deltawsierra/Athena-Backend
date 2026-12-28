"""How many people an incident affects: counted once each, with what is not known said, and
every earlier count kept (``tools/count_people.py``, ``assurance.records.people``)."""

from __future__ import annotations

import copy
import csv
import json
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.models import Deployment, Finding
from assurance.records import people
from assurance.records.models import PeopleCount
from tools import count_people

SCRIPT = Path(count_people.__file__)
ANA, BO, CY, DEE = "ana@shop.example", "bo@shop.example", "cy@shop.example", "dee@shop.example"


def _export(path, header, *rows) -> str:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows([header, *rows])
    return str(path)


# ------------------------------------------------------------------------- the counting
def _run(*args) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), *args], capture_output=True, text=True, timeout=300)


def test_each_person_is_counted_once_and_no_identifier_is_printed(tmp_path):
    crm = _export(tmp_path / "crm.csv", ["id", "email", "name"], ["C1", "Ana@shop.example ", "x"], ["C2", BO, "x"],
                  ["C1", ANA, "x"], ["", "N/A", "x"], ["C3", "", "x"])
    mail = _export(tmp_path / "mail.csv", ["email"], [BO], [CY], ["none"])
    out = _run("--source", f"crm={crm}:id,email", "--source", f"mail={mail}:email", "--missing", "calls=no export yet")
    assert out.returncode == 0, out.stderr
    counted = json.loads(out.stdout)
    assert [(s["rows"], s["rows_that_name_nobody"], s["people"]) for s in counted["sources"]] == [(5, 1, 3), (3, 1, 2)]
    assert counted["doubles"] == {"within_a_source": 1, "between_sources": 1, "most_rows_of_one_person": 2}
    assert counted["people"] == {"at_least": 3, "at_most": 4}
    assert counted["missing"] == [{"name": "calls", "why": "no export yet"}]
    for word in ("ana", "bo@", "cy@", "C1", "C3"):
        assert word not in out.stdout + out.stderr
    assert people.checked(counted, timezone.now()) == counted


def test_two_sources_that_nothing_ties_give_a_fewest_and_a_most(tmp_path):
    ids = _export(tmp_path / "a.csv", ["id"], ["1"], ["2"], ["3"])
    mail = _export(tmp_path / "b.csv", ["email"], [ANA], [BO])
    read = [("ids", ids, ["id"]), ("mail", mail, ["email"])]
    assert count_people.count(read, [])["people"] == {"at_least": 3, "at_most": 5}
    # A row with both ties them, and the most comes down.
    ties = _export(tmp_path / "c.csv", ["id", "email"], ["1", ANA], ["2", BO])
    assert count_people.count([*read, ("ties", ties, ["id", "email"])], [])["people"] == {"at_least": 3, "at_most": 3}


def test_a_filler_that_joins_everybody_is_there_to_see(tmp_path):
    shared = _export(tmp_path / "a.csv", ["id", "email"], *[[str(n), "desk@shop.example"] for n in range(1, 9)])
    counted = count_people.count([("crm", shared, ["id", "email"])], [])
    assert counted["people"]["at_most"] == 1 and counted["doubles"]["most_rows_of_one_person"] == 8


@pytest.mark.parametrize(("args", "says"), [
    (["--source", "crm"], "is not NAME=FILE.csv:COLUMN"),
    (["--source", "crm=nowhere.csv:id"], "could not be read"),
    (["--source", "crm=FILE:phone"], "has not one column"),
    (["--source", "crm=SHORT:id"], "not as many cells as columns"),
    (["--source", "crm=FILE:id", "--missing", "calls"], "is not NAME=WHY"),
    (["--source", "crm=FILE:id", "--missing", "crm=why"], "two sources have one name"),
])
def test_what_cannot_be_read_is_not_counted(tmp_path, args, says):
    whole = _export(tmp_path / "a.csv", ["id"], ["1"])
    short = _export(tmp_path / "s.csv", ["id", "email"], ["1", ANA], ["2"])
    out = _run(*[each.replace("FILE:", f"{whole}:").replace("SHORT:", f"{short}:") for each in args])
    assert out.returncode == 2 and out.stdout == "" and says in out.stderr, out.stderr


# --------------------------------------------------------------------------- the record
@pytest.fixture
def world(db):
    make = get_user_model().objects.create_user
    admin, reader = make("admin", password=None, role="admin"), make("reader", password=None, role="analyst")
    deployment = Deployment.objects.create(name="desk", owner=admin)
    finding = Finding.objects.create(
        deployment=deployment, fingerprint="f", finding_type="x", title="x", severity="high")
    return deployment, finding, admin, reader


def _client(user) -> APIClient:
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _count(*names, at_most=5, missing=()) -> dict:
    """A count of one source or more, of which only the first holds anybody."""
    sources = [
        {"name": name, "sha256": f"{at:064x}", "told_apart_by": ["id"], "rows": 0 if at else at_most,
         "rows_that_name_nobody": 0, "people": 0 if at else at_most} for at, name in enumerate(names)
    ]
    return {
        "schema": people.SCHEMA, "counted_at": timezone.now().isoformat(), "sources": sources,
        "missing": [{"name": name, "why": "not exported yet"} for name in missing],
        "doubles": {"within_a_source": 0, "between_sources": 0, "most_rows_of_one_person": 1},
        "people": {"at_least": at_most, "at_most": at_most},
    }


def _url(deployment) -> str:
    return f"/api/assurance/deployments/{deployment.uuid}/people-counts/"


def _post(world, user=None, **body):
    deployment, finding, admin, _reader = world
    return _client(user or admin).post(_url(deployment), {"finding": str(finding.uuid), **body}, format="json")


def test_a_later_count_says_why_and_every_earlier_one_is_kept(world):
    deployment, finding, _admin, reader = world
    first = _post(world, count=_count("crm", at_most=5, missing=["mail"]))
    assert first.status_code == 201, first.content
    first = first.json()["people_count"]
    assert (first["state"], first["changed"]) == ("incomplete", None)
    assert first["says"] == "5 people in the source read. 1 source is missing, so there may be more."
    later = _count("crm", "mail", at_most=9)
    refused = _post(world, count=later)
    assert (refused.status_code, refused.json()["code"]) == (409, "supersedes_not_head")
    refused = _post(world, count=later, supersedes=first["content_digest"])
    assert refused.status_code == 400 and "the reason a count changed" in refused.json()["detail"]
    second = _post(world, count=later, supersedes=first["content_digest"], reason="the mail export came")
    assert second.status_code == 201, second.content

    page = _client(reader).get(_url(deployment) + f"?finding={finding.uuid}").json()
    now, before = page["people_counts"]
    assert (now["version"], now["in_force"], now["state"]) == (2, True, "complete")
    assert (before["version"], before["in_force"]) == (1, False) and before["document"] == first["document"]
    assert now["changed"] == {
        "at_least": 4, "at_most": 4, "sources_added": ["mail"], "sources_gone": [], "sources_read_again": ["crm"]}
    assert (now["reason"], now["basis"]) == ("the mail export came", "reported")
    assert now["says"] == "9 people in the 2 sources read."
    again = _post(world, count=later, supersedes=now["content_digest"], reason="again")
    assert (again.status_code, again.json()["code"]) == (409, "nothing_changed")


def _change(document, path, value):
    document = copy.deepcopy(document)
    at = document
    for step in path[:-1]:
        at = at[step]
    at[path[-1]] = value
    return document


@pytest.mark.parametrize(("path", "value", "code"), [
    (["people", "at_most"], 4, "count_malformed"),
    (["people", "at_least"], 6, "count_malformed"),
    (["people", "at_least"], 0, "count_malformed"),
    (["doubles", "between_sources"], 1, "count_malformed"),
    (["doubles", "within_a_source"], 1, "count_malformed"),
    (["doubles", "most_rows_of_one_person"], 2, "count_malformed"),
    (["sources", 0, "people"], 6, "count_malformed"),
    (["sources", 0, "rows"], 5.0, "count_malformed"),
    (["sources", 0, "rows"], True, "count_malformed"),
    (["sources", 0, "sha256"], "none", "count_malformed"),
    (["sources", 0, "name"], ANA, "names_a_person"),
    (["sources", 0, "name"], "line of 0044 20 7946 0958", "names_a_person"),
    (["missing"], [{"name": "crm", "why": "twice"}], "count_malformed"),
    (["missing"], [{"name": "calls", "why": ""}], "count_malformed"),
    (["sources"], [], "count_malformed"),
    (["schema"], "mythos.people-count/2", "count_malformed"),
    (["counted_at"], "2026-12-25", "count_malformed"),
    (["counted_at"], (timezone.now() + timedelta(days=1)).isoformat(), "count_malformed"),
    (["total"], 5, "field_unrecognised"),
])
def test_a_count_whose_numbers_do_not_come_to_it_is_not_recorded(world, path, value, code):
    answer = _post(world, count=_change(_count("crm", "mail"), path, value))
    assert (answer.status_code, answer.json()["code"], answer.json()["recorded"]) == (400, code, False), answer.content
    assert not PeopleCount.objects.exists()


def test_a_count_is_of_an_incident_of_its_own_deployment_and_an_admin_records_it(world):
    deployment, finding, admin, reader = world
    other = Deployment.objects.create(name="other", owner=admin)
    asked = {"finding": str(finding.uuid), "count": _count("crm")}
    answer = _client(admin).post(_url(other), asked, format="json")
    assert (answer.status_code, answer.json()["code"]) == (400, "finding_unknown")
    assert _post(world, user=reader, count=_count("crm")).status_code == 403
    stranger = get_user_model().objects.create_user("stranger", password=None, role="viewer")
    assert _client(stranger).get(_url(deployment)).status_code == 404
    assert _client(admin).get(_url(deployment) + "?finding=no").status_code == 400


def test_a_row_changed_past_its_guard_reads_as_unreadable_and_never_as_a_number(world):
    deployment, _finding, _admin, reader = world
    assert _post(world, count=_count("crm")).status_code == 201
    PeopleCount._base_manager.update(document=_count("crm", at_most=2))
    [served] = _client(reader).get(_url(deployment)).json()["people_counts"]
    assert served["state"] == "unreadable" and "document" not in served and "2" not in served["says"]


def test_the_date_of_an_export_is_no_person():
    document = _count("crm of 2026-12-24")
    assert people.checked(document, timezone.now()) == document
