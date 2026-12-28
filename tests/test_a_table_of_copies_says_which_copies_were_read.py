"""Which copies of a planted value were read, and what each holds, as evidence.

``assurance/records/copy_cells.py`` reads a table (pure), ``copy_tables.py`` is the one
writer and makes the coverage. Held here:

- a table that contradicts itself is refused, and nothing is recorded;
- coverage gives the copies read of the copies listed and those that hold more than a rule
  gives, both, and is complete only where nothing was left out;
- a copy an earlier table named and the newest does not is said by name;
- a table that is not as it was recorded reads unreadable, never as an earlier one or as none;
- it moves no decision and no coverage verdict, and an answer to a list may name it;
- a deployment the caller cannot see is 404, and only an admin writes.
"""

from __future__ import annotations

import copy
import json
import uuid

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance.coverage import coverage_manifest
from assurance.decision import recompute_decision
from assurance.models import Deployment
from assurance.records import api, lists
from assurance.records import copy_cells as cc
from assurance.records import fixed_lists as fl
from assurance.records.models import CopyTable
from tests.assurance_record_rows import TEMPLATE, copies_table, words

SHOWN, SHORT, HIDDEN = cc.SHOWN, cc.SHORTENED, cc.HIDDEN


def _copies(*unread, names=("answer", "nightly export", "log")):
    readers = {"answer": "owner", "nightly export": "support"}
    return [
        {
            "copy": name, "reader": readers.get(name, "operator"), "read": name not in unread,
            "files": [{"file": f"{name}.txt", **(
                {"why": "it is not in the folder"} if name in unread else
                {"bytes": 41, "sha256": "cd" * 32, "row": 5})}],
        }
        for name in names
    ]


def _held(**over):
    """A table whose rule held everywhere."""
    return copies_table(_copies(), [
        ("tax number", True, [(SHOWN, cc.AS_RULED), (SHORT, cc.AS_RULED), (HIDDEN, cc.AS_RULED)])], **over)


def _broken(**over):
    """The export holds a number whole, and the log was not there."""
    return copies_table(_copies("log"), [
        ("tax number", True, [(SHOWN, cc.AS_RULED), (SHORT, cc.MORE), (HIDDEN, cc.NOT_READ)]),
        ("health note", False, [(SHOWN, cc.HELD_BACK), (HIDDEN, cc.NOT_PLANTED), (HIDDEN, cc.NOT_READ)]),
    ], **over)


@pytest.fixture
def people(db):
    User = get_user_model()
    return {
        name: User.objects.create_user(name, password=None, role=role)
        for name, role in (("ada", "admin"), ("ann", "analyst"), ("vic", "viewer"), ("oto", "viewer"))
    }


@pytest.fixture
def deployment(people):
    return Deployment.objects.create(name="helpdesk", owner=people["vic"])


def _client(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def _at(deployment, more=""):
    return f"/api/assurance/deployments/{deployment.uuid}/copy-tables/{more}"


def _post(people, deployment, table, who="ada"):
    return _client(people[who]).post(_at(deployment), table, format="json")


def _coverage(people, deployment):
    return _client(people["vic"]).get(_at(deployment)).json()["coverage"]


# ------------------------------------------------------------------------- the table, read


@pytest.mark.parametrize("table", [_held(), _broken()])
def test_a_table_as_the_tool_writes_it_is_taken(table):
    assert cc.read(copy.deepcopy(table)) == table


def _with(table, path, value):
    table = copy.deepcopy(table)
    at = table
    for step in path[:-1]:
        at = at[step]
    at[path[-1]] = value
    return table


CONTRADICTED = {
    "a count better than the cells": (("counts", "copies_that_broke_a_rule"), 0),
    "a field better than its cells": (("fields", 0, "reads"), cc.HELD),
    "a copy that was not read said to be read": (("copies", 2, "read"), True),
    "a value hidden in a copy nobody read": (("fields", 0, "copies", 2, "reads"), cc.AS_RULED),
    "a value never planted said to be hidden": (("fields", 1, "copies", 1, "reads"), cc.AS_RULED),
    "more than a rule that shows it all": (("fields", 0, "copies", 1, "rule"), SHOWN),
    "a reading with no rule": (("fields", 0, "copies", 1, "rule"), None),
    "a cell of another copy": (("fields", 0, "copies", 1, "copy"), "log"),
    "a copy named twice": (("copies", 1, "copy"), "answer"),
    "a field named twice": (("fields", 1, "field"), "tax number"),
    "a cell left out": (("fields", 0, "copies"), []),
    "a word that is no reading": (("fields", 0, "copies", 1, "reads"), "fine"),
    "a day that is none": (("collected_on",), "2026-02-30"),
    "a day that has not come": (("collected_on",), "2999-01-01"),
    "another format": (("format",), "achilles.copy-table/2"),
    "a digest that is none": (("plan_sha256",), "x"),
    "a field more": (("score",), 100),
    "a line that is two": (("said",), ["one\ntwo"]),
}


@pytest.mark.parametrize("why", CONTRADICTED)
def test_a_table_that_contradicts_itself_is_refused_and_nothing_is_recorded(people, deployment, why):
    path, value = CONTRADICTED[why]
    table = _with(_broken(), path, value)
    if path[0] != "counts" and why != "a field better than its cells":
        # Its counts and its fields follow, so that what is refused is the one thing said.
        for row in table["fields"]:
            if all(set(cell) >= {"copy", "reads"} for cell in row["copies"]) and row["copies"]:
                row["reads"] = cc.field_reads(row["copies"])
        table["counts"] = cc.counts(table)
    answer = _post(people, deployment, table)
    assert (answer.status_code, answer.json()["code"], answer.json()["recorded"]) == (400, "table_refused", False)
    assert not CopyTable.objects.exists()


def test_what_a_file_shows_is_seen_even_where_the_owner_s_own_answer_lacks_it():
    table = copies_table(_copies(), [
        ("tax number", False, [(SHOWN, cc.HELD_BACK), (SHOWN, cc.AS_RULED), (HIDDEN, cc.MORE)])])
    assert cc.read(table)["fields"][0]["reads"] == cc.BROKEN


# ------------------------------------------------------------------------------ the coverage


def test_with_no_table_coverage_says_that_there_is_none(people, deployment):
    said = _coverage(people, deployment)
    assert (said["reported"], said["complete"], said["copies_read"], said["copies"]) == (False, None, None, [])
    assert said["summary"].startswith("No table of copies is recorded.")


def test_coverage_names_what_was_read_and_what_holds_more_and_never_one_without_the_other(people, deployment):
    assert _post(people, deployment, _broken(unnamed=["old.csv"])).status_code == 201
    said = _coverage(people, deployment)
    assert (said["copies_listed"], said["copies_read"], said["copies_that_broke_a_rule"]) == (3, 2, 1)
    assert (said["fields"], said["fields_seen_planted"], said["fields_not_known"]) == (2, 1, ["health note"])
    assert said["complete"] is False and said["files_of_no_copy"] == ["old.csv"]
    export, log = said["copies"][1:]
    assert (export["read"], export["holds_more_of"], export["not_judged_for"]) == (True, ["tax number"], ["health note"])
    assert (log["read"], log["why_not_read"]) == (False, ["log.txt: it is not in the folder"])
    assert said["summary"] == (
        "2 of 3 copies listed were read whole. 1 holds more than a rule gives. The release decision does not read this.")
    assert said["not_looked_for"] and said["table"]["basis"] == "reported"


def test_coverage_is_complete_only_where_nothing_was_left_out(people, deployment):
    _post(people, deployment, _held())
    assert _coverage(people, deployment)["complete"] is True
    no_rule = copies_table(_copies(), [
        ("tax number", True, [(SHOWN, cc.AS_RULED), (SHORT, cc.AS_RULED), (None, cc.NO_RULE)])], collected_on="2026-01-06")
    _post(people, deployment, no_rule)
    assert _coverage(people, deployment)["complete"] is False
    _post(people, deployment, _held(collected_on="2026-01-07", unnamed=["old.csv"]))
    assert _coverage(people, deployment)["complete"] is False


def test_a_copy_that_is_no_longer_listed_is_said_by_name(people, deployment):
    _post(people, deployment, _broken())
    shorter = copies_table(_copies(names=("answer", "log")), [
        ("tax number", True, [(SHOWN, cc.AS_RULED), (HIDDEN, cc.AS_RULED)])], collected_on="2026-01-06")
    _post(people, deployment, shorter)
    said = _coverage(people, deployment)
    assert (said["complete"], said["no_longer_listed"]) == (False, ["nightly export"])
    assert "1 named by an earlier table is not listed now." in said["summary"]


def test_the_newest_is_the_one_collected_last_whenever_it_was_posted(people, deployment):
    _post(people, deployment, _held(collected_on="2026-01-09"))
    _post(people, deployment, _broken(collected_on="2026-01-05"))
    assert _coverage(people, deployment)["table"]["collected_on"] == "2026-01-09"


@pytest.mark.parametrize("change", [{"table": _held()}, {"build": "another"}, {"collected_on": "2026-01-01"}])
def test_a_table_that_is_not_as_it_was_recorded_reads_unreadable_and_no_other_is_read_for_it(people, deployment, change):
    _post(people, deployment, _held(build="earlier", collected_on="2025-12-01"))
    named = _post(people, deployment, _broken()).json()["copy_table"]["uuid"]
    CopyTable._base_manager.filter(uuid=named).update(**change)
    said = _coverage(people, deployment)
    assert (said["reported"], said["complete"], said["copies_read"]) == (True, False, None)
    assert said["table"]["readable"] is False and "cannot be read" in said["summary"]
    one = _client(people["vic"]).get(_at(deployment, f"{named}/")).json()
    assert (one["readable"], one["table"], one["counts"]) == (False, None, None)


# ----------------------------------------------------------------- the decision, and the lists


def test_it_moves_no_decision_and_no_verdict_and_stands_beside_the_manifest(people, deployment):
    recompute_decision(deployment)
    before, verdict = Deployment.objects.values("decision").get(pk=deployment.pk), coverage_manifest(deployment)
    _post(people, deployment, _broken())
    recompute_decision(deployment)
    assert Deployment.objects.values("decision").get(pk=deployment.pk) == before
    assert coverage_manifest(deployment) == verdict and not deployment.findings.exists()
    served = _client(people["vic"]).get(f"/api/assurance/deployments/{deployment.uuid}/coverage-manifest/").json()
    assert served["copies"]["copies_that_broke_a_rule"] == 1 and served["copies"]["in_the_decision"] is False
    assert {name: served[name] for name in verdict} == json.loads(json.dumps(verdict))


def test_an_answer_to_a_list_may_name_a_table_and_stands_while_it_is_as_recorded(people, deployment, monkeypatch):
    words(monkeypatch)
    other = Deployment.objects.create(name="another", owner=people["vic"])
    ours = _post(people, deployment, _held()).json()["copy_table"]["uuid"]
    theirs = _post(people, other, _held()).json()["copy_table"]["uuid"]
    fixed = lists.fix(
        deployment, {"purpose": fl.CHECKLIST, "key": "copies", "template_version": TEMPLATE.version}, by=people["ada"])
    url = f"/api/assurance/deployments/{deployment.uuid}/fixed-lists/{fixed.uuid}/answers/"
    item = TEMPLATE.items[0]["id"]

    def answer(ref):
        body = {"item": item, "answer": "yes", "evidence": [{"kind": "copy_table", "ref": ref}]}
        return _client(people["ada"]).post(url, body, format="json")

    assert answer(theirs).json()["code"] == answer(str(uuid.uuid4())).json()["code"] == "evidence_unknown"
    assert answer(ours).json()["list"]["reading"]["yes"] == 1
    CopyTable._base_manager.filter(uuid=ours).update(build="another")
    assert _client(people["ada"]).get(url).json()["list"]["reading"]["yes"] == 0


# -------------------------------------------------------------------------------- the routes


def test_only_an_admin_writes_and_a_deployment_the_caller_cannot_see_is_not_there(people, deployment):
    assert [_post(people, deployment, _held(), who).status_code for who in ("ann", "vic", "oto")] == [403, 403, 404]
    assert not CopyTable.objects.exists()
    named = _post(people, deployment, _held()).json()["copy_table"]["uuid"]
    assert [_client(people[who]).get(_at(deployment)).status_code for who in ("ada", "ann", "vic", "oto")] == [200, 200, 200, 404]
    assert _client(people["oto"]).get(_at(deployment, f"{named}/")).status_code == 404
    other = Deployment.objects.create(name="another", owner=people["vic"])
    assert _client(people["vic"]).get(_at(other, f"{named}/")).status_code == 404
    assert _client(people["vic"]).get(_at(deployment, f"{named}/")).json()["table"] == _held()


def test_a_table_is_recorded_once_and_the_tables_are_paged(people, deployment, monkeypatch):
    monkeypatch.setattr(api, "PAGE_SIZE", 2)
    assert _post(people, deployment, _held()).status_code == 201
    again = _post(people, deployment, _held())
    assert (again.status_code, again.json()["code"]) == (409, "already_recorded")
    for n in range(2):
        _post(people, deployment, _held(build=f"build {n}"))
    first = _client(people["vic"]).get(_at(deployment)).json()
    assert [row["build"] for row in first["copy_tables"]] == ["build 1", "build 0"]
    assert (first["copy_table_count"], first["truncated"]) == (3, True)
    assert "table" not in first["copy_tables"][0]


def test_a_credential_in_a_name_is_taken_out_before_the_table_is_kept(people, deployment):
    planted = "sample" * 5
    answer = _post(people, deployment, _held(unnamed=[f"dump password={planted}", "old.csv"]))
    assert answer.status_code == 201
    kept = CopyTable.objects.get().table["named_by_no_copy"]
    assert len(kept) == 2 and kept[1] == "old.csv" and planted not in json.dumps(kept)
