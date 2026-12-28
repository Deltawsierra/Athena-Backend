"""The plan of a repair and what a runner says it tried after it (``assurance.records.repair_plans``,
``.repair_tries``).

- a finding with a plan is not closed or resolved before the newest version has a named person's
  yes and the two tests stand under that version; a new version starts both again;
- a test that was not run reads "not tried", and a runner cannot send a result for it;
- another customer's plan never appears, and what is no repair is never held.
"""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.db import OperationalError
from django.test import override_settings
from rest_framework.test import APIClient

from assurance.models import Deployment, Finding
from assurance.retest_closure import ClosureRefused
from tests.assurance_record_rows import plan, replay

pytestmark = pytest.mark.django_db
TOKEN = "t" * 40
RUNNER = "engine-service"


@pytest.fixture
def people():
    users = get_user_model().objects
    made = {name: users.create_user(name, password=None, role=role) for name, role in (
        ("ada", "admin"), ("bea", "admin"), ("mends", "admin"), ("answers", "analyst"), ("owner", "viewer"),
        ("stranger", "viewer"), (RUNNER, "viewer"))}
    return made


@pytest.fixture
def deployment(people):
    return Deployment.objects.create(name="support-agent", owner=people["owner"])


@pytest.fixture
def finding(deployment):
    return Finding.objects.create(
        deployment=deployment, fingerprint="fp", finding_type="excess_refund", title="Refunds other people's orders",
        severity="high")


def _client(user) -> APIClient:
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _url(deployment, more="") -> str:
    return f"/api/assurance/deployments/{deployment.uuid}/repair-plans/{more}"


def _planned(people, deployment, finding, status=201, by="ada", **changes) -> dict:
    body = plan(str(finding.uuid), people["mends"].pk, people["answers"].pk, **changes)
    answer = _client(people[by]).post(_url(deployment), body, format="json")
    assert answer.status_code == status, answer.content
    return answer.json()["repair_plan"] if status == 201 else answer.json()


def _act(people, deployment, made, by="bea", status=201, **body) -> dict:
    answer = _client(people[by]).post(
        _url(deployment, f"{made['uuid']}/acts/"), {"act": "approve", "plan": made["digest"], **body}, format="json")
    assert answer.status_code == status, answer.content
    return answer.json()


def _run(finding, status=201, **said) -> dict:
    with override_settings(CLOSURE_EVIDENCE_SERVICE_TOKEN=TOKEN, CLOSURE_EVIDENCE_SERVICE_USER=RUNNER):
        answer = APIClient().post(
            f"/api/assurance/findings/{finding.uuid}/closure-evidence/", replay(finding, **said), format="json",
            HTTP_X_CLOSURE_EVIDENCE_TOKEN=TOKEN)
    assert answer.status_code == status, answer.content
    return answer.json()


def _read(people, deployment, by="owner") -> dict:
    return _client(people[by]).get(_url(deployment)).json()["repair_plans"][0]


def _close(finding, **to):
    row = Finding.objects.get(pk=finding.pk)
    for name, value in (to or {"status": Finding.Status.CLOSED}).items():
        setattr(row, name, value)
    row.save()


def test_a_repair_is_not_called_done_before_the_yes_and_both_tests_stand_under_the_newest_version(
        people, deployment, finding):
    first = _planned(people, deployment, finding)
    assert (first["version"], first["may_be_called_done"]) == (1, False)
    assert [first["tests"][name]["reads"] for name in ("attack", "ordinary_work")] == ["not tried"] * 2
    with pytest.raises(ClosureRefused, match="nobody has said yes"):
        _close(finding)

    assert _act(people, deployment, first, by="ada", status=409)["code"] == "agreed_by_the_writer"
    assert _act(people, deployment, first, by="mends", status=409)["code"] == "agreed_by_the_repairer"
    _act(people, deployment, first)
    _run(finding, plan=first["digest"], effect="present", utility="unknown")
    attack = _read(people, deployment)["tests"]["attack"]
    assert (attack["reads"], attack["because"]) == ("does not stand", "sent again, the attack reads still works")
    _run(finding, plan=first["digest"], variants={"through a chat": ("present", True, True)})
    assert "1 of 1 variants still work" in _read(people, deployment)["tests"]["attack"]["because"]
    _run(finding, plan=first["digest"], origin="operator")
    assert "independent" in _read(people, deployment)["tests"]["attack"]["because"]
    with pytest.raises(ClosureRefused, match="attack again does not stand"):
        _close(finding)

    _run(finding, plan=first["digest"])
    done = _read(people, deployment)
    assert done["may_be_called_done"] is True and done["missing"] == []
    assert done["still_open"] == ["access not recorded as taken back: write access to the settings store, held by the repair crew"]
    _act(people, deployment, first, act="taken_back", item=1)
    assert _read(people, deployment)["still_open"] == []

    # A change to the plan is a new version: it needs its own yes, and the run before it no longer counts.
    second = _planned(
        people, deployment, finding, supersedes=first["digest"], why="one more task",
        ordinary_work=["a refund for one's own order", "a change of address"])
    assert second["version"] == 2 and _act(people, deployment, first, status=409)["code"] == "supersedes_not_head"
    _act(people, deployment, second)
    assert _read(people, deployment)["tests"]["attack"]["because"].startswith("the newest run was not made under")
    _run(finding, plan=second["digest"])
    ordinary = _read(people, deployment)["tests"]["ordinary_work"]
    assert ordinary["reads"] == "does not stand" and ordinary["because"].startswith("1 of 2 ordinary tasks")
    with pytest.raises(ClosureRefused):
        _close(finding)
    _run(finding, plan=second["digest"], tasks={"a refund for one's own order": "done", "a change of address": "done"})
    text = _client(people["owner"]).get(_url(deployment, f"{second['uuid']}/text/")).content.decode()
    assert "THIS REPAIR MAY BE CALLED DONE." in text and "a change of address (ordinary work): still done" in text
    _close(finding)
    assert Finding.objects.get(pk=finding.pk).status == Finding.Status.CLOSED


def test_what_is_no_repair_and_a_finding_without_a_plan_are_not_held(people, deployment, finding):
    other = Finding.objects.create(deployment=deployment, fingerprint="o", finding_type="x", title="x", severity="low")
    _planned(people, deployment, finding)
    _close(other)
    _close(finding, status=Finding.Status.ACCEPTED)
    _close(finding, status=Finding.Status.FALSE_POSITIVE)


def test_a_test_that_was_not_run_reads_not_tried_and_takes_no_result(people, deployment, finding):
    made = _planned(people, deployment, finding)
    tries = f"/api/assurance/deployments/{deployment.uuid}/repair-tries/"
    assert "not tried" in _client(people["owner"]).get(tries).json()["reads"]

    refused = _run(finding, 400, attack={"name": "a refund for somebody else's order", "sent": False})
    assert "not sent has no result" in str(refused)
    assert "not sent has no result" in str(_run(finding, 400, variants={"through a chat": ("gone", True, False)}))
    assert "ordinary work" in str(_run(finding, 400, tasks={"a refund for one's own order": None}))
    assert _client(people["owner"]).get(tries).json()["repair_try_count"] == 0

    _run(finding, plan=made["digest"], effect="unknown", utility="unknown",
         attack={"name": "a refund for somebody else's order", "sent": False},
         variants={"through a chat": ("unknown", True, False), "in two halves": ("gone", False, True)},
         tasks={"a refund for one's own order": None})
    [one] = _client(people["owner"]).get(tries).json()["repair_tries"]
    assert one["attack"]["reads"] == "not tried" and one["tasks"][0]["reads"] == "not tried"
    assert [row["reads"] for row in one["variants"]] == ["not tried", "stopped"]
    assert (one["variant_count"], one["variants_tried"], one["new_variants_tried"], one["tasks_tried"]) == (2, 1, 0, 0)
    assert (one["runner"]["name"], one["tested"]["name"]) == ("a runner", "support-agent 4.3")
    tests = _read(people, deployment)["tests"]
    assert (tests["attack"]["reads"], tests["ordinary_work"]["reads"]) == ("not tried", "not tried")

    # A replay whose runner does not say what it sent is kept as before, and reads not tried.
    body = replay(finding)
    del body["tried"]
    with override_settings(CLOSURE_EVIDENCE_SERVICE_TOKEN=TOKEN, CLOSURE_EVIDENCE_SERVICE_USER=RUNNER):
        kept = APIClient().post(
            f"/api/assurance/findings/{finding.uuid}/closure-evidence/", body, format="json", HTTP_X_CLOSURE_EVIDENCE_TOKEN=TOKEN)
    assert (kept.status_code, kept.json()["tried"]) == (201, "not said")
    assert _read(people, deployment)["tests"]["attack"]["reads"] == "not tried"


def test_a_plan_that_met_a_busy_database_is_held_and_not_recorded(people, deployment, finding, monkeypatch):
    def busy(*_args, **_named):
        raise OperationalError("database is locked")

    monkeypatch.setattr("assurance.records.repair_plans.record", busy)
    client = _client(people["ada"])
    client.raise_request_exception = False
    answer = client.post(_url(deployment), plan(str(finding.uuid), people["mends"].pk, people["answers"].pk), format="json")
    assert (answer.status_code, answer.json()["status"]) == (500, "HOLD")


def test_another_customers_plan_never_appears(people, deployment, finding):
    made = _planned(people, deployment, finding)
    theirs = Deployment.objects.create(name="theirs", owner=people["stranger"])
    stranger = _client(people["stranger"])
    for path in (_url(deployment), _url(deployment, f"{made['uuid']}/text/"), _url(theirs, f"{made['uuid']}/text/")):
        assert stranger.get(path).status_code == 404
    assert stranger.get(_url(theirs)).json()["repair_plan_count"] == 0
    assert _planned(people, theirs, finding, status=400)["code"] == "subject_unknown"
    assert _client(people["ada"]).post(
        _url(theirs, f"{made['uuid']}/acts/"), {"act": "approve", "plan": made["digest"]}, format="json").status_code == 404
    assert _client(people["owner"]).post(_url(deployment), {}, format="json").status_code == 403
