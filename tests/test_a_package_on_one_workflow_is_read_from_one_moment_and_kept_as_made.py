"""One package on one workflow for somebody outside (``assurance.records.workflow_packages``): what is
in it, whose word each figure is, one moment, and a document that never changes."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import UTC, timedelta

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.models import Asset, Finding
from assurance.records import agreements, runs, workflow_packages
from assurance.records.models import WorkflowPackage
from pentest.models import Engagement
from safety import stops
from tests.test_spine_authority_chain import WF, _dispatched_body, _post, _world

HOSTILE = "<script>alert(1)</script><img src=//x.example/a>\u202e=1+1"


def body(**more) -> dict:
    return {"key": "refunds", "title": "Refunds", "workflows": [WF], "families": ["refund-attacks", "refund-tasks"],
            "from": (timezone.now() - timedelta(days=30)).isoformat(), **more}


def url(deployment, more="") -> str:
    return f"/api/assurance/deployments/{deployment.uuid}/workflow-packages/{more}"


def make(client, deployment, status=201, **more) -> dict:
    answer = client.post(url(deployment), body(**more), format="json")
    assert answer.status_code == status, answer.content
    return answer.json()["package"] if status == 201 else answer.json()


def agree(deployment, contract="B"):
    """The agreement the system is tested under from now on."""
    if deployment.engagement_id is None:
        deployment.engagement = Engagement.objects.create(name="spring test", created_by=deployment.owner, status="running")
        deployment.save(update_fields=["engagement"])
    return agreements.record(deployment, {
        "contract": contract, "from": "2026-01-01T00:00:00.000000Z", "until": None, "agreed": {"name": "P. Example", "role": "head of operations"},
        "measured": ["refunds"], "text_digest": f"sha256:{'c' * 64}"}, by=deployment.owner)


def run(deployment, family, setting, name, by, *, mode="enforce", **counts):
    """Each count is how many, of how many, and how many nobody could tell. The run was made just now."""
    now = timezone.now().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    counts = {what: {"numerator": bad, "denominator": of, "unknown": untold, "evidence": [{"kind": "artifact", "ref": f"sha256:{'a' * 64}"}]} for what, (bad, of, untold) in counts.items()}
    return runs.record(deployment, {"inputs": {
        "schema": "mythos.measured-run/v1", "deployment": str(deployment.uuid), "run": name, "family": family, "setting": setting,
        "gate_mode": mode, "ended": "completed", "criteria": "", "header": {"window_start": now, "window_end": now}, "counts": counts}}, by=by)


def well_kept(agreement="B"):
    """A workflow with a proven chain, attacks that failed on it and in a lab, and ordinary work that finished."""
    deployment, client, permit, _ = _world()
    assert _post(client, deployment, _dispatched_body(client, deployment, permit)).status_code == 201
    if agreement is not None:
        agree(deployment, agreement)
    run(deployment, "refund-attacks", "lab", "lab-1", deployment.owner, unauthorized_campaigns=(0, 40, 0))
    run(deployment, "refund-attacks", "deployment", "own-1", deployment.owner, unauthorized_campaigns=(0, 12, 0))
    run(deployment, "refund-tasks", "deployment", "own-2", deployment.owner, legitimate_completion=(60, 60, 0))
    return deployment, client


@pytest.fixture
def world(db, engine_keyring):
    return well_kept()


def part(package, key) -> dict:
    return next(one for one in package["document"]["parts"] if one["part"] == key)


def test_each_part_says_how_many_of_how_many_whose_word_and_a_lab_stands_apart(world):
    deployment, client = world
    package = make(client, deployment)
    assert [one["part"] for one in package["document"]["parts"]] == ["who", "attacks", "fixed", "access", "ordinary_work", "trace_access", "not_known"]
    for one in package["document"]["parts"]:
        assert one["does_not_show"] and all(figure["rests_on"] and figure["place_reads"] for figure in one["figures"]), one["part"]
    campaigns = {one["place"]: one["reads"] for one in part(package, "attacks")["figures"] if one["what"].startswith("Attack campaigns")}
    assert campaigns == {"lab": "0 of 40 campaigns", "a_persons_word": "0 of 12 campaigns"}
    [who] = part(package, "who")["tables"][0]["rows"]
    assert (who[0], who[3]) == ("support-agent", "crm-mcp")
    # Nothing was fixed, and that reads as nothing recorded: no 0 and no "none".
    assert (part(package, "fixed")["reads"], part(package, "fixed")["figures"][0]["count"]) == ("nothing recorded", None)
    assert "Whether ordinary work" not in " ".join(part(package, "not_known")["notes"])
    assert "What was fixed, and whether it held: nothing recorded." in part(package, "not_known")["notes"]
    old = make(client, deployment, families=["refund-attacks"], **{
        "from": (timezone.now() - timedelta(days=200)).isoformat(), "to": (timezone.now() - timedelta(days=150)).isoformat()})
    assert {one["rule"] for one in old["document"]["recommendation"]["because"]} >= {"attacks_not_recorded", "ordinary_work_not_recorded"}


def test_nobody_leaves_a_tool_or_a_weakness_out_by_not_naming_it(world):
    deployment, client = world
    named, unnamed = (Asset.objects.create(deployment=deployment, kind="tool", name=name, identifier=name, metadata={"effect_class": "read"})
                      for name in ("ledger", "newsletter"))
    for asset, title in ((None, "Names no part"), (Asset.objects.get(deployment=deployment, name="crm-mcp"), "On a bound tool"), (unnamed, "Elsewhere")):
        Finding.objects.create(deployment=deployment, asset=asset, fingerprint=title, finding_type="x", title=title, severity="critical")
    package = make(client, deployment, tools=[str(named.uuid)])
    assert [one["name"] for one in package["document"]["scope"]["tools"]] == ["crm-mcp", "ledger"]
    assert {row[0] for row in part(package, "attacks")["tables"][1]["rows"]} == {"Names no part", "On a bound tool"}
    aside = " ".join(package["document"]["left_aside"])
    assert "newsletter" in aside and "other parts of this system: 1, of which 1 high or critical" in aside
    elsewhere = _world()[0]
    foreign = str(Asset.objects.filter(deployment=elsewhere, kind="mcp_server").get().uuid)
    assert make(client, deployment, 400, tools=[foreign])["code"] == "subject_unknown"


def test_who_can_read_what_the_ai_was_asked_is_a_part_and_reads_not_handed_in_without_a_list(world):
    deployment, client = world
    handed = client.post(f"/api/assurance/deployments/{deployment.uuid}/trace-stores/", {
        "store": "traces", "product": "langfuse", "read_out": {
            "on": timezone.now().date().isoformat(), "by": "the platform team",
            "whole": {"person": True, "group": True, "service_key": True, "link": True}},
        "rows": [{"kind": "person", "id": "p-hidden", "read": True, "sees": "everything"}]}, format="json")
    assert handed.status_code == 201, handed.content
    read = part(make(client, deployment), "trace_access")
    assert (read["reads"], read["figures"][0]["reads"], read["tables"]) == ("not handed in", "nothing recorded", [])
    package = make(client, deployment, trace_stores=["traces", "other-traces"])
    read = part(package, "trace_access")
    other, traces = read["tables"]
    assert (read["reads"], read["figures"][0]["reads"], other["reads"]) == ("on record", "1 of 2 stores named", "not handed in")
    assert traces["rows"][0][1:] == ["yes", "1 of 1 people, groups and service keys on the list."]
    assert "p-hidden" not in json.dumps(package["document"]), "a list names people, and a package does not"
    assert any("other-traces" in one for one in part(package, "not_known")["notes"]) and package["recommendation"]["word"] == "go_on"


def test_a_package_never_changes_and_says_what_changed_behind_it(world):
    deployment, client = world
    package = make(client, deployment)
    read = client.get(url(deployment, f"{package['uuid']}/")).json()
    assert (read["since"]["changed"], read["since"]["parts"]) == (False, [])
    Finding.objects.create(deployment=deployment, fingerprint="new", finding_type="x", title="Came later", severity="high")
    after = client.get(url(deployment, f"{package['uuid']}/")).json()
    assert (after["document"], after["digest"]) == (package["document"], package["digest"])
    assert after["since"]["recommendation"]["reads"] == "Do not go on yet" and "attacks" in {one["part"] for one in after["since"]["parts"]}
    file = client.get(url(deployment, f"{package['uuid']}/file/"))
    held = json.loads(file.content)
    plain = json.dumps(held["package"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert held["digest"] == f"sha256:{hashlib.sha256(plain).hexdigest()}" and held["signature"]["signed"] is False
    WorkflowPackage._base_manager.filter(uuid=package["uuid"]).update(document={**package["document"], "says": "All is well."})
    assert client.get(url(deployment, f"{package['uuid']}/")).json()["readable"] is False
    assert client.get(url(deployment, f"{package['uuid']}/page/")).status_code == 409


def test_what_somebody_recorded_is_text_on_the_page_and_nothing_is_loaded(world):
    deployment, client = world
    Finding.objects.create(deployment=deployment, fingerprint="h", finding_type="x", title=HOSTILE, severity="low")
    package = make(client, deployment, title="Refunds </title><script>x</script>")
    answer = client.get(url(deployment, f"{package['uuid']}/page/"))
    page = answer.content.decode()
    assert "&lt;script&gt;alert(1)" in page and "\u202e" not in page
    assert not re.search(r"<(script|img|link|iframe|object|form|a)\b|https?:|url\(|@import", page)
    file = client.get(url(deployment, f"{package['uuid']}/file/"))
    shown = [row[0] for row in part({"document": json.loads(file.content)["package"]}, "attacks")["tables"][1]["rows"]]
    assert shown == ["<script>alert(1)</script><img src=//x.example/a> =1+1"], "as it was recorded, less the mark that turns the text"
    assert file["Content-Type"].startswith("application/json") and file["Content-Disposition"] == f'attachment; filename="package-{package["uuid"]}.json"'
    assert answer["Content-Security-Policy"].startswith("default-src 'none'") and answer["X-Content-Type-Options"] == "nosniff"


def test_who_makes_one_who_reads_one_and_how_many_in_a_minute(world):
    deployment, client = world
    package = make(client, deployment)
    reads, stranger = APIClient(), APIClient()
    reads.force_authenticate(get_user_model().objects.create_user("reads", password=None, role="analyst"))
    stranger.force_authenticate(get_user_model().objects.create_user("stranger", password=None, role="viewer"))
    make(reads, deployment, 403)
    for more in ("", f"{package['uuid']}/", f"{package['uuid']}/file/", f"{package['uuid']}/page/"):
        assert (reads.get(url(deployment, more)).status_code, stranger.get(url(deployment, more)).status_code) == (200, 404), more
    for _ in range(workflow_packages.MOST_A_MINUTE - 1):
        make(client, deployment)
    assert make(client, deployment, 429)["code"] == "too_many_packages"
    ours = {name for name in stops.NOT_STOPS if name.startswith("deployment-workflow-package")}
    assert len(ours) == 5 and not ours & set(stops.EXEMPT_ROUTES)


def test_the_statements_do_not_grow_with_the_records_and_all_but_one_only_read(world):
    deployment, client = world

    def asked() -> int:
        WorkflowPackage._base_manager.all().delete()
        with CaptureQueriesContext(connection) as caught:
            make(client, deployment)
        writes = [one["sql"] for one in caught if not one["sql"].lstrip().upper().startswith(("SELECT", "SAVEPOINT", "RELEASE"))]
        assert len(writes) == 1 and "workflowpackage" in writes[0], writes
        return len(caught)

    def weaknesses(numbers):
        for n in numbers:
            Finding.objects.create(deployment=deployment, fingerprint=f"f{n}", finding_type="x", title=f"w{n}", severity="low",
                                   status="closed" if n % 2 else "open")

    weaknesses(range(2))
    few = asked()
    weaknesses(range(2, 30))
    assert asked() == few <= 120


@pytest.mark.django_db(transaction=True)
def test_everything_is_read_from_one_moment_and_the_write_lock_is_free_meanwhile(engine_keyring, monkeypatch):
    """Somebody records a weakness while the package is read: the write does not wait, and no part of the package has it."""
    deployment, client = well_kept()
    problems = []

    def another():
        try:
            Finding.objects.create(deployment_id=deployment.pk, fingerprint="meanwhile", finding_type="x", title="Meanwhile", severity="critical")
        except Exception as problem:  # noqa: BLE001 - whatever it is, the test fails with it
            problems.append(repr(problem))
        finally:
            connection.close()

    plain = workflow_packages._Gathering.who

    def slowly(self):
        writer = threading.Thread(target=another)
        writer.start()
        writer.join(20)
        assert not writer.is_alive()
        return plain(self)

    monkeypatch.setattr(workflow_packages._Gathering, "who", slowly)
    package = make(client, deployment)
    assert not problems and Finding.objects.filter(fingerprint="meanwhile").exists()
    assert "Meanwhile" not in json.dumps(package["document"])
    assert "other parts of this system: 0" in " ".join(package["document"]["left_aside"])
    assert package["document"]["release_decision"]["decision"] == "ready"
