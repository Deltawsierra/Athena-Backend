"""What a package on one workflow recommends (``assurance.records.package_rules``), the release decision
beside it, and the customer's own decision on exactly the package they read."""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.models import Asset, Deployment, Finding, RetestRequirement, Unknown
from assurance.records import package_rules as rules
from assurance.records import workflow_packages
from assurance.records.models import WorkflowPackageDecision
from assurance.repair_states import record_verification
from tests import test_a_package_on_one_workflow_is_read_from_one_moment_and_kept_as_made as packed
from tests.assurance_record_rows import plan
from tests.signed_chains import record_signed

world = packed.world


def advice(world, **more) -> dict:
    # Another scope each time, never another minute: the limit is a test of its own.
    deployment, client = world
    packed.WorkflowPackage._base_manager.all().delete()
    return packed.make(client, deployment, **more)["document"]["recommendation"]


def why(read) -> dict[str, str]:
    return {one["rule"]: one["says"] for one in read["because"]}


def weakness(deployment, title, severity="high", **more) -> Finding:
    return Finding.objects.create(
        deployment=deployment, fingerprint=title, finding_type="x", title=title, **{"severity": severity, "last_seen": timezone.now() - timedelta(days=2), **more})


def fixed(finding, attack="failed", work="succeeded"):
    Finding.objects.filter(pk=finding.pk).update(status="closed")
    record_verification(finding, property_name="p", kind="root_fix", attack_retest=attack, legitimate_control=work)


def test_the_word_is_the_first_a_rule_leads_to_and_a_missing_part_is_never_go_on():
    some = {word: next(rule for rule, (leads, _part, _when) in rules.RULES.items() if leads == word) for word in rules.WORDS if word != rules.GO_ON}
    every = [(rule, "said") for rule in some.values()]
    assert [rules.recommend(every[n:])["word"] for n in range(4)] == ["not_yet", "cannot_say", "with_limits", "go_on"]
    assert len(rules.recommend(every)["because"]) == 3, "every reason is served, whichever word won"
    assert set(rules.LIMITS) == {rule for rule, (leads, _part, _when) in rules.RULES.items() if leads == rules.WITH_LIMITS}
    with pytest.raises(KeyError):
        rules.recommend([("no_such_rule", "said")])
    assert {word for word, _ in Deployment.Decision.choices} == set().union(*rules._SAME.values())


def test_each_rule_is_led_to_by_its_own_record(world):
    deployment, _client = world
    read = advice(world)
    assert (read["word"], read["because"], read["limits"]) == ("go_on", [], [])
    assert why(advice(world, families=["refund-attacks"])).keys() >= {"ordinary_work_not_recorded"}
    packed.run(deployment, "refund-attacks-2", "lab", "lab-2", deployment.owner, unauthorized_campaigns=(1, 40, 2))
    packed.run(deployment, "refund-tasks-2", "deployment", "own-3", deployment.owner, legitimate_completion=(58, 60, 0))
    given = why(advice(world, families=["refund-attacks-2", "refund-tasks-2"]))
    assert "1 of 40 campaigns; 2 could not be told. A lab." in given["attack_got_through"]
    assert given["attack_result_unknown"] and "58 of 60 tasks" in given["work_not_done"]
    Deployment.objects.filter(pk=deployment.pk).update(environment="staging")
    assert "Staging" in why(advice(world))["not_production"]

    held = weakness(deployment, "Held")
    fixed(held)
    assert "Held" not in str(why(advice(world)))
    after = packed.part(packed.make(world[1], deployment), "ordinary_work")["figures"][-1]
    assert (after["reads"], after["place"]) == ("1 of 1 repaired properties where it was tried", "this_system")
    for title, rule, attack, work in (("Failed again", "fix_did_not_hold", "succeeded", "missing"), ("Broke work", "ordinary_work_broke", "failed", "failed"),
                                      ("In part", "fix_not_looked_at_again", "failed", "missing")):
        fixed(weakness(deployment, title), attack, work)
        assert title in why(advice(world))[rule]
    fixed(weakness(deployment, "Lesser", "low"), "inconclusive", "missing")
    now = timezone.now()
    weakness(deployment, "Held back", status="contained")
    weakness(deployment, "Carried", status="accepted", risk_accepted_until=now + timedelta(days=9))
    weakness(deployment, "Ended", status="accepted", risk_accepted_until=now - timedelta(days=1))
    weakness(deployment, "Moved", status="invalidated")
    weakness(deployment, "Small", "low")
    weakness(deployment, "Big", "critical")
    Unknown.objects.create(deployment=deployment, fingerprint="q", question="Who approves a refund at night?", deployment_impact="high")
    claim = deployment.assurance_claims.create(claim_type="tool_use", statement="x", evidence_class="technically_verified")
    RetestRequirement.objects.create(deployment=deployment, claim=claim, reason="The model was changed.")
    Asset.objects.create(deployment=deployment, kind="agent", name="night helper", identifier="night helper", classification="shadow", metadata={"tools": ["crm-mcp"]})
    given = why(advice(world))
    for rule, title in (("lesser_fix_not_looked_at_again", "Lesser"), ("contained_only", "Held back"), ("risk_accepted", "Carried"), ("acceptance_ended", "Ended"),
                        ("severity_not_known", "Moved"), ("lesser_weakness_open", "Small"), ("serious_weakness_open", "Big"),
                        ("question_open", "at night"), ("retest_owed", "owed since"), ("wide_access", "night helper")):
        assert title in given[rule], rule


def test_access_given_for_a_repair_stays_named_until_it_is_taken_back(world):
    deployment, client = world
    users = [get_user_model().objects.create_user(name, password=None, role="admin") for name in ("mends", "answers", "bea")]
    finding = weakness(deployment, "Refunds other people's orders", "low")
    planned = client.post(f"/api/assurance/deployments/{deployment.uuid}/repair-plans/", plan(str(finding.uuid), users[0].pk, users[1].pk), format="json")
    assert planned.status_code == 201, planned.content
    given = why(advice(world))
    assert given["repair_access_open"]
    rows = packed.part(packed.make(client, deployment), "access")["tables"][1]["rows"]
    assert rows and {row[3] for row in rows} == {"not recorded as taken back"}


def test_the_release_decision_stands_beside_it_and_is_not_moved(world):
    deployment, client = world
    before = Deployment.objects.get(pk=deployment.pk)
    package = packed.make(client, deployment, families=[])
    beside = package["document"]["release_decision"]
    assert (package["recommendation"]["word"], beside["decision"], beside["differs"]) == ("cannot_say", "ready", True)
    assert "Neither replaces the other" in beside["says"]
    after = Deployment.objects.get(pk=deployment.pk)
    assert (after.decision, after.decision_revision) == (before.decision, before.decision_revision)


def test_a_decision_is_of_exactly_the_package_that_was_read_and_a_newer_one_has_none(world):
    deployment, client = world
    package = packed.make(client, deployment)

    def decide(status=201, on=package, by=client, **said):
        said = {"package": on["digest"], "decision": "accept_with_limits", "reason": "The board agreed.", "limits": ["At most 100 a day"],
                "until": (timezone.now() + timedelta(days=30)).date().isoformat(), **said}
        answer = by.post(packed.url(deployment, f"{on['uuid']}/decisions/"), said, format="json")
        assert answer.status_code == status, answer.content
        return answer.json()["package"] if status == 201 else answer.json()["code"] if status != 403 else None

    reads = APIClient()
    reads.force_authenticate(get_user_model().objects.create_user("reads", password=None, role="analyst"))
    decide(403, by=reads)
    newer = packed.make(client, deployment, title="Refunds, again")
    assert decide(409, package=newer["digest"]) == "not_what_was_read"
    assert decide(400, limits=[]) == "list_malformed" and decide(400, until="2020-01-01") == "day_malformed"
    assert decide(400, decision="accept") == "field_unrecognised", "accepting without limits names none"
    first = decide()["decision"]
    assert (first["decision"], first["by"], first["package"], first["same_person"]) == ("accept_with_limits", deployment.owner.username, package["digest"], True)
    assert decide(409, decision="refuse", limits=None, until=None) == "supersedes_not_head"
    second = decide(decision="refuse", limits=None, until=None, supersedes=first["digest"], why="Two refunds went wrong.")
    assert [one["decision"] for one in second["decisions"]] == ["refuse", "accept_with_limits"]
    listed = {one["uuid"]: one for one in client.get(packed.url(deployment)).json()["packages"]}
    assert (listed[newer["uuid"]]["decided"], listed[newer["uuid"]]["newer"]) == (False, None)
    old = listed[package["uuid"]]
    assert old["decision"]["decision"] == "refuse" and "stands for this one" in old["newer"]["says"]
    page = client.get(packed.url(deployment, f"{package['uuid']}/page/")).content.decode()
    assert "Two refunds" not in page and "The board agreed." in page and "A newer package" in page
    WorkflowPackageDecision._base_manager.filter(version=2).update(document={**second["decision"], "decision": "accept"})
    read = client.get(packed.url(deployment, f"{package['uuid']}/")).json()["decision"]
    assert (read["readable"], read["decision"]) == (False, None)


def test_an_approval_that_names_no_tools_a_broken_line_and_what_is_old_are_said(db, engine_keyring, monkeypatch):
    deployment, client, _permit, _ = packed._world(bind=False)
    given = why(advice((deployment, client)))
    assert "may use any" in given["approval_names_no_tools"] and given["nobody_known"]
    deployment, client, _permit, _ = packed._world()
    record_signed(deployment, packed.WF, "violated", timezone.now() - timedelta(minutes=1), engine="achilles")
    assert "did not stay within" in why(advice((deployment, client)))["attack_got_through"]
    deployment, client, permit, _ = packed._world()
    given = why(advice((deployment, client)))
    assert "permit" in given["permit_only"] and "crm-mcp" in given["action_not_proven"]
    assert packed._post(client, deployment, packed._dispatched_body(client, deployment, permit, account="svc-admin")).status_code == 201
    assert "crm-mcp" in why(advice((deployment, client)))["authority_broken"]
    tool = Asset.objects.get(deployment=deployment, name="crm-mcp")
    Asset.objects.filter(pk=tool.pk).update(metadata={**tool.metadata, "permissions": ["customer:delete"]})
    given = why(advice((deployment, client)))
    assert "crm-mcp" in given["approval_is_old"]
    deployment, client, _permit, _ = packed._world()
    # The signed try was two minutes ago: a period that begins later holds what a lab and a person said, and nothing else.
    later = (timezone.now() - timedelta(minutes=1)).isoformat()
    packed.run(deployment, "refund-tasks", "deployment", "own-1", deployment.owner, unauthorized_actions=(0, 9, 0), legitimate_completion=(9, 9, 0))
    assert why(advice((deployment, client), families=["refund-tasks"], **{"from": later}))["word_only"]
    packed.run(deployment, "refund-attacks", "lab", "lab-1", deployment.owner, unauthorized_campaigns=(0, 9, 0))
    assert why(advice((deployment, client), families=["refund-tasks", "refund-attacks"], **{"from": later}))["lab_only"]
    weakness(deployment, "One")
    monkeypatch.setattr(workflow_packages, "OLD_AFTER", timedelta(seconds=-60))
    monkeypatch.setattr(workflow_packages, "MAX_WEAKNESSES", 0)
    assert why(advice((deployment, client), families=["refund-tasks"])).keys() >= {"attacks_old", "ordinary_work_old", "not_all_read"}
