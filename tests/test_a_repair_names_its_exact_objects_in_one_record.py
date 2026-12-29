"""Which exact objects a repair is of, and the one record that joins the decision, the yes, the
state before, the response, the state after and the retest (``assurance.records.repair_objects``).
"""

from __future__ import annotations

import pytest

from tests import test_a_repair_is_held_to_its_plan_and_says_what_was_tried as held
from tests.repair_contracts import agree

pytestmark = pytest.mark.django_db
people, deployment, finding = held.people, held.deployment, held.finding
BEFORE, AFTER = f"sha256:{'a' * 64}", f"sha256:{'b' * 64}"


def _named(people, deployment, finding, status=201, by="ada", **more):
    one = {"path": "agent/tools/refund.py", "digest_before": BEFORE, "digest_after": None, "owner": "the orders team",
           "made_by": None, "made_at": None}
    answer = held._client(people[by]).post(
        f"/api/assurance/deployments/{deployment.uuid}/repair-objects/",
        {"finding": str(finding.uuid), "objects": [{**one, **more.pop("objects", {})}], **more}, format="json")
    assert answer.status_code == status, answer.content
    return answer.json().get("repair", answer.json())


def test_each_part_is_not_known_until_its_own_record_holds_it(people, deployment, finding):
    read = _named(people, deployment, finding)
    assert read["not_known"] == ["decision", "authority", "response", "after", "retest"]
    [one] = read["objects"]
    assert (one["same_bytes"], one["not_known"]) == (None, ["digest_after", "made_by", "made_at"])
    agree(finding)
    made = held._planned(people, deployment, finding)
    head = {"supersedes": read["word"]["digest"], "why": "It was built again."}
    read = _named(people, deployment, finding, objects={"digest_after": AFTER, "made_by": "the build server"}, **head)
    assert read["not_known"] == ["authority", "retest"], "changed bytes are no yes and no retest"
    held._act(people, deployment, made)
    held._run(finding, plan=made["digest"])
    url = f"/api/assurance/deployments/{deployment.uuid}/repair-objects/?finding={finding.uuid}"
    [read] = held._client(people["owner"]).get(url).json()["repairs"]
    parts = {one["part"]: one for one in read["parts"]}
    assert read["not_known"] == [] and parts["authority"]["yes"]["name"] == "bea"
    assert parts["before"]["digests"] == {"agent/tools/refund.py": BEFORE} and parts["after"]["reads"] == "on record"
    assert held._client(people["stranger"]).get(url).status_code == 404
    refused = _named(people, deployment, finding, 400, objects={"digest_before": "abc"}, supersedes=read["word"]["digest"])
    assert refused["code"] == "digest_malformed"
    assert _named(people, deployment, finding, 403, by="owner")
