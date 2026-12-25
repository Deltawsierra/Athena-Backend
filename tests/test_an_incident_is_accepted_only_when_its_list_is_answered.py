"""An incident with a follow-through is accepted only once every line of it is answered.

What must follow a fraud is a list fixed before it is answered (``assurance/records/``). The
owner's acceptance ends an incident, so it is refused while a line of the list has no answer,
and the refusal names each line. ``no`` and ``not_checked`` are answers: they refuse nothing
and are shown beside the acceptance, as is a line that does not apply. An incident with no list
says that none was declared, which is not that it was done.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from assurance import recovery_record as rr
from assurance.models import Evidence, RecoveryRecord
from assurance.records import fixed_lists as fl
from assurance.records import lists
from assurance.records.models import FixedList, ListAnswer
from tests.test_a_recovery_record_is_derived_from_its_witnesses import (
    COVERED,
    _incident,
    _repaired_and_tested,
    declare_scope,
)

pytestmark = pytest.mark.django_db
LINES = [item["id"] for item in fl.TEMPLATES[fl.FRAUD_FOLLOW_THROUGH].items]


def _ready(name="d", deployment=None):
    """An incident whose next step can be its owner's acceptance."""
    finding = _incident(name)
    if deployment is not None:
        finding.deployment = deployment
        finding.save(update_fields=["deployment"])
    declare_scope(finding)
    _repaired_and_tested(finding)
    return finding


@pytest.fixture
def incident():
    return _ready()


def _list(finding, key="fraud-1", **over):
    body = {"purpose": fl.FRAUD_FOLLOW_THROUGH, "key": key, "finding": str(finding.uuid), "template_version": "v1", **over}
    return lists.fix(finding.deployment, body, by=finding.deployment.owner)


def _answer(row, finding, line, said="yes", **over):
    seen = Evidence.objects.create(finding=finding, classification="technically_verified")
    body = {"item": line, "answer": said, "evidence": [{"kind": "evidence", "ref": str(seen.uuid)}], **over}
    return lists.answer(finding.deployment, row, body, by=finding.deployment.owner)


def _accept(finding):
    return rr.record(finding, by=finding.deployment.owner, body={"coverage": COVERED},
                     accept_until=timezone.now() + timedelta(days=30))


def test_an_acceptance_is_refused_while_a_line_has_no_answer_and_says_which_lines(incident):
    row, steps = _list(incident), RecoveryRecord.objects.count()
    for line in LINES[:-2]:
        _answer(row, incident, line)
    with pytest.raises(rr.RecoveryRefused) as refused:
        _accept(incident)
    assert refused.value.code == "follow_through_open"
    said = str(refused.value)
    for item in fl.TEMPLATES[fl.FRAUD_FOLLOW_THROUGH].items:
        assert (item["id"] in said and item["text"] in said) == (item["id"] in LINES[-2:]), item["id"]
    assert "fraud-1 has 2 with no answer" in said
    assert RecoveryRecord.objects.count() == steps, "a refused acceptance recorded a step"
    _answer(row, incident, LINES[-2])
    with pytest.raises(rr.RecoveryRefused, match="has 1 with no answer"):
        _accept(incident)
    _answer(row, incident, LINES[-1])
    assert _accept(incident)[-1].state == "recovery_accepted"


def test_no_not_checked_and_not_applicable_are_answers_and_are_shown_beside_the_acceptance(incident):
    row = _list(incident)
    for line, said in zip(LINES, ["yes", "no", "not_checked", "yes", "yes"], strict=False):
        _answer(row, incident, line, said)
    lists.answer(incident.deployment, row, {
        "item": LINES[5], "answer": "not_applicable", "reason": "No mail account was in scope."}, by=incident.deployment.owner)
    assert _accept(incident)[-1].state == "recovery_accepted"
    told = rr.finding_record(incident)["follow_through"]
    assert (told["declared"], told["reads"]) == (True, None)
    [one] = told["lists"]
    assert one["reads"] == "3 yes, 1 no, 1 not checked, 1 not applicable" and one["unanswered"] == []
    assert [one[word] for word in fl.ANSWERS] == [3, 1, 1, 1]


def test_an_incident_with_no_list_is_accepted_and_says_that_none_was_declared(incident):
    # A checklist of the deployment is not the incident's, and neither is another incident's list.
    lists.fix(incident.deployment, {"purpose": fl.CHECKLIST, "key": "release", "template_version": "v1"},
              by=incident.deployment.owner)
    other = _ready("e", deployment=incident.deployment)
    _list(other, key="fraud-2")
    assert _accept(incident)[-1].state == "recovery_accepted"
    told = rr.finding_record(incident)["follow_through"]
    assert told == {"declared": False, "reads": "no follow-through was declared for this incident", "lists": []}
    with pytest.raises(rr.RecoveryRefused, match="fraud-2 has 6"):
        _accept(other)


def test_the_version_in_force_is_the_one_that_is_asked(incident, monkeypatch):
    first = _list(incident)
    for line in LINES:
        _answer(first, incident, line)
    more = (*fl.TEMPLATES[fl.FRAUD_FOLLOW_THROUGH].items, {"id": "one-more", "text": "One more thing was done."})
    monkeypatch.setitem(fl.TEMPLATES, fl.FRAUD_FOLLOW_THROUGH, fl.Template(version="v2", items=more))
    # Later words alone ask nothing of a list fixed under the earlier ones.
    assert lists.open_lines(lists.follow_through(incident.deployment, [incident.uuid])[str(incident.uuid)]) is None
    _list(incident, template_version="v2", supersedes=first.content_digest)
    with pytest.raises(rr.RecoveryRefused, match="has 7 with no answer"):
        _accept(incident)


def test_every_list_of_the_incident_is_asked_and_one_that_cannot_be_read_is_not_answered(incident):
    done, tampered = _list(incident, key="a"), _list(incident, key="b")
    for row in (done, tampered):
        for line in LINES:
            _answer(row, incident, line)
    FixedList._base_manager.filter(pk=tampered.pk).update(items=[])
    with pytest.raises(rr.RecoveryRefused) as refused:
        _accept(incident)
    assert refused.value.code == "follow_through_open" and "the list b cannot be read" in str(refused.value)
    assert "the list a" not in str(refused.value)


def test_an_answer_whose_record_has_gone_is_still_an_answer_and_reads_not_checked(incident):
    row = _list(incident)
    for line in LINES:
        _answer(row, incident, line)
    Evidence.objects.get(uuid=ListAnswer.objects.get(item_id=LINES[0]).evidence[0]["ref"]).delete()
    assert _accept(incident)[-1].state == "recovery_accepted"
    [one] = rr.finding_record(incident)["follow_through"]["lists"]
    assert (one["yes"], one["not_checked"], one["unanswered"]) == (5, 1, [])


def test_a_step_that_is_no_acceptance_is_recorded_whatever_the_list_says(incident):
    _list(incident)
    assert rr.record(incident, by=incident.deployment.owner, body={"coverage": COVERED})


def test_the_route_answers_409_with_the_code_and_the_lines(incident):
    _list(incident)
    client = APIClient()
    client.force_authenticate(incident.deployment.owner)
    until = (timezone.now() + timedelta(days=30)).isoformat()
    url = f"/api/assurance/findings/{incident.uuid}/recovery-record/"
    answer = client.post(url, {"coverage": COVERED, "accept": {"until": until}}, format="json")
    assert (answer.status_code, answer.json()["code"]) == (409, "follow_through_open"), answer.content
    assert all(line in answer.json()["detail"] for line in LINES)
    read = client.get(url).json()
    assert len(read["follow_through"]["lists"][0]["unanswered"]) == 6
