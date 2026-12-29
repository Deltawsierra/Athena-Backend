"""A record goes to an outside system only as the customer's own rule permits.

With no rule written everything goes as before, and the answer says that none is written. Once
one is, a destination or a field nobody decided about holds the sending and the rule is named;
a field it takes out never leaves. A rule that cannot be read holds a sending, and never the
notice a pause sets off. SYNTHETIC.
"""

from __future__ import annotations

import pytest
from django.db import DatabaseError, connection
from rest_framework.test import APIClient

from assurance import where_data_goes
from assurance.dispatch import dispatch_finding
from assurance.models import Deployment, DispatchAttempt
from assurance.records.models import DestinationsEntry
from pentest import views as pentest_views
from pentest.models import PentestScan
from tests.test_assurance_connector_dispatch import (  # noqa: F401
    FakeTransport,
    _finding,
    _jira_binding,
    deployment,
    with_key,
)

pytestmark = pytest.mark.django_db
TRIGGER = DispatchAttempt.Trigger
OUTCOME = DispatchAttempt.Outcome
FIELDS = where_data_goes.KINDS["finding"].fields


def _rule(name="jira:jira.example", classes=("confidential",), **fields):
    return {"destination": name, "classes": list(classes), "fields": {**dict.fromkeys(FIELDS, "take"), **fields}}


def _write(dep, *rules):
    api = APIClient()
    api.force_authenticate(dep.owner)
    url = f"/api/assurance/deployments/{dep.uuid}/data-destinations/"
    body = {"destinations": list(rules), "why": "what we agreed", "supersedes": api.get(url).json()["digest"]}
    answer = api.post(url, body, format="json")
    assert answer.status_code == 201, answer.json()
    return answer.json()


def _push(finding, trigger=TRIGGER.MANUAL):
    wire = FakeTransport()
    [attempt] = dispatch_finding(finding, trigger=trigger, transport_factory=lambda: wire)
    return attempt, wire


@with_key
def test_a_ticket_goes_only_as_the_rule_permits(deployment):  # noqa: F811
    _jira_binding(deployment)
    owner = APIClient()
    owner.force_authenticate(deployment.owner)
    served = owner.get(f"/api/assurance/deployments/{deployment.uuid}/data-destinations/").json()
    assert served["written"] is False and served["said"] == where_data_goes.NOT_WRITTEN
    assert [one["destination"] for one in served["connected"]] == ["jira:jira.example"]
    attempt, wire = _push(_finding(deployment, title="a"))
    assert len(wire.calls) == 1, "with no rule written nothing changes"

    _write(deployment, _rule("mail:acme.example"))
    attempt, wire = _push(_finding(deployment, title="b"))
    assert attempt.outcome == OUTCOME.HELD_BY_DATA_RULE and wire.calls == []
    assert "version 1 of the rule" in attempt.detail and "nobody has said what this destination may take" in attempt.detail

    _write(deployment, _rule(location="remove", deployment="remove"))
    attempt, wire = _push(_finding(deployment, title="c", location="/secret/path"))
    assert len(wire.calls) == 1
    assert "/secret/path" not in str(wire.calls) and "checkout-assistant" not in str(wire.calls)

    _write(deployment, _rule(severity="remove"))
    attempt, wire = _push(_finding(deployment, title="d"))
    assert attempt.outcome == OUTCOME.HELD_BY_DATA_RULE and "cannot be sent without severity" in attempt.detail


@with_key
def test_a_rule_that_cannot_be_read_holds_a_sending_and_never_the_notice_of_a_pause(deployment, monkeypatch):  # noqa: F811
    _jira_binding(deployment)
    _write(deployment, _rule())

    def broken(_deployments):
        raise DatabaseError("made up")

    monkeypatch.setattr(where_data_goes, "in_force", broken)
    attempt, wire = _push(_finding(deployment, title="a"))
    assert wire.calls == [] and attempt.outcome == OUTCOME.FAILED and "could not be read" in attempt.detail

    paused = APIClient()
    paused.force_authenticate(deployment.owner)
    answer = paused.post(f"/api/assurance/deployments/{deployment.uuid}/recompute/", {"paused": True}, format="json")
    assert answer.status_code == 200
    deployment.refresh_from_db()
    assert deployment.decision == Deployment.Decision.PAUSED
    finding = _finding(deployment, title="b")
    attempt, wire = _push(finding, TRIGGER.BLOCKING_DECISION)
    assert len(wire.calls) == 1, attempt.detail


def test_a_report_is_mailed_only_where_the_rule_of_its_customer_permits(deployment, monkeypatch):  # noqa: F811
    mailed = []
    monkeypatch.setattr(pentest_views, "send_pentest_scan_email", lambda **sent: mailed.append(sent["recipient_email"]))
    scan = PentestScan.objects.create(user=deployment.owner, target_url="https://shop.example/", consent=True)
    pentest_views._mail_report(scan, b"%PDF", "ann@acme.example")
    assert mailed == ["ann@acme.example"]

    report = dict.fromkeys(where_data_goes.KINDS["scan_report"].fields, "take")
    _write(deployment, {"destination": "mail:acme.example", "classes": ["confidential"], "fields": report})
    pentest_views._mail_report(scan, b"%PDF", "ann@acme.example")
    pentest_views._mail_report(scan, b"%PDF", "ann@elsewhere.example")
    assert len(mailed) == 2 and "mail:elsewhere.example" in scan.error_message

    # What was changed past its guard is not read as a permission.
    with connection.cursor() as cursor:
        cursor.execute(f"UPDATE {DestinationsEntry._meta.db_table} SET why = 'another reason'")
    answer = where_data_goes.ask([deployment.pk], "mail:acme.example", "scan_report")
    assert (answer.goes, answer.read) == (False, False)
