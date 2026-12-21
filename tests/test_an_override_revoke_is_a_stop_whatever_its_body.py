"""An override revoke is a stop whatever its body carries (the SAFETY RULE).

The revoke route (``deployment-economics-override-revoke``) records a revocation for
every body: its view reads the override the URL names, inserts one revocation, keeps the
text ``reason`` (else ``note``) of a body in canonical form, and reads nothing else of
any body (``assurance.economics.revoke_api``). So every request on it that the view
serves revokes. The stop set judged a revoke a stop only when its body was a remark at
most. One that carried another field, a remark that was not text, another media type or
a body past 64 KiB still revoked, but it was sent to the gateway, which in enforce mode
answered it 403 or 429; it was counted by the throttles and refused by them past an
operator's rate; and the failsafe service token was refused on it (401). A revoke was
held back by what else its body carried.

Now every request on the route is a stop. Nothing rides the exemption: whatever a body
carries, the revoke reads the override it names and writes the revocation, and nothing
else.
"""

from __future__ import annotations

import json
import uuid
from unittest import mock

import pytest
from django.db import connection
from django.http import HttpResponse
from django.test import RequestFactory

from assurance.economics.models import (
    FinancialScenario,
    OverrideApproval,
    OverrideRevocation,
    SensitiveOverride,
)
from assurance.models import Deployment
from audit.middleware import DefenderMiddleware
from safety import stops
from tests.test_no_control_holds_back_a_stop import (
    POLL_TOKEN,
    _admin,
    _client_for,
    _engine_answers,
    _service_client,
)
from tests.test_no_control_holds_back_a_stop import configure, rates, service  # noqa: F401 - fixtures, used by name

pytestmark = pytest.mark.django_db

#: (label, body bytes, content type): every body a revoke has been sent with, and the
#: bodies the stop set's canonical form does not recognise. The view records each.
BODIES = [
    ("no body", b"", None),
    ("empty JSON object", b"{}", "application/json"),
    ("a reason", b'{"reason": "approved in error"}', "application/json"),
    ("a reason and a field beside it", b'{"reason": "r", "subject": "s"}', "application/json"),
    ("fields that would put it back in force", b'{"reason": "r", "approve": true, "in_force": true}', "application/json"),
    ("a reason that is not text", b'{"reason": 5}', "application/json"),
    ("a reason that is null", b'{"reason": null}', "application/json"),
    ("form-encoded with a field beside it", b"reason=r&approve=true", "application/x-www-form-urlencoded"),
    ("multipart", b'--zz\r\nContent-Disposition: form-data; name="reason"\r\n\r\nx\r\n--zz--\r\n',
     "multipart/form-data; boundary=zz"),
    ("text/plain", b"revoke it", "text/plain"),
    ("JSON that does not parse", b'{"reason": ', "application/json"),
    ("a JSON array", b'["reason"]', "application/json"),
    ("past 64 KiB", json.dumps({"reason": "a" * 70_000}).encode(), "application/json"),
]
IDS = [label for label, _body, _type in BODIES]


def _override():
    operator = _admin()
    held = Deployment.objects.create(name=f"revoke-{uuid.uuid4()}")
    override = SensitiveOverride.objects.create(
        scenario=FinancialScenario.objects.create(deployment=held, title="revoke", author=operator),
        subject="parameter-set:revoke:v2:transactions_per_day", reason="revoke", requested_by=operator,
    )
    return held, override


def _url(held, override):
    return f"/api/assurance/deployments/{held.uuid}/economics/overrides/{override.uuid}/revoke/"


def _send(client, url, body, content_type):
    if content_type is None:
        return client.generic("POST", url, body)
    return client.generic("POST", url, body, content_type=content_type)


def _revoked(override, answer, label):
    assert answer.status_code == 200, (label, answer.status_code, answer.content[:200])
    assert answer.json()["override"]["in_force"] is False
    assert OverrideRevocation.objects.filter(override=override).count() == 1
    assert SensitiveOverride.standing_refusal(override.pk) == "override_revoked"


@pytest.mark.parametrize(("label", "body", "content_type"), BODIES, ids=IDS)
def test_every_request_on_the_revoke_route_is_judged_a_stop(label, body, content_type):
    url = f"/api/assurance/deployments/{uuid.uuid4()}/economics/overrides/{uuid.uuid4()}/revoke/"
    request = RequestFactory().generic("POST", url, data=body, content_type=content_type or "")
    assert stops.is_stop(request), label


@pytest.mark.parametrize("answer", [
    {"allow": False, "action": "block", "reason": "x"},
    {"allow": True, "action": "throttle", "block_seconds": 30},
])
@pytest.mark.parametrize(("label", "body", "content_type"), BODIES, ids=IDS)
def test_the_gateway_in_enforce_mode_never_asks_about_or_refuses_a_revoke(request, answer, label, body, content_type):
    request.getfixturevalue("configure")(DEFENDER_MONITOR_ONLY=False, FAILSAFE_POLL_TOKEN=POLL_TOKEN)
    url = f"/api/assurance/deployments/{uuid.uuid4()}/economics/overrides/{uuid.uuid4()}/revoke/"
    revoke = RequestFactory().generic("POST", url, data=body, content_type=content_type or "")
    post = _engine_answers(answer)
    with mock.patch("audit.middleware.outbound.post", post):
        response = DefenderMiddleware(lambda request: HttpResponse("the view ran"))(revoke)
    assert response.status_code == 200 and response.content == b"the view ran", label
    post.assert_not_called()


@pytest.mark.parametrize(("label", "body", "content_type"), BODIES, ids=IDS)
def test_a_flooded_operator_behind_a_blocking_gateway_revokes_whatever_the_body(
    request, monkeypatch, label, body, content_type
):
    """Through the whole stack: the operator past their rate, and the gateway in
    enforce mode answering block to everything it is asked about."""
    request.getfixturevalue("rates")(user="5/min")
    settings = request.getfixturevalue("configure")
    operator = _admin()
    client = _client_for(operator)
    flood = [client.get("/api/failsafe/audit/").status_code for _ in range(6)]
    assert flood == [200] * 5 + [429], "the flood did not reach the rate"
    settings(DEFENDER_MONITOR_ONLY=False)
    monkeypatch.setattr(
        "audit.middleware.outbound.post", _engine_answers({"allow": False, "action": "block", "reason": "x"})
    )
    held, override = _override()
    _revoked(override, _send(client, _url(held, override), body, content_type), label)


@pytest.mark.usefixtures("rates", "service")
@pytest.mark.parametrize(("label", "body", "content_type"), BODIES, ids=IDS)
def test_the_failsafe_service_token_revokes_whatever_the_body(label, body, content_type):
    """A stop client presents the service token on the stop itself and signs in with
    no password; the token is accepted only on a stop."""
    held, override = _override()
    _revoked(override, _send(_service_client(), _url(held, override), body, content_type), label)


@pytest.mark.parametrize(("label", "body", "content_type"), BODIES, ids=IDS)
def test_whatever_a_body_carries_the_revoke_writes_the_revocation_and_nothing_else(label, body, content_type):
    """What makes it safe to exempt every body: the view reads the override the URL
    names and inserts one revocation, whatever else the body says. No approval is
    written and the override row is untouched, so nothing that is not a stop rides."""
    held, override = _override()
    before = SensitiveOverride._base_manager.filter(pk=override.pk).values().get()
    client = _client_for(_admin())
    seen = []

    def record(execute, sql, params, many, context):
        seen.append(sql.split(" ", 1)[0].upper())
        return execute(sql, params, many, context)

    with connection.execute_wrapper(record):
        answer = _send(client, _url(held, override), body, content_type)
    _revoked(override, answer, label)
    assert seen == ["SELECT", "INSERT"], (label, seen)
    assert SensitiveOverride._base_manager.filter(pk=override.pk).values().get() == before
    assert not OverrideApproval.objects.filter(override=override).exists()
    reason = OverrideRevocation.objects.get(override=override).reason
    assert reason in ("", "approved in error", "r", "x"), (label, reason)
