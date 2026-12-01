"""No request transaction wraps a stop that orders its own commit first (bundle 4).

Several stops commit their own write and only then do the rest: the scan's Stop
records the owed stop and then calls the engine; a failsafe draft, signature or cancel
commits the command and then writes its audit rows, which never wait for the write
lock. Were requests wrapped in a transaction where this service is deployed
(ATOMIC_REQUESTS), the engine call and the audit rows would run inside the stop's
transaction, and the stop would commit only after them. Each such route is marked
Django's way (``transaction.non_atomic_requests``), and each test here turns request
wrapping ON -- in memory, where Django reads it per request
(``connections.settings``; no settings file is read) -- and shows the work after the
stop running outside any transaction, with the stop already committed.
"""

from __future__ import annotations

import threading

import pytest
from django.contrib.auth import get_user_model
from django.db import connection, connections
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def wrapped(monkeypatch):
    monkeypatch.setitem(connections.settings["default"], "ATOMIC_REQUESTS", True)


def _from_another_connection(read):
    out = {}

    def run():
        try:
            out["value"] = read()
        finally:
            connection.close()

    thread = threading.Thread(target=run)
    thread.start()
    thread.join(30)
    return out.get("value")


def test_the_scan_stop_calls_the_engine_after_its_stop_committed(wrapped, monkeypatch):
    from pentest import views
    from pentest.models import PentestScan

    analyst = get_user_model().objects.create_user(username="analyst", password="x", role="analyst")
    scan = PentestScan.objects.create(
        user=analyst, target_url="https://offline.invalid/", consent=True, status=PentestScan.STATUS_PENDING
    )
    seen = []
    real = views.deliver_owed_stop

    def deliver(owed, client):
        seen.append({
            "in_a_transaction": connection.in_atomic_block,
            "committed": _from_another_connection(
                lambda: PentestScan.objects.values_list("stop_requested_at", flat=True).get(pk=scan.pk)
            ),
        })
        return real(owed, client)

    monkeypatch.setattr(views, "deliver_owed_stop", deliver)
    client = APIClient()
    client.force_authenticate(user=analyst)
    answer = client.post(f"/api/pentest/scans/{scan.uuid}/stop/", {}, format="json")
    assert answer.status_code in (200, 202), answer.content
    assert seen and seen[0]["in_a_transaction"] is False, seen
    assert seen[0]["committed"] is not None, seen


# ------------------------------------------------------------------ the failsafe's stops


@pytest.fixture
def audited(monkeypatch):
    """Every call of the failsafe's after-commit audit: whether it ran inside a
    transaction, and whether the command was committed, as another connection reads it."""
    from failsafe import views
    from failsafe.models import FailsafeCommand

    calls = []
    real = views._audit_a_stop

    def audit(events, *args, **kwargs):
        uuids = {str(getattr(getattr(e, "command", None), "uuid", "")) for e in events}
        calls.append({
            "in_a_transaction": connection.in_atomic_block,
            "committed": _from_another_connection(
                lambda: sorted(str(u) for u in FailsafeCommand.objects.filter(uuid__in=[u for u in uuids if u])
                               .values_list("uuid", flat=True))
            ),
            "uuids": uuids,
        })
        return real(events, *args, **kwargs)

    monkeypatch.setattr(views, "_audit_a_stop", audit)
    return calls


def _failsafe_client(settings):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    keys = {f"op{n}": Ed25519PrivateKey.generate() for n in range(2)}
    settings.FAILSAFE_OPERATOR_KEYS = {name: key.public_key().public_bytes_raw().hex() for name, key in keys.items()}
    settings.FAILSAFE_COMMAND_TTL_SECONDS = 600
    admin = get_user_model().objects.create_user(username="fs-admin", password="x", role="admin")
    client = APIClient()
    client.force_authenticate(user=admin)
    return client, keys


def _draft(client, action, engine_id="engine-1"):
    answer = client.post("/api/failsafe/commands/", {"action": action, "engine_id": engine_id}, format="json")
    assert answer.status_code in (200, 201), answer.content
    return answer.json()


def _committed_and_outside(calls, uuid):
    mine = [call for call in calls if uuid in call["uuids"]]
    assert mine, calls
    for call in mine:
        assert call["in_a_transaction"] is False, call
        assert uuid in call["committed"], call


def test_a_stop_draft_is_audited_after_it_committed(wrapped, audited, settings):
    client, _keys = _failsafe_client(settings)
    drafted = _draft(client, "pause")
    _committed_and_outside(audited, drafted["uuid"])


def _sign(client, drafted, keys, name):
    body = {"key_id": name, "sig": keys[name].sign(bytes.fromhex(drafted["signing_bytes"])).hex()}
    answer = client.post(f"/api/failsafe/commands/{drafted['uuid']}/signatures/", body, format="json")
    assert answer.status_code == 200, answer.content
    return answer.json()


def test_a_stop_signed_ready_is_audited_after_it_committed(wrapped, audited, settings):
    client, keys = _failsafe_client(settings)
    drafted = _draft(client, "pause")
    del audited[:]
    for name in keys:
        signed = _sign(client, drafted, keys, name)
        if signed.get("status") == "ready":
            break
    assert signed["status"] == "ready", signed
    _committed_and_outside(audited, drafted["uuid"])


def test_a_start_cancelled_is_audited_after_the_cancel_committed(wrapped, audited, settings):
    """Cancelling a resume keeps an engine stopped: a stop (safety.stops)."""
    client, _keys = _failsafe_client(settings)
    drafted = _draft(client, "resume")
    del audited[:]
    answer = client.post(f"/api/failsafe/commands/{drafted['uuid']}/cancel/", {}, format="json")
    assert answer.status_code == 200, answer.content
    _committed_and_outside(audited, drafted["uuid"])
