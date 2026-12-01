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
