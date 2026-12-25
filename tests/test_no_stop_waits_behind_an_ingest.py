"""Every stop, pressed while a scan's findings are being ingested (the SAFETY RULE).

This service runs on SQLite, and on SQLite every write takes one lock, the whole
database's. A scan's ingest is one transaction. Measured on a file on disk, opened with the
service's own options: the ingest of a thousand findings held the lock for 8.6 s, and every
stop of EVERY deployment waited 7.2 to 8.6 s behind it; one of three thousand held it for
47 s, and every stop failed after 20 s, a pause, a revoke and a signature with a bare 500.
Only the engine's poll, which reads, got through.

The measurement is kept here. Each stop is pressed at the same moment, through its real
route, on rows the ingest never touches. It is EXPECTED TO FAIL until an ingest holds the
lock for its writing alone and a stop needs no lock everybody shares; ``strict`` makes it
fail the run the day it passes, so the mark cannot outlive the fault.

And a failsafe stop's draft waited twice: refused the lock after 20 s, it was made afresh,
and waited 20 s more.
"""

from __future__ import annotations

import threading
import time

import pytest
from django.db import OperationalError, connection, transaction
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.ingest import ingest_scan
from assurance.models import AssuranceClaim, Deployment
from failsafe import views as failsafe_views
from failsafe.models import FailsafeCommand
from pentest import owed_stops
from pentest.models import PentestScan
from tests.test_a_stop_in_force_keeps_being_served import _draft, _sign, clock, keys  # noqa: F401 - fixtures, used by name
from tests.test_no_control_holds_back_a_stop import POLL_TOKEN, _admin, _client_for, _deployment
from tests.test_no_control_holds_back_a_stop import configure, rates  # noqa: F401 - fixtures, used by name

pytestmark = [pytest.mark.django_db(transaction=True), pytest.mark.usefixtures("rates")]

#: How long a stop may take behind a writer of ours: about a second, and as much again for
#: a machine that is busy with something else.
IN_FORCE_WITHIN = 2.0
#: Longer than the longest wait here: a stop's own busy timeout, twice.
ANSWERED_WITHIN = 120.0


@pytest.fixture()
def on_disk():
    if connection.vendor != "sqlite" or connection.is_in_memory_db():
        pytest.skip("the write lock measured here is that of a SQLite file on disk")


def _scan_of(dep, findings):
    return PentestScan.objects.create(
        user=dep.owner, target_url="https://client.example/", consent=True, status=PentestScan.STATUS_COMPLETED,
        engine_response={
            "findings": [
                {"type": f"finding-{n}", "severity": "medium", "title": f"t{n}", "location": f"/p{n}"}
                for n in range(findings)
            ],
            "coverage": {"checks": [{"check": "xss", "state": "performed"}]},
        },
    )


def _stops(operator, keys):  # noqa: F811
    """Each stop, with what it acts on made first: ``{name: press}``. ``press`` answers
    whether the stop is in force."""
    paused, claimed, switched = (_deployment() for _ in range(3))
    revoked, contradicted = AssuranceClaim.objects.filter(deployment=claimed).current().order_by("pk")[:2]
    signed, cancelled = _draft(operator, "pause", "engine-a"), _draft(operator, "resume", "engine-b")
    scans = [
        PentestScan.objects.create(
            user=operator.handler._force_user, target_url="https://c.example/", consent=True, status=status, **more
        )
        for status, more in (
            (PentestScan.STATUS_UNKNOWN, {}),
            (PentestScan.STATUS_PENDING, {"stop_requested_at": timezone.now(), "stop_detail": "Owed."}),
        )
    ]
    demoted, removed = _admin(), _admin()
    base = "/api/assurance"

    def moves(claim, to_status):
        return lambda client: client.post(
            f"{base}/claims/{claim.uuid}/transition/", {"to_status": to_status}, format="json"
        )

    return {
        "a pause": lambda client: client.post(
            f"{base}/deployments/{paused.uuid}/recompute/", {"paused": True}, format="json"),
        "a claim's revoke": moves(revoked, "revoked"),
        "a claim's contradiction": moves(contradicted, "contradicted"),
        "a failsafe draft": lambda client: client.post(
            "/api/failsafe/commands/", {"action": "stand_down", "engine_id": "engine-c"}, format="json"),
        "a failsafe signature": lambda client: _sign(client, signed, keys, "op0"),
        "a start's cancel": lambda client: client.post(f"/api/failsafe/commands/{cancelled['uuid']}/cancel/"),
        "a scan's Stop": lambda client: client.post(f"/api/pentest/scans/{scans[0].uuid}/stop/", {}, format="json"),
        "a demotion": lambda client: client.patch(
            f"/api/accounts/users/{demoted.pk}/set_role/", {"role": "viewer"}, format="json"),
        "an operator's removal": lambda client: client.delete(f"/api/accounts/users/{removed.pk}/"),
        "dispatch switched off": lambda client: client.put(
            f"{base}/deployments/{switched.uuid}/dispatch-policy/", {"enabled": False}, format="json"),
        "the engine's poll": lambda client: APIClient().get(
            "/api/failsafe/pending/?engine_id=engine-a", HTTP_X_FAILSAFE_POLL_TOKEN=POLL_TOKEN),
        "the keeper's own write": lambda client: owed_stops._take(
            scans[1].pk, scans[1].stop_requested_at, None, timezone.now()),
    }


def _pressed_at_once(operator, stops) -> dict:
    """Every stop of ``stops`` at the same moment, each on a thread and a connection of its
    own: ``{name: (in force, seconds, what it said)}``."""
    out, go = {}, threading.Barrier(len(stops))

    def one(name, press):
        client = APIClient()
        client.force_authenticate(user=operator.handler._force_user)
        client.raise_request_exception = False
        go.wait(ANSWERED_WITHIN)
        began = time.monotonic()
        try:
            answer = press(client)
            said = getattr(answer, "status_code", answer)
            in_force = said is True or said in (200, 201, 202, 204)
        except Exception as exc:  # noqa: BLE001 - what the stop met is what is measured
            in_force, said = False, f"{type(exc).__name__}: {exc}"
        finally:
            took = time.monotonic() - began
            connection.close()
        out[name] = (in_force, round(took, 2), said)

    threads = [threading.Thread(target=one, args=stop, daemon=True) for stop in stops.items()]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(ANSWERED_WITHIN)
    assert set(out) == set(stops), f"never answered: {sorted(set(stops) - set(out))}"
    return out


def _late_or_lost(out) -> dict:
    return {name: said for name, said in out.items() if not said[0] or said[1] > IN_FORCE_WITHIN}


def test_every_stop_is_in_force_at_once_with_nothing_else_writing(on_disk, keys):  # noqa: F811
    """What the measurement below is measured against."""
    operator = _client_for(_admin())
    stops = _stops(operator, keys)
    stops["the engine's poll"](operator)  # this process's first request, its imports
    assert _late_or_lost(_pressed_at_once(operator, stops)) == {}


@pytest.mark.xfail(
    strict=True, raises=AssertionError,
    reason="an ingest computes inside its one transaction, and a stop needs the lock it holds",
)
@pytest.mark.parametrize("findings", [1000, 3000])
def test_every_stop_is_in_force_at_once_while_an_ingest_is_written(on_disk, keys, findings):  # noqa: F811
    operator = _client_for(_admin())
    stops = _stops(operator, keys)
    stops["the engine's poll"](operator)
    dep = _deployment()
    scan = _scan_of(dep, findings)
    begun, ingest = threading.Event(), {}

    def ingests():
        try:
            begun.set()
            began = time.monotonic()
            ingest["findings"] = len(ingest_scan(scan, deployment=Deployment.objects.get(pk=dep.pk)))
            ingest["took"] = round(time.monotonic() - began, 2)
        finally:
            connection.close()

    writer = threading.Thread(target=ingests, daemon=True)
    writer.start()
    assert begun.wait(ANSWERED_WITHIN)
    writer.join(0.3)  # well into it, or done
    out = _pressed_at_once(operator, stops)
    writer.join(ANSWERED_WITHIN * 3)
    if ingest.get("findings") != findings:  # not an AssertionError: the mark above expects those
        raise RuntimeError(f"the ingest did not end whole, so this measured nothing: {ingest}")
    print(f"an ingest of {findings} findings, {ingest['took']} s: {out}")
    assert _late_or_lost(out) == {}, f"behind an ingest of {findings} findings that took {ingest['took']} s"


# ------------------------------------------------------------- a draft waits once


@pytest.mark.parametrize(
    ("refusal", "tries"), [("database is locked", 1), ("disk I/O error", 2)], ids=["the write lock", "another fault"]
)
def test_a_draft_refused_the_write_lock_is_not_made_to_wait_for_it_again(monkeypatch, keys, refusal, tries):  # noqa: F811
    """Any other fault is met by making the draft afresh, as it was."""
    operator = _client_for(_admin())
    operator.raise_request_exception = False
    real, tried = failsafe_views._insert_draft, []

    def refused(*args, **kwargs):
        tried.append(1)
        if len(tried) == 1:
            raise OperationalError(refusal)
        return real(*args, **kwargs)

    monkeypatch.setattr(failsafe_views, "_insert_draft", refused)
    answer = operator.post("/api/failsafe/commands/", {"action": "pause", "engine_id": "e"}, format="json")
    assert len(tried) == tries
    assert answer.status_code == (500 if tries == 1 else 201)
    assert FailsafeCommand.objects.filter(engine_id="e").count() == tries - 1


def test_a_draft_waits_its_time_for_the_lock_once(on_disk, keys):  # noqa: F811
    """With the lock really held, and the wait for it a second."""
    operator = _client_for(_admin())
    operator.raise_request_exception = False
    held, let_go, out = threading.Event(), threading.Event(), {}

    def holds():
        try:
            with transaction.atomic():
                held.set()
                let_go.wait(ANSWERED_WITHIN)
        finally:
            connection.close()

    def drafts():
        try:
            with connection.cursor() as cursor:
                cursor.execute("PRAGMA busy_timeout = 1000")
            began = time.monotonic()
            answer = operator.post("/api/failsafe/commands/", {"action": "pause", "engine_id": "e"}, format="json")
            out.update(took=time.monotonic() - began, status=answer.status_code)
        finally:
            connection.close()

    holder, draft = threading.Thread(target=holds), threading.Thread(target=drafts)
    holder.start()
    try:
        assert held.wait(ANSWERED_WITHIN)
        draft.start()
        draft.join(ANSWERED_WITHIN)
    finally:
        let_go.set()
        holder.join(ANSWERED_WITHIN)
    assert out["status"] == 500 and 0.9 < out["took"] < 1.9, out
