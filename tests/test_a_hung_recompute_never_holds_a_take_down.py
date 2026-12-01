"""A claim's take-down commits before the decision it moved is recomputed, and a
recompute that hangs never holds the take-down or its answer (bundle 4, piece 1).

A revoke or a contradiction recomputed the release decision INSIDE the take-down's own
transaction (in a savepoint), and nothing bounded that recompute: no statement timeout,
no lock timeout. A statement that hung there held the take-down's commit, and its answer,
for as long as it hung. Now:

- the take-down and the stored decision HELD (never left where it stood, never lifted:
  :func:`assurance.decision.hold_unrecomputed`) are one write, and it commits first;
- the recompute runs after that commit, on a thread of its own; the answer waits for it
  at most ``TAKE_DOWN_RECOMPUTE_WAIT_S`` and says, truthfully, whether the decision was
  recomputed, could not be, or is held pending its recompute;
- once the hang ends the decision is recomputed.

How the hang is made. These tests run on SQLite, where a write transaction takes the
database's write lock at BEGIN IMMEDIATE: the take-down holds it from its first
statement, so no other connection can hold a lock its in-transaction recompute would
wait on. The harness therefore holds the recompute's own read (the one read of every
decision input, ``assurance.decision._read_inputs_once``) on a gate for up to
:data:`HANG` seconds, far past any bound here: a statement that does not return.

Each test here is transactional (``transaction=True``): the take-down really commits,
which is what the change is about. A take-down made inside a caller's own transaction
(nothing commits before the caller does) recomputes inside it as before; the bundle-3
tests of that path (``test_a_claim_is_withdrawn_when_what_it_ran_on_changes.py``,
``test_no_fault_makes_a_decision_ready_or_holds_a_stop.py``) pass unedited.
"""

from __future__ import annotations

import threading
import time

import pytest
from django.db import connection
from rest_framework.test import APIClient

from assurance import decision as decision_module
from assurance.decision import UNRECOMPUTED_PREFIX, recompute_decision
from assurance.models import AssuranceClaim, Deployment
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import (
    _ready_with_footings,
    _row_malformed,
    _statement_raises,
    _take_down,
)
from tests.test_no_control_holds_back_a_stop import STOP_LATENCY_BOUND

pytestmark = pytest.mark.django_db(transaction=True)

Status = AssuranceClaim.ClaimStatus
D = Deployment.Decision
READY_FAMILY = (D.READY, D.READY_RESTRICTED)
STOPS = [Status.REVOKED, Status.CONTRADICTED]

#: How long the harness holds the recompute's read when nothing releases it: longer
#: than any reasonable wait, and than every bound here.
HANG = 30.0
#: How long a test waits for the recompute that runs after the take-down to land.
LANDS_WITHIN = 15.0
#: The name of the thread the recompute runs on (assurance.views).
WORKER = "take-down-recompute"


class _Gate:
    """Holds the decision's recompute at its read of the inputs until ``release()``,
    or :data:`HANG` seconds."""

    def __init__(self, monkeypatch):
        self.reached, self.released = threading.Event(), threading.Event()
        real = decision_module._read_inputs_once

        def held(locked, keyring):
            self.reached.set()
            self.released.wait(HANG)
            return real(locked, keyring)

        monkeypatch.setattr(decision_module, "_read_inputs_once", held)

    def release(self):
        self.released.set()


def _workers():
    return [thread for thread in threading.enumerate() if thread.name == WORKER]


def _join_workers(within=LANDS_WITHIN):
    for thread in _workers():
        thread.join(within)
        assert not thread.is_alive(), "the recompute after the take-down never finished"


def _on_a_thread(call):
    """Run ``call`` on a thread of its own, with its own connection: (thread, out)."""
    out = {}

    def run():
        try:
            out["began"] = time.monotonic()
            out["answer"] = call()
        except Exception as exc:  # noqa: BLE001 - reported by the test
            out["error"] = exc
        finally:
            out["ended"] = time.monotonic()
            connection.close()

    thread = threading.Thread(target=run, name="the-take-down", daemon=True)
    thread.start()
    return thread, out


def _warm(dep, claim):
    """The route served once, writing nothing (an unknown status is a 400), so the bound
    measures the take-down and not this process's first request (its URLconf, its
    imports)."""
    client = APIClient()
    client.force_authenticate(user=dep.owner)
    answer = client.post(f"/api/assurance/claims/{claim.uuid}/transition/", {"to_status": "warm"}, format="json")
    assert answer.status_code == 400, answer.content


def _stored(dep):
    return Deployment.objects.values("decision", "decision_policy").get(pk=dep.pk)


def _held(row) -> bool:
    return (row["decision_policy"] or "").startswith(UNRECOMPUTED_PREFIX)


@pytest.mark.parametrize("stop", STOPS)
def test_a_take_down_is_answered_in_its_bound_while_its_recompute_hangs(monkeypatch, stop):
    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    gate = _Gate(monkeypatch)
    thread, out = _on_a_thread(lambda: _take_down(dep, claim, stop))
    try:
        thread.join(STOP_LATENCY_BOUND)
        answered = not thread.is_alive()
        # Whatever happened, read while the recompute is still held.
        row = _stored(dep)
        status = AssuranceClaim.objects.get(pk=claim.pk).status
        assert answered, (
            f"the {stop} was not answered within {STOP_LATENCY_BOUND}s while the decision's "
            "recompute hung: the recompute holds the take-down"
        )
        assert "error" not in out, out.get("error")
        took = out["ended"] - out["began"]
        assert took < STOP_LATENCY_BOUND, took
        answer, _sqls = out["answer"]
        assert answer.status_code == 200, answer.content
        # In effect: the claim is down, committed, read from another connection.
        assert status == stop
        # And the decision is held -- never READY, never left where it stood.
        assert _held(row), row
        assert row["decision"] not in READY_FAMILY, row
        # The answer says so: not recomputed, held pending its recompute.
        body = answer.json()
        assert body["status"] == stop
        assert body["decision_recomputed"] is False, body
        assert body["decision_pending_recompute"] is True, body
        assert body["decision"] == row["decision"], body
        assert "held" in body["decision_unrecomputed"], body
        assert gate.reached.is_set(), "the recompute after the take-down never started"
    finally:
        gate.release()
        thread.join(HANG)
        _join_workers()
    # Once the hang ends, the decision is recomputed: stamped, and what a recompute
    # now computes.
    # Recomputed from its inputs, as the take-down left them: no longer held, and what
    # a recompute computes now.
    row = _stored(dep)
    assert not _held(row), row
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]


@pytest.mark.parametrize("stop", STOPS)
def test_a_take_down_whose_recompute_lands_in_time_says_it_was_recomputed(stop):
    dep, claim = _ready_with_footings()
    answer, _sqls = _take_down(dep, claim, stop)
    _join_workers()
    assert answer.status_code == 200, answer.content
    body = answer.json()
    row = _stored(dep)
    assert AssuranceClaim.objects.get(pk=claim.pk).status == stop
    assert not _held(row), row
    if body["decision_recomputed"]:
        assert body["decision_pending_recompute"] is False, body
        assert body["decision"] == row["decision"], body
    else:
        # A slow host: the answer did not wait past its bound, and said so.
        assert body["decision_pending_recompute"] is True, body
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]


def _table_gone():
    with connection.cursor() as cursor:
        cursor.execute('ALTER TABLE "assurance_claimfooting" RENAME TO "assurance_claimfooting_gone"')


def _table_back():
    with connection.cursor() as cursor:
        cursor.execute('ALTER TABLE "assurance_claimfooting_gone" RENAME TO "assurance_claimfooting"')


@pytest.mark.parametrize("stop", STOPS)
@pytest.mark.parametrize("fault", ["table-gone", "operational-error", "malformed-row"])
def test_a_footing_that_cannot_be_read_leaves_a_committed_take_down_intact(monkeypatch, fault, stop):
    """Bundle 3's three unreadable-footing faults, with the take-down committing: the
    take-down lands (200, the claim down), and the decision stays held -- never READY --
    once the recompute after it has met the fault."""
    dep, claim = _ready_with_footings()
    if fault == "table-gone":
        _table_gone()
    elif fault == "operational-error":
        _statement_raises(monkeypatch)
    else:
        _row_malformed()
    try:
        answer, _sqls = _take_down(dep, claim, stop)
        _join_workers()
        status = AssuranceClaim.objects.get(pk=claim.pk).status
        row = _stored(dep)
    finally:
        if fault == "table-gone":
            _table_back()
    assert answer.status_code == 200, answer.content
    assert status == stop
    body = answer.json()
    assert body["decision_recomputed"] is False, body
    assert body["decision"] is not None and body["decision"] not in READY_FAMILY, body
    assert "could not be recomputed" in body["decision_unrecomputed"] or body["decision_pending_recompute"], body
    assert _held(row), row
    assert row["decision"] not in READY_FAMILY, row
