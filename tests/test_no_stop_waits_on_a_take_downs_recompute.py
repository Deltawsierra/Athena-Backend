"""A stop made while a take-down's recompute runs never waits for it (the SAFETY RULE;
bundle 4, the first Windows run of #249).

A take-down (revoke, contradict) commits with its decision held, and the decision is
recomputed after the commit on a thread of its own (``assurance.views._take_down``). That
recompute read every decision input inside a write transaction (``recompute_decision``:
BEGIN IMMEDIATE, then the row lock, then the read) -- on SQLite the whole database's write
lock -- so a stop made next waited in its own BEGIN for the whole read. Measured in the
supersession stop test (``test_a_supersede_never_holds_back_a_stop.py``): the failsafe
draft made after two take-downs waited 0.054 s and 0.084 s in its BEGIN while recompute
threads held the lock, and Windows put it over the 0.25 s bound.

Now the recompute reads with NO write transaction open, and writes in one short
transaction only if the row is still as it read it
(``assurance.decision.recompute_decision_read_first``); otherwise it reads again, a fixed
number of times, and leaves the decision held.

How the long recompute is made: the read of the inputs
(``assurance.decision._read_inputs_once``) is held on a gate, as
``test_a_hung_recompute_never_holds_a_take_down.py`` does. Every stop is then made with
the request connection's ``busy_timeout`` at 0: a statement of the stop that would have
waited on the write lock fails at once instead, so a stop that answers proves none of its
own statements waited on it -- not merely that the wait was short this time.
"""

from __future__ import annotations

import threading
import time
import uuid

import pytest
from django.db import connection

from assurance import decision as decision_module
from assurance import views
from assurance.decision import UNRECOMPUTED_PREFIX, hold_unrecomputed, recompute_decision
from assurance.models import AssuranceClaim, Deployment
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _claim as _another_claim
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _ready_with_footings, _take_down
from tests.test_a_hung_recompute_never_holds_a_take_down import (
    HANG,
    LANDS_WITHIN,
    READY_FAMILY,
    _Gate,
    _held,
    _join_workers,
    _stored,
    _warm,
    _workers,
)
from tests.test_a_supersede_never_holds_back_a_stop import _prepared_stops
from tests.test_no_control_holds_back_a_stop import STOP_LATENCY_BOUND, _admin
from tests.test_no_control_holds_back_a_stop import configure, rates  # noqa: F401 - fixtures, used by name

pytestmark = pytest.mark.django_db(transaction=True)

Status = AssuranceClaim.ClaimStatus


class _NoLockWait:
    """The request connection with SQLite's busy timeout at 0 for the block, and every
    statement it runs recorded with how long it took: a statement that needs the write
    lock while another connection holds it raises at once rather than waiting."""

    def __init__(self):
        self.statements: list = []

    def _record(self, execute, sql, params, many, context):
        began = time.monotonic()
        try:
            return execute(sql, params, many, context)
        finally:
            self.statements.append((" ".join(str(sql).split())[:80], round(time.monotonic() - began, 4)))

    def __enter__(self):
        connection.ensure_connection()
        with connection.cursor() as cursor:
            cursor.execute("PRAGMA busy_timeout")
            self.before = cursor.fetchone()[0]
            cursor.execute("PRAGMA busy_timeout = 0")
        self.wrapper = connection.execute_wrapper(self._record)
        self.wrapper.__enter__()
        return self

    def __exit__(self, *exc):
        self.wrapper.__exit__(*exc)
        with connection.cursor() as cursor:
            cursor.execute(f"PRAGMA busy_timeout = {int(self.before):d}")
        return False


@pytest.mark.usefixtures("rates")
def test_every_stop_made_while_a_take_downs_recompute_runs_answers_without_waiting_on_its_lock(monkeypatch):
    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    # Every stop's route served once first, so the bound measures the stop and not this
    # process's first request of it.
    for _name, served, make in _prepared_stops(_admin()):
        assert make().status_code == served
    stops = _prepared_stops(_admin())
    gate = _Gate(monkeypatch)
    try:
        answer, _sqls = _take_down(dep, claim, Status.REVOKED)
        assert answer.status_code == 200, answer.content
        assert gate.reached.wait(LANDS_WITHIN), "the recompute after the take-down never started"
        made = []
        for name, served, make in stops:
            # The take-down's recompute is still running, held in its read of the inputs.
            assert _workers() and not gate.released.is_set()
            with _NoLockWait() as seen:
                began = time.monotonic()
                try:
                    response = make()
                    code = response.status_code
                except Exception as exc:  # noqa: BLE001 - reported by the assertion below
                    code = f"{type(exc).__name__}: {exc}"
                took = time.monotonic() - began
            made.append((name, code, served, round(took, 3), seen.statements))
    finally:
        gate.release()
        _join_workers()
    # Every stop answered as it serves, none of its statements waiting on the write lock
    # the recompute would have held (busy_timeout 0 would have failed it), in its bound.
    wrong = [(name, code, statements) for name, code, served, _took, statements in made if code != served]
    assert wrong == [], f"stops that met the write lock of a take-down's running recompute: {wrong}"
    slow = [(name, took) for name, _code, _served, took, _statements in made if took > STOP_LATENCY_BOUND]
    assert slow == [], f"stops made while a take-down's recompute ran took longer than {STOP_LATENCY_BOUND}s: {slow}"
    # And the recompute, released, landed: no longer held, and what a recompute computes.
    row = _stored(dep)
    assert not _held(row), row
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]


def test_a_write_between_the_recomputes_read_and_its_write_is_not_overwritten(monkeypatch):
    """A second take-down of the same deployment lands while the first one's recompute is
    reading: that recompute's write is refused (the row names another hold's token), it
    reads again, and the decision it lands is computed from both take-downs."""
    dep, first = _ready_with_footings()
    second = _another_claim(dep, 10)
    _warm(dep, first)
    outcomes = []
    real = decision_module.recompute_decision

    def watched(deployment, **kwargs):
        try:
            decided = real(deployment, **kwargs)
        except decision_module.DecisionMovedWhileRead:
            outcomes.append("moved")
            raise
        if kwargs.get("read_first") is not None:
            outcomes.append("written")
        return decided

    monkeypatch.setattr(decision_module, "recompute_decision", watched)
    gate = _Gate(monkeypatch)
    try:
        answer, _sqls = _take_down(dep, first, Status.REVOKED)
        assert answer.status_code == 200, answer.content
        assert gate.reached.wait(LANDS_WITHIN)
        answer, _sqls = _take_down(dep, second, Status.CONTRADICTED)
        assert answer.status_code == 200, answer.content
        assert answer.json()["decision"] not in READY_FAMILY
    finally:
        gate.release()
        _join_workers()
    assert outcomes[:2] == ["moved", "written"], outcomes
    row = _stored(dep)
    assert not _held(row), row
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]
    # Read from both take-downs: the contradiction's cap stands.
    assert row["decision"] not in READY_FAMILY, row


def test_a_recompute_whose_row_keeps_moving_leaves_the_decision_held_never_ready(monkeypatch, caplog):
    """Every read is followed by another hold of the row before the recompute can write:
    after ``RECOMPUTE_READ_ROUNDS`` reads it stops, and the decision is left held -- never
    READY, never better than it stood -- and says so in the log. The first publishing
    read then recomputes it."""
    from rest_framework.test import APIClient

    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    real = decision_module._read_inputs_once
    reads = []

    def moved_while_read(locked, keyring):
        parts = real(locked, keyring)
        reads.append(locked.pk)
        # Another hold lands between this read and its write: a token of its own.
        hold_unrecomputed(Deployment.objects.get(pk=locked.pk), reason=f"elsewhere#{uuid.uuid4().hex[:16]}")
        return parts

    monkeypatch.setattr(decision_module, "_read_inputs_once", moved_while_read)
    caplog.set_level("WARNING", logger="assurance.decision")
    answer, _sqls = _take_down(dep, claim, Status.REVOKED)
    assert answer.status_code == 200, answer.content
    _join_workers()
    monkeypatch.setattr(decision_module, "_read_inputs_once", real)
    assert reads == [dep.pk] * views.RECOMPUTE_READ_ROUNDS, reads
    row = _stored(dep)
    assert _held(row) and row["decision"] not in READY_FAMILY, row
    assert row["decision_policy"].startswith(f"{UNRECOMPUTED_PREFIX}elsewhere#"), row
    assert any("left held" in message for message in caplog.messages), caplog.messages
    client = APIClient()
    client.force_authenticate(user=dep.owner)
    assert client.get(f"/api/assurance/deployments/{dep.uuid}/").status_code == 200
    row = _stored(dep)
    assert not _held(row), row


def test_the_recompute_after_a_take_down_holds_no_write_transaction_while_it_reads(monkeypatch):
    """While the recompute reads its inputs, its connection has no transaction open --
    so no write lock -- and the take-down's hold is what the row holds."""
    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    real = decision_module._read_inputs_once
    seen = []

    def reading(locked, keyring):
        seen.append((threading.current_thread().name, connection.in_atomic_block))
        return real(locked, keyring)

    monkeypatch.setattr(decision_module, "_read_inputs_once", reading)
    answer, _sqls = _take_down(dep, claim, Status.CONTRADICTED)
    assert answer.status_code == 200, answer.content
    _join_workers(HANG)
    assert seen and all(seen_ == (views.TAKE_DOWN_RECOMPUTE_THREAD, False) for seen_ in seen), seen
    row = _stored(dep)
    assert not _held(row) and row["decision"] not in READY_FAMILY, row
