"""No stop waits on ANY recompute of the decision that runs outside a write (the SAFETY
RULE; bundle 6, piece 1).

Bundle 4 and 5 built the read-first form for a held decision
(``assurance.decision.recompute_decision_read_first``): every input read with NO write
transaction open, then one short compare-and-swap write on the decision columns. The
other callers that recompute outside any write still read every input inside the
recompute's own transaction (``recompute_decision``: BEGIN IMMEDIATE, the row lock, then
the read) -- on SQLite the whole database's write lock -- so every stop made meanwhile
waited in its own BEGIN for the whole read:

- a publishing read of a decision another writer left (``current_decision``, through
  ``_bring_current_after_another_writer``);
- a publishing read after an accepted risk lapsed (``current_decision``);
- a publishing read after the outcome keyring changed (``current_decision``);
- the recompute route, asked for no pause (``DeploymentViewSet.recompute``);
- ``manage.py recompute_chain_decisions``;
- the post-migrate receiver, for a decision never stamped with a keyring;
- the post-migrate receiver, for a decision stamped under other rules, and the claim
  it makes first (``_claim_for_this_release``);
- the after-commit backstop every write of a decision input schedules
  (``refresh_stored_decisions``), and its claim on another writer's decision.

Each now reads first too. A row that is not held is not held for it: a token of the
recompute's own is placed in its policy column, its decision left where it stands
(``recompute_decision(mark=...)``), and the write is made only if the row still names
it; every other write of the decision columns rewrites that column, so a write that
lands between the read and the write -- even one that leaves the decision where it
stood -- is seen.

How the long recompute is made: the read of the inputs (``_read_inputs_once``) is held
on a gate on a thread of its own, as the held-decision tests do, and every stop is made
with the request connection's ``busy_timeout`` at 0, so a stop that answers proves none
of its statements waited on the write lock.
"""

from __future__ import annotations

import threading
import time
from datetime import timedelta

import pytest
from django.apps import apps
from django.core.management import call_command
from django.db import connection
from django.utils import timezone
from rest_framework.test import APIClient

from assurance import decision as decision_module
from assurance import signals
from assurance.composition import HELD
from assurance.decision import recompute_decision, refresh_stored_decisions
from assurance.models import AssuranceClaim, Deployment, WorkflowChainOutcome
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _ready_with_footings, _take_down
from tests.test_a_hung_recompute_never_holds_a_take_down import HANG, LANDS_WITHIN, _Gate, _held, _publish, _stored, _warm
from tests.test_a_supersede_never_holds_back_a_stop import _prepared_stops
from tests.test_no_control_holds_back_a_stop import STOP_LATENCY_BOUND, _admin
from tests.test_no_control_holds_back_a_stop import configure, rates  # noqa: F401 - fixtures, used by name
from tests.test_no_stop_waits_on_a_take_downs_recompute import _NoLockWait

pytestmark = pytest.mark.django_db(transaction=True)

Status = AssuranceClaim.ClaimStatus


def _with_a_chain(dep):
    WorkflowChainOutcome.objects.create(
        deployment=dep, workflow="silent", status=HELD, observed_at=timezone.now() - timedelta(minutes=5)
    )
    recompute_decision(Deployment.objects.get(pk=dep.pk))


def _another_writers(dep):
    """The decision as the release before leaves it: no stamp of this release's."""
    Deployment.objects.filter(pk=dep.pk).update(decision_policy="")


def _lapsed(dep):
    """An acceptance the stored decision stood on, lapsed."""
    Deployment.objects.filter(pk=dep.pk).update(decision_valid_until=timezone.now() - timedelta(minutes=1))


def _another_keyring(dep):
    """A decision stamped under a keyring that is no longer the one in force."""
    _with_a_chain(dep)
    Deployment.objects.filter(pk=dep.pk).update(decision_keyring="~" + "0" * 63)


def _never_keyed(dep):
    """A decision never stamped with a keyring (the post-migrate receiver's own rows)."""
    _with_a_chain(dep)
    Deployment.objects.filter(pk=dep.pk).update(decision_keyring=None)


def _read(dep):
    answer = _publish(dep)
    assert answer.status_code == 200, answer.content[:300]
    return answer.json()["decision"]


def _route(dep):
    client = APIClient()
    client.force_authenticate(user=_admin())
    answer = client.post(f"/api/assurance/deployments/{dep.uuid}/recompute/", {}, format="json")
    assert answer.status_code == 200, answer.content[:300]
    return answer.json()["decision"]


def _command(dep):
    call_command("recompute_chain_decisions", stdout=open("/dev/null", "w"))  # noqa: SIM115 - closed with the thread


def _receiver(dep):
    signals.recompute_decisions_computed_under_another_rule(
        sender=apps.get_app_config("assurance"), using="default", apps=None
    )


def _backstop(dep):
    """What every write of a decision input schedules for after its commit."""
    refresh_stored_decisions([dep.pk])


#: (name, what makes the caller recompute, the caller)
CALLERS = [
    ("a read of another writer's decision", _another_writers, _read),
    ("a read after an acceptance lapsed", _lapsed, _read),
    ("a read after the keyring changed", _another_keyring, _read),
    ("the recompute route, no pause asked", lambda dep: None, _route),
    ("recompute_chain_decisions", _with_a_chain, _command),
    ("the post-migrate receiver", _never_keyed, _receiver),
    ("the post-migrate receiver, a decision stamped under other rules", _another_writers, _receiver),
    ("the after-commit backstop", lambda dep: None, _backstop),
    ("the after-commit backstop, another writer's decision", _another_writers, _backstop),
]


def _running(caller, dep):
    """``caller(dep)`` on a thread of its own: (thread, out)."""
    out = {}

    def run():
        try:
            out["answer"] = caller(dep)
        except Exception as exc:  # noqa: BLE001 - reported by the test
            out["error"] = exc
        finally:
            connection.close()

    thread = threading.Thread(target=run, name="a-recompute", daemon=True)
    thread.start()
    return thread, out


def _settled(dep):
    """The decision as stored, once nothing is held: what a recompute under the lock
    computes from the same inputs -- no decision value moved by reading first."""
    row = _stored(dep)
    assert not _held(row), row
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]
    return row


@pytest.mark.usefixtures("rates")
@pytest.mark.parametrize("name,setup,caller", CALLERS, ids=[name for name, _s, _c in CALLERS])
def test_every_stop_made_while_a_recompute_reads_answers_without_waiting_on_its_lock(monkeypatch, name, setup, caller):
    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    for _name, served, make in _prepared_stops(_admin()):
        assert make().status_code == served
    stops = _prepared_stops(_admin())
    setup(dep)
    gate = _Gate(monkeypatch)
    worker, out = _running(caller, dep)
    made = []
    try:
        assert gate.reached.wait(LANDS_WITHIN), f"{name} never read the decision's inputs"
        for stop, served, make in stops:
            assert worker.is_alive() and not gate.released.is_set()
            with _NoLockWait() as seen:
                began = time.monotonic()
                try:
                    code = make().status_code
                except Exception as exc:  # noqa: BLE001 - reported by the assertion below
                    code = f"{type(exc).__name__}: {exc}"
                took = time.monotonic() - began
            made.append((stop, code, served, round(took, 3), seen.statements))
    finally:
        gate.release()
        worker.join(HANG)
    wrong = [(stop, code, statements) for stop, code, served, _took, statements in made if code != served]
    assert wrong == [], f"stops that met the write lock of {name}: {wrong}"
    slow = [(stop, took) for stop, _code, _served, took, _statements in made if took > STOP_LATENCY_BOUND]
    assert slow == [], f"stops made while {name} read took longer than {STOP_LATENCY_BOUND}s: {slow}"
    assert not worker.is_alive() and "error" not in out, out
    row = _settled(dep)
    if out.get("answer") is not None:
        assert out["answer"] == row["decision"], (out, row)


@pytest.mark.parametrize("name,setup,caller", CALLERS, ids=[name for name, _s, _c in CALLERS])
def test_every_such_recompute_holds_no_transaction_while_it_reads(monkeypatch, name, setup, caller):
    dep, _claim = _ready_with_footings()
    setup(dep)
    real = decision_module._read_inputs_once
    seen = []

    def reading(locked, keyring):
        if locked.pk == dep.pk:
            seen.append(connection.in_atomic_block)
        return real(locked, keyring)

    monkeypatch.setattr(decision_module, "_read_inputs_once", reading)
    caller(dep)
    assert seen and not any(seen), (name, seen)
    _settled(dep)


def _watched(monkeypatch):
    outcomes = []
    real = decision_module.recompute_decision

    def watched(deployment, **kwargs):
        try:
            decided = real(deployment, **kwargs)
        except decision_module.DecisionMovedWhileRead:
            if kwargs.get("mark") is None:
                outcomes.append("moved")
            raise
        if kwargs.get("read_first") is not None and kwargs.get("mark") is None:
            outcomes.append("written")
        return decided

    monkeypatch.setattr(decision_module, "recompute_decision", watched)
    return outcomes


def test_a_take_down_landing_while_a_read_recomputes_is_not_overwritten(monkeypatch):
    """A claim is revoked while a publishing read recomputes another writer's decision:
    the read's write is refused (the row names the take-down's hold), it reads again,
    and the decision it lands is computed from the revoke."""
    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    _another_writers(dep)
    outcomes = _watched(monkeypatch)
    gate = _Gate(monkeypatch)
    worker, out = _running(_read, dep)
    try:
        assert gate.reached.wait(LANDS_WITHIN)
        answer, _sqls = _take_down(dep, claim, Status.REVOKED)
        assert answer.status_code == 200, answer.content
    finally:
        gate.release()
        worker.join(HANG)
    assert "error" not in out, out
    assert outcomes[:2] == ["moved", "written"], outcomes
    row = _settled(dep)
    assert out["answer"] == row["decision"]


def test_a_recompute_that_lands_while_a_read_recomputes_is_not_written_over(monkeypatch):
    """A recompute under the lock lands while a publishing read is reading -- one that
    leaves every decision column as it found it but the token: the read does not write
    over it (the token it placed is gone), and serves what was landed."""
    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    _lapsed(dep)
    outcomes = _watched(monkeypatch)
    gate = _WorkerGate(monkeypatch)
    worker, out = _running(_read, dep)
    try:
        assert gate.reached.wait(LANDS_WITHIN)
        landed = threading.Thread(target=_landing, args=(dep,), daemon=True)
        landed.start()
        landed.join(LANDS_WITHIN)
        assert not landed.is_alive(), "the recompute under the lock waited on the read"
    finally:
        gate.release()
        worker.join(HANG)
    assert "error" not in out, out
    assert outcomes[:1] == ["moved"] and "written" not in outcomes, outcomes
    row = _settled(dep)
    assert out["answer"] == row["decision"]


class _WorkerGate:
    """Holds the read of the inputs made on the recompute's own thread
    (:func:`_running`) until ``release()``, or :data:`HANG` seconds; every other
    thread's read passes."""

    def __init__(self, monkeypatch):
        self.reached, self.released = threading.Event(), threading.Event()
        real = decision_module._read_inputs_once

        def held(locked, keyring):
            if threading.current_thread().name == "a-recompute":
                self.reached.set()
                self.released.wait(HANG)
            return real(locked, keyring)

        monkeypatch.setattr(decision_module, "_read_inputs_once", held)

    def release(self):
        self.released.set()


def _landing(dep):
    """A recompute that reads every input under the lock, on a thread of its own."""
    try:
        recompute_decision(Deployment.objects.get(pk=dep.pk))
    finally:
        connection.close()


class _SecondReadGate(_WorkerGate):
    """Holds the recompute's own thread at its SECOND read of the inputs: the refresh's,
    after the claim it made first read its own."""

    def __init__(self, monkeypatch):
        self.reached, self.released = threading.Event(), threading.Event()
        real = decision_module._read_inputs_once
        reads = []

        def held(locked, keyring):
            if threading.current_thread().name == "a-recompute":
                reads.append(1)
                if len(reads) == 2:
                    self.reached.set()
                    self.released.wait(HANG)
            return real(locked, keyring)

        monkeypatch.setattr(decision_module, "_read_inputs_once", held)


def test_a_recompute_landing_while_a_refresh_reads_after_its_claim_leaves_the_decision_recognisable(monkeypatch):
    """The refresh of another writer's decision claims it, reads its watches, then reads
    its inputs with no write transaction open. A recompute under the lock lands during
    that read: it does not wait, the refresh does not write over it, and the claim it
    took away is not read as standing, so nothing stamps the decision as brought
    current. It is left for the next publishing read."""
    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    _another_writers(dep)
    outcomes = _watched(monkeypatch)
    gate = _SecondReadGate(monkeypatch)
    worker, out = _running(_backstop, dep)
    try:
        assert gate.reached.wait(LANDS_WITHIN), "the refresh never read the decision's inputs after its claim"
        landed = threading.Thread(target=_landing, args=(dep,), daemon=True)
        landed.start()
        landed.join(LANDS_WITHIN)
        assert not landed.is_alive(), "the recompute under the lock waited on the refresh's read"
    finally:
        gate.release()
        worker.join(HANG)
    assert "error" not in out, out
    assert "moved" in outcomes, outcomes
    row = Deployment.objects.get(pk=dep.pk)
    assert not decision_module.stamped_in_force(row), row.decision_policy
    assert not _held(_stored(dep)), _stored(dep)


def test_a_refresh_read_first_brings_a_decision_current_only_while_its_claim_stands():
    """``after_claim`` read first: with the claim still in the row when the read's token
    takes its place, the refresh stamps the decision as brought current. With any
    recompute landed between the claim and the read, the claim is gone and the decision
    is left recognisable, as the recompute under the lock leaves it."""
    standing, _claim = _ready_with_footings()
    _another_writers(standing)
    token = decision_module._claim_for_this_release(Deployment.objects.get(pk=standing.pk))
    assert token is not None and _stored(standing)["decision_policy"] == token
    decision_module.recompute_decision_read_first(
        Deployment.objects.get(pk=standing.pk), hold=False, brought_current=True, after_claim=token
    )
    assert decision_module.stamped_in_force(Deployment.objects.get(pk=standing.pk))

    taken, _claim = _ready_with_footings()
    _another_writers(taken)
    token = decision_module._claim_for_this_release(Deployment.objects.get(pk=taken.pk))
    recompute_decision(Deployment.objects.get(pk=taken.pk))  # lands after the claim
    assert _stored(taken)["decision_policy"] != token
    decision_module.recompute_decision_read_first(
        Deployment.objects.get(pk=taken.pk), hold=False, brought_current=True, after_claim=token
    )
    row = Deployment.objects.get(pk=taken.pk)
    assert not decision_module.stamped_in_force(row), row.decision_policy
    assert not _held(_stored(taken))
