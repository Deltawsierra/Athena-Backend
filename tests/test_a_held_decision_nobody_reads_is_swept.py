"""A decision held ``unrecomputed:`` that nobody reads is recomputed by a bounded sweep, and
no stop waits on that sweep (#249's finding 4; the SAFETY RULE).

A take-down holds its deployment's decision and starts no recompute: the first publishing
read recomputes it (``assurance.decision.current_decision``). Where nobody reads it -- the
process stopped before anyone did -- it stayed held. The sweep
(``assurance.decision.sweep_held_decisions``; ``manage.py recompute_held_decisions``)
recomputes each held row through ``recompute_decision_read_first``: every input read with no
write transaction open, then one short compare-and-swap write.

* a held row nobody reads is recomputed, exactly as a recompute of it would decide;
* the sweep is bounded by rows and by time, and says when it left rows for the next one;
* every stop made while the sweep's recompute is held in its read answers, in its bound,
  with SQLite's busy timeout at 0 on the request's connection: none of its statements
  waited on a lock the sweep held;
* a row a stop moves while the sweep reads it is not written back over: the sweep's write is
  refused, it reads again, and the decision reads both;
* a row the sweep cannot recompute stays held, never READY, and the sweep goes on;
* it runs only from its command: never at import, never in a request, never inside a
  transaction.

On master every test here fails: there is no sweep.
"""

from __future__ import annotations

import ast
import threading
import time
from io import StringIO
from pathlib import Path

import pytest
from django.core.management import call_command
from django.db import DatabaseError, connection, transaction

from assurance import decision as decision_module
from assurance.decision import (
    SWEEP_LEFT_FOR_ITS_READ,
    SweepInTransaction,
    hold_unrecomputed,
    recompute_decision,
    sweep_held_decisions,
)
from assurance.models import AssuranceClaim, Deployment, LatentCondition
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _claim as _another_claim
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _ready_with_footings, _take_down
from tests.test_a_hung_recompute_never_holds_a_take_down import (
    HANG,
    LANDS_WITHIN,
    READY_FAMILY,
    _Gate,
    _held,
    _stored,
    _warm,
)
from tests.test_a_supersede_never_holds_back_a_stop import _prepared_stops
from tests.test_no_control_holds_back_a_stop import STOP_LATENCY_BOUND, _admin
from tests.test_no_control_holds_back_a_stop import configure, rates  # noqa: F401 - fixtures, used by name
from tests.test_no_stop_waits_on_a_take_downs_recompute import _NoLockWait

pytestmark = pytest.mark.django_db(transaction=True)

Status = AssuranceClaim.ClaimStatus
REPO = Path(__file__).resolve().parent.parent


def _held_by_a_take_down(stop=Status.REVOKED):
    """A deployment whose decision a take-down left held, and nobody has read since."""
    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    answer, _sqls = _take_down(dep, claim, stop)
    assert answer.status_code == 200, answer.content
    assert _held(_stored(dep))
    return dep, claim


def _sweeping(**kwargs):
    """The sweep on a thread of its own: (thread, out)."""
    out = {}

    def sweep():
        try:
            out["swept"] = sweep_held_decisions(**kwargs)
        except Exception as exc:  # noqa: BLE001 - reported by the test
            out["error"] = exc
        finally:
            connection.close()

    thread = threading.Thread(target=sweep, name="the-held-decision-sweep", daemon=True)
    thread.start()
    return thread, out


def test_a_held_row_nobody_reads_is_recomputed_by_the_sweep():
    dep, _claim = _held_by_a_take_down()
    swept = sweep_held_decisions()
    assert swept.recomputed == (dep.pk,) and swept.left_held == () and swept.more is False
    row = _stored(dep)
    assert not _held(row), row
    # Exactly what a recompute of it decides.
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]
    # Nothing is held any more, so a second sweep does nothing.
    assert sweep_held_decisions().recomputed == ()


def test_the_sweep_is_bounded_by_rows_and_by_time_and_says_what_it_left():
    deps = [_held_by_a_take_down()[0] for _ in range(3)]
    first = sweep_held_decisions(rows=2)
    assert first.recomputed == tuple(sorted(d.pk for d in deps)[:2]) and first.more is True
    assert _held(_stored(max(deps, key=lambda d: d.pk)))
    ticks = iter([0.0, 0.0, 61.0, 61.0])
    for dep in deps[:2]:
        hold_unrecomputed(Deployment.objects.get(pk=dep.pk), reason="again#0123456789abcdef")
    timed = sweep_held_decisions(seconds=60.0, clock=lambda: next(ticks))
    assert len(timed.recomputed) == 1 and timed.more is True
    assert sum(_held(_stored(d)) for d in deps) == 2


@pytest.mark.usefixtures("rates")
def test_every_stop_made_while_the_sweep_reads_answers_without_waiting_on_it(monkeypatch):
    dep, _claim = _held_by_a_take_down()
    for _name, served, make in _prepared_stops(_admin()):
        assert make().status_code == served
    stops = _prepared_stops(_admin())
    gate = _Gate(monkeypatch)
    sweeper, out = _sweeping()
    made = []
    try:
        assert gate.reached.wait(LANDS_WITHIN), "the sweep never recomputed the held row"
        for name, served, make in stops:
            assert sweeper.is_alive() and not gate.released.is_set()
            with _NoLockWait() as seen:
                began = time.monotonic()
                try:
                    code = make().status_code
                except Exception as exc:  # noqa: BLE001 - reported by the assertion below
                    code = f"{type(exc).__name__}: {exc}"
                took = time.monotonic() - began
            made.append((name, code, served, round(took, 3), seen.statements))
    finally:
        gate.release()
        sweeper.join(HANG)
    wrong = [(name, code, statements) for name, code, served, _took, statements in made if code != served]
    assert wrong == [], f"stops that met a lock of the running sweep: {wrong}"
    slow = [(name, took) for name, _code, _served, took, _statements in made if took > STOP_LATENCY_BOUND]
    assert slow == [], f"stops made while the sweep read took longer than {STOP_LATENCY_BOUND}s: {slow}"
    assert "error" not in out, out
    # Released, the sweep's recompute landed, or the row it read had moved and it is left
    # held: never a decision a recompute of the row as it stands would not give.
    row = _stored(dep)
    assert _held(row) or recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"], row


def test_a_take_down_while_the_sweep_reads_is_not_written_over(monkeypatch):
    dep, first = _ready_with_footings()
    second = _another_claim(dep, 10)
    _warm(dep, first)
    answer, _sqls = _take_down(dep, first, Status.REVOKED)
    assert answer.status_code == 200, answer.content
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
    sweeper, out = _sweeping()
    try:
        assert gate.reached.wait(LANDS_WITHIN)
        answer, _sqls = _take_down(dep, second, Status.CONTRADICTED)
        assert answer.status_code == 200, answer.content
    finally:
        gate.release()
        sweeper.join(HANG)
    assert "error" not in out and out["swept"].recomputed == (dep.pk,), out
    assert outcomes[:2] == ["moved", "written"], outcomes
    row = _stored(dep)
    assert not _held(row) and row["decision"] not in READY_FAMILY, row
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]


def test_a_row_the_sweep_cannot_recompute_stays_held_and_the_rest_are_swept(monkeypatch):
    broken, _ = _held_by_a_take_down()
    fine, _ = _held_by_a_take_down(Status.CONTRADICTED)
    real = decision_module._read_inputs_once

    def faulty(locked, keyring):
        if locked.pk == broken.pk:
            raise DatabaseError("no such table: assurance_claimfooting")
        return real(locked, keyring)

    monkeypatch.setattr(decision_module, "_read_inputs_once", faulty)
    swept = sweep_held_decisions()
    assert swept.recomputed == (fine.pk,), swept
    ((pk, why),) = swept.left_held
    assert pk == broken.pk and "left held" in why, swept
    row = _stored(broken)
    assert _held(row) and row["decision"] not in READY_FAMILY, row
    assert not _held(_stored(fine))


def test_a_held_row_with_a_live_watch_is_left_for_its_first_publishing_read(monkeypatch):
    dep, _claim = _held_by_a_take_down()
    monkeypatch.setattr(
        LatentCondition.objects,
        "filter",
        lambda **kw: type("Live", (), {"exists": staticmethod(lambda: kw.get("deployment_id") == dep.pk)})(),
    )
    swept = sweep_held_decisions()
    assert swept.recomputed == () and swept.left_held == ((dep.pk, SWEEP_LEFT_FOR_ITS_READ),)
    assert _held(_stored(dep))


def test_the_sweep_is_refused_inside_a_transaction_and_reads_nothing():
    dep, _claim = _held_by_a_take_down()
    with pytest.raises(SweepInTransaction), transaction.atomic():
        sweep_held_decisions()
    assert _held(_stored(dep))


def test_the_command_sweeps_and_says_what_it_did():
    dep, _claim = _held_by_a_take_down()
    out = StringIO()
    call_command("recompute_held_decisions", "--rows", "5", "--seconds", "30", stdout=out)
    assert "recomputed 1 held decision(s); 0 left held" in out.getvalue()
    assert not _held(_stored(dep))


def test_the_sweep_is_called_from_its_command_alone():
    """Never at import, never in a request: the one caller of ``sweep_held_decisions`` in the
    product is the management command (an AST walk of every module but the tests)."""
    callers = []
    # The application packages only: no settings module is read, and config/ is not walked.
    packages = ("accounts", "ai_engine", "assurance", "audit", "claimsfile", "detection", "failsafe", "idempotency",
                "pentest", "safety")
    for path in (p for package in packages for p in sorted((REPO / package).rglob("*.py"))):
        parts = path.relative_to(REPO).parts
        if "migrations" in parts or "settings" in path.name.lower():
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                if name == "sweep_held_decisions":
                    callers.append(str(path.relative_to(REPO)))
    assert callers == ["assurance/management/commands/recompute_held_decisions.py"], callers
