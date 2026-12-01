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


def _requests_wrapped(monkeypatch, wrapped):
    """Requests wrapped in a transaction, as ATOMIC_REQUESTS would: Django reads it, per
    request, from ``connections.settings`` (``BaseHandler.make_view_atomic``), which is
    set here in memory; no settings file is read."""
    from django.db import connections

    monkeypatch.setitem(connections.settings["default"], "ATOMIC_REQUESTS", wrapped)


@pytest.mark.parametrize("wrapped", [False, True], ids=["requests-unwrapped", "requests-wrapped"])
@pytest.mark.parametrize("stop", STOPS)
def test_a_take_down_is_answered_in_its_bound_while_its_recompute_hangs(monkeypatch, stop, wrapped):
    _requests_wrapped(monkeypatch, wrapped)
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
        # The answer does not wait for the recompute (TAKE_DOWN_RECOMPUTE_WAIT_S is 0): it
        # starts after the answer, and reaches its read and hangs there.
        assert gate.reached.wait(LANDS_WITHIN), "the recompute after the take-down never started"
        assert _held(_stored(dep)), "the decision was not held while its recompute hung"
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


# ------------------------------------------------------------- every reader of a held decision


def test_a_held_decision_is_read_as_not_ready_by_every_reader():
    """Each reader of the stored decision, given one held pending its recompute (the
    take-down's hold, on a READY deployment):

    - the raw column (the claims ``assessment``, the dispatch fence's
      ``deployment.decision`` in ``dispatch.py``): the held value, never READY and never
      the READY it held;
    - the transition log (``revision.decision_in_force``): the hold, recorded as the
      decision's own move;
    - every publishing read -- the deployment serializer, the executive summary, the
      operational roll-up, decision-support, the receipt, the bundle, the incident pack,
      the dispatch's ``current_decision`` -- goes through ``decision.current_decision``,
      which recomputes a row whose policy column is not a stamp: the decision it serves
      is the one recomputed now, never the held value served as current and never the
      READY from before it."""
    from assurance.decision import hold_unrecomputed
    from assurance.revision import decision_in_force
    from assurance.views import PENDING_RECOMPUTE

    dep, _claim = _ready_with_footings()
    held = hold_unrecomputed(Deployment.objects.get(pk=dep.pk), reason=PENDING_RECOMPUTE)
    assert held not in READY_FAMILY
    row = Deployment.objects.get(pk=dep.pk)
    assert row.decision == held and _held(_stored(dep))
    assert decision_in_force(row).decision == held
    client = APIClient()
    client.force_authenticate(user=dep.owner)
    routes = {
        "": lambda body: body["decision"],
        "executive-summary/": lambda body: body["decision"]["decision"],
        "operational-assurance/": lambda body: body["decision"]["decision"],
        "decision-support/": lambda body: body["decision"],
    }
    for route, decision_of in routes.items():
        hold_unrecomputed(Deployment.objects.get(pk=dep.pk), reason=PENDING_RECOMPUTE)
        assert _held(_stored(dep))
        answer = client.get(f"/api/assurance/deployments/{dep.uuid}/{route}")
        assert answer.status_code == 200, (route, answer.content[:300])
        # Recomputed by the read: no longer held, and what it served is the stored one.
        row = _stored(dep)
        assert not _held(row), (route, row)
        assert decision_of(answer.json()) == row["decision"], route
        assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"], route


# ------------------------------------------------------------- a recompute that never finishes


def test_a_recompute_killed_before_it_writes_leaves_the_decision_held_and_the_next_read_recomputes_it(monkeypatch):
    """The thread dies (a worker recycled, a process killed: here the recompute ends the
    thread before it writes). The decision stays held -- never READY -- and nothing is
    left waiting on the thread: the first publishing read recomputes it
    (``decision.current_decision``, which recomputes a row whose policy column is not a
    stamp)."""
    from assurance import views

    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    real, real_read_first = views.recompute_decision, views.recompute_decision_read_first

    def killed(deployment, **kwargs):
        raise SystemExit("the worker was recycled")

    # Both writers the recompute after a take-down may call: the read-first one it
    # calls, and the locked one.
    monkeypatch.setattr(views, "recompute_decision", killed)
    monkeypatch.setattr(views, "recompute_decision_read_first", killed)
    answer, _sqls = _take_down(dep, claim, Status.CONTRADICTED)
    _join_workers()
    monkeypatch.setattr(views, "recompute_decision", real)
    monkeypatch.setattr(views, "recompute_decision_read_first", real_read_first)
    assert answer.status_code == 200, answer.content
    assert answer.json()["decision_recomputed"] is False
    row = _stored(dep)
    assert _held(row) and row["decision"] not in READY_FAMILY, row
    assert views._RECOMPUTING == {}, "a dead recompute was left behind"
    client = APIClient()
    client.force_authenticate(user=dep.owner)
    assert client.get(f"/api/assurance/deployments/{dep.uuid}/").status_code == 200
    row = _stored(dep)
    assert not _held(row), row
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]


# ------------------------------------------------------------- many take-downs at once


def test_fifty_take_downs_of_one_deployment_start_one_recompute_thread(monkeypatch):
    """Fifty take-downs while the first recompute is held start one thread, and at most
    one more recompute is owed: it reads the latest state, every take-down's."""
    from assurance import views
    from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _claim

    dep, first = _ready_with_footings()
    claims = [first] + [_claim(dep, n) for n in range(10, 59)]
    _warm(dep, first)
    real = views.recompute_decision_read_first
    calls, gate, most = [], threading.Event(), [0]

    def gated(deployment, **kwargs):
        calls.append(deployment.pk)
        # Held before its transaction opens, so it holds no lock the take-downs need.
        gate.wait(HANG)
        return real(deployment, **kwargs)

    monkeypatch.setattr(views, "recompute_decision_read_first", gated)
    answers = []
    try:
        for claim in claims:
            answer, _sqls = _take_down(dep, claim, Status.REVOKED)
            answers.append(answer)
            most[0] = max(most[0], len(_workers()))
        assert len(calls) == 1, f"{len(calls)} recomputes ran while the first was held"
    finally:
        gate.set()
        _join_workers()
    assert most[0] == 1, f"{most[0]} recompute threads at once"
    assert len(calls) == 2, f"{len(calls)} recomputes for fifty take-downs"
    assert all(answer.status_code == 200 for answer in answers)
    assert all(answer.json()["decision_pending_recompute"] is True for answer in answers)
    assert AssuranceClaim.objects.filter(pk__in=[c.pk for c in claims], status=Status.REVOKED).count() == 50
    row = _stored(dep)
    assert not _held(row), row
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]


# ------------------------------------------------------------- inside a caller's own transaction


def test_the_route_commits_its_take_down_first_whether_requests_are_wrapped_or_not(monkeypatch):
    """The transition route is marked so no request transaction wraps it
    (``assurance.urls.NON_ATOMIC_STOP_ROUTES``): with requests wrapped, the take-down and
    its hold have committed -- seen from another connection -- while the recompute
    after them is still held."""
    from assurance import views

    _requests_wrapped(monkeypatch, True)
    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    real, gate, seen = views.recompute_decision_read_first, threading.Event(), {}

    def gated(deployment, **kwargs):
        def read():
            try:
                seen["claim"] = AssuranceClaim.objects.values_list("status", flat=True).get(pk=claim.pk)
                seen["row"] = _stored(dep)
            finally:
                connection.close()

        reader = threading.Thread(target=read)
        reader.start()
        reader.join(LANDS_WITHIN)
        gate.wait(HANG)
        return real(deployment, **kwargs)

    monkeypatch.setattr(views, "recompute_decision_read_first", gated)
    try:
        answer, _sqls = _take_down(dep, claim, Status.REVOKED)
        assert answer.status_code == 200, answer.content
        assert answer.json()["decision_pending_recompute"] is True
    finally:
        gate.set()
        _join_workers()
    assert seen["claim"] == Status.REVOKED, seen
    assert _held(seen["row"]) and seen["row"]["decision"] not in READY_FAMILY, seen


def test_a_take_down_in_a_callers_transaction_recomputes_only_once_it_commits():
    """Inside a caller's own atomic() block the take-down and the hold are written in it,
    and the recompute is scheduled for its commit: none runs before. Rolled back, the
    take-down, the hold and the recompute go with it."""
    from django.db import transaction

    from assurance import views

    dep, claim = _ready_with_footings()
    others = list(AssuranceClaim.objects.filter(deployment=dep, valid_to__isnull=True).exclude(pk=claim.pk)[:2])
    before = _stored(dep)

    class RolledBack(Exception):
        pass

    with pytest.raises(RolledBack):
        with transaction.atomic():
            views._take_down(others[0], Status.CONTRADICTED, actor=dep.owner, note="")
            raise RolledBack
    _join_workers()
    assert views._RECOMPUTING == {} and not _workers()
    assert AssuranceClaim.objects.get(pk=others[0].pk).status != Status.CONTRADICTED
    assert _stored(dep) == before

    with transaction.atomic():
        _event, decided = views._take_down(others[1], Status.CONTRADICTED, actor=dep.owner, note="")
        # Not before the commit: no recompute has been asked for.
        assert views._RECOMPUTING == {} and not _workers()
        assert decided["decision_recomputed"] is False and decided["decision_pending_recompute"] is True, decided
        assert decided["decision"] not in READY_FAMILY, decided
    _join_workers()
    assert AssuranceClaim.objects.get(pk=others[1].pk).status == Status.CONTRADICTED
    row = _stored(dep)
    assert not _held(row), row
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]


def test_the_take_down_is_called_from_the_transition_route_alone():
    import ast
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    callers = []
    for path in sorted(root.glob("*/**/*.py")):
        if "tests" in path.parts or "node_modules" in path.parts or "migrations" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_take_down":
                callers.append(str(path.relative_to(root)))
    assert sorted(set(callers)) == ["assurance/claims.py", "assurance/views.py"], callers


def test_no_request_transaction_wraps_the_transition_route():
    """``assurance.urls`` marks the route Django's way (``transaction.non_atomic_requests``):
    the handler wraps no request on it in a transaction, so the take-down's own commit is
    the first, whatever ATOMIC_REQUESTS says where this is deployed."""
    import uuid

    from django.urls import resolve

    for path in (f"/api/assurance/claims/{uuid.uuid4()}/transition/",
                 f"/api/assurance/claims/{uuid.uuid4()}/transition.json"):
        match = resolve(path)
        assert match.url_name == "claim-transition", path
        assert "default" in getattr(match.func, "_non_atomic_requests", set()), path
