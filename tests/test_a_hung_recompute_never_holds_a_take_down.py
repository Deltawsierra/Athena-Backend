"""A claim's take-down holds the decision it moved and answers; nothing runs after its
commit (bundle 4, piece 1).

A revoke or a contradiction recomputed the release decision INSIDE the take-down's own
transaction (in a savepoint), and nothing bounded that recompute: no statement timeout,
no lock timeout. A statement that hung there held the take-down's commit, and its answer,
for as long as it hung. Bundle 4 first moved that recompute to a thread started after the
commit; the stops made next then waited on it -- in their BEGIN while it read under the
write lock, and for the interpreter once it read outside it (the first Windows run of
#249). Now:

- the take-down and the stored decision HELD (never left where it stood, never lifted:
  :func:`assurance.decision.hold_unrecomputed`) are one write, and it commits;
- the answer says the decision is held pending its recompute, and the take-down returns:
  it starts no thread, schedules no recompute, waits on none, and reads no decision input;
- the first publishing read recomputes the held row
  (:func:`assurance.decision.current_decision`), reading the inputs with no write
  transaction open (``tests/test_no_stop_waits_on_a_take_downs_recompute.py``).

Each test here is transactional (``transaction=True``): the take-down really commits,
which is what the change is about.
"""

from __future__ import annotations

import re
import threading
import time

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from assurance import decision as decision_module
from assurance.decision import UNRECOMPUTED_PREFIX, hold_unrecomputed, recompute_decision
from assurance.models import AssuranceClaim, Deployment
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import (
    _claim,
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

#: How long the harness holds a recompute's read when nothing releases it: longer than
#: any reasonable wait, and than every bound here.
HANG = 30.0
#: How long a test waits for a thread it started to reach where it is held.
LANDS_WITHIN = 15.0


class _Gate:
    """Holds a decision's recompute at its read of the inputs until ``release()``, or
    :data:`HANG` seconds."""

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


def _threads():
    """Every live thread but the operations log's one pump (``assurance.oplog``), which a
    first record in the process starts and which is no take-down's work."""
    from assurance.oplog import PUMP_THREAD

    return {thread.ident for thread in threading.enumerate() if thread.name != PUMP_THREAD}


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


def _publish(dep):
    """One publishing read: the deployment's detail, through ``current_decision``."""
    client = APIClient()
    client.force_authenticate(user=dep.owner)
    client.raise_request_exception = False
    return client.get(f"/api/assurance/deployments/{dep.uuid}/")


def _requests_wrapped(monkeypatch, wrapped):
    """Requests wrapped in a transaction, as ATOMIC_REQUESTS would: Django reads it, per
    request, from ``connections.settings`` (``BaseHandler.make_view_atomic``), which is
    set here in memory; no settings file is read."""
    from django.db import connections

    monkeypatch.setitem(connections.settings["default"], "ATOMIC_REQUESTS", wrapped)


_TABLE = re.compile(r'(?:FROM|JOIN|INTO|UPDATE)\s+"(\w+)"', re.IGNORECASE)


def _tables(sqls) -> set:
    return {name for sql in sqls for name in _TABLE.findall(sql)}


def _decision_inputs(dep) -> set:
    """The tables a recompute of ``dep``'s decision reads that a hold does not touch:
    the decision's inputs, read off the statements of a real recompute, not a list kept
    by hand. The claim table is the take-down's own row and is left out."""
    row = Deployment.objects.get(pk=dep.pk)
    with CaptureQueriesContext(connection) as hold:
        hold_unrecomputed(row, reason="measure")
    with CaptureQueriesContext(connection) as recompute:
        recompute_decision(Deployment.objects.get(pk=dep.pk))
    inputs = _tables(q["sql"] for q in recompute) - _tables(q["sql"] for q in hold)
    inputs -= {AssuranceClaim._meta.db_table}
    assert inputs, "a recompute read no table a hold does not: the measure measured nothing"
    return inputs


@pytest.mark.parametrize("wrapped", [False, True], ids=["requests-unwrapped", "requests-wrapped"])
@pytest.mark.parametrize("stop", STOPS)
def test_a_take_down_holds_answers_and_starts_nothing(monkeypatch, stop, wrapped):
    _requests_wrapped(monkeypatch, wrapped)
    dep, claim = _ready_with_footings()
    inputs = _decision_inputs(dep)
    recompute_decision(Deployment.objects.get(pk=dep.pk))
    _warm(dep, claim)
    before = _threads()
    answer, sqls = _take_down(dep, claim, stop)
    after = _threads()
    assert answer.status_code == 200, answer.content
    # Nothing runs after the commit: no thread was started by the take-down.
    assert after - before == set(), "the take-down started a thread"
    # And it read no decision input: no statement names one.
    assert _tables(sqls) & inputs == set(), sorted(_tables(sqls) & inputs)
    # In effect, read from another connection: the claim is down, the decision held.
    seen = {}

    def read():
        try:
            seen["status"] = AssuranceClaim.objects.values_list("status", flat=True).get(pk=claim.pk)
            seen["row"] = _stored(dep)
        finally:
            connection.close()

    reader = threading.Thread(target=read)
    reader.start()
    reader.join(LANDS_WITHIN)
    assert seen["status"] == stop, seen
    assert _held(seen["row"]) and seen["row"]["decision"] not in READY_FAMILY, seen
    # The answer says so: not recomputed, held pending its recompute.
    body = answer.json()
    assert body["status"] == stop
    assert body["decision_recomputed"] is False, body
    assert body["decision_pending_recompute"] is True, body
    assert body["decision"] == seen["row"]["decision"], body
    assert "held" in body["decision_unrecomputed"], body
    # And the first publishing read recomputes it: no longer held, and what a recompute
    # now computes.
    assert _publish(dep).status_code == 200
    row = _stored(dep)
    assert not _held(row), row
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]


def test_a_take_down_is_answered_in_its_bound_while_a_readers_recompute_hangs(monkeypatch):
    """A publishing read's recompute of a held row hangs in its read of the inputs: a
    take-down of the same deployment made meanwhile answers within the stop bound."""
    dep, first = _ready_with_footings()
    second = _claim(dep, 10)
    _warm(dep, first)
    answer, _sqls = _take_down(dep, first, Status.REVOKED)
    assert answer.status_code == 200, answer.content
    gate = _Gate(monkeypatch)
    out = {}

    def reader():
        try:
            out["answer"] = _publish(dep)
        finally:
            connection.close()

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    try:
        assert gate.reached.wait(LANDS_WITHIN), "the publishing read never recomputed the held row"
        began = time.monotonic()
        answer, _sqls = _take_down(dep, second, Status.CONTRADICTED)
        took = time.monotonic() - began
    finally:
        gate.release()
        thread.join(HANG)
    assert answer.status_code == 200, answer.content
    assert took < STOP_LATENCY_BOUND, took
    assert out["answer"].status_code == 200
    # The reader's write was refused (the row names the second take-down's hold), so
    # the row is held or recomputed after both -- never READY over a contradiction.
    assert _stored(dep)["decision"] not in READY_FAMILY
    assert _publish(dep).status_code == 200
    row = _stored(dep)
    assert not _held(row) and row["decision"] not in READY_FAMILY, row


def _table_gone():
    with connection.cursor() as cursor:
        cursor.execute('ALTER TABLE "assurance_claimfooting" RENAME TO "assurance_claimfooting_gone"')


def _table_back():
    with connection.cursor() as cursor:
        cursor.execute('ALTER TABLE "assurance_claimfooting_gone" RENAME TO "assurance_claimfooting"')


@pytest.mark.parametrize("stop", STOPS)
@pytest.mark.parametrize("fault", ["table-gone", "operational-error", "malformed-row"])
def test_a_footing_that_cannot_be_read_leaves_a_committed_take_down_intact(monkeypatch, fault, stop):
    """Bundle 3's three unreadable-footing faults: the take-down lands (200, the claim
    down), and the decision is held -- never READY. The take-down reads no footing, so no
    fault reaches it; a publishing read that meets the fault serves nothing READY."""
    dep, claim = _ready_with_footings()
    if fault == "table-gone":
        _table_gone()
    elif fault == "operational-error":
        _statement_raises(monkeypatch)
    else:
        _row_malformed()
    try:
        answer, _sqls = _take_down(dep, claim, stop)
        status = AssuranceClaim.objects.get(pk=claim.pk).status
        row = _stored(dep)
        published = _publish(dep)
        after = _stored(dep)
    finally:
        if fault == "table-gone":
            _table_back()
    assert answer.status_code == 200, answer.content
    assert status == stop
    body = answer.json()
    assert body["decision_recomputed"] is False, body
    assert body["decision_pending_recompute"] is True, body
    assert body["decision"] is not None and body["decision"] not in READY_FAMILY, body
    assert _held(row), row
    assert row["decision"] not in READY_FAMILY, row
    assert after["decision"] not in READY_FAMILY, after
    if published.status_code == 200:
        assert published.json()["decision"] not in READY_FAMILY, published.content[:300]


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
    from assurance.revision import decision_in_force
    from assurance.views import PENDING_RECOMPUTE

    dep, _claim_ = _ready_with_footings()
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


def test_a_readers_recompute_that_fails_before_it_writes_leaves_the_decision_held(monkeypatch):
    """The first publishing read's recompute fails in its read (a statement the database
    refuses). Nothing is written: the decision stays held -- never READY -- and that read
    publishes nothing ready. The next read that can recomputes it."""
    from django.db import OperationalError

    dep, claim = _ready_with_footings()
    _warm(dep, claim)
    answer, _sqls = _take_down(dep, claim, Status.CONTRADICTED)
    assert answer.status_code == 200, answer.content
    real = decision_module._read_inputs_once

    def refused(locked, keyring):
        raise OperationalError("disk I/O error")

    monkeypatch.setattr(decision_module, "_read_inputs_once", refused)
    failed = _publish(dep)
    monkeypatch.setattr(decision_module, "_read_inputs_once", real)
    if failed.status_code == 200:
        assert failed.json()["decision"] not in READY_FAMILY, failed.content[:300]
    row = _stored(dep)
    assert _held(row) and row["decision"] not in READY_FAMILY, row
    assert _publish(dep).status_code == 200
    row = _stored(dep)
    assert not _held(row), row
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]


# ------------------------------------------------------------- many take-downs at once


def test_fifty_take_downs_of_one_deployment_start_nothing_and_one_read_recomputes_them(monkeypatch):
    """Fifty take-downs of one deployment start no thread and no recompute; the row is
    held after them; ONE publishing read recomputes it to what the claims now imply."""
    dep, first = _ready_with_footings()
    claims = [first] + [_claim(dep, n) for n in range(10, 59)]
    _warm(dep, first)
    real = decision_module._read_inputs_once
    reads = []

    def counted(locked, keyring):
        reads.append(locked.pk)
        return real(locked, keyring)

    monkeypatch.setattr(decision_module, "_read_inputs_once", counted)
    before = _threads()
    answers = [_take_down(dep, claim, Status.REVOKED)[0] for claim in claims]
    assert _threads() - before == set(), "a take-down started a thread"
    assert reads == [], f"{len(reads)} recomputes for fifty take-downs"
    assert all(answer.status_code == 200 for answer in answers)
    assert all(answer.json()["decision_pending_recompute"] is True for answer in answers)
    assert AssuranceClaim.objects.filter(pk__in=[c.pk for c in claims], status=Status.REVOKED).count() == 50
    row = _stored(dep)
    assert _held(row) and row["decision"] not in READY_FAMILY, row
    assert _publish(dep).status_code == 200
    assert reads == [dep.pk], reads
    row = _stored(dep)
    assert not _held(row), row
    monkeypatch.setattr(decision_module, "_read_inputs_once", real)
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == row["decision"]


# ------------------------------------------------------------- inside a caller's own transaction


def test_a_take_down_in_a_callers_transaction_writes_the_hold_in_it_and_starts_nothing():
    """Inside a caller's own atomic() block the take-down and the hold are written in it,
    and nothing else is done. Rolled back, the take-down and the hold go with it."""
    from django.db import transaction

    from assurance import views

    dep, claim = _ready_with_footings()
    others = list(AssuranceClaim.objects.filter(deployment=dep, valid_to__isnull=True).exclude(pk=claim.pk)[:2])
    before = _stored(dep)
    threads = _threads()

    class RolledBack(Exception):
        pass

    with pytest.raises(RolledBack):
        with transaction.atomic():
            views._take_down(others[0], Status.CONTRADICTED, actor=dep.owner, note="")
            raise RolledBack
    assert AssuranceClaim.objects.get(pk=others[0].pk).status != Status.CONTRADICTED
    assert _stored(dep) == before

    with transaction.atomic():
        _event, decided = views._take_down(others[1], Status.CONTRADICTED, actor=dep.owner, note="")
        assert decided["decision_recomputed"] is False and decided["decision_pending_recompute"] is True, decided
        assert decided["decision"] not in READY_FAMILY, decided
    assert _threads() - threads == set(), "a take-down started a thread"
    assert AssuranceClaim.objects.get(pk=others[1].pk).status == Status.CONTRADICTED
    row = _stored(dep)
    assert _held(row) and row["decision"] not in READY_FAMILY, row
    assert _publish(dep).status_code == 200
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


def test_the_take_down_starts_no_thread_and_schedules_nothing_after_its_commit():
    """Read from the source: the take-down's module starts no thread and schedules
    nothing for after a commit (no ``threading``, no ``on_commit``)."""
    import ast
    from pathlib import Path

    from assurance import views

    tree = ast.parse(Path(views.__file__).read_text(encoding="utf-8"))
    named = {
        node.attr if isinstance(node, ast.Attribute) else node.id
        for node in ast.walk(tree)
        if isinstance(node, (ast.Attribute, ast.Name))
    }
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    assert "threading" not in imported
    assert "on_commit" not in named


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
