"""Run only by ``tests/test_no_stop_waits_on_an_assurance_record.py``, in a fresh pytest
under ``-p tests.postgres_lock_database``, on a PostgreSQL server.

A row that refers to another takes ``FOR KEY SHARE`` on the row it refers to when its
foreign key is checked, and holds it until its transaction ends; a plain ``FOR UPDATE``
waits for that. The tables of :mod:`assurance.records` keep their deployment's key without a
database constraint, so an open insert of one holds nothing of the deployment, whatever
lock a pause takes. Each case holds an insert open, its keys checked, and presses a stop.

CI has no PostgreSQL server, so these do not run there. By hand, with a driver installed::

    ATHENA_TEST_POSTGRES_URL=postgresql://role@host:port/database \\
        python -m pytest tests/test_no_stop_waits_on_an_assurance_record.py
"""

from __future__ import annotations

import threading
import time

import pytest
from django.db import OperationalError, connection, transaction

from assurance.models import AssuranceClaim, Deployment, Unknown
from tests import assurance_record_rows as given
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _ready_with_footings
from tests.test_no_control_holds_back_a_stop import _client_for

pytestmark = pytest.mark.django_db(transaction=True)

#: How long the insert stays open while a stop is pressed: far longer than any stop takes.
OPEN_FOR = 8.0
LANDS_WITHIN = 60.0


class _Open:
    """``work`` done in a transaction of another connection, its keys checked, and held
    open until the block ends."""

    def __init__(self, work):
        self.work, self.failed = work, None
        self.reached, self.end = threading.Event(), threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            with transaction.atomic():
                self.work()
                connection.check_constraints()
                self.reached.set()
                self.end.wait(LANDS_WITHIN)
        except Exception as exc:  # noqa: BLE001 - reported by __enter__ and __exit__
            self.failed = exc
        finally:
            self.reached.set()
            connection.close()

    def __enter__(self):
        self.thread.start()
        assert self.reached.wait(LANDS_WITHIN) and self.failed is None, repr(self.failed)
        return self

    def __exit__(self, *exc):
        self.end.set()
        self.thread.join(LANDS_WITHIN)
        assert exc[0] is not None or self.failed is None, repr(self.failed)


def _locks(dep) -> bool:
    """Whether the deployment's row can be locked now as strongly as a lock can be."""
    try:
        with transaction.atomic():
            Deployment.objects.select_for_update(nowait=True).get(pk=dep.pk)
        return True
    except OperationalError:
        return False


def _pressed_while_open(work, press):
    """What ``press`` answered, how long it took, and whether it answered while the
    transaction that did ``work`` was still open."""
    done = {}

    def call():
        began = time.monotonic()
        try:
            done["answer"] = press()
        finally:
            done["took"] = time.monotonic() - began
            connection.close()

    with _Open(work):
        stop = threading.Thread(target=call, daemon=True)
        stop.start()
        stop.join(OPEN_FOR)
        in_time = not stop.is_alive()
    stop.join(LANDS_WITHIN)
    return done["answer"], done["took"], in_time


def test_an_insert_with_a_constraint_holds_the_deployment_so_these_cases_show_something():
    dep, _claim = _ready_with_footings()
    assert _locks(dep)
    with _Open(lambda: Unknown.objects.create(deployment=dep, question="?", fingerprint="open")):
        assert not _locks(dep)
    assert _locks(dep)


@pytest.mark.parametrize("table", sorted(given.tables(), key=lambda table: table.__name__))
def test_an_open_insert_of_an_assurance_record_holds_back_no_stop(table, monkeypatch):
    given.words(monkeypatch)
    dep, claim = _ready_with_footings()
    write = given.Rows(dep, dep.owner).writer(table)
    before = table.objects.count()
    with _Open(write):
        assert _locks(dep), f"an open insert of a {table.__name__} holds its deployment's row"
    assert table.objects.count() == before + 1
    client = _client_for(dep.owner)
    # The first request of a process loads the URL configuration, half a second of processor
    # and seconds on a busy machine. Made here, so that what is timed is the stop.
    assert client.get(f"/api/assurance/deployments/{dep.uuid}/").status_code == 200
    pressed = {
        "a pause": lambda: client.post(f"/api/assurance/deployments/{dep.uuid}/recompute/", {"paused": True}, format="json"),
        "a take-down": lambda: client.post(
            f"/api/assurance/claims/{claim.uuid}/transition/", {"to_status": "revoked"}, format="json"),
    }
    for name, press in pressed.items():
        answer, took, in_time = _pressed_while_open(write, press)
        assert in_time, f"{name} waited {took:.2f} s for an open insert of a {table.__name__}"
        assert answer.status_code == 200, answer.content
        print(f"{name}, a {table.__name__} still being inserted: {took:.2f} s")
    dep.refresh_from_db()
    claim.refresh_from_db()
    assert (dep.decision, claim.status) == (Deployment.Decision.PAUSED, AssuranceClaim.ClaimStatus.REVOKED)
