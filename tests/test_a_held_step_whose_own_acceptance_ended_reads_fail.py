"""A held step whose own acceptance has ended reads ``FAIL``, as one whose hold a narrowing
ended already does.

A step held back from ``recovery_accepted`` is one the owner accepted while a coverage or a
scope hold stood: it records ``repair_tested``, held back from ``recovery_accepted``, and
reads ``AUDIT_INCOMPLETE``. The one witness that held it back from that state and no lower
is the owner's acceptance. Once that acceptance has ended, nothing on record supports
``recovery_accepted`` any more, so the step is held back from nothing: it reads ``FAIL``
(the core's status rule for ``repair_tested`` with a gap and held back from nothing), its
standing ``acceptance_ended``, and its row is not rewritten. This is what an accepted step
whose acceptance has ended reads, and what a held step whose hold a narrowing ended reads
(``tests/test_an_ended_acceptance_can_be_renewed.py``). Neither reading is ``PASS``.

On master the held step still read held back from ``recovery_accepted``,
``AUDIT_INCOMPLETE``, after its acceptance had ended.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from mythos_core import outcome as oc
from mythos_core import recovery_receipt as core
from mythos_core import status as st

from assurance import recovery_record as rr
from assurance.models import RecoveryRecord
from tests.incident_scopes import declare as declare_scope
from tests.test_a_recovery_record_is_derived_from_its_witnesses import _history, _incident
from tests.test_an_ended_acceptance_can_be_renewed import _at, _held, _read, _status_rule
from tests.test_the_recovery_record_says_what_a_receipt_could import _key, _receipt

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("engine_keyring")]


def _last(finding) -> dict:
    return _read(finding)["steps"][-1]


def test_a_held_step_reads_held_until_its_acceptance_ends_and_fail_from_its_end(monkeypatch):
    finding = _incident()
    held, _, _ = _held(finding)
    before = _history(finding)

    _at(monkeypatch, held.accepted_until - timedelta(microseconds=1))
    step = _last(finding)
    assert (step["state"], step["held_back_from"], step["release"], step["standing"]) == (
        st.REPAIR_TESTED, st.RECOVERY_ACCEPTED, st.AUDIT_INCOMPLETE, core.CURRENT,
    )

    for after in (timedelta(0), timedelta(hours=1), timedelta(days=90)):
        _at(monkeypatch, held.accepted_until + after)
        step = _last(finding)
        assert (step["state"], step["held_back_from"], step["standing"]) == (
            st.REPAIR_TESTED, None, core.ACCEPTANCE_ENDED,
        ), after
        # Its holds still stand and are still listed: it is held back from nothing because
        # nothing it rests on supports a recovered state, not because the hold has gone.
        assert step["gaps"] == held.gaps and step["gaps"], after
        assert step["release"] == st.FAIL == _status_rule(st.REPAIR_TESTED, None, True)
        assert step["release"] == core.release_status(state=step["state"], gap=True, held_back_from=None)
        assert step["recorded"] == {"state": st.REPAIR_TESTED, "gaps": held.gaps, "release": st.AUDIT_INCOMPLETE}
        assert _read(finding)["current"] == {"version": held.version, "state": st.REPAIR_TESTED, "release": st.FAIL}
    # The row is history and is not rewritten.
    assert _history(finding) == before


def test_the_ended_acceptance_and_the_ended_hold_read_alike(monkeypatch):
    """The two ways a held step loses what held it back from ``recovery_accepted`` and no
    lower -- its own acceptance ends, or a narrowing ends its one hold -- read the same:
    ``repair_tested``, held back from nothing, ``FAIL``."""
    ended = _incident("ended")
    held, _, _ = _held(ended)
    narrowed = _incident("narrowed")
    _, primary, _ = _held(narrowed)
    declare_scope(narrowed, primary, by=narrowed.deployment.owner, reason="the backup route was never connected")
    _at(monkeypatch, held.accepted_until - timedelta(seconds=1))
    by_narrowing = _last(narrowed)
    _at(monkeypatch, held.accepted_until + timedelta(seconds=1))
    by_ending = _last(ended)
    shape = ("state", "held_back_from", "release")
    assert [by_ending[k] for k in shape] == [by_narrowing[k] for k in shape] == [st.REPAIR_TESTED, None, st.FAIL]


def test_a_receipt_of_the_ended_held_step_is_one_the_core_takes_and_says_fail(monkeypatch):
    finding = _incident()
    held, _, _ = _held(finding)
    _at(monkeypatch, held.accepted_until + timedelta(days=1))
    read = _read(finding)
    step = read["steps"][-1]
    document = _receipt(
        finding, held, as_of=read["as_of"], state=step["state"], gaps_named=step["gaps_named"], support=step["support"],
        held_back_from=step["held_back_from"], scope_revision=read["scope_revision"], ref="rr-held-ended",
    )
    assert document["release"] == step["release"] == st.FAIL
    keyring = core.recovery_receipt_keyring([oc.raw_public_key(_key())], other_roles={})
    verdict = core.verify_receipt(core.sign_receipt(document, _key()), keyring)
    assert verdict.authentic, (verdict.code, verdict.reason)
    assert core.receipt_standing(
        verdict, current_scope_revision=read["scope_revision"], latest_receipt_ref="rr-held-ended", at=read["as_of"]
    ) == step["standing"] == core.ACCEPTANCE_ENDED


def test_a_held_step_from_before_sp4_reads_the_same_once_its_acceptance_ended(monkeypatch):
    """A row recorded before SP-4 names no ``held_back_from``; the rule that wrote it meant
    ``recovery_accepted`` when its acceptance was in force when recorded
    (``recovery_record._held_of``). Once that acceptance has ended it reads ``FAIL`` too."""
    finding = _incident()
    held, _, _ = _held(finding)
    RecoveryRecord._base_manager.filter(pk=held.pk).update(held_back_from=None)
    _at(monkeypatch, held.accepted_until - timedelta(seconds=1))
    assert _last(finding)["held_back_from"] == st.RECOVERY_ACCEPTED
    _at(monkeypatch, held.accepted_until + timedelta(seconds=1))
    step = _last(finding)
    assert (step["held_back_from"], step["release"]) == (None, st.FAIL)


def test_a_step_held_back_from_a_restricted_restore_keeps_its_hold_whatever_the_instant(monkeypatch):
    """Only a hold from ``recovery_accepted`` rests on the owner's acceptance. A step held
    back from ``restored_with_restrictions`` is read held back from it, ``AUDIT_INCOMPLETE``,
    before and after any end its row names, while its hold stands."""
    finding = _incident()
    held, _, _ = _held(finding)
    holds = list(held.gaps)
    ended = held.accepted_until + timedelta(days=1)
    assert (rr.served(held, holds, at=ended)["held_back_from"], rr.served(held, holds, at=ended)["release"]) == (
        None, st.FAIL,
    )
    held.held_back_from = st.RESTORED_WITH_RESTRICTIONS  # in memory only: the shape, not a stored row
    for at in (held.recorded_at, ended, ended + timedelta(days=400)):
        served = rr.served(held, holds, at=at)
        assert (served["held_back_from"], served["release"]) == (st.RESTORED_WITH_RESTRICTIONS, st.AUDIT_INCOMPLETE), at
