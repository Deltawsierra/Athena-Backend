"""
``recompute_held_decisions`` and ``recompute_chain_decisions`` exit non-zero while a
decision they were run to bring current is still owed, after doing all they can.

Both exited 0 whatever they left. A sweep that could not recompute a held row, or that
stopped at its row bound, said so on stdout and read as a success to the deploy step or
the schedule that ran it; the chain command ignored the row it had to leave held, and one
deployment whose recompute raised stopped every deployment after it. The other commands
that settle owed work already fail while any is left (``retry_blocking_dispatches``,
``settle_legal_reviews``, ``retry_closure_forwards``, ``collect_pending_scans``).

What each leaves is unchanged: a row left held is never READY, and no stop waits on
either command (``tests/test_a_held_decision_nobody_reads_is_swept.py``,
``tests/test_no_stop_waits_on_any_recompute_of_the_decision.py``).
"""

from __future__ import annotations

from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import DatabaseError

from assurance import decision as decision_module
from assurance.decision import SWEEP_LEFT_FOR_ITS_READ
from assurance.models import AssuranceClaim, Deployment, LatentCondition
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _ready_with_footings
from tests.test_a_held_decision_nobody_reads_is_swept import _held_by_a_take_down
from tests.test_a_hung_recompute_never_holds_a_take_down import READY_FAMILY, _held, _stored
from tests.test_no_stop_waits_on_any_recompute_of_the_decision import _another_keyring

pytestmark = pytest.mark.django_db(transaction=True)

Status = AssuranceClaim.ClaimStatus
#: What a database's own message might carry: never repeated by a command.
FAULT = "no such table: assurance_claimfooting"


def _ran(*command):
    """The command run: (what it exits non-zero with, or None; its stdout)."""
    out = StringIO()
    try:
        call_command(*command, stdout=out)
    except CommandError as exc:
        return str(exc), out.getvalue()
    return None, out.getvalue()


def _unreadable(monkeypatch, *deps):
    """Every recompute of ``deps`` fails in its read of the inputs, until undone."""
    broken = {dep.pk for dep in deps}
    real = decision_module._read_inputs_once

    def read(row, keyring):
        if row.pk in broken:
            raise DatabaseError(FAULT)
        return real(row, keyring)

    monkeypatch.setattr(decision_module, "_read_inputs_once", read)


def test_the_held_sweep_fails_while_a_row_it_could_not_recompute_is_held(monkeypatch):
    broken, _ = _held_by_a_take_down()
    fine, _ = _held_by_a_take_down(Status.CONTRADICTED)
    with monkeypatch.context() as patch:
        _unreadable(patch, broken)
        failed, said = _ran("recompute_held_decisions")

    # All it could do is done first, and said.
    assert not _held(_stored(fine)) and "recomputed 1 held decision(s); 1 left held" in said
    assert failed is not None, "the command exited 0 with a decision still held"
    assert str(broken.pk) in failed and FAULT not in failed + said
    row = _stored(broken)
    assert _held(row) and row["decision"] not in READY_FAMILY

    # Nothing is owed once it can be recomputed.
    assert _ran("recompute_held_decisions")[0] is None
    assert not _held(_stored(broken))


def test_the_held_sweep_fails_while_its_bound_leaves_rows_for_another_run():
    deps = [_held_by_a_take_down()[0] for _ in range(2)]
    failed, said = _ran("recompute_held_decisions", "--rows", "1")
    assert "recomputed 1 held decision(s); 0 left held" in said
    assert failed is not None and "run it again" in failed
    assert sum(_held(_stored(dep)) for dep in deps) == 1
    assert _ran("recompute_held_decisions", "--rows", "1")[0] is None
    assert not any(_held(_stored(dep)) for dep in deps)


def test_the_held_sweep_fails_for_a_row_only_its_first_read_brings_current(monkeypatch):
    """A row with a live watch is not this command's to recompute, and its decision is
    still held: the command says which, and what does bring it current."""
    dep, _ = _held_by_a_take_down()
    monkeypatch.setattr(
        LatentCondition.objects,
        "filter",
        lambda **kw: type("Live", (), {"exists": staticmethod(lambda: kw.get("deployment_id") == dep.pk)})(),
    )
    failed, _said = _ran("recompute_held_decisions")
    assert failed is not None and f"deployment {dep.pk}" in failed and SWEEP_LEFT_FOR_ITS_READ in failed
    assert _held(_stored(dep))


def _on_another_keyring():
    dep, _claim = _ready_with_footings()
    _another_keyring(dep)
    return dep


def test_the_chain_command_recomputes_the_rest_past_one_that_raises_and_then_fails(monkeypatch):
    broken, fine = _on_another_keyring(), _on_another_keyring()
    assert broken.pk < fine.pk
    before = _stored(broken)["decision"]
    with monkeypatch.context() as patch:
        _unreadable(patch, broken)
        failed, said = _ran("recompute_chain_decisions")

    assert "recomputed 1 deployment(s)" in said, (failed, said)
    assert Deployment.objects.get(pk=fine.pk).decision_keyring != "~" + "0" * 63
    assert failed is not None, "the command exited 0 with a decision not recomputed"
    assert f"deployment {broken.pk}" in failed and "DatabaseError" in failed and FAULT not in failed + said
    assert _stored(broken)["decision"] == before

    failed, said = _ran("recompute_chain_decisions")
    assert failed is None and "recomputed 2 deployment(s)" in said


def test_the_chain_command_fails_for_a_decision_it_left_held(monkeypatch):
    """A row that moved before every one of the recompute's writes is held for its first
    publishing read. The command counted it as recomputed."""
    from assurance.management.commands import recompute_chain_decisions as command

    moving, fine = _on_another_keyring(), _on_another_keyring()
    real = command.recompute_decision_read_first

    def recompute(deployment, **kwargs):
        if deployment.pk == moving.pk:
            return deployment.decision, "moved_while_read_x3"
        return real(deployment, **kwargs)

    monkeypatch.setattr(command, "recompute_decision_read_first", recompute)
    failed, said = _ran("recompute_chain_decisions")
    assert "recomputed 1 deployment(s)" in said, (failed, said)
    assert failed is not None and f"deployment {moving.pk}" in failed and "moved_while_read_x3" in failed
    assert Deployment.objects.get(pk=fine.pk).decision_keyring != "~" + "0" * 63
