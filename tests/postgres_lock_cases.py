"""Run only by ``tests/test_a_pause_waits_for_no_open_insert.py``, in a fresh pytest
under ``-p tests.postgres_lock_database``, on a PostgreSQL server: the locks a stop takes
and the locks an open transaction elsewhere holds, on a database that has row locks.

What an insert holds. A row that refers to another takes ``FOR KEY SHARE`` on the row it
refers to when its foreign key is CHECKED, and holds it until its transaction ends. Django
makes every foreign key ``DEFERRABLE INITIALLY DEFERRED``, so an insert whose transaction
is merely open has checked nothing and holds nothing. It holds the share from the check on:
while its COMMIT checks every row it wrote (1.9 s for a hundred thousand), while that
commit waits for a row somebody else holds, and from the moment something in the
transaction checks early, as ``loaddata`` does before it commits
(``connection.check_constraints``). The cases check early, so what is held is held for as
long as the case says.

``FOR UPDATE`` waits for that share. ``FOR NO KEY UPDATE`` does not, and still waits for
every other writer of the row.

CI has no PostgreSQL server, so these cases do not run there: the test that runs them is
skipped, and says so. Run them by hand, with a driver installed (``psycopg[binary]``), on a
server whose role may create a database::

    ATHENA_TEST_POSTGRES_URL=postgresql://role@host:port/database \\
        python -m pytest tests/test_a_pause_waits_for_no_open_insert.py

Its name does not match ``test_*.py``, so the suite never collects it on its own.
"""

from __future__ import annotations

import threading
import time
import uuid

import pytest
from django.db import OperationalError, connection, transaction
from django.utils import timezone

from assurance import legal, revision
from assurance.claims import derive_claims
from assurance.decision import recompute_decision, refresh_stored_decisions
from assurance.models import (
    ApprovedWorkflow,
    AssuranceClaim,
    ClaimEvent,
    DecisionTransition,
    Deployment,
    LatentCondition,
    LegalObligation,
    LegalReviewOwed,
    ToolContract,
    ToolContractBinding,
    Unknown,
)
from failsafe.models import FailsafeAuditEvent, FailsafeCommand
from pentest.models import Engagement, PentestScan
from tests.test_a_stop_in_force_keeps_being_served import _draft, _sign, clock, keys  # noqa: F401 - fixtures, used by name
from tests.test_no_control_holds_back_a_stop import _admin, _client_for, _deployment
from tests.test_no_control_holds_back_a_stop import configure, rates  # noqa: F401 - fixtures, used by name

pytestmark = [pytest.mark.django_db(transaction=True), pytest.mark.usefixtures("rates")]

D = Deployment.Decision
#: How long another transaction stays open while a stop is pressed. A stop that has not
#: answered by then is waiting for it: far longer than any stop takes, loaded or not.
OPEN_FOR = 8.0
#: How long a case waits for a thread to reach where it is held, or to end.
LANDS_WITHIN = 60.0


class _Open:
    """A transaction of another connection, held open: ``work`` done in it and every
    foreign key it wrote checked, and nothing committed until the block ends."""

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
        except Exception as exc:  # noqa: BLE001 - reported by __exit__
            self.failed = exc
        finally:
            self.reached.set()
            connection.close()

    def __enter__(self):
        self.thread.start()
        assert self.reached.wait(LANDS_WITHIN), "the open transaction never did its work"
        assert self.failed is None, repr(self.failed)
        return self

    def __exit__(self, *exc):
        self.end.set()
        self.thread.join(LANDS_WITHIN)
        assert exc[0] is not None or self.failed is None, repr(self.failed)


class _Doing:
    """``call`` on a thread and a connection of its own: its answer, and how long it took."""

    def __init__(self, call):
        self.answer = self.failed = None
        self.took = 0.0
        self.thread = threading.Thread(target=self._run, args=(call,), daemon=True)
        self.thread.start()

    def _run(self, call):
        began = time.monotonic()
        try:
            self.answer = call()
        except Exception as exc:  # noqa: BLE001 - raised again by ended()
            self.failed = exc
        finally:
            self.took = time.monotonic() - began
            connection.close()

    def ended(self, within=LANDS_WITHIN):
        self.thread.join(within)
        if self.failed is not None:
            raise self.failed
        return not self.thread.is_alive()


def _answers_while_open(name, press, work, served=200):
    """``press``, a stop, answers while the transaction that did ``work`` is still open."""
    with _Open(work):
        stop = _Doing(press)
        answered = stop.ended(within=OPEN_FOR)
    assert stop.ended(), f"{name} never answered"
    assert answered, (
        f"{name} waited for another transaction's insert: it answered after {stop.took:.2f} s, once a transaction "
        f"held open for {OPEN_FOR:.2f} s had ended"
    )
    assert stop.answer.status_code == served, stop.answer.content
    print(f"{name}: {stop.took:.2f} s, the other transaction still open")


@pytest.fixture()
def operator():
    return _client_for(_admin())


def _pause(operator, dep):
    return lambda: operator.post(f"/api/assurance/deployments/{dep.uuid}/recompute/", {"paused": True}, format="json")


def _take_down(operator, claim, to_status="revoked"):
    return lambda: operator.post(
        f"/api/assurance/claims/{claim.uuid}/transition/", {"to_status": to_status}, format="json"
    )


def _of_the_deployment(dep):
    return lambda: Unknown.objects.create(deployment=dep, question="an open import's row", fingerprint=uuid.uuid4().hex)


def _of_the_claim(claim):
    return lambda: ClaimEvent.objects.create(claim=claim, from_status="", to_status=claim.status)


def _current(dep):
    return list(AssuranceClaim.objects.filter(deployment=dep).current().order_by("pk"))


# ------------------------------------------------------ what an insert holds


@pytest.mark.parametrize("checked", [False, True], ids=["not checked yet", "checked"])
def test_an_insert_holds_the_row_it_refers_to_once_it_is_checked_and_only_against_a_plain_lock(checked):
    """What every case below rests on: were nothing held, each would pass and show nothing."""
    dep = _deployment()
    reached, end = threading.Event(), threading.Event()

    def inserts():
        with transaction.atomic():
            _of_the_deployment(dep)()
            if checked:
                connection.check_constraints()
            reached.set()
            end.wait(LANDS_WITHIN)

    inserting = _Doing(inserts)
    granted = {}
    try:
        assert reached.wait(LANDS_WITHIN), "nothing was inserted"
        for no_key in (False, True):
            try:
                with transaction.atomic():
                    Deployment.objects.select_for_update(nowait=True, no_key=no_key).get(pk=dep.pk)
                granted[no_key] = True
            except OperationalError:
                granted[no_key] = False
    finally:
        end.set()
    assert inserting.ended()
    assert granted == {False: not checked, True: True}


# ------------------------------------------------------ no stop waits for an insert


def test_a_pause_answers_while_a_row_of_its_deployment_is_being_inserted(operator):
    dep = _deployment()
    _answers_while_open("a pause", _pause(operator, dep), _of_the_deployment(dep))
    dep.refresh_from_db()
    assert dep.decision == D.PAUSED


@pytest.mark.parametrize("to_status", ["revoked", "contradicted"])
@pytest.mark.parametrize("child_of", ["the deployment", "the claim"])
def test_a_take_down_answers_while_a_row_of_its_claim_or_deployment_is_being_inserted(operator, to_status, child_of):
    dep = _deployment()
    claim = _current(dep)[0]
    work = _of_the_claim(claim) if child_of == "the claim" else _of_the_deployment(dep)
    _answers_while_open(f"{to_status}, a row of {child_of}", _take_down(operator, claim, to_status), work)
    claim.refresh_from_db()
    assert claim.status == to_status


def test_a_revoke_sent_to_a_superseded_version_answers_while_a_row_of_the_current_one_is_being_inserted(operator):
    dep = _deployment()
    current = _current(dep)[0]
    closed = AssuranceClaim.objects.create(
        deployment=dep, claim_type=current.claim_type, statement="closed", fingerprint=current.fingerprint,
        system_fingerprint=current.system_fingerprint, policy_version="p", environment=dep.environment,
        status=AssuranceClaim.ClaimStatus.SUPERSEDED, valid_to=timezone.now(),
    )
    _answers_while_open("a revoke of a superseded version", _take_down(operator, closed), _of_the_claim(current))
    current.refresh_from_db()
    assert current.status == AssuranceClaim.ClaimStatus.REVOKED


def test_a_revoke_answers_while_a_re_derive_meets_an_insert_under_another_claim(operator):
    """A re-derive locks every claim it writes, one after another. Waiting for a row being
    inserted under one of them, it held the ones it had locked, and a revoke of any of
    those waited with it."""
    dep = _deployment()
    first, *_between, last = _current(dep)
    rederive = {}

    def press():
        rederive["run"] = _Doing(lambda: derive_claims(Deployment.objects.get(pk=dep.pk)))
        rederive["run"].ended(within=2.0)
        return _take_down(operator, first)()

    _answers_while_open("a revoke behind a re-derive", press, _of_the_claim(last))
    assert rederive["run"].ended()
    first.refresh_from_db()
    assert first.status == AssuranceClaim.ClaimStatus.REVOKED


@pytest.mark.parametrize("action", ["pause", "stand_down", "terminate"])
def test_a_failsafe_stops_signature_answers_while_an_audit_row_of_it_is_being_inserted(operator, keys, action):  # noqa: F811
    drafted = _draft(operator, action)
    command = FailsafeCommand.objects.get(uuid=drafted["uuid"])
    _answers_while_open(
        f"the signature of a {action}",
        lambda: _sign(operator, drafted, keys, "op0"),
        lambda: FailsafeAuditEvent.objects.create(command=command, event=FailsafeAuditEvent.EVENT_DRAFTED),
    )
    command.refresh_from_db()
    assert command.signed


def test_an_approval_is_withdrawn_while_a_tool_of_one_that_stays_is_being_approved(operator):
    dep = _deployment()
    stays, _leaves = (
        ApprovedWorkflow.objects.create(deployment=dep, slug=slug, name=slug, approved_by=dep.owner)
        for slug in ("stays", "leaves")
    )

    def approve():
        contract = ToolContract.objects.create(
            deployment=dep, tool_kind="tool", tool_identifier="t", digest="d" * 64, contract={},
            recorded_at=timezone.now(),
        )
        ToolContractBinding.objects.bulk_create([ToolContractBinding(
            deployment=dep, workflow=stays, tool_kind="tool", tool_identifier="t", contract_digest="d" * 64,
            contract=contract, bound_at=timezone.now(),
        )])

    _answers_while_open(
        "an approval's withdrawal",
        lambda: operator.put(
            f"/api/assurance/deployments/{dep.uuid}/approved-workflows/",
            {"workflows": [{"slug": "stays", "name": "stays"}]}, format="json",
        ),
        approve,
    )
    assert list(dep.approved_workflows.values_list("slug", flat=True)) == ["stays"]


def test_an_engagement_is_withdrawn_while_a_scans_completion_waits_on_an_insert_under_it(operator):
    """The one lock a stop's row is still read under with its key held (``pentest.views``,
    a scan's completion): waiting for its lock, it holds nothing the withdrawal needs."""
    engagement = Engagement.objects.create(
        name="e", client_name="c", status="running", created_by=_admin(), scope_hosts=["client.example"]
    )
    completing = {}

    def complete():
        with transaction.atomic():
            Engagement.objects.select_for_update().filter(pk=engagement.pk).first()

    def press():
        completing["run"] = _Doing(complete)
        completing["run"].ended(within=2.0)
        return operator.patch(f"/api/pentest/engagements/{engagement.pk}/", {"status": "cancelled"}, format="json")

    _answers_while_open(
        "an engagement's withdrawal", press,
        lambda: PentestScan.objects.create(
            user=engagement.created_by, engagement=engagement, target_url="https://client.example/", consent=True
        ),
    )
    assert completing["run"].ended()


def test_dispatch_is_switched_off_while_a_recompute_holds_its_deployment(operator):
    """The other way round. Switched off for the first time, the switch is a row being
    inserted under the deployment, and it waited for whoever held the deployment's lock:
    a scan's ingest, a re-derive, any write that recomputes the decision before it commits."""
    dep = _deployment()
    _answers_while_open(
        "dispatch switched off",
        lambda: operator.put(
            f"/api/assurance/deployments/{dep.uuid}/dispatch-policy/", {"enabled": False}, format="json"
        ),
        lambda: recompute_decision(Deployment.objects.get(pk=dep.pk)),
    )
    assert dep.dispatch_policy.enabled is False


def test_a_pause_answers_while_a_legal_review_of_its_deployment_is_being_settled(operator, monkeypatch):
    """Settling reads the owed row joined to its deployment. Locked with no ``of``, that
    read locked the deployment too, for the whole flagging of its claims."""
    dep = _deployment()
    obligation = LegalObligation.objects.create(
        jurisdiction="EU", source="GDPR", source_version="2016/679", operative_date=timezone.now().date()
    )
    LegalReviewOwed.objects.create(obligation=obligation, deployment=dep)
    flagging, go_on = threading.Event(), threading.Event()
    real = legal.flag_for_materiality_review

    def held(*args, **kwargs):
        flagging.set()
        go_on.wait(LANDS_WITHIN)
        return real(*args, **kwargs)

    monkeypatch.setattr(legal, "flag_for_materiality_review", held)
    settling = _Doing(lambda: legal.settle_reviews_owed(lambda deployment: None))
    try:
        assert flagging.wait(LANDS_WITHIN), "the settling never began to flag"
        pause = _Doing(_pause(operator, dep))
        answered = pause.ended(within=OPEN_FOR)
    finally:
        go_on.set()
    assert settling.ended() and pause.ended()
    assert answered, (
        f"a pause waited for a legal review's settling: it answered after {pause.took:.2f} s, once a settling held "
        f"for {OPEN_FOR:.2f} s went on"
    )
    assert pause.answer.status_code == 200, pause.answer.content
    assert not LegalReviewOwed.objects.exists()


# -------------------------------- no long transaction holds the deployment's own row


def _held_in(monkeypatch, module, name):
    """``module.name`` held on its first call until the event returned second is set; the
    first is set when it is reached."""
    reached, go_on = threading.Event(), threading.Event()
    real = getattr(module, name)

    def held(*args, **kwargs):
        if not reached.is_set():
            reached.set()
            go_on.wait(LANDS_WITHIN)
        return real(*args, **kwargs)

    monkeypatch.setattr(module, name, held)
    return reached, go_on


def _pauses_while(operator, dep, name, work, reached, go_on):
    """A pause of ``dep`` answers while ``work`` is held where it is, and stands after it."""
    working = _Doing(work)
    try:
        assert reached.wait(LANDS_WITHIN), f"{name} never got to where it is held"
        pause = _Doing(_pause(operator, dep))
        answered = pause.ended(within=OPEN_FOR)
    finally:
        go_on.set()
    assert working.ended() and pause.ended()
    assert answered, (
        f"a pause waited for {name}: it answered after {pause.took:.2f} s, once {name}, held for {OPEN_FOR:.2f} s, "
        f"went on"
    )
    assert pause.answer.status_code == 200, pause.answer.content
    dep.refresh_from_db()
    assert dep.decision == D.PAUSED, dep.decision
    _unbroken(dep)


def _scan_of(dep):
    return PentestScan.objects.create(
        user=dep.owner, target_url="https://client.example/", consent=True, status=PentestScan.STATUS_COMPLETED,
        engine_response={
            "findings": [{"type": "xss", "severity": "low", "title": "t"}],
            "coverage": {"checks": [{"check": "xss", "state": "performed"}]},
        },
    )


@pytest.mark.parametrize("step", ["unknowns.derive_unknowns", "served_route.note_route_quietly"])
def test_a_pause_answers_while_a_scans_ingest_is_still_at_work(operator, monkeypatch, step):
    """An ingest wrote the deployment's row and then derived its unknowns, 4.1 s for a
    thousand findings, all of it before it committed: a pause pressed then waited 4.9 s."""
    from assurance import served_route, unknowns
    from assurance.ingest import ingest_scan

    dep = _deployment()
    scan = _scan_of(dep)
    module, name = {"unknowns": unknowns, "served_route": served_route}[step.split(".")[0]], step.split(".")[1]
    reached, go_on = _held_in(monkeypatch, module, name)
    _pauses_while(
        operator, dep, "a scan's ingest",
        lambda: ingest_scan(scan, deployment=Deployment.objects.get(pk=dep.pk)), reached, go_on,
    )
    # And what the ingest wrote of the row is there, beside the pause it did not lift.
    assert dep.check_coverage["performed"] == ["xss"] and dep.last_complete_scan_at is not None
    assert dep.findings.count() == 1


def test_a_pause_answers_while_the_watches_of_a_deployment_saved_in_the_admin_are_read(operator, monkeypatch):
    """The admin's change form saved the deployment and then evaluated its every watch, up
    to ten seconds of it, inside the form's own transaction."""
    from assurance import latent
    from tests.test_every_other_writer_refreshes_the_decision import _admin_web, _change_form, _saved

    dep = _deployment()
    web = _admin_web()
    url = f"/admin/assurance/deployment/{dep.pk}/change/"
    posted = _change_form(web, url, name="renamed in the admin")
    saved = {}

    def save():
        saved["answer"] = web.post(url, posted)

    reached, go_on = _held_in(monkeypatch, latent, "fire_due_conditions")
    _pauses_while(operator, dep, "the admin's change form", save, reached, go_on)
    _saved(saved["answer"])
    assert dep.name == "renamed in the admin"


def test_a_pause_answers_while_the_account_that_owns_its_deployment_is_being_removed(operator):
    """An account's removal lets go of every row that names it, in one transaction: its
    deployments first, then its every claim event, 1.2 to 2.3 s for fifty thousand."""
    from django.db.models.signals import post_delete

    dep = _deployment()
    owner = dep.owner
    reached, go_on = threading.Event(), threading.Event()

    def removing(sender, instance, **kwargs):
        reached.set()  # every row is let go of, and nothing is committed
        go_on.wait(LANDS_WITHIN)

    post_delete.connect(removing, sender=type(owner), weak=False, dispatch_uid="a-removal-held")
    try:
        _pauses_while(
            operator, dep, "an account's removal",
            lambda: operator.delete(f"/api/accounts/users/{owner.pk}/"), reached, go_on,
        )
    finally:
        post_delete.disconnect(sender=type(owner), dispatch_uid="a-removal-held")
    assert dep.owner_id is None and not type(owner).objects.filter(pk=owner.pk).exists()


def _contradiction(dep, n):
    return AssuranceClaim.objects.create(
        deployment=dep, claim_type="ai_bom", statement=f"found {n}", fingerprint=f"{n:064x}",
        system_fingerprint="ab" * 32, policy_version="p", environment=dep.environment,
        status=AssuranceClaim.ClaimStatus.CONTRADICTED,
    )


def _writes(work, dep):
    """``work`` and the decision it moves, in one transaction, as every write route makes them."""
    with transaction.atomic():
        work()
        recompute_decision(Deployment.objects.get(pk=dep.pk))


@pytest.mark.parametrize("writer", ["a write route", "a scan's ingest"])
def test_a_pause_answers_while_a_write_reads_what_its_decision_is_computed_from(operator, monkeypatch, writer):
    """Every write that moves the decision reads its inputs before it commits: half a second
    for a thousand findings, more with each. It held the deployment's row meanwhile."""
    from assurance import decision as decision_module
    from assurance.ingest import ingest_scan

    dep = _deployment()
    scan = _scan_of(dep)
    work = {
        "a write route": lambda: _writes(lambda: _contradiction(dep, 1), dep),
        "a scan's ingest": lambda: ingest_scan(scan, deployment=Deployment.objects.get(pk=dep.pk)),
    }[writer]
    reached, go_on = _held_in(monkeypatch, decision_module, "_read_inputs_once")
    _pauses_while(operator, dep, writer, work, reached, go_on)


def _read_then_overtaken(monkeypatch, first, overtakes, times=1):
    """``first`` reads its decision's inputs; before it writes, ``overtakes`` runs and
    commits, on each of its first ``times`` reads. Returns how many times it read."""
    from assurance import decision as decision_module

    real, reads, owner = decision_module._read_inputs_once, [], []

    def reading(row, keyring):
        parts = real(row, keyring)
        if threading.current_thread() in owner:
            reads.append(parts)
            if len(reads) <= times:
                other = _Doing(overtakes)
                assert other.ended(within=OPEN_FOR), "what overtakes a read waited for the reader's lock"
        return parts

    def run():
        owner.append(threading.current_thread())
        first()

    monkeypatch.setattr(decision_module, "_read_inputs_once", reading)
    assert _Doing(run).ended()
    monkeypatch.undo()
    return len(reads)


def _holds_every_input(dep):
    """The stored decision is what its inputs give now, and its log is unbroken."""
    log = _unbroken(dep)
    left = dep.decision
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == left, log
    return left


def test_an_input_that_lands_between_the_read_and_the_lock_is_in_the_decision(monkeypatch):
    dep = _deployment()
    recompute_decision(Deployment.objects.get(pk=dep.pk))
    reads = _read_then_overtaken(
        monkeypatch,
        first=lambda: _writes(lambda: _of_the_deployment(dep)(), dep),
        overtakes=lambda: _writes(lambda: _contradiction(dep, 1), dep),
    )
    assert reads == 2
    assert _holds_every_input(dep) not in (D.READY, D.READY_RESTRICTED)


def test_an_input_that_moves_no_revision_is_seen_all_the_same(monkeypatch):
    """The decision is held down by one contradiction. A write takes it away and reads that
    nothing holds the decision now; before it writes, another contradiction is recorded and
    commits. The decision it recomputed is the one in force, so no revision moved, and the
    row names the same one. Its version does not."""
    dep = _deployment()
    held_down = _contradiction(dep, 1)
    recompute_decision(Deployment.objects.get(pk=dep.pk))
    dep.refresh_from_db()
    capped, revision_before = dep.decision, dep.decision_revision
    seen = []

    def records_another():
        _writes(lambda: _contradiction(dep, 2), dep)
        seen.append(Deployment.objects.values_list("decision", "decision_revision").get(pk=dep.pk))

    reads = _read_then_overtaken(
        monkeypatch,
        first=lambda: _writes(
            lambda: AssuranceClaim.objects.filter(pk=held_down.pk).update(status="revoked"), dep
        ),
        overtakes=records_another,
    )
    assert seen == [(capped, revision_before)], "the input moved the revision, and this shows nothing"
    assert reads == 2
    assert _holds_every_input(dep) == capped


def test_a_write_overtaken_every_time_reads_under_the_lock_and_is_still_right(monkeypatch):
    """Overtaken on each of its tries it takes the lock and reads under it, as it always
    did: decided, and last."""
    from assurance.revision import READ_FIRST_ROUNDS

    dep = _deployment()
    recompute_decision(Deployment.objects.get(pk=dep.pk))
    recorded = iter(range(1, 100))
    reads = _read_then_overtaken(
        monkeypatch,
        first=lambda: _writes(lambda: _of_the_deployment(dep)(), dep),
        overtakes=lambda: _writes(lambda: _contradiction(dep, next(recorded)), dep),
        times=READ_FIRST_ROUNDS,
    )
    assert reads == READ_FIRST_ROUNDS + 1
    assert _holds_every_input(dep) not in (D.READY, D.READY_RESTRICTED)
    assert not dep.decision_policy.startswith("unrecomputed:"), dep.decision_policy


def test_a_pause_gives_up_on_a_row_somebody_holds_says_it_is_owed_and_lands_when_sent_again(operator):
    """A transaction opened by hand on the deployment's row, and left open. No lock mode
    helps: the pause writes that row. It stops waiting, saves nothing and says so."""
    dep = _deployment()
    before = _log(dep)
    with _Open(lambda: Deployment.objects.filter(pk=dep.pk).update(name="held by hand")):
        pause = _Doing(_pause(operator, dep))
        assert pause.ended(within=OPEN_FOR), "a pause hung on a row held by hand"
        assert pause.answer.status_code == 503, pause.answer.content
        assert pause.answer["Retry-After"] == "1"
        said = pause.answer.json()
        assert (said["code"], said["paused"], said["owed"]) == ("pause_owed", False, True), said
        assert "NOT in force" in said["detail"] and "Send it again" in said["detail"], said
        # Said of the deployment as it stands: nothing was written.
        assert _log(dep) == before and said["decision"] == Deployment.objects.get(pk=dep.pk).decision
    print(f"a pause of a row held by hand: {pause.took:.2f} s")
    again = _pause(operator, dep)()
    assert again.status_code == 200 and again.json()["decision"] == D.PAUSED, again.content
    _unbroken(dep)


# ------------------------------------------ what the lock is for, it still does


def _log(dep):
    return list(
        DecisionTransition.objects.filter(deployment=dep).order_by("revision").values_list(
            "revision", "from_decision", "to_decision"
        )
    )


def _unbroken(dep):
    """The transition log of ``dep`` has no duplicate and no gap, each move runs from what
    the one before it recorded, and the row stands where the log ends."""
    log = _log(dep)
    assert [revision for revision, _from, _to in log] == list(range(1, len(log) + 1)), log
    assert [before for _revision, before, _to in log[1:]] == [to for _revision, _from, to in log[:-1]], log
    dep.refresh_from_db()
    assert (dep.decision_revision, dep.decision or "") == (log[-1][0], log[-1][2]), (dep.decision_revision, log[-1])
    return log


def test_a_recompute_still_waits_for_another_of_the_same_deployment(monkeypatch):
    """Two recomputes of one deployment take the lock one after the other: the second
    reads the row the first committed, so neither a revision nor a move is lost."""
    dep = _deployment()
    recompute_decision(Deployment.objects.get(pk=dep.pk), paused=False)
    before = len(_log(dep))
    locked, go_on = threading.Event(), threading.Event()
    real = revision.decision_in_force

    def held(row):
        read = real(row)
        if not locked.is_set():
            locked.set()
            go_on.wait(LANDS_WITHIN)
        return read

    monkeypatch.setattr(revision, "decision_in_force", held)
    first = _Doing(lambda: recompute_decision(Deployment.objects.get(pk=dep.pk), paused=True))
    try:
        assert locked.wait(LANDS_WITHIN), "the first recompute never took its lock"
        second = _Doing(lambda: recompute_decision(Deployment.objects.get(pk=dep.pk), paused=False))
        overtook = second.ended(within=2.0)
    finally:
        go_on.set()
    assert first.ended() and second.ended()
    assert not overtook, "a second recompute went ahead under the first one's lock"
    log = _unbroken(dep)
    assert [to == D.PAUSED for _revision, _from, to in log[before:]] == [True, False], log


def test_recomputes_and_inserts_of_one_deployment_at_once_leave_an_unbroken_log():
    """Pauses, lifts and rows being inserted, all at once: every recompute is one move in
    an unbroken sequence, no writer is refused and no two wait for each other."""
    dep = _deployment()
    go = threading.Barrier(9)

    def recomputes(paused):
        go.wait(LANDS_WITHIN)
        for _n in range(6):
            recompute_decision(Deployment.objects.get(pk=dep.pk), paused=paused)

    def imports():
        go.wait(LANDS_WITHIN)
        for _n in range(6):
            with transaction.atomic():
                _of_the_deployment(dep)()
                connection.check_constraints()
                recompute_decision(Deployment.objects.get(pk=dep.pk))

    running = [_Doing(lambda paused=paused: recomputes(paused)) for paused in (True, False, True, False)]
    running += [_Doing(imports) for _n in range(4)]
    go.wait(LANDS_WITHIN)
    assert all([work.ended() for work in running])
    assert Unknown.objects.filter(deployment=dep, question="an open import's row").count() == 24
    _unbroken(dep)


def test_a_row_inserted_under_a_recomputes_lock_is_in_the_decision_its_own_refresh_leaves(monkeypatch):
    """Nothing needs the lock to keep an input from being inserted: a write of one refreshes
    the decision itself, in its own transaction or after it, and THAT waits for the lock. So
    a row inserted while another recompute has read its inputs, and not yet written, is read
    by the refresh that follows it."""
    from assurance import decision as decision_module

    dep = _deployment()
    recompute_decision(Deployment.objects.get(pk=dep.pk))
    read, go_on = threading.Event(), threading.Event()
    real = decision_module._read_inputs_once

    def held(locked, keyring):
        parts = real(locked, keyring)
        if not read.is_set():
            read.set()
            go_on.wait(LANDS_WITHIN)
        return parts

    monkeypatch.setattr(decision_module, "_read_inputs_once", held)
    first = _Doing(lambda: recompute_decision(Deployment.objects.get(pk=dep.pk)))
    assert read.wait(LANDS_WITHIN), "the first recompute never read its inputs"
    inserted = threading.Event()

    def contradicts():
        with transaction.atomic():
            AssuranceClaim.objects.create(
                deployment=dep, claim_type="ai_bom", statement="found meanwhile", fingerprint="c" * 64,
                system_fingerprint="ab" * 32, policy_version="p", environment=dep.environment,
                status=AssuranceClaim.ClaimStatus.CONTRADICTED,
            )
            connection.check_constraints()
            inserted.set()
            recompute_decision(Deployment.objects.get(pk=dep.pk))

    second = _Doing(contradicts)
    try:
        assert inserted.wait(OPEN_FOR), "the insert waited for the recompute's lock"
        assert not second.ended(within=1.0), "the refresh did not wait for the lock"
    finally:
        go_on.set()
    assert first.ended() and second.ended()
    monkeypatch.undo()
    dep.refresh_from_db()
    left = dep.decision
    assert left not in (D.READY, D.READY_RESTRICTED), left
    assert recompute_decision(Deployment.objects.get(pk=dep.pk)) == left
    _unbroken(dep)


def test_a_watch_declared_while_a_re_derive_closes_its_claim_is_carried_by_the_next_refresh():
    """A re-derive carries the watches of a claim it supersedes. One being declared at that
    moment it does not see, and it is left on the version just closed (a declaration checks
    nothing until its commit, so the plain lock did not wait for one either). The next
    refresh carries it, as it does whatever a re-derive left behind."""
    dep = _deployment()
    before = _current(dep)
    declared, go_on = threading.Event(), threading.Event()

    def declares():
        with transaction.atomic():
            for claim in before:
                LatentCondition.objects.create(
                    deployment=dep, claim=claim, kind=LatentCondition.Kind.ASSET_APPEARS, subject="nothing-of-this-name",
                    description="declared meanwhile", state=LatentCondition.State.PENDING,
                )
            connection.check_constraints()
            declared.set()
            go_on.wait(LANDS_WITHIN)

    declaring = _Doing(declares)
    try:
        assert declared.wait(LANDS_WITHIN), "the watches were never declared"
        AssuranceClaim.objects.filter(pk__in=[claim.pk for claim in before]).update(policy_version="an earlier policy")
        rederive = _Doing(lambda: derive_claims(Deployment.objects.get(pk=dep.pk)))
        assert rederive.ended(within=OPEN_FOR), "the re-derive waited for the declaration"
        assert rederive.answer["superseded"] == len(before), rederive.answer
    finally:
        go_on.set()
    assert declaring.ended()
    watches = LatentCondition.objects.filter(deployment=dep, claim__in=AssuranceClaim.objects.current())
    assert not watches.exists()
    refresh_stored_decisions([dep.pk])
    assert watches.count() == len(before)
