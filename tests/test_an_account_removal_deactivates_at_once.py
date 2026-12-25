"""An account's removal deactivates it at once, and its records follow after the answer
(the SAFETY RULE; owner, 1 Dec: "Account deletion deactivates at once and cascades
afterwards"; bundle 6, piece 2).

Removing an operator is a stop (``accounts:user-detail`` DELETE, in
``safety.stops.STOP_ROUTES``). It ran Django's delete collector inside the request's own
transaction: every row that names the account read, then deleted or let go, before the
stop answered -- reads that grow with the account's history, with nothing bounding them,
under the database's write lock.

Now the removal is ONE bounded write first: the account deactivated (one UPDATE), after
which it cannot sign in, act, or refresh a session. Whether a record PROTECTs it is asked
with one EXISTS per such relation (a count the schema fixes, not the account's history).
The answer then says what has happened in ``X-Account-Removal``:
``deactivated; removal pending`` (204) or, where a record depends on it,
``deactivated; not removed: other records depend on it`` (200, as before, with the
body that said so). The removal itself -- the collector's reads, with no transaction
open, then its writes in one -- runs once the answer is written (the response's
closers), never before it. A removal that fails there leaves the account deactivated,
its tokens revoked, and says so at ERROR; a second removal of the same account is
answered the same way, and one made after the account is gone is the 404 of any
account that does not exist.
"""

from __future__ import annotations

import logging
import threading
import uuid

import pytest
from django.contrib.auth import get_user_model
from django.db import DatabaseError, connection
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import RefreshToken

from accounts import views as account_views
from tests.test_no_control_holds_back_a_stop import _admin, _client_for, _user

User = get_user_model()

PENDING = "deactivated; removal pending"
NOT_REMOVED = "deactivated; not removed: other records depend on it"
#: How long the test waits for a thread it started.
WAIT = 30.0


def _answer_statements() -> int:
    """The statements a removal runs before it answers, whatever the account's history
    (the operator authenticated by the test client, so not read): the account read, the
    one UPDATE that deactivates it, and one EXISTS per relation that PROTECTs or
    RESTRICTs an account."""
    from django.db import models

    guarded = [r for r in User._meta.related_objects if getattr(r, "on_delete", None) in (models.PROTECT, models.RESTRICT)]
    assert guarded, "no relation protects an account: the EXISTS this counts would be none"
    return 2 + len(guarded)


def _remove(admin, account):
    return _client_for(admin).delete(f"/api/accounts/users/{account.pk}/")


def _bearer(token):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    return client


def _refused(account, refresh, password="x"):
    """Every way the account had in, each answered: (signed in, acted, refreshed)."""
    signed_in = APIClient().post(
        "/api/token/", {"username": account.username, "password": password}, format="json",
        REMOTE_ADDR=f"10.9.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250}",
    ).status_code
    acted = _bearer(str(refresh.access_token)).get("/api/accounts/users/me/").status_code
    refreshed = APIClient().post("/api/token/refresh/", {"refresh": str(refresh)}, format="json").status_code
    return signed_in, acted, refreshed


class _CascadeGate:
    """Holds the removal that follows the answer until ``release()``."""

    def __init__(self, monkeypatch):
        self.reached, self.released = threading.Event(), threading.Event()
        real = account_views._remove_after_the_answer

        def held(pk, destroy=None):
            self.reached.set()
            self.released.wait(WAIT)
            return real(pk, destroy)

        monkeypatch.setattr(account_views, "_remove_after_the_answer", held)

    def release(self):
        self.released.set()


@pytest.mark.django_db(transaction=True)
def test_the_account_is_deactivated_and_refused_before_its_records_are_removed(monkeypatch):
    admin, leaver = _admin(), _user("analyst")
    refresh = RefreshToken.for_user(leaver)
    assert _refused(leaver, refresh)[1] == 200  # it could act before
    gate = _CascadeGate(monkeypatch)
    out = {}

    def remove():
        try:
            out["answer"] = _remove(admin, leaver)
        except Exception as exc:  # noqa: BLE001 - reported below
            out["error"] = exc
        finally:
            connection.close()

    thread = threading.Thread(target=remove, daemon=True)
    thread.start()
    try:
        assert gate.reached.wait(WAIT), "the removal never followed the answer"
        # The answer is written; the records are not yet removed.
        assert User.objects.filter(pk=leaver.pk, is_active=False).exists()
        signed_in, acted, refreshed = _refused(leaver, refresh)
        assert signed_in in (400, 401) and acted == 401 and refreshed == 401, (signed_in, acted, refreshed)
    finally:
        gate.release()
        thread.join(WAIT)
    assert "error" not in out, out
    answer = out["answer"]
    assert answer.status_code == 204 and answer[account_views.REMOVAL_HEADER] == PENDING
    assert not User.objects.filter(pk=leaver.pk).exists()


@pytest.mark.django_db
def test_the_answer_says_what_has_happened():
    admin = _admin()
    plain = _user("analyst")
    answer = _remove(admin, plain)
    assert answer.status_code == 204, answer.content
    assert answer[account_views.REMOVAL_HEADER] == PENDING
    assert account_views.REMOVAL_SAID == {"pending": PENDING, "not_removed": NOT_REMOVED}
    assert not User.objects.filter(pk=plain.pk).exists()
    kept = _protected_account()
    answer = _remove(admin, kept)
    assert answer.status_code == 200 and answer[account_views.REMOVAL_HEADER] == NOT_REMOVED
    assert answer.data["deactivated"] is True and answer.data["removed"] is False
    assert User.objects.filter(pk=kept.pk, is_active=False).exists()


def _protected_account():
    """An account a MaterialityDecision names as its decider (PROTECT)."""
    from datetime import date

    from assurance.models import AssuranceClaim, Deployment, LegalObligation, MaterialityDecision

    leaver = _user("analyst")
    dep = Deployment.objects.create(name=f"dep-{uuid.uuid4().hex[:6]}")
    claim = AssuranceClaim.objects.create(
        deployment=dep, claim_type="data_boundary", statement="s", fingerprint="f",
        system_fingerprint="sf", policy_version="p", environment="prod",
    )
    obligation = LegalObligation.objects.create(
        jurisdiction="eu", authority_tier="binding", source="src", source_version="1", operative_date=date(2024, 1, 1),
    )
    MaterialityDecision.objects.create(
        claim=claim, obligation=obligation, decided_by=leaver, material=True, rationale="because"
    )
    return leaver


@pytest.mark.django_db
def test_a_removal_whose_records_cannot_be_removed_leaves_the_account_deactivated_and_says_so(monkeypatch, caplog):
    from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken

    admin, leaver = _admin(), _user("analyst")
    refresh = RefreshToken.for_user(leaver)
    outstanding = OutstandingToken.objects.get(jti=refresh["jti"])

    def fails(self, *args, **kwargs):
        raise DatabaseError("disk I/O error")

    monkeypatch.setattr(User, "delete", fails)
    caplog.set_level(logging.ERROR, logger="accounts.views")
    answer = _remove(admin, leaver)
    assert answer.status_code == 204 and answer[account_views.REMOVAL_HEADER] == PENDING
    monkeypatch.undo()
    stored = User.objects.get(pk=leaver.pk)
    assert stored.is_active is False
    assert BlacklistedToken.objects.filter(token=outstanding).exists()
    said = [r.getMessage() for r in caplog.records if r.name == "accounts.views" and r.levelno >= logging.ERROR]
    assert any("deactivated" in message and "not removed" in message for message in said), said
    # A second removal of it is answered as the first was, and this time completes.
    again = _remove(admin, leaver)
    assert again.status_code == 204 and again[account_views.REMOVAL_HEADER] == PENDING
    assert not User.objects.filter(pk=leaver.pk).exists()


@pytest.mark.django_db
def test_a_second_removal_while_the_first_is_pending_is_answered_and_both_end_once(monkeypatch):
    admin, leaver = _admin(), _user("analyst")
    pending = []
    monkeypatch.setattr(account_views, "_remove_after_the_answer", lambda pk, destroy=None: pending.append(pk))
    first, second = _remove(admin, leaver), _remove(admin, leaver)
    assert [first.status_code, second.status_code] == [204, 204]
    assert first[account_views.REMOVAL_HEADER] == second[account_views.REMOVAL_HEADER] == PENDING
    assert pending == [leaver.pk, leaver.pk]
    monkeypatch.undo()
    for pk in pending:
        account_views._remove_after_the_answer(pk)  # the second finds nothing left, and says so quietly
    assert not User.objects.filter(pk=leaver.pk).exists()
    assert _remove(admin, leaver).status_code == 404


def _engagements(owner, count):
    from pentest.models import Engagement

    Engagement.objects.bulk_create(
        [Engagement(name=f"e{i}", created_by=owner, status="completed", scope_hosts=["a.example"]) for i in range(count)]
    )


@pytest.mark.django_db
def test_the_removals_answer_is_bounded_by_a_count_of_statements_not_by_the_accounts_history(monkeypatch):
    admin = _admin()
    counts = {}
    real = account_views.UserViewSet.destroy
    for history in (0, 300):
        leaver = _user("analyst")
        _engagements(leaver, history)
        seen = {}

        def destroy(self, request, *args, _seen=seen, **kwargs):
            response = real(self, request, *args, **kwargs)
            _seen["answered_after"] = len(connection.queries)
            return response

        monkeypatch.setattr(account_views.UserViewSet, "destroy", destroy)
        with CaptureQueriesContext(connection) as captured:
            began = len(connection.queries)
            assert _remove(admin, leaver).status_code == 204
        counts[history] = seen["answered_after"] - began
        assert len(captured) > counts[history]  # the removal ran after the answer
        assert not User.objects.filter(pk=leaver.pk).exists()
    assert counts[0] == counts[300], counts
    assert counts[0] == _answer_statements(), counts


@pytest.mark.django_db(transaction=True)
def test_a_removal_first_lets_go_of_the_rows_a_stop_writes(monkeypatch):
    """The removal takes the account off every row that names it in one transaction, and holds
    each until it commits: a pause of a deployment it owned waited for the rest. The rows a
    stop writes are let go of before it, each table by itself."""
    from django.db import models

    from assurance.models import Deployment
    from failsafe.models import FailsafeCommand
    from pentest.models import Engagement, PentestScan

    admin, leaver = _admin(), _user("analyst")
    dep = Deployment.objects.create(name="owned", owner=leaver)
    scan = PentestScan.objects.create(user=leaver, target_url="https://client.example/", consent=True)
    engagement = Engagement.objects.create(name="e", client_name="c", created_by=leaver)
    command = FailsafeCommand.objects.create(
        engine_id="e", action="pause", nonce="n", issued_at="now", expires_at="later", initiator=leaver
    )
    held = []
    real = User.delete

    def removing(self, *args, **kwargs):
        held.extend([
            Deployment.objects.get(pk=dep.pk).owner_id, PentestScan.objects.get(pk=scan.pk).user_id,
            Engagement.objects.get(pk=engagement.pk).created_by_id, FailsafeCommand.objects.get(pk=command.pk).initiator_id,
        ])
        return real(self, *args, **kwargs)

    monkeypatch.setattr(User, "delete", removing)
    assert _remove(admin, leaver).status_code == 204
    assert held == [None] * 4, held
    assert not User.objects.filter(pk=leaver.pk).exists()
    # Every model named is one that names an account so, or the list has gone stale.
    named = {
        relation.related_model._meta.label for relation in User._meta.related_objects
        if relation.on_delete is models.SET_NULL
    }
    assert account_views._A_STOP_WRITES <= named
