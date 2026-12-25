"""No stop waits for a row somebody else is inserting (the SAFETY RULE).

On PostgreSQL a row that refers to another takes ``FOR KEY SHARE`` on the row it refers to
when its foreign key is checked, and holds it until its transaction ends. A plain
``select_for_update()`` takes ``FOR UPDATE``, which waits for that share. A pause, a claim's
take-down and a failsafe stop's signature each lock a row that others refer to, so each
waited for an insert under it: for as long as a large import's commit checked its rows
(1.9 s for a hundred thousand), and for as long as a transaction that had checked its rows
stayed open. ``select_for_update(no_key=True)`` takes ``FOR NO KEY UPDATE``, which does not
wait for the share, and still waits for every other writer of the row. It is right wherever
the row's key does not change under the lock.

And a locked read that joins another table (``select_related``) locks the joined rows too,
unless ``of`` names the one it means: settling a legal review locked its deployment that way,
and a pause waited for the whole of it.

The suite runs on SQLite, where Django leaves the lock out of the statement, so no test
running here can show a wait. Two things hold it instead:

- the code is read: every lock in it leaves the key free, or is on a row nothing refers to,
  or is listed in :data:`REVIEWED` with why no stop waits for it; and none locks a row it
  only joined
  (:func:`test_every_lock_leaves_the_key_free_or_says_why`); and each stop is pressed, and the
  locks it asks for are looked at (:func:`test_no_stop_asks_for_a_lock_an_insert_can_hold_up`);
- the real case, two transactions on a PostgreSQL server
  (``tests/postgres_lock_cases.py``), runs where ``ATHENA_TEST_POSTGRES_URL`` names one, and
  is skipped, saying so, where it does not. CI has no PostgreSQL server, so it is skipped
  there: run it by hand (the command is in that file).

What no lock mode helps is a transaction that has written the deployment's own row: a pause
writes that row too, and waits until it ends. So a transaction writes it last, just before
it commits: a scan's ingest wrote it and then derived its unknowns, and a pause waited 4.9 s
for a thousand findings; the admin's change form saved it and then read every watch. And
where somebody holds the row all the same, the pause waits a short time, saves nothing,
answers that it is owed and why, and lands when it is sent again.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import uuid
from collections import Counter
from pathlib import Path
from typing import NamedTuple

import pytest
from django.apps import apps
from django.db import OperationalError, connection
from django.db.models.query import QuerySet
from django.test.utils import CaptureQueriesContext

from tests.test_a_stop_in_force_keeps_being_served import _draft, _sign, clock, keys  # noqa: F401 - fixtures, used by name
from tests.test_an_override_revoke_is_a_stop_whatever_its_body import _override
from tests.test_no_control_holds_back_a_stop import _admin, _client_for, _deployment, _poll
from tests.test_no_control_holds_back_a_stop import configure, rates  # noqa: F401 - fixtures, used by name

REPO = Path(__file__).resolve().parent.parent

#: The tests' own environment variable naming the PostgreSQL server the two-transaction
#: cases run on (``tests/postgres_lock_database.py``, which reads it the same way).
ADDRESS = "ATHENA_TEST_POSTGRES_URL"

#: The rows a stop locks. Every lock on one of them, a stop's or not, leaves the key free:
#: a writer that waits for an insert under one row while it holds another a stop needs
#: holds the stop back as surely as if the stop had waited itself. None can be reviewed
#: away below.
A_STOP_LOCKS = {"Deployment", "AssuranceClaim", "FailsafeCommand", "ApprovedWorkflow"}

#: Every other lock that holds the key of a row something refers to (or of a row the
#: reader cannot name), by where it is taken, and why no stop waits for it. A row nothing
#: refers to needs no line here: no insert ever holds its key.
REVIEWED = {
    ("assurance/assets.py", "_settle_legacy_rows"): "component rows, taken in an ingest before it holds any row a "
    "stop writes; no stop writes or locks one",
    ("assurance/evidence_audit.py", "invalidate_claim_evidence"): "an evidence row; no stop reads, writes or locks one",
    ("assurance/evidence_audit.py", "record_claim_evidence"): "the evidence row an item supersedes, taken under the "
    "claim's lock; the one row that refers to it was written in the transaction that made it, which has ended",
    ("assurance/legal_api.py", "LegalObligationSupersedeView.post"): "an obligation's version; no stop touches one",
    ("assurance/repair_contract.py", "agree"): "a finding, for its next contract's number; no stop touches one",
    ("pentest/views.py", "_complete"): "an engagement, at a scan's completion, which holds nothing else while it "
    "waits; an engagement's withdrawal is one UPDATE that changes no key, which waits for no insert "
    "(tests/postgres_lock_cases.py)",
    ("pentest/views.py", "run_llm_pentest_scan"): "as _complete",
    ("pentest/views.py", "engagement_detail"): "an engagement, in its DELETE alone, which is no stop and waits for a "
    "launch under it to end, so that none falls between the look and the delete; a withdrawal, as at _complete",
}


class Lock(NamedTuple):
    path: str
    function: str
    line: int
    model: str | None  #: the model locked, or None where the reader cannot tell
    free: bool  #: the key is left free: ``no_key=True``, written out
    joins: bool  #: a row joined to it is locked as well: ``select_related`` with no ``of=("self",)``


_LOCKS = {"select_for_update", "update_or_create"}
_SQL = re.compile(r"\bFOR\s+(NO\s+KEY\s+)?UPDATE\b|\bLOCK\s+TABLE\b", re.IGNORECASE)


def _relations() -> dict:
    """The model each reverse relation's accessor reaches: ``deployment.approved_workflows``
    is a queryset of ``ApprovedWorkflow``."""
    found: dict = {}
    for model in apps.get_models():
        for relation in model._meta.related_objects:
            found.setdefault(relation.get_accessor_name(), relation.related_model.__name__)
    return found


def _model(chain, relations) -> str | None:
    """The model the queryset at the root of ``chain`` is of, or None."""
    while isinstance(chain, (ast.Call, ast.Attribute)):
        if isinstance(chain, ast.Attribute):
            if chain.attr in ("objects", "_base_manager", "_default_manager"):
                owner = chain.value
                return owner.id if isinstance(owner, ast.Name) else getattr(owner, "attr", None)
            if chain.attr in relations:
                return relations[chain.attr]
            chain = chain.value
        else:
            chain = chain.func
    return None


def _locks(sources: dict, relations: dict) -> list[Lock]:
    """Every row lock ``sources`` (path: text) takes: each ``select_for_update``, called or
    handed on; each ``update_or_create``, which Django makes with a plain one; and each SQL
    string that asks for one. What the reader cannot read is a lock that holds the key."""
    found = []
    for path, text in sorted(sources.items()):
        parents, docstrings = {}, set()
        tree = ast.parse(text)
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                parents[child] = node
            body = getattr(node, "body", None)
            if isinstance(body, list) and body and isinstance(body[0], ast.Expr):
                docstrings.add(body[0].value)

        def function(node, parents=parents):
            names = []
            while node is not None:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names.append(node.name)
                node = parents.get(node)
            return ".".join(reversed(names))

        def lock(node, model=None, free=False, joins=False, path=path, function=function):
            found.append(Lock(path, function(node), node.lineno, model, free, joins))

        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and node not in docstrings:
                if node.value in _LOCKS or _SQL.search(node.value):
                    lock(node)
            if not isinstance(node, ast.Attribute) or node.attr not in _LOCKS:
                continue
            call = parents.get(node)
            if not isinstance(call, ast.Call) or call.func is not node:
                lock(node)  # handed on, not called: how it is called is not read
                continue
            # The whole chain the call stands in, for a join written before it or after.
            chain, steps = call, []
            while isinstance(parents.get(chain), (ast.Attribute, ast.Call)) and (
                getattr(parents[chain], "value", None) is chain or getattr(parents[chain], "func", None) is chain
            ):
                chain = parents[chain]
            inner = chain
            while isinstance(inner, (ast.Attribute, ast.Call)):
                if isinstance(inner, ast.Attribute):
                    steps.append(inner.attr)
                inner = inner.value if isinstance(inner, ast.Attribute) else inner.func
            given = {keyword.arg: keyword.value for keyword in call.keywords}
            free = isinstance(given.get("no_key"), ast.Constant) and given["no_key"].value is True
            of = given.get("of")
            only_self = (
                isinstance(of, (ast.Tuple, ast.List))
                and [getattr(name, "value", None) for name in of.elts] == ["self"]
            )
            lock(node, _model(node.value, relations), free, "select_related" in steps and not only_self)
    return found


#: Top-level directories that are not the service's own code. ``config`` holds settings,
#: which no test of code reads, and takes no lock.
_NOT_THE_SERVICE = {"tests", "config", "frontend", "node_modules", "docs", "templates"}


def _sources() -> dict:
    """The service's own Python, by path: no test, no settings, and no migration (none
    runs beside a stop: it locks whole tables)."""
    packages = {
        path.relative_to(REPO).parts[0] for pattern in ("*/*.py", "*/*/*.py") for path in REPO.glob(pattern)
    }
    packages = {name for name in packages - _NOT_THE_SERVICE if not name.startswith(".")}
    assert {"accounts", "assurance", "failsafe", "pentest", "safety"} <= packages, packages
    found = {}
    for package in sorted(packages):
        for path in sorted((REPO / package).rglob("*.py")):
            if "migrations" not in path.parts and "settings" not in path.name.lower():
                found[path.relative_to(REPO).as_posix()] = path.read_text(encoding="utf-8")
    return found


def _referred_to(model) -> bool:
    """Whether any row refers to a row of ``model``: only then can an insert hold its key."""
    return any(not relation.many_to_many for relation in model._meta.related_objects)


def test_every_lock_leaves_the_key_free_or_says_why():
    locks = _locks(_sources(), _relations())
    where = "{0.path}:{0.line} ({0.function}, {0.model})".format
    joined = [where(lock) for lock in locks if lock.joins]
    assert joined == [], f"a locked read that joins another table locks its rows too; name of=('self',): {joined}"
    held = [lock for lock in locks if not lock.free]
    stops = [where(lock) for lock in held if lock.model in A_STOP_LOCKS]
    assert stops == [], (
        f"a stop locks these rows, and a plain lock waits for every insert under one; take no_key=True: {stops}"
    )
    alone = {model.__name__ for model in apps.get_models() if not _referred_to(model)}
    held = [lock for lock in held if lock.model not in alone]
    unread = [where(lock) for lock in held if (lock.path, lock.function) not in REVIEWED]
    assert unread == [], (
        f"a lock that holds the row's key waits for every insert under it. Take no_key=True, or say in REVIEWED "
        f"why no stop waits for it: {unread}"
    )
    gone = sorted(set(REVIEWED) - {(lock.path, lock.function) for lock in held})
    assert gone == [], f"reviewed, and no longer there: {gone}"
    # The reader read what a stop is known to lock, or it proved nothing.
    free = Counter((lock.path, lock.model) for lock in locks if lock.free)
    assert free[("assurance/revision.py", "Deployment")] == 2, free
    assert free[("assurance/decision.py", "Deployment")] == 1, free
    assert free[("assurance/claims.py", "AssuranceClaim")] == 3, free
    assert free[("failsafe/views.py", "FailsafeCommand")] == 1, free
    assert free[("assurance/views.py", "ApprovedWorkflow")] == 1, free


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("Deployment.objects.select_for_update(no_key=True).get(pk=1)", ("Deployment", True, False)),
        ("Deployment.objects.select_for_update().get(pk=1)", ("Deployment", False, False)),
        ("Deployment.objects.filter(pk=1).select_for_update(nowait=True)", ("Deployment", False, False)),
        ("models.Deployment._base_manager.select_for_update(no_key=False)", ("Deployment", False, False)),
        ("Deployment.objects.select_for_update(no_key=flag)", ("Deployment", False, False)),
        ("Deployment.objects.select_for_update(**how)", ("Deployment", False, False)),
        ("dep.approved_workflows.select_for_update(no_key=True)", ("ApprovedWorkflow", True, False)),
        ("rows.select_for_update()", (None, False, False)),
        ("LegalReviewOwed.objects.select_for_update().select_related('deployment')", ("LegalReviewOwed", False, True)),
        ("LegalReviewOwed.objects.select_related('deployment').select_for_update(no_key=True)",
         ("LegalReviewOwed", True, True)),
        ("LegalReviewOwed.objects.select_for_update(of=('self',)).select_related('deployment')",
         ("LegalReviewOwed", False, False)),
        ("LegalReviewOwed.objects.select_for_update(of=('self', 'deployment')).select_related('deployment')",
         ("LegalReviewOwed", False, True)),
        ("Deployment.objects.update_or_create(name='a')", ("Deployment", False, False)),
        ("take = Deployment.objects.select_for_update", (None, False, False)),
        ("getattr(rows, 'select_for_update')()", (None, False, False)),
        ("cursor.execute('SELECT 1 FROM assurance_deployment FOR UPDATE')", (None, False, False)),
    ],
)
def test_the_reader_reads_each_way_a_lock_is_written(source, expected):
    found = _locks({"a.py": f"def f():\n    {source}\n"}, _relations())
    assert [(lock.model, lock.free, lock.joins) for lock in found] == [expected]
    assert found[0].function == "f"


def test_the_reader_passes_words_about_a_lock():
    source = '"""``select_for_update`` takes FOR UPDATE."""\ndef f():\n    "FOR UPDATE, it says."\n    return rows.get()\n'
    assert _locks({"a.py": source}, _relations()) == []


@pytest.fixture()
def asked(monkeypatch):
    """Every row lock asked for from here on: ``(model, holds the key)``."""
    real, found = QuerySet.select_for_update, []

    def recording(self, *args, **kwargs):
        found.append((self.model, not kwargs.get("no_key", False)))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(QuerySet, "select_for_update", recording)
    return found


@pytest.mark.django_db
def test_no_stop_asks_for_a_lock_an_insert_can_hold_up(rates, keys, asked):  # noqa: F811
    """Each stop is pressed through its route; every row lock it asks for leaves the key
    free, or is on a row nothing refers to."""
    from assurance.models import ApprovedWorkflow, AssuranceClaim, Deployment
    from failsafe.models import FailsafeCommand
    from pentest.models import Engagement, PentestScan

    admin = _admin()
    operator = _client_for(admin)
    paused, taken, switched, approved = (_deployment() for _ in range(4))
    revoked, contradicted = AssuranceClaim.objects.filter(deployment=taken).current().order_by("pk")[:2]
    closed = AssuranceClaim.objects.create(
        deployment=taken, claim_type=contradicted.claim_type, statement="closed", fingerprint=contradicted.fingerprint,
        system_fingerprint="ab" * 32, policy_version="p", environment="production",
        status=AssuranceClaim.ClaimStatus.SUPERSEDED, valid_to=contradicted.valid_from,
    )
    ApprovedWorkflow.objects.create(deployment=approved, slug="leaves", name="leaves", approved_by=admin)
    scan = PentestScan.objects.create(
        user=admin, target_url="https://client.example/", consent=True, status=PentestScan.STATUS_UNKNOWN
    )
    engagement = Engagement.objects.create(name="e", client_name="c", status="running", created_by=admin)
    held, override = _override()
    drafts = [_draft(operator, action) for action in ("pause", "stand_down", "terminate")]
    resume = _draft(operator, "resume")
    base = "/api/assurance"

    def moves(claim, to_status):
        return lambda: operator.post(f"{base}/claims/{claim.uuid}/transition/", {"to_status": to_status}, format="json")

    stops = [
        ("a pause", {Deployment}, lambda: operator.post(
            f"{base}/deployments/{paused.uuid}/recompute/", {"paused": True}, format="json")),
        ("a revoke", {AssuranceClaim, Deployment}, moves(revoked, "revoked")),
        ("a contradiction", {AssuranceClaim, Deployment}, moves(contradicted, "contradicted")),
        ("a revoke of a closed version", {AssuranceClaim, Deployment}, moves(closed, "revoked")),
        *[(f"the signature of a {draft['action']}", {FailsafeCommand},
           lambda draft=draft: _sign(operator, draft, keys, "op0")) for draft in drafts],
        ("a stop's draft", set(), lambda: operator.post(
            "/api/failsafe/commands/", {"action": "pause", "engine_id": uuid.uuid4().hex}, format="json")),
        ("a start's cancel", set(), lambda: operator.post(f"/api/failsafe/commands/{resume['uuid']}/cancel/")),
        ("the engine's poll", set(), _poll),
        ("dispatch switched off", set(), lambda: operator.put(
            f"{base}/deployments/{switched.uuid}/dispatch-policy/", {"enabled": False}, format="json")),
        ("an approval's withdrawal", {ApprovedWorkflow, Deployment}, lambda: operator.put(
            f"{base}/deployments/{approved.uuid}/approved-workflows/", {"workflows": []}, format="json")),
        ("a scan's Stop", set(), lambda: operator.post(f"/api/pentest/scans/{scan.uuid}/stop/", {}, format="json")),
        ("an engagement's withdrawal", set(), lambda: operator.patch(
            f"/api/pentest/engagements/{engagement.pk}/", {"status": "cancelled"}, format="json")),
        ("a demotion", set(), lambda: operator.patch(
            f"/api/accounts/users/{_admin().pk}/set_role/", {"role": "viewer"}, format="json")),
        ("an operator's removal", set(), lambda: operator.delete(f"/api/accounts/users/{_admin().pk}/")),
        ("an override's revoke", set(), lambda: operator.post(
            f"{base}/deployments/{held.uuid}/economics/overrides/{override.uuid}/revoke/", {}, format="json")),
    ]
    for name, locks, press in stops:
        asked.clear()
        answer = press()
        assert answer.status_code in (200, 201, 202, 204), (name, answer.status_code, answer.content[:300])
        assert locks <= {model for model, _holds in asked}, (name, asked)
        waits = sorted({model.__name__ for model, holds in asked if holds and _referred_to(model)})
        assert waits == [], f"{name} asks for a lock that waits for an insert under a row of {waits}"


_WRITE = re.compile(r'^\s*(?:INSERT INTO|UPDATE|DELETE FROM)\s+"(\w+)"', re.IGNORECASE)
_THE_ROW = "assurance_deployment"


def _written_after_the_row(queries) -> list:
    """The tables written after the first write of the deployment's row, but that row and
    the log of its decision's moves."""
    written = [found.group(1) for query in queries if (found := _WRITE.match(query["sql"]))]
    assert _THE_ROW in written, written
    after = written[written.index(_THE_ROW):]
    return [table for table in after if table not in (_THE_ROW, "assurance_decisiontransition")]


@pytest.mark.django_db
def test_a_scans_ingest_writes_the_deployments_row_last():
    """Whatever else it writes comes first, however much of it there is: from that write to
    the commit is as long as a pause can wait for it."""
    from assurance.ingest import ingest_scan
    from pentest.models import PentestScan

    dep = _deployment()
    scan = PentestScan.objects.create(
        user=dep.owner, target_url="https://client.example/", consent=True, status=PentestScan.STATUS_COMPLETED,
        engine_response={
            "findings": [{"type": "xss", "severity": "low", "title": "t"}],
            "coverage": {"checks": [{"check": "xss", "state": "performed"}]},
        },
    )
    with CaptureQueriesContext(connection) as queries:
        ingest_scan(scan, deployment=dep)
    assert _written_after_the_row(queries) == []
    # It wrote what it always did.
    dep.refresh_from_db()
    assert dep.check_coverage["performed"] == ["xss"] and dep.last_complete_scan_at is not None
    assert any('INTO "assurance_unknown"' in query["sql"] for query in queries), "it derived no unknown"


@pytest.mark.django_db
def test_a_deployment_saved_in_the_admin_reads_no_watch_before_it_commits(monkeypatch):
    """The form saves the row, recomputes the decision and commits. The watches are read by
    the refresh that follows the commit, as after every other write."""
    from assurance import latent
    from tests.test_every_other_writer_refreshes_the_decision import _admin_web, _change_form, _saved

    dep = _deployment()
    read = []
    monkeypatch.setattr(latent, "fire_due_conditions", lambda *args, **kwargs: read.append(args))
    web = _admin_web()
    url = f"/admin/assurance/deployment/{dep.pk}/change/"
    posted = _change_form(web, url, evidence_incomplete=True)
    with CaptureQueriesContext(connection) as queries:
        _saved(web.post(url, posted))
    # The test's own transaction never commits, so what follows a commit does not run here.
    assert read == [], "the watches were read inside the form's transaction"
    assert set(_written_after_the_row(queries)) <= {"django_admin_log", "django_session"}
    dep.refresh_from_db()
    assert dep.evidence_incomplete is True and dep.decision == type(dep).Decision.NEEDS_MORE_EVIDENCE


@pytest.fixture()
def row_locks(monkeypatch):
    """A recompute inside a transaction as it is made on a database with row locks, on
    SQLite: ``versions`` are what the row's version reads, one a call, the last for good."""
    from assurance import decision as decision_module

    versions = ["1"]

    def version(pk):
        return versions.pop(0) if len(versions) > 1 else versions[0]

    monkeypatch.setattr(decision_module, "_holds_a_row_lock_until_its_caller_ends", lambda: connection.in_atomic_block)
    monkeypatch.setattr(decision_module, "_row_version", version)
    return versions


@pytest.fixture()
def steps(monkeypatch, asked):
    """Each lock of a deployment and each read of a decision's inputs, in order."""
    from assurance import decision as decision_module
    from assurance.models import Deployment

    found, lock, read = [], QuerySet.select_for_update, decision_module._read_inputs_once

    def locking(self, *args, **kwargs):
        if self.model is Deployment:
            found.append("lock")
        return lock(self, *args, **kwargs)

    def reading(*args, **kwargs):
        found.append("read")
        return read(*args, **kwargs)

    monkeypatch.setattr(QuerySet, "select_for_update", locking)
    monkeypatch.setattr(decision_module, "_read_inputs_once", reading)
    return found


#: What a recompute that writes takes: its own lock, and the one its transition is recorded
#: under, which it already holds.
_WRITES = ["lock", "lock"]


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("versions", "expected"),
    [
        (["1"], ["read", *_WRITES]),
        (["1", "2", "2"], ["read", "lock", "read", *_WRITES]),
        # Overtaken on every try: the lock first, then the read made under it.
        (["1", "2", "3", "4", "5", "6"], [*["read", "lock"] * 3, "lock", "read", "lock"]),
    ],
    ids=["nobody wrote the row", "written once meanwhile", "written every time"],
)
def test_a_write_reads_its_decisions_inputs_before_it_locks_the_row(row_locks, steps, versions, expected):
    """The lock is for the write alone, on the version of the row that was read; after three
    that moved, the read is made under the lock, and a decision is always reached."""
    from assurance.decision import recompute_decision
    from assurance.models import AssuranceClaim, Deployment

    dep = _deployment()
    AssuranceClaim.objects.filter(deployment=dep).update(status=AssuranceClaim.ClaimStatus.CONTRADICTED)
    steps.clear()
    row_locks[:] = versions
    decided = recompute_decision(Deployment.objects.get(pk=dep.pk))
    assert steps == expected
    dep.refresh_from_db()
    assert dep.decision == decided and decided not in (Deployment.Decision.READY, Deployment.Decision.READY_RESTRICTED)


@pytest.mark.django_db
def test_a_pause_reads_nothing_and_locks_once(row_locks, steps):
    from assurance.decision import recompute_decision
    from assurance.models import Deployment

    dep = _deployment()
    steps.clear()
    assert recompute_decision(Deployment.objects.get(pk=dep.pk), paused=True) == Deployment.Decision.PAUSED
    assert "read" not in steps, steps


class _Refused(Exception):
    """What the PostgreSQL driver raises for a lock not granted in time, by its code."""

    def __init__(self, sqlstate):
        super().__init__(sqlstate)
        self.sqlstate = sqlstate


def _database_refuses(monkeypatch, sqlstate):
    from assurance import views

    def refuse(*args, **kwargs):
        raise OperationalError("refused") from _Refused(sqlstate)

    monkeypatch.setattr(views, "recompute_decision", refuse)


@pytest.mark.django_db
@pytest.mark.parametrize("sqlstate", ["55P03", "40P01"], ids=["lock not granted in time", "deadlock"])
def test_a_pause_the_database_would_not_let_in_says_it_is_owed(monkeypatch, sqlstate):
    dep = _deployment()
    operator = _client_for(_admin())
    before = type(dep).objects.values("decision", "decision_revision").get(pk=dep.pk)
    _database_refuses(monkeypatch, sqlstate)
    answer = operator.post(f"/api/assurance/deployments/{dep.uuid}/recompute/", {"paused": True}, format="json")
    assert (answer.status_code, answer["Retry-After"]) == (503, "1"), answer.content
    said = answer.json()
    assert (said["code"], said["paused"], said["owed"]) == ("pause_owed", False, True), said
    assert said["decision"] == before["decision"]
    assert said["detail"].startswith("NOT in force") and "Send it again" in said["detail"]
    assert type(dep).objects.values("decision", "decision_revision").get(pk=dep.pk) == before


@pytest.mark.django_db
@pytest.mark.parametrize(("body", "sqlstate"), [({"paused": True}, "08006"), ({}, "55P03")])
def test_only_a_pause_refused_its_lock_is_answered_as_owed(monkeypatch, body, sqlstate):
    """Any other failure may have come after the pause was committed, so it is not called
    unsaved; and a recompute that is no pause is owed nothing."""
    from assurance import views

    dep = _deployment()
    operator = _client_for(_admin())
    _database_refuses(monkeypatch, sqlstate)
    monkeypatch.setattr(views, "recompute_decision_read_first", views.recompute_decision)
    with pytest.raises(OperationalError):
        operator.post(f"/api/assurance/deployments/{dep.uuid}/recompute/", body, format="json")


@pytest.mark.skipif(
    not os.environ.get(ADDRESS),
    reason=f"{ADDRESS} names no PostgreSQL server: tests/postgres_lock_cases.py, the real two-transaction cases, did not run",
)
def test_on_postgresql_no_stop_waits_for_an_open_insert():
    """The cases of ``tests/postgres_lock_cases.py``, in a fresh pytest, on the server
    :data:`ADDRESS` names. Named and unusable (no driver, no server, no right to create a
    database), it fails: an address is given to run them."""
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-p", "tests.postgres_lock_database", "--create-db",
         "-q", "-rfEs", "--tb=short", "tests/postgres_lock_cases.py"],
        # One line a case, uncut: a case that fails says how long the stop waited, and for what.
        cwd=REPO, env={**os.environ, "DJANGO_SETTINGS_MODULE": "tests.settings_test", "COLUMNS": "400"},
        capture_output=True, text=True, check=False,
    )
    failed = [line for line in result.stdout.splitlines() if line.startswith(("FAILED", "ERROR", "SKIPPED"))]
    assert failed == [], "\n".join(failed)
    assert result.returncode == 0 and " passed" in result.stdout, (result.stdout + result.stderr)[-8000:]
