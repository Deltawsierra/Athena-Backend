"""A large scan is ingested in parts, and no stop waits for more than one of them.

An ingest was one transaction, and on SQLite that is the whole database's write lock:
measured, it kept every stop of every deployment waiting for as long as it computed
(tests/test_no_stop_waits_behind_an_ingest.py). A deployment with more than
``WHOLE_AT_MOST`` findings is ingested in many short transactions now. What must not come of
that is held here: a reader in the middle never takes part of a scan for all of it, a stop
that lands between two parts stays, and an ingest cut off between two is taken up again and
dispatches nothing twice.
"""

from __future__ import annotations

import threading
from datetime import timedelta

import pytest
from django.db import connection
from django.forms.models import model_to_dict
from django.utils import timezone

from assurance import ingest, short_writes, unfinished_ingests, unknowns
from assurance.decision import current_decision
from assurance.ingest import MOST_TRIES, ingest_scan
from assurance.models import Asset, AssuranceClaim, Deployment, DispatchPolicy, Evidence, Finding, Unknown
from assurance.signals import refresh_deferred
from pentest.models import PentestScan
from tests.test_latent_conditions_in_production import _ready
from tests.test_no_control_holds_back_a_stop import _admin, _client_for, _deployment
from tests.test_no_control_holds_back_a_stop import configure, rates  # noqa: F401 - fixtures, used by name

pytestmark = [pytest.mark.django_db(transaction=True), pytest.mark.usefixtures("rates")]

READY = Deployment.Decision.READY


@pytest.fixture(autouse=True)
def in_parts(monkeypatch):
    """Every ingest in parts, one of nothing included, each of two rows."""
    monkeypatch.setattr(ingest, "WHOLE_AT_MOST", -1)
    monkeypatch.setattr(short_writes, "AT_ONCE", 2)
    monkeypatch.setattr(short_writes, "GAP_SECONDS", 0)


@pytest.fixture()
def between(monkeypatch):
    """``between(do)``: ``do(n)`` is called each time the ingest holds nothing, the ``n``-th time."""
    def install(do):
        seen = []

        def gap():
            assert not connection.in_atomic_block
            seen.append(1)
            do(len(seen))

        monkeypatch.setattr(ingest, "let_a_stop_in", gap)
        monkeypatch.setattr(short_writes, "let_a_stop_in", gap)
        return seen

    return install


def _found(n, severity="low", **more):
    return {"type": f"finding-{n}", "severity": severity, "title": f"t{n}", "location": f"/p{n}", **more}


def _scan(dep, findings, **more):
    return PentestScan.objects.create(
        user=dep.owner, target_url="https://client.example/", consent=True, status=PentestScan.STATUS_COMPLETED,
        engine_response={
            "findings": findings,
            "coverage": {"engine": "e/1", "checks": [{"check": "xss", "state": "performed"}],
                         "assessed": [{"kind": "api", "identifier": "client.example/p1"}]},
        }, **more,
    )


def _of(dep):
    """What an ingest leaves of ``dep``, without the keys and times that differ by run."""
    def rows(queryset, *leave, by):
        leave = {"id", "deployment", "finding", "asset", "scan", "owner", *leave}
        return sorted(
            ({k: v for k, v in model_to_dict(row).items() if k not in leave and not k.endswith(("_seen", "_at"))}
             | {"by": by(row)} for row in queryset), key=lambda row: str(row["by"]))

    fingerprint_of = dict(Finding.objects.filter(deployment=dep).values_list("pk", "title"))
    return {
        "findings": rows(Finding.objects.filter(deployment=dep), "fingerprint",
                         by=lambda f: (f.title, f.asset and f.asset.identifier)),
        "evidence": rows(Evidence.objects.filter(finding__deployment=dep), "summary",
                         by=lambda e: fingerprint_of[e.finding_id]),
        "assets": rows(Asset.objects.filter(deployment=dep), by=lambda a: (a.kind, a.identifier)),
        "unknowns": rows(Unknown.objects.filter(deployment=dep), "fingerprint",
                         by=lambda u: (u.subject, u.finding_id and fingerprint_of[u.finding_id])),
        "decision": current_decision(Deployment.objects.get(pk=dep.pk)),
        "incomplete": Deployment.objects.get(pk=dep.pk).evidence_incomplete,
    }


def test_a_gap_is_longer_than_the_wait_between_two_tries_for_sqlites_lock(monkeypatch):
    """Its default busy handler asks again after at most 100 ms."""
    monkeypatch.undo()
    assert short_writes.GAP_SECONDS > 0.1


@pytest.mark.parametrize("again", [False, True], ids=["once", "and again with one gone and one twice"])
def test_in_parts_and_in_one_transaction_leave_the_same(monkeypatch, again):
    findings = [_found(n, severity, confidence=c) for n, (severity, c) in enumerate(
        [("low", None), ("medium", 0.4), ("high", "none"), ("info", 0.9), ("critical", 1)])]
    left = []
    for whole in (True, False):
        monkeypatch.setattr(ingest, "WHOLE_AT_MOST", 10_000 if whole else -1)
        dep = _deployment()
        results = [ingest_scan(_scan(dep, findings), deployment=Deployment.objects.get(pk=dep.pk))]
        if again:
            second = [*findings[1:], {**findings[1], "severity": "critical"}]
            results.append(ingest_scan(_scan(dep, second), deployment=Deployment.objects.get(pk=dep.pk)))
        assert all(finding.pk and finding.deployment_id == dep.pk for finding in results[-1])
        left.append((_of(dep), [[finding.title for finding in result] for result in results]))
    assert left[0] == left[1]
    assert len(left[0][0]["findings"]) == len(left[0][0]["evidence"]) == 5


def test_a_reader_in_the_middle_never_reads_ready(between):
    """Nor what was decided before beside findings nobody had decided on."""
    dep, read = _ready(), []
    seen = between(lambda n: read.append(current_decision(Deployment.objects.get(pk=dep.pk))))
    ingest_scan(_scan(dep, []), deployment=Deployment.objects.get(pk=dep.pk))  # nothing found, and all of it read
    after = Deployment.objects.get(pk=dep.pk)
    assert (current_decision(after), after.evidence_incomplete) == (READY, False)
    assert len(seen) == len(read) >= 2 and READY not in read[:-1], read
    read.clear()
    ingest_scan(_scan(dep, [_found(n, "critical") for n in range(7)]), deployment=Deployment.objects.get(pk=dep.pk))
    assert len(read) > 8 and READY not in read, read


@pytest.mark.parametrize("gap", [1, 3, 6, -1], ids=["after the first", "early", "late", "before the last"])
def test_a_pause_landing_between_two_parts_stays(between, gap):
    dep, operator = _ready(), _client_for(_admin())
    scan = _scan(dep, [_found(n) for n in range(7)])
    gaps = len(_gaps_of(between, dep))
    at, answers = gap % (gaps + 1) if gap < 0 else gap, []

    def pauses(n):
        if n == at:
            answers.append(operator.post(
                f"/api/assurance/deployments/{dep.uuid}/recompute/", {"paused": True}, format="json"))

    between(pauses)
    ingest_scan(scan, deployment=Deployment.objects.get(pk=dep.pk))
    assert [answer.status_code for answer in answers] == [200]
    assert current_decision(Deployment.objects.get(pk=dep.pk)) == Deployment.Decision.PAUSED


def _gaps_of(between, dep):
    """The gaps an ingest of the same findings has."""
    other = _ready()
    seen = between(lambda n: None)
    ingest_scan(_scan(other, [_found(n) for n in range(7)]), deployment=Deployment.objects.get(pk=other.pk))
    return seen


@pytest.mark.parametrize(
    ("to_status", "leaves"), [("contradicted", Deployment.Decision.NEEDS_REMEDIATION), ("revoked", READY)]
)
def test_a_claim_taken_down_between_two_parts_stays_down(between, to_status, leaves):
    """And the decision at the end is the one that take-down leaves (a revoked claim is
    withdrawn, and holds nothing back)."""
    dep, operator = _ready(), _client_for(_admin())
    claim = AssuranceClaim.objects.filter(deployment=dep).current().first()

    def takes_down(n):
        if n == 4:
            answer = operator.post(
                f"/api/assurance/claims/{claim.uuid}/transition/", {"to_status": to_status}, format="json")
            assert answer.status_code == 200, answer.content

    between(takes_down)
    ingest_scan(_scan(dep, [_found(n, "info") for n in range(7)]), deployment=Deployment.objects.get(pk=dep.pk))
    claim.refresh_from_db()
    assert claim.status == to_status
    assert current_decision(Deployment.objects.get(pk=dep.pk)) == leaves


def test_what_a_person_decides_between_two_parts_stays(between):
    dep = _deployment()
    findings = [_found(n, "medium") for n in range(4)]
    ingest_scan(_scan(dep, findings), deployment=Deployment.objects.get(pk=dep.pk))
    finding = Finding.objects.filter(deployment=dep).order_by("pk").first()
    unknown = Unknown.objects.get(deployment=dep, finding__title="t3")

    def decides(n):
        if n == 1:
            Finding.objects.filter(pk=finding.pk).update(status=Finding.Status.ACCEPTED, owner=dep.owner)
            Unknown.objects.filter(pk=unknown.pk).update(
                status=Unknown.Status.ACCEPTED, deployment_impact=Unknown.Impact.HIGH, impact_set_by_person=True)
            Asset.objects.filter(deployment=dep, identifier="client.example/p2").update(
                classification=Asset.Classification.UNMANAGED, classification_source=Asset.ClassificationSource.HUMAN)

    between(decides)
    ingest_scan(_scan(dep, findings), deployment=Deployment.objects.get(pk=dep.pk))
    finding.refresh_from_db(), unknown.refresh_from_db()
    assert (finding.status, finding.owner_id) == (Finding.Status.ACCEPTED, dep.owner_id)
    assert unknown.status == Unknown.Status.ACCEPTED
    assert (unknown.deployment_impact, unknown.machine_impact) == (Unknown.Impact.HIGH, Unknown.Impact.MEDIUM)


class _CutOff(BaseException):
    """The process ended here: nothing of ours catches it."""


@pytest.fixture()
def dispatched(monkeypatch):
    """The findings whose dispatch was run, by title: each when its transaction had committed."""
    from assurance import dispatch

    ran = []
    monkeypatch.setattr(dispatch, "maybe_dispatch_finding", lambda finding: ran.append(finding.title))
    return ran


def _completed(dep, findings):
    """A scan completed as the launch completes one, its findings owed and not ingested."""
    scan = _scan(dep, findings)
    lookup, _defaults = ingest._deployment_key(scan)
    Deployment.objects.filter(pk=dep.pk).update(**{k: v for k, v in lookup.items() if "__" not in k})
    PentestScan.objects.filter(pk=scan.pk).update(ingest_began_at=timezone.now())
    scan.refresh_from_db()
    return scan


LATER = timedelta(seconds=unfinished_ingests.TAKEN_UP_AFTER_SECONDS + 1)


@pytest.mark.parametrize("at", [1, 2, 5, 9, 11])
def test_an_ingest_cut_off_says_so_and_is_taken_up_once_and_whole(between, monkeypatch, dispatched, at):
    findings = [_found(n, "medium") for n in range(5)]
    whole = _ready()
    ingest_scan(_completed(whole, findings))
    asked = sorted(dispatched)
    dispatched.clear()
    Deployment.objects.filter(pk=whole.pk).update(name="another")

    dep = _ready()
    scan = _completed(dep, findings)

    def ends(n):
        if n == at:
            raise _CutOff

    between(ends)
    with pytest.raises(_CutOff):
        ingest_scan(scan)
    stored = Deployment.objects.get(pk=dep.pk)
    assert stored.evidence_incomplete is True
    assert current_decision(stored) != READY
    assert dispatched == []  # no finding is pushed from a scan that is not whole

    between(lambda n: None)
    assert unfinished_ingests.take_up() == []  # it may still be running
    assert unfinished_ingests.take_up(now=timezone.now() + LATER) == [scan.pk]
    assert _of(dep) == _of(whole)
    assert sorted(dispatched) == asked == [f"t{n}" for n in range(5)]
    assert unfinished_ingests.take_up(now=timezone.now() + 2 * LATER) == []
    assert sorted(dispatched) == asked


def test_cut_off_after_its_last_part_the_decision_is_read_from_all_of_it(between):
    """Somebody read the decision half way, from what was there then, and the process ends
    once all of it is in and before it has decided on it. The scan is whole and is not taken
    up again, so the next read has to be the one that decides."""
    findings = [*(_found(n, "info") for n in range(6)), _found(6, "critical")]
    whole = _ready()
    gaps = between(lambda n: None)
    ingest_scan(_scan(whole, findings), deployment=Deployment.objects.get(pk=whole.pk))
    last, decided = len(gaps), current_decision(Deployment.objects.get(pk=whole.pk))

    dep, half_way = _ready(), []
    scan = _scan(dep, findings)

    def reads_and_ends(n):
        if n == 2:
            half_way.append(current_decision(Deployment.objects.get(pk=dep.pk)))
        if n == last:
            raise _CutOff

    between(reads_and_ends)
    with pytest.raises(_CutOff):
        ingest_scan(scan, deployment=Deployment.objects.get(pk=dep.pk))
    scan.refresh_from_db()
    assert scan.ingested_at is not None
    assert half_way != [decided]  # or this asks nothing
    assert current_decision(Deployment.objects.get(pk=dep.pk)) == decided


def test_a_scan_whose_process_ended_before_its_ingest_is_taken_up(monkeypatch):
    dep = _ready()
    scan = _completed(dep, [_found(1)])
    scan.mark_completed()  # says it is owed in the same write; its commit hook ingests it
    scan.refresh_from_db()
    assert scan.ingest_began_at is not None and scan.ingested_at is not None

    monkeypatch.setattr("assurance.ingest.ingest_scan", lambda scan: (_ for _ in ()).throw(RuntimeError("gone")))
    scan.mark_completed()
    scan.refresh_from_db()
    assert scan.ingest_began_at is not None and scan.ingested_at is None
    for tried in range(1, MOST_TRIES + 1):
        now = timezone.now() + LATER
        assert unfinished_ingests.take_up(now=now) == [scan.pk]
        assert PentestScan.objects.get(pk=scan.pk).ingest_tries == tried
    assert unfinished_ingests.take_up(now=timezone.now() + LATER) == []  # given up


def test_another_scan_still_being_ingested_keeps_the_evidence_incomplete():
    dep = _ready()
    first, second = _completed(dep, [_found(1)]), _completed(dep, [_found(2)])
    ingest_scan(second)
    assert Deployment.objects.get(pk=dep.pk).evidence_incomplete is True
    ingest_scan(first)
    assert Deployment.objects.get(pk=dep.pk).evidence_incomplete is False


def test_two_ingests_at_once_leave_one_row_for_each_finding():
    dep = _deployment()
    scans = [_scan(dep, [_found(n, "medium") for n in range(12)]) for _ in range(3)]
    failed, go = [], threading.Barrier(3)

    def run(scan):
        try:
            go.wait(60)
            ingest_scan(scan, deployment=Deployment.objects.get(pk=dep.pk))
        except Exception as exc:  # noqa: BLE001 - any failure is what is asked
            failed.append(repr(exc))
        finally:
            connection.close()

    threads = [threading.Thread(target=run, args=(scan,)) for scan in scans]
    [thread.start() for thread in threads]
    [thread.join(240) for thread in threads]
    assert failed == []
    assert Finding.objects.filter(deployment=dep).count() == 12
    assert Evidence.objects.filter(finding__deployment=dep).count() == 12
    assert Unknown.objects.filter(deployment=dep, finding__isnull=False).count() == 12


def test_each_finding_that_qualifies_is_dispatched_once_and_after_the_last_part(between, dispatched):
    dep = _deployment()
    DispatchPolicy.objects.create(deployment=dep, enabled=True, min_severity="low", created_by=dep.owner)
    early = []
    between(lambda n: early.extend(dispatched))
    findings = [_found(n) for n in range(5)]
    ingest_scan(_scan(dep, [*findings, findings[0]]), deployment=Deployment.objects.get(pk=dep.pk))
    assert early == []
    assert sorted(dispatched) == [f"t{n}" for n in range(5)]


def test_no_part_reads_the_deployment_under_the_lock():
    """What is read inside a transaction is held against every stop: a part asks for no row
    but those it writes."""
    dep = _deployment()
    for n in range(2):  # the second refreshes what the first made
        inside = []

        def watch(execute, sql, params, many, context):
            if connection.in_atomic_block and sql.lstrip().upper().startswith("SELECT"):
                inside.append(sql)
            return execute(sql, params, many, context)

        # The refresh a write schedules is a transaction of its own, measured elsewhere.
        with refresh_deferred(dep.pk), connection.execute_wrapper(watch):
            unknowns.derive_unknowns(dep)
            ingest._write_findings(_scan(dep, []), dep, [_found(n, "medium") for n in range(20)], timezone.now())
        assert all("assurance_evidence" in sql and " IN (" in sql for sql in inside), inside
