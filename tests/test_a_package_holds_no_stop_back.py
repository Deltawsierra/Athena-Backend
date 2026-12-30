"""A package on one workflow while a stop is made beside it, on a real SQLite file: outside WAL an open read
makes a stop's commit wait, so there no read is left open (``assurance.one_moment``), and the package says
how it was read."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import timedelta

import pytest
from django.db import OperationalError, connection, connections, transaction
from django.utils import timezone

from assurance import ingest
from assurance import one_moment as om
from assurance.models import Deployment
from assurance.records import workflow_packages
from assurance.records.models import WorkflowPackage
from pentest.models import Engagement, PentestScan
from tests import test_a_package_on_one_workflow_is_read_from_one_moment_and_kept_as_made as packed

pytestmark = pytest.mark.django_db(transaction=True)
ENDLESS = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n"


def _asked(pragma: str) -> str:
    with connection.cursor() as cursor:
        cursor.execute(f"PRAGMA {pragma}")
        return cursor.fetchone()[0]


@pytest.fixture(params=["delete", "wal"])
def mode(request, monkeypatch):
    """The database file in this mode, and every connection to it as it comes: none sets a mode as it opens."""
    if connection.vendor != "sqlite":
        pytest.skip("journal modes are SQLite's")
    options = connections.settings["default"].get("OPTIONS", {})
    connection.close()
    monkeypatch.setitem(connections.settings["default"], "OPTIONS", {name: value for name, value in options.items() if name != "init_command"})
    assert _asked(f"journal_mode={request.param}") == request.param
    yield request.param
    still = _asked("journal_mode")
    monkeypatch.undo()
    assert _asked("journal_mode=wal") == "wal"
    connection.close()
    assert still == request.param, "something set another mode while the test ran, so it tested that one"


def _scanned():
    """A well kept workflow whose two finished scans are the longest thing a package reads."""
    deployment, client = packed.well_kept()
    engagement = Engagement.objects.create(created_by=deployment.owner, name="Desk", scope_hosts=["desk.example"], status="active")
    Deployment.objects.filter(pk=deployment.pk).update(engagement=engagement, name="Desk · desk.example")
    for days in (3, 2):
        row = PentestScan.objects.create(user=deployment.owner, target_url="https://desk.example/", engagement=engagement, status="completed", engine_response={
            "findings": [], "checks": {"performed": ["x"], "not_performed": []}, "coverage": {"complete": True, "checks": [{"check": "x", "team": "red", "state": "performed"}]}})
        PentestScan.objects.filter(pk=row.pk).update(created_at=timezone.now() - timedelta(days=days))
    return Deployment.objects.get(pk=deployment.pk), client


def _as_a_scan_is_read(monkeypatch, do):
    plain = ingest._findings_payload

    def read(answer):
        do()
        return plain(answer)

    monkeypatch.setattr(ingest, "_findings_payload", read)


def test_a_stop_made_at_the_longest_read_lands_at_once_and_the_package_says_how_it_was_read(engine_keyring, monkeypatch, mode):
    deployment, client = _scanned()
    stops = []

    def stop():
        try:
            answer = client.post(f"/api/assurance/deployments/{deployment.uuid}/recompute/", {"paused": True}, format="json")
            stops.append(answer.status_code)
        except Exception as problem:  # noqa: BLE001 - whatever it is, the test fails with it
            stops.append(repr(problem))
        finally:
            connection.close()

    def beside():
        if not stops:
            pressed = threading.Thread(target=stop)
            pressed.start()
            pressed.join(60)
            stops.append("still waiting") if not stops else None

    _as_a_scan_is_read(monkeypatch, beside)
    package = packed.make(client, deployment)
    assert stops == [200], "the stop waited for the package"
    document, page = package["document"], client.get(packed.url(deployment, f"{package['uuid']}/page/")).content.decode()
    file = json.loads(client.get(packed.url(deployment, f"{package['uuid']}/file/")).content)["package"]
    assert file == document and document["read_at"] == document["read"]["from"] < document["read"]["to"]
    assert document["scope"]["period"]["to"] == document["read_at"]
    if mode == "wal":
        assert (document["read"]["see"], document["read"]["says"]) == ("one_snapshot", "read from one snapshot")
        assert document["release_decision"]["decision"] == "ready", "the stop came after the snapshot"
        assert "read from one snapshot" in page
    else:
        assert document["read"]["see"] == "one_after_the_other"
        assert document["read"]["says"].startswith("read one after the other between ") and "in one part and not in another" in document["read"]["says"]
        assert document["release_decision"]["decision"] == "paused"
        at = page.find("one snapshot")
        assert at < 0, page[at - 200:at + 60]
        assert "read one after the other between " in page and "one snapshot" not in json.dumps(document)


def test_no_statement_and_no_work_between_two_leaves_a_read_open_that_a_write_waits_for(engine_keyring, monkeypatch, mode):
    deployment, _client = _scanned()
    held = []
    with connection.cursor() as cursor:
        cursor.execute("CREATE TABLE beside (n integer)")
        cursor.execute("PRAGMA database_list")
        file = cursor.fetchone()[2]
    assert file, "a real file"
    other = sqlite3.connect(file, timeout=0, isolation_level=None)

    def write(what="a scan is being read"):
        try:
            other.execute("INSERT INTO beside VALUES (1)")
        except sqlite3.OperationalError as problem:
            held.append(f"{problem}: {what}")

    def before_each(execute, sql, params, many, context):
        write(sql[:200])
        return execute(sql, params, many, context)

    _as_a_scan_is_read(monkeypatch, write)
    try:
        said = {"key": "refunds", "title": "Refunds", "workflows": [packed.WF], "tools": [], "families": ["refund-tasks"], "trace_stores": []}
        with connection.execute_wrapper(before_each):
            workflow_packages.gather(deployment, said, timezone.now() - timedelta(days=9), None)
        assert held == [] and other.execute("SELECT count(*) FROM beside").fetchone()[0] > 30
    finally:
        other.close()
        with connection.cursor() as cursor:
            cursor.execute("DROP TABLE beside")


def test_a_reading_that_takes_too_long_is_refused_and_nothing_is_kept(engine_keyring, monkeypatch, mode):
    deployment, client = packed.well_kept()
    kept = packed.make(client, deployment)
    with pytest.raises(om.TookTooLong), om.one_moment(0.3), connection.cursor() as cursor:
        cursor.execute(ENDLESS)
        cursor.fetchall()
    assert not connection.in_atomic_block
    monkeypatch.setattr(workflow_packages, "MOST_SECONDS", 0)
    refused = packed.make(client, deployment, 503)
    assert (refused["code"], refused["recorded"]) == ("took_too_long", False) and WorkflowPackage.objects.count() == 1
    since = client.get(packed.url(deployment, f"{kept['uuid']}/")).json()["since"]
    assert since["changed"] is None and "not known" in since["says"]


def test_one_moment_is_claimed_only_where_it_is_known(monkeypatch):
    def unreadable(execute, sql, params, many, context):
        if "journal_mode" in sql:
            raise OperationalError("cannot be read")
        return execute(sql, params, many, context)

    with om.one_moment(5) as reads:
        assert (reads.see, connection.in_atomic_block) == (om.ONE, True)
    if connection.vendor == "sqlite":
        with connection.execute_wrapper(unreadable), om.one_moment(5) as reads:
            assert (reads.see, connection.in_atomic_block) == (om.EACH, False)
    monkeypatch.setattr(connection, "vendor", "another")
    with om.one_moment(5) as reads:
        assert (reads.see, connection.in_atomic_block) == (om.EACH, False)
    monkeypatch.undo()
    with transaction.atomic():
        before = len(connection.savepoint_ids)
        with om.one_moment(5) as reads:
            assert (reads.see, len(connection.savepoint_ids)) == (om.NOT_KNOWN, before)
    now = timezone.now()
    assert "whether from one snapshot is not known" in workflow_packages._how_read(om.NOT_KNOWN, now, now)["says"]
