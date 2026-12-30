"""No stop waits on an assurance record, reads one, or fails with one (the SAFETY RULE).

Writing a row of :mod:`assurance.records` takes the database's one write lock, and a stop
needs that lock too, so each is checked with no transaction open and written by one insert.
Held here, for every table of the package (``tests/assurance_record_rows.py``):

- a pause and a claim's take-down land within the stop bound while rows are written back to
  back, and with the tables gone;
- removing an operator, a stop, runs no statement on any of them;
- nothing a stop runs through imports a module of the package but the one that holds the
  tables, and no module of the package imports a stop's;
- on PostgreSQL an open insert of a row holds nothing a pause locks
  (``tests/postgres_record_lock_cases.py``, run where ``ATHENA_TEST_POSTGRES_URL`` names a
  server and skipped, saying so, where it does not).
"""

from __future__ import annotations

import ast
import os
import runpy
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from accounts.models import CustomUser
from assurance.models import AssuranceClaim, Deployment
from assurance.records.models import AssuranceRecord, WorkflowPackage
from safety import stops
from tests import assurance_record_rows as given
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _claim, _ready_with_footings, _take_down
from tests.test_a_hung_recompute_never_holds_a_take_down import LANDS_WITHIN, _tables, _warm
from tests.test_no_control_holds_back_a_stop import STOP_LATENCY_BOUND, _client_for, walk
from tests.test_no_stop_waits_on_a_claims_file import _fenced_paths, _imports, _sources, _stop_modules

REPO = Path(__file__).resolve().parent.parent
ADDRESS = "ATHENA_TEST_POSTGRES_URL"
TABLES = sorted(given.tables(), key=lambda table: table.__name__)
#: The package's modules but the one that holds the tables, which the models load.
FENCED = tuple(f"assurance.records.{name}" for name in (
    "acceptance", "admission", "agreement_page", "agreement_words", "agreements", "api", "attribution", "collected", "connections", "copies", "copy_cells", "copy_tables", "crossover_pairs", "crossovers", "defense_numbers", "dependents", "destinations", "devices", "equipment", "evidence",
    "failure_cards", "fixed_lists", "gate", "handoffs", "incident_keys", "incident_records", "issuer_answers", "lists",
    "money_way_words", "money_ways", "no_key_kept", "outage_orders", "outages", "outcome_measures", "outcomes", "outside_formats",
    "outside_reports", "outside_traces", "own_incidents", "package_page", "package_rules", "paired_inputs", "people", "receipts", "refusals",
    "recoveries", "recovery_reads", "repair_objects", "repair_plans", "repair_tries", "result_parts", "run_inputs", "runs", "sheets", "stages", "suppliers",
    "trace_access", "trace_stores", "trace_words",
    "versions", "workflow_packages"))
STOPS_TIMED = 6


@pytest.fixture(autouse=True)
def words(monkeypatch):
    given.words(monkeypatch)


def _pause(dep, paused=True):
    return _client_for(dep.owner).post(
        f"/api/assurance/deployments/{dep.uuid}/recompute/", {"paused": paused}, format="json")


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("table", TABLES)
def test_a_pause_lands_within_its_bound_while_each_table_is_written_back_to_back(table):
    dep, first = _ready_with_footings()
    claims = [first, *(_claim(dep, 10 + n) for n in range(STOPS_TIMED - 1))]
    _warm(dep, first)
    _pause(dep, paused=False)
    write = given.Rows(dep, CustomUser.objects.get(pk=dep.owner_id)).writer(table)
    done, wrote_one = threading.Event(), threading.Event()
    wrote: dict = {"rows": 0}

    def writes():
        try:
            while not done.is_set():
                write()
                wrote["rows"] += 1
                wrote_one.set()
        except Exception as exc:  # noqa: BLE001 - reported by the assertions below
            wrote["error"] = exc
        finally:
            wrote_one.set()
            connection.close()

    writer = threading.Thread(target=writes, daemon=True)
    writer.start()
    timed = []
    try:
        assert wrote_one.wait(LANDS_WITHIN), "no row was ever written"
        for claim in claims:
            for name, press in (
                ("a take-down", lambda claim=claim: _take_down(dep, claim, AssuranceClaim.ClaimStatus.REVOKED)[0]),
                ("a pause", lambda: _pause(dep)),
            ):
                began = time.monotonic()
                answer = press()
                timed.append((name, round(time.monotonic() - began, 3), answer.status_code, writer.is_alive()))
    finally:
        done.set()
        writer.join(LANDS_WITHIN)

    assert "error" not in wrote, wrote
    assert wrote["rows"] >= 2, wrote
    assert [one for one in timed if one[1] > STOP_LATENCY_BOUND] == [], (timed, wrote)
    assert {(status, during) for _name, _took, status, during in timed} == {(200, True)}, timed


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("table", TABLES)
def test_a_row_is_checked_with_no_transaction_open_and_written_by_one_insert(table):
    dep, _first = _ready_with_footings()
    write = given.Rows(dep, dep.owner).writer(table)
    statements = []

    def seen(execute, sql, params, many, context):
        statements.append((connection.in_atomic_block, sql.split()[0].upper(), sql))
        return execute(sql, params, many, context)

    with connection.execute_wrapper(seen):
        write()
    inside = [verb for is_open, verb, _sql in statements if is_open]
    if table is WorkflowPackage:
        # This database is in WAL, where a reader holds no writer back: only there does it read in a transaction of its
        # own (assurance.one_moment), which ends before the insert. tests/test_a_package_holds_no_stop_back.py has the rest.
        assert set(inside[:-1]) <= {"SELECT", "SAVEPOINT", "RELEASE"}, inside
        inside = inside[-1:]
    assert inside == ["INSERT"]
    assert any(not is_open and verb == "SELECT" for is_open, verb, _sql in statements)
    assert not any("FOR UPDATE" in sql.upper() for _open, _verb, sql in statements)


def test_every_table_of_the_package_is_held_here_and_keeps_no_key_a_stop_would_meet():
    """Its deployment's key has no database constraint, and every other key is to a table of
    the package: none to an account, an engagement, a claim, a policy or a stop's command."""
    assert TABLES and set(TABLES) == set(AssuranceRecord.__subclasses__())
    for table in TABLES:
        keys = [field for field in table._meta.get_fields() if field.is_relation and field.concrete]
        assert keys, table
        for key in keys:
            if key.related_model is Deployment:
                assert key.db_constraint is False, key
            else:
                assert issubclass(key.related_model, AssuranceRecord), key


# ------------------------------------------------------- the routes, and the tables


def test_no_route_of_the_package_is_a_stop():
    from assurance.records import api

    ours = {pattern.name for pattern in api.urlpatterns}
    assert ours and ours <= set(walk())
    assert ours & set(stops.EXEMPT_ROUTES) == set()
    assert ours <= set(stops.NOT_STOPS)


@pytest.mark.django_db(transaction=True)
def test_a_pause_and_a_take_down_read_none_of_these_tables_and_land_when_they_are_gone():
    dep, claim = _ready_with_footings()
    second = _claim(dep, 10)
    _warm(dep, claim)
    names = [table._meta.db_table for table in TABLES]
    with CaptureQueriesContext(connection) as asked:
        assert _take_down(dep, claim, AssuranceClaim.ClaimStatus.REVOKED)[0].status_code == 200
        assert _pause(dep).status_code == 200
    assert asked.captured_queries and not _tables(query["sql"] for query in asked) & set(names)
    assert _pause(dep, paused=False).status_code == 200
    with connection.cursor() as cursor:
        for name in names:
            cursor.execute(f'ALTER TABLE "{name}" RENAME TO "{name}_gone"')
    try:
        answers = [_take_down(dep, second, AssuranceClaim.ClaimStatus.CONTRADICTED)[0], _pause(dep)]
    finally:
        with connection.cursor() as cursor:
            for name in names:
                cursor.execute(f'ALTER TABLE "{name}_gone" RENAME TO "{name}"')
    assert [answer.status_code for answer in answers] == [200, 200], [answer.content for answer in answers]


@pytest.mark.django_db(transaction=True)
def test_removing_an_operator_runs_no_statement_on_any_of_these_tables():
    dep, _claim_ = _ready_with_footings()
    leaver = CustomUser.objects.create_user("leaver", password=None, role="admin")
    rows = given.Rows(dep, leaver)
    written = [rows.writer(table)() for table in TABLES]
    before = [type(row)._base_manager.filter(pk=row.pk).values().get() for row in written]
    client = _client_for(CustomUser.objects.create_user("remover", password=None, role="admin"))
    with CaptureQueriesContext(connection) as asked:
        assert client.delete(f"/api/accounts/users/{leaver.pk}/").status_code == 204
    assert asked.captured_queries and not _tables(query["sql"] for query in asked) & {
        table._meta.db_table for table in TABLES}
    # Who wrote each stays written on it.
    assert [type(row)._base_manager.filter(pk=row.pk).values().get() for row in written] == before


def test_a_fault_in_the_routes_leaves_the_url_configuration_standing(monkeypatch):
    from assurance import urls

    monkeypatch.setitem(sys.modules, "assurance.records.api", None)
    served = {getattr(pattern, "name", None) for pattern in runpy.run_path(urls.__file__, run_name="assurance.urls")["urlpatterns"]}
    assert {"deployment-recompute", "claim-transition"} <= served
    ours = (
        "copy-table", "deployment-device", "failure-card", "fixed-list", "measured-run", "collected-record", "people-count",
        "remediation-receipt", "supplier-")
    assert not any(name and any(part in name for part in ours) for name in served)


# ------------------------------------------------------------------ the import fence


def test_no_stop_module_imports_one_of_these_and_none_of_these_imports_a_stop(monkeypatch):
    from tests import test_no_stop_waits_on_a_claims_file as fence

    sources = _sources()
    ours = {name for name in sources if name.startswith("assurance.records.")}
    assert ours == {*FENCED, "assurance.records.models"}
    monkeypatch.setattr(fence, "FENCED", FENCED)
    roots = _stop_modules(sources)
    assert {"assurance.views", "pentest.views", "accounts.views", "assurance.economics.revoke_api"} <= roots
    # The one way in is the guarded import of the routes, in the URL configuration.
    assert _fenced_paths(sources, roots) == []
    # The other way: what the package names, at any depth, is no stop's own code. From the
    # views it takes who may read and who may write, and nothing else.
    stops_own = {"safety", "failsafe", "accounts", "pentest", "ai_engine"}
    for module in sorted(ours):
        package, source = sources[module]
        named = _imports(ast.parse(source), package, inside=True)
        assert not {name for name in named if name.split(".")[0] in stops_own}, module
        assert not named & {"assurance.decision", "assurance.revision", "assurance.dispatch", "assurance.claims"}, module
        assert {name for name in named if name.startswith("assurance.views.")} <= {
            "assurance.views._is_admin", "assurance.views._is_privileged"}, module


def test_an_import_written_into_a_stops_path_is_caught(monkeypatch):
    from tests import test_no_stop_waits_on_a_claims_file as fence

    monkeypatch.setattr(fence, "FENCED", FENCED)
    sources = _sources()
    for module, planted in (
        ("assurance.decision", "\nfrom assurance.records import lists\n"),
        ("assurance.records.models", "\nfrom . import fixed_lists\n"),
        ("failsafe.views", "\ndef later():\n    from assurance.records.evidence import standing\n"),
    ):
        package, source = sources[module]
        paths = _fenced_paths({**sources, module: (package, source + planted)}, _stop_modules(sources))
        assert any(path[-2] == module for path in paths), module


# -------------------------------------------------------------------- on PostgreSQL


@pytest.mark.skipif(
    not os.environ.get(ADDRESS),
    reason=f"{ADDRESS} names no PostgreSQL server: tests/postgres_record_lock_cases.py did not run",
)
def test_on_postgresql_no_stop_waits_for_an_open_insert_of_an_assurance_record():
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-p", "tests.postgres_lock_database", "--create-db",
         "-q", "-rfEs", "-s", "--tb=short", "tests/postgres_record_lock_cases.py"],
        cwd=REPO, env={**os.environ, "DJANGO_SETTINGS_MODULE": "tests.settings_test", "COLUMNS": "400"},
        capture_output=True, text=True, check=False,
    )
    failed = [line for line in result.stdout.splitlines() if line.startswith(("FAILED", "ERROR", "SKIPPED"))]
    assert failed == [], "\n".join(failed)
    assert result.returncode == 0 and " passed" in result.stdout, (result.stdout + result.stderr)[-8000:]
    print(result.stdout[-2000:])
