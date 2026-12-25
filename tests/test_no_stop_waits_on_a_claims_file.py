"""No stop waits on a claims file, reads one, or fails with one (the SAFETY RULE).

A claims file is a record of what may be said outward. Recording one takes the database's
one write lock, and a stop needs that lock too, so a version is checked with no
transaction open and written by one insert. The first test here MEASURES that, in the
shape of ``tests/test_a_hung_recompute_never_holds_a_take_down.py``: a take-down made
while versions are written back to back answers within the stop bound. The rest hold what
keeps it so: nothing a stop runs through imports the claims-file app or the format it
reads, no claims-file route is a stop, no stop reads its table, and a claims file that
cannot be read is a state and never another request's failure.
"""

from __future__ import annotations

import ast
import runpy
import sys
import threading
import time
from pathlib import Path

import pytest
from django.db import connection
from rest_framework.test import APIClient

import claimsfile
from accounts.models import CustomUser
from assurance.models import AssuranceClaim
from claimsfile import recording, urls
from claimsfile.models import ClaimsFileVersion
from safety import stops
from tests import claims_files
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _claim, _ready_with_footings, _take_down
from tests.test_a_hung_recompute_never_holds_a_take_down import LANDS_WITHIN, _tables, _warm
from tests.test_no_control_holds_back_a_stop import STOP_LATENCY_BOUND, walk

Status = AssuranceClaim.ClaimStatus
REPO = Path(__file__).resolve().parent.parent
TABLE = ClaimsFileVersion._meta.db_table

#: How many take-downs are timed while the writer runs, and how many versions are signed
#: for it beforehand, so that all it does meanwhile is record.
TAKE_DOWNS = 6
VERSIONS = 60
#: A file of ordinary size. Checked under the write lock instead of before it, versions of
#: this size written back to back keep a take-down out for as long as the writer runs. A
#: far larger one would measure the interpreter the two threads share, and not the lock.
LINES = 120


@pytest.fixture(autouse=True)
def keys(settings):
    settings.CLAIMS_FILE_KEYRING = claims_files.published()


# ------------------------------------------------------------------- the measure


@pytest.mark.django_db(transaction=True)
def test_a_stop_lands_within_its_bound_while_claims_files_are_written_back_to_back():
    dep, first = _ready_with_footings()
    claims = [first, *(_claim(dep, 10 + n) for n in range(TAKE_DOWNS - 1))]
    _warm(dep, first)
    lines = [
        claims_files.line(f"sample.line-{n:03d}", f"The sample service keeps log number {n} for thirty days.")
        for n in range(LINES)
    ]
    document, envelopes = claims_files.file(lines=lines), []
    for _version in range(VERSIONS):
        envelopes.append(claims_files.signed(document))
        document = claims_files.after(document)
    done, recorded_one = threading.Event(), threading.Event()
    wrote: dict = {"rows": 0}
    admin = CustomUser.objects.get(pk=dep.owner_id)

    def write():
        try:
            for envelope in envelopes:
                if done.is_set():
                    break
                recording.record("product", envelope, by=admin)
                wrote["rows"] += 1
                recorded_one.set()
        except Exception as exc:  # noqa: BLE001 - reported by the assertions below
            wrote["error"] = exc
        finally:
            recorded_one.set()
            connection.close()

    writer = threading.Thread(target=write, daemon=True)
    writer.start()
    timings = []
    try:
        assert recorded_one.wait(LANDS_WITHIN), "no version was ever recorded"
        for claim in claims:
            began = time.monotonic()
            answer, _sqls = _take_down(dep, claim, Status.REVOKED)
            timings.append((round(time.monotonic() - began, 3), answer.status_code, writer.is_alive()))
    finally:
        done.set()
        writer.join(LANDS_WITHIN)

    assert "error" not in wrote, wrote
    assert wrote["rows"] >= 2, wrote
    assert [took for took, *_rest in timings if took > STOP_LATENCY_BOUND] == [], (timings, wrote)
    # Each landed, while the writer was still at work.
    assert [(status, during) for _took, status, during in timings] == [(200, True)] * TAKE_DOWNS, timings


@pytest.mark.django_db(transaction=True)
def test_a_version_is_checked_with_no_transaction_open_and_written_by_one_insert(monkeypatch, admin_user):
    from mythos_core import claims_file as cf

    open_while_checking = []

    def watched(name):
        real = getattr(cf, name)

        def call(*args, **kwargs):
            open_while_checking.append((name, connection.in_atomic_block))
            return real(*args, **kwargs)

        monkeypatch.setattr(cf, name, call)

    for name in ("verify_claims_file", "check_moves"):
        watched(name)
    statements = []

    def seen(execute, sql, params, many, context):
        statements.append((connection.in_atomic_block, sql.split()[0].upper()))
        return execute(sql, params, many, context)

    with connection.execute_wrapper(seen):
        recording.record("product", claims_files.signed(claims_files.file()), by=admin_user)
    assert {name for name, _open in open_while_checking} == {"verify_claims_file", "check_moves"}
    assert [name for name, is_open in open_while_checking if is_open] == []
    assert [verb for is_open, verb in statements if is_open] == ["INSERT"]


# ------------------------------------------------------- the routes, and the tables


def test_no_claims_file_route_is_a_stop():
    ours = {pattern.name for pattern in urls.urlpatterns}
    assert ours == {"claims-file-versions", "claims-file-version", "claims-file-current"}
    assert ours <= set(walk())
    assert ours & set(stops.EXEMPT_ROUTES) == set()
    assert ours <= set(stops.NOT_STOPS)


@pytest.mark.django_db(transaction=True)
def test_a_take_down_reads_no_claims_file_and_lands_when_none_can_be_read(monkeypatch):
    dep, claim = _ready_with_footings()
    second = _claim(dep, 10)
    _warm(dep, claim)
    answer, sqls = _take_down(dep, claim, Status.REVOKED)
    assert answer.status_code == 200, answer.content
    assert sqls and TABLE not in _tables(sqls)

    def broken(*args, **kwargs):
        raise RuntimeError("a claims file was asked for")

    monkeypatch.setattr(claimsfile, "read", broken)
    with connection.cursor() as cursor:
        cursor.execute(f'ALTER TABLE "{TABLE}" RENAME TO "{TABLE}_gone"')
    try:
        answer, _sqls = _take_down(dep, second, Status.CONTRADICTED)
    finally:
        with connection.cursor() as cursor:
            cursor.execute(f'ALTER TABLE "{TABLE}_gone" RENAME TO "{TABLE}"')
    assert answer.status_code == 200, answer.content
    second.refresh_from_db()
    assert second.status == Status.CONTRADICTED


@pytest.mark.django_db(transaction=True)
def test_a_claims_file_that_cannot_be_read_fails_no_other_request(admin_user):
    dep, _first = _ready_with_footings()
    client = APIClient()
    client.force_authenticate(user=admin_user)
    with connection.cursor() as cursor:
        cursor.execute(f'ALTER TABLE "{TABLE}" RENAME TO "{TABLE}_gone"')
    try:
        reading = claimsfile.read("product")
        other = client.get(f"/api/assurance/deployments/{dep.uuid}/")
    finally:
        with connection.cursor() as cursor:
            cursor.execute(f'ALTER TABLE "{TABLE}_gone" RENAME TO "{TABLE}"')
    assert (reading.state, reading.file, reading.reasons) == ("unreadable", None, ("record_not_read",))
    assert other.status_code == 200, other.content


def test_a_fault_in_the_claims_file_routes_leaves_the_url_configuration_standing(monkeypatch):
    monkeypatch.setitem(sys.modules, "claimsfile.api", None)
    assert runpy.run_path(urls.__file__)["urlpatterns"] == []


# ------------------------------------------------------------------ the import fence

#: The first-party packages the graph is read over. ``config`` is not among them: the
#: root URL configuration names every app by design.
PACKAGES = ("accounts", "ai_engine", "assurance", "audit", "claimsfile", "detection", "failsafe", "idempotency",
            "pentest", "safety")
FENCED = ("claimsfile", "mythos_core.claims_file")


def _imports(tree, package: str, *, inside: bool) -> set[str]:
    """Every module ``tree`` names in an import: those that run when it loads, and with
    ``inside`` those written in a function too."""
    found: set[str] = set()

    def visit(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.Import):
                found.update(alias.name for alias in child.names)
            elif isinstance(child, ast.ImportFrom):
                base = child.module or ""
                if child.level:
                    parents = package.split(".")
                    parents = parents[: len(parents) - child.level + 1]
                    base = ".".join([*parents, base] if base else parents)
                found.add(base)
                found.update(f"{base}.{alias.name}" for alias in child.names)
            if inside or not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                visit(child)

    visit(tree)
    return found


def _sources() -> dict[str, tuple[str, str]]:
    """Every first-party module: its name to its package and its source."""
    found = {}
    for top in PACKAGES:
        for path in sorted((REPO / top).rglob("*.py")):
            if "settings" in path.name.lower() or "migrations" in path.parts:
                continue
            parts = list(path.relative_to(REPO).with_suffix("").parts)
            if parts[-1] == "__init__":
                name = package = ".".join(parts[:-1])
            else:
                name, package = ".".join(parts), ".".join(parts[:-1])
            found[name] = (package, path.read_text(encoding="utf-8"))
    return found


def _stop_modules(sources) -> set[str]:
    """Where a stop's own code is: the view of every stop route, the two apps that hold
    the stop controls, and the gateway every request passes."""
    served = walk()
    views = set()
    for name in stops.EXEMPT_ROUTES:
        for callback in served[name]["callbacks"]:
            views.add(getattr(callback, "cls", callback).__module__)
    ours = {name for name in sources if name.split(".")[0] in ("safety", "failsafe")}
    return {name for name in views if name in sources} | ours | {"audit.middleware"}


def _fenced_paths(sources, roots) -> list[list[str]]:
    """Every way from ``roots`` to a fenced module by imports that run at load, and by any
    import at all written in the safety and failsafe apps."""

    def named(module):
        package, source = sources[module]
        inside = module.split(".")[0] in ("safety", "failsafe")
        return _imports(ast.parse(source), package, inside=inside)

    found, seen, queue = [], set(roots), [[root] for root in sorted(roots)]
    while queue:
        path = queue.pop(0)
        for target in sorted(named(path[-1])):
            if any(target == fenced or target.startswith(f"{fenced}.") for fenced in FENCED):
                found.append([*path, target])
            # Loading a.b.c loads a and a.b first.
            parts = target.split(".")
            for end in range(1, len(parts) + 1):
                module = ".".join(parts[:end])
                if module in sources and module not in seen:
                    seen.add(module)
                    queue.append([*path, module])
    return found


def test_nothing_a_stop_runs_through_imports_the_claims_file_app():
    sources = _sources()
    roots = _stop_modules(sources)
    assert {"assurance.views", "pentest.views", "accounts.views", "assurance.economics.revoke_api"} <= roots
    assert _fenced_paths(sources, roots) == []


def test_an_import_written_into_a_stops_path_is_caught():
    """The fence itself: planted where a stop loads it, two modules away, and inside a
    function of the failsafe app, the import is found each time."""
    sources = _sources()
    for module, planted in (
        ("assurance.decision", "\nimport claimsfile\n"),
        ("assurance.models", "\nfrom mythos_core import claims_file\n"),
        # What the resolver reads never reads it back.
        ("assurance.claims", "\nfrom claimsfile.resolvers import assurance_claim_resolver\n"),
        ("failsafe.views", "\ndef later():\n    from claimsfile.reading import read_subject\n"),
    ):
        package, source = sources[module]
        paths = _fenced_paths({**sources, module: (package, source + planted)}, _stop_modules(sources))
        assert any(path[-2] == module for path in paths), module


#: The modules outside the app that name it, each inside a function only.
READERS = {"assurance.economics.exposure_report", "pentest.utils"}


def test_the_app_is_named_outside_itself_by_no_module_but_its_readers():
    """At any depth, inside a function too: neither the claims a take-down moves, nor their
    footing, nor anything else reads a claims file or asks its resolver."""
    named, at_load = set(), set()
    for module, (package, source) in _sources().items():
        if module.split(".")[0] == "claimsfile":
            continue
        tree = ast.parse(source)
        for inside, into in ((True, named), (False, at_load)):
            if any(target.split(".")[0] == "claimsfile" for target in _imports(tree, package, inside=inside)):
                into.add(module)
    assert named == READERS
    assert at_load == set()


def test_no_take_down_code_names_a_claims_file():
    """The take-down's own functions name neither module, inside a function either."""
    _package, source = _sources()["assurance.views"]
    checked = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.FunctionDef) and node.name in ("_take_down", "transition"):
            checked.add(node.name)
            text = ast.unparse(node)
            assert "claimsfile" not in text and "claims_file" not in text, node.name
    assert checked == {"_take_down", "transition"}
