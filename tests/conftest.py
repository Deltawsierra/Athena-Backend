import collections
import gc
import os
import pathlib
import time

import pytest

from tests.pin_bootstrap import enforce  # Mythos-Core's templates/pin_bootstrap.py, byte for byte

ROOT = pathlib.Path(__file__).resolve().parent.parent
#: (distribution, import name, pin files): every dependency this repo git-pins.
PINNED_DEPENDENCIES = (
    ("mythos-core", "mythos_core", ("requirements.txt", "requirements-dev.txt")),
)
PIN_GUARD = enforce(ROOT, PINNED_DEPENDENCIES, refusal=pytest.UsageError)


def pytest_terminal_summary(terminalreporter):
    # pytest hides what a conftest prints while it is imported, so the verdict
    # (and, in a report-only run, every finding) is shown here, at the end.
    for line in PIN_GUARD.lines:
        terminalreporter.write_line(line)


# The guard above is Mythos-Core's shared pin guard (mythos_core.pinguard; see "The
# shared pin guard" in Mythos-Core's README), run before anything else this file
# imports. The ordering is load-bearing, not tidiness: a mythos-core that is not the
# pinned one breaks the imports below, and anything scheduled for later -- a pytest
# hook, a fixture, a test -- never runs to say why. The guard refuses the run itself
# instead, before collection, naming each check that failed, the pinned and the
# imported commit, and what to do. tests/test_pin_guard.py pins the ordering, the
# roster and the stub.

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tests.settings_test")
# No process a test starts sends an owed Stop by itself (pentest.owed_stops): a test of that
# starts the keeper it means to. This process starts none of its own (owed_stops.on_ready).
os.environ["ATHENA_OWED_STOP_KEEPER"] = "off"

# Imports that a wrong pinned dependency can break, deliberately BELOW
# the guard call above.
import django


def pytest_configure():
    django.setup()


@pytest.fixture(autouse=True, scope="session")
def _sqlite_wal(django_db_setup, django_db_blocker):
    """
    WAL on the test database.

    Without it a reader blocks a writer, and the concurrency tests spend their
    time serialising rather than testing anything.
    """
    with django_db_blocker.unblock():
        from django.db import connection

        if connection.vendor == "sqlite":
            with connection.cursor() as cursor:
                cursor.execute("PRAGMA journal_mode=WAL")


@pytest.fixture(autouse=True, scope="session")
def _economics_run_slots(tmp_path_factory):
    """A directory of this run's own for the economics run slots
    (``assurance.economics.capacity``), so two test runs on one machine never hold
    each other's slots. A nested pytest inherits it."""
    directory = tmp_path_factory.mktemp("economics-run-slots")
    before = os.environ.get("ATHENA_ECONOMICS_SLOT_DIR")
    os.environ["ATHENA_ECONOMICS_SLOT_DIR"] = str(directory)
    yield directory
    if before is None:
        os.environ.pop("ATHENA_ECONOMICS_SLOT_DIR", None)
    else:
        os.environ["ATHENA_ECONOMICS_SLOT_DIR"] = before


@pytest.fixture(autouse=True)
def _the_gateway_forgets_a_press():
    """What this process remembers of the gateway's blocking (``safety.gateway``), put back after
    each test. A press that ends blocking holds for as long as a process lives, and a test that
    sends every stop presses it."""
    from safety import gateway

    held = [(kept, kept[0]) for kept in (gateway._OFF, gateway._READ, gateway._READ_AT, gateway._STANDING)]
    owed = list(gateway._OWED)
    yield
    for kept, value in held:
        kept[0] = value
    gateway._OWED[:] = owed


@pytest.fixture(autouse=True, scope="session")
def _worker_reports(tmp_path_factory):
    """A directory of this run's own for the workers' reports
    (``assurance.worker_reports``), so ``/api/health/`` in one test run never reads a
    report another run on the machine left. A nested pytest inherits it."""
    directory = tmp_path_factory.mktemp("worker-reports")
    before = os.environ.get("ATHENA_WORKER_REPORT_DIR")
    os.environ["ATHENA_WORKER_REPORT_DIR"] = str(directory)
    yield directory
    if before is None:
        os.environ.pop("ATHENA_WORKER_REPORT_DIR", None)
    else:
        os.environ["ATHENA_WORKER_REPORT_DIR"] = before


#: The row key every test runs with (review round 1 of #169, M1; spec, section 35.9):
#: SYNTHETIC, for tests only, as the tests' receipt keys are. A test of the key-less
#: behaviour unsets it with monkeypatch.
TEST_ECONOMICS_ROW_KEY = "synthetic-test-row-key-for-ci-only-0000"


@pytest.fixture(autouse=True, scope="session")
def _economics_row_key():
    """The economics row key (``ATHENA_ECONOMICS_ROW_KEY``) set for the whole run, as
    a deployment that signs receipts sets it: result and card rows are bound by their
    MAC under it, and a receipt is signed only with it. A nested pytest inherits it."""
    before = os.environ.get("ATHENA_ECONOMICS_ROW_KEY")
    os.environ["ATHENA_ECONOMICS_ROW_KEY"] = TEST_ECONOMICS_ROW_KEY
    yield TEST_ECONOMICS_ROW_KEY
    if before is None:
        os.environ.pop("ATHENA_ECONOMICS_ROW_KEY", None)
    else:
        os.environ["ATHENA_ECONOMICS_ROW_KEY"] = before


#: The engine receipt-signer key every test runs with (s28 audit, T10): SYNTHETIC, for
#: tests only. A deployment that signs receipts sets ``CYBERENGINE_ECONOMICS_SIGNER_KEY``
#: beside ``CYBERENGINE_OPERATOR_KEY``, and every test runs with the operator key set,
#: so every test runs with this one set too. A receipt is signed with this key and
#: never with the operator key. A test of the key-less behaviour overrides it to "".
TEST_ECONOMICS_SIGNER_KEY = "synthetic-test-receipt-signer-key-for-ci-only-0000"


@pytest.fixture(autouse=True, scope="session")
def _economics_signer_key():
    """``CYBERENGINE_ECONOMICS_SIGNER_KEY`` set for the whole run, as a deployment that
    signs receipts sets it. It is a Django setting, read by its literal name
    (``CyberEngineClient.for_receipt_signing``), so it is set as an override of the
    test settings, under every override a test makes of its own."""
    from django.test import override_settings

    signer = override_settings(CYBERENGINE_ECONOMICS_SIGNER_KEY=TEST_ECONOMICS_SIGNER_KEY)
    signer.enable()
    yield TEST_ECONOMICS_SIGNER_KEY
    signer.disable()


#: The engine recovery-receipt-signer key every test runs with (SPINE SP-4, part 2b):
#: SYNTHETIC, for tests only, in the engine's ``ce_rr_`` form. A deployment that issues
#: recovery receipts sets ``CYBERENGINE_RECOVERY_SIGNER_KEY``; the engine's recovery-receipt
#: sign route takes that key alone. A test of the key-less behaviour overrides it to "".
TEST_RECOVERY_SIGNER_KEY = "ce_rr_synthetic-test-recovery-signer-key-for-ci-only-0000"


@pytest.fixture(autouse=True, scope="session")
def _recovery_signer_key():
    """``CYBERENGINE_RECOVERY_SIGNER_KEY`` set for the whole run, as a deployment that issues
    recovery receipts sets it, by its literal name
    (``CyberEngineClient.for_recovery_receipt_signing``), as the economics signer's is."""
    from django.test import override_settings

    signer = override_settings(CYBERENGINE_RECOVERY_SIGNER_KEY=TEST_RECOVERY_SIGNER_KEY)
    signer.enable()
    yield TEST_RECOVERY_SIGNER_KEY
    signer.disable()


@pytest.fixture
def engine_keyring(tmp_path, monkeypatch):
    """Configure an outcome keyring that trusts :data:`tests.signed_chains.ENGINE_KEYS`,
    so rows written by :func:`tests.signed_chains.record_signed` read as demonstrated."""
    from assurance import observed_outcomes
    from tests.signed_chains import write_keyring

    path = tmp_path / "engine-keyring.json"
    write_keyring(path)
    monkeypatch.setenv(observed_outcomes.KEYRING_ENV, str(path))
    return path


# The gateway's mode is read by a thread of each process that serves (safety.gateway), and no
# test process starts one: a test reads when it means to. Until one does, a gateway a test
# builds with the setting off stands as an installation does that blocked before records of who
# turned blocking on were kept, and a test of a new installation says that it is one.
@pytest.fixture(autouse=True)
def _the_gateway_stands_by_its_setting(monkeypatch):
    from audit import gateway_approval, gateway_record
    from safety import gateway

    monkeypatch.setattr(gateway, "_STANDING", [gateway_record.BY_A_SETTING])
    monkeypatch.setattr(gateway_approval, "_was_here_before", lambda: True)
    for name, value in {"_rules": None, "_to_write": [], "_seen": {"since": None, "judged": 0, "matched": {}}}.items():
        monkeypatch.setattr(gateway_approval, name, value)


# ------------------------------------------------------------------ a stop that is timed
#: The full collections of this process: (began, ended).
_COLLECTIONS = collections.deque(maxlen=200)


def _note_a_collection(phase, info):
    if info["generation"] != 2:
        return
    if phase == "start":
        _COLLECTIONS.append([time.monotonic(), None])
    elif _COLLECTIONS:
        _COLLECTIONS[-1][1] = time.monotonic()


def _times_a_stop(module) -> bool:
    return getattr(module, "STOP_LATENCY_BOUND", None) is not None


@pytest.fixture(autouse=True, scope="module")
def _a_stop_is_timed_in_a_started_worker(request):
    """Every module that holds a stop to its bound does it in a process as a worker is once it
    has started: what a request needs is loaded (safety.ready), and the start-up heap is out of
    the collector's passes, as the entry point leaves it
    (tests/test_the_worker_freezes_its_startup_heap.py). A run of the whole suite carries what
    fourteen thousand tests left, and one full collection of that stops every thread for longer
    than the bound: a time that held one says nothing of a service."""
    if not _times_a_stop(request.module):
        yield
        return
    from safety.ready import load_what_a_request_needs

    load_what_a_request_needs()
    gc.collect()
    gc.freeze()
    gc.callbacks.append(_note_a_collection)
    yield
    gc.callbacks.remove(_note_a_collection)
    gc.unfreeze()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """A stop that was late says which full collections ran while its test did."""
    report = (yield).get_result()
    if report.when == "call" and report.failed and _times_a_stop(getattr(item, "module", None)):
        ran = [f"{ended - began:.3f} s" for began, ended in _COLLECTIONS
               if ended is not None and ended >= time.monotonic() - call.duration]
        report.sections.append(("full collections while this test ran", ", ".join(ran) or "none"))
