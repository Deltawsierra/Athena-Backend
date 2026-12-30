"""A migrate that would drop a recorded assurance record is refused before it unapplies
anything (``assurance.signals.refuse_a_reverse_that_drops_an_assurance_record``).

Each migration that makes tables of :mod:`assurance.records` only creates them, so its
reverse drops them, with every row. Django commits each step of a reverse on its own, so the
whole plan is read first.
"""

from __future__ import annotations

import sqlite3

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.db.migrations.exceptions import IrreversibleError
from django.db.migrations.loader import MigrationLoader

from assurance import signals
from assurance.models import Deployment
from tests import assurance_record_rows as given
from tests.test_a_reverse_past_the_carry_is_refused import _copy_of_this_database
from tests.test_a_reverse_that_would_drop_a_recorded_claims_file_is_refused import _migrate

BEFORE = "0093_unknown_impact_set_by"


@pytest.fixture
def rows(monkeypatch, db):
    given.words(monkeypatch)
    by = get_user_model().objects.create_user("recorder", password=None, role="admin")
    return given.Rows(Deployment.objects.create(name="kept", owner=by), by)


def _state(database) -> tuple:
    db = sqlite3.connect(database)
    try:
        applied = {name for app, name in db.execute("SELECT app, name FROM django_migrations") if app == "assurance"}
        tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    finally:
        db.close()
    return applied, tables & {table._meta.db_table for table in given.tables()}


def test_every_table_of_the_records_is_one_a_reverse_is_refused_for():
    made = {name for names in signals.RECORD_TABLES.values() for name in names}
    # A change of a finding's status is made in the same migration as two of the records, and
    # is history too, though it is a table of the findings and not one of the records.
    assert made == {table.__name__ for table in given.tables()} | {"FindingStatusChange"}
    loader = MigrationLoader(None, ignore_no_migrations=True)
    for migration, names in signals.RECORD_TABLES.items():
        created = {
            operation.name for operation in loader.get_migration("assurance", migration).operations
            if type(operation).__name__ == "CreateModel"
        }
        assert created == set(names), migration


@pytest.mark.django_db(transaction=True)
def test_a_reverse_with_a_row_on_record_is_refused_with_nothing_unapplied(tmp_path, rows):
    copy = _copy_of_this_database(tmp_path)
    before = _state(copy)
    refused = _migrate(copy, "assurance", BEFORE)
    assert refused.returncode != 0, refused.stdout
    assert "IrreversibleError" in refused.stderr and "refused before anything is unapplied" in refused.stderr
    assert _state(copy) == before, "a migrate that was refused unapplied something first"


@pytest.mark.django_db(transaction=True)
def test_a_reverse_with_no_row_on_record_is_allowed(tmp_path):
    copy = _copy_of_this_database(tmp_path)
    assert _state(copy)[1] == {table._meta.db_table for table in given.tables()}
    allowed = _migrate(copy, "assurance", BEFORE)
    assert allowed.returncode == 0, allowed.stderr
    applied, tables = _state(copy)
    assert BEFORE in applied and not applied & set(signals.RECORD_TABLES) and tables == set()


def test_the_refusal_reads_the_plan_for_a_backwards_step_of_these_migrations_alone(rows):
    loader = MigrationLoader(None, ignore_no_migrations=True)
    receiver = signals.refuse_a_reverse_that_drops_an_assurance_record
    assurance, another = apps.get_app_config("assurance"), loader.get_migration("assurance", BEFORE)
    for table in given.tables():
        rows.writer(table)()
    for name in signals.RECORD_TABLES:
        step = loader.get_migration("assurance", name)
        with pytest.raises(IrreversibleError, match="recorded row"):
            receiver(assurance, plan=[(another, True), (step, True)], using="default")
        receiver(assurance, plan=[(step, False)], using="default")
        receiver(apps.get_app_config("auth"), plan=[(step, True)], using="default")
    receiver(assurance, plan=[(another, True)], using="default")
    receiver(assurance, plan=[], using="default")


@pytest.mark.parametrize("group", ["LOSS_TABLES", "ORDER_TABLES", "READING_TABLES", "PERMISSION_TABLES"])
def test_the_other_groups_name_every_table_their_migrations_make_and_refuse_alike(group, monkeypatch):
    loader = MigrationLoader(None, ignore_no_migrations=True)
    recorded = type("Recorded", (), {"objects": property(lambda self: self), "using": lambda self, _: self, "count": lambda self: 1})()
    assurance = apps.get_app_config("assurance")
    for migration, names in getattr(signals, group).items():
        step = loader.get_migration("assurance", migration)
        made = {operation.name for operation in step.operations if type(operation).__name__ == "CreateModel"}
        assert made == set(names), migration
        with monkeypatch.context() as patched:
            patched.setattr(apps, "get_model", lambda *_: recorded)
            with pytest.raises(IrreversibleError, match="recorded row"):
                signals.refuse_a_reverse_that_drops_an_assurance_record(assurance, plan=[(step, True)], using="default")
