"""A reverse of the claims-file app's first migration drops the table of every recorded
version. While one version is recorded it is refused, before anything is unapplied
(``claimsfile.signals``). With none recorded it is allowed.

Tested for real: the migrate command, run against a copy of this test database, and the
copy read afterwards.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.db.migrations.exceptions import IrreversibleError
from django.db.migrations.loader import MigrationLoader

from claimsfile import signals
from claimsfile.models import ClaimsFileVersion
from tests import claims_files as given
from tests.test_a_reverse_past_the_carry_is_refused import ROOT, _copy_of_this_database

FIRST = "0001_initial"


def _operator():
    return get_user_model().objects.create_user("recorder@example.com", "recorder@example.com", "pw")


def _migrate(database, *args) -> subprocess.CompletedProcess:
    """The migrate command, for any app, run on ``database``."""
    env = {
        **os.environ,
        "DJANGO_SETTINGS_MODULE": "config.settings",
        "DJANGO_DB_PATH": str(database),
        "DJANGO_SECRET_KEY": os.environ.get("DJANGO_SECRET_KEY", "reverse-test"),
        "DJANGO_DEBUG": "1",
    }
    return subprocess.run(
        [sys.executable, "-B", "manage.py", "migrate", *args, "--no-input"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=600,
    )


def _state(database) -> dict:
    """What is applied, for every app, and the versions on record: None with no table."""
    db = sqlite3.connect(database)
    try:
        applied = set(db.execute("SELECT app, name FROM django_migrations"))
        table = ClaimsFileVersion._meta.db_table
        there = db.execute("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?", [table]).fetchone()[0]
        versions = db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] if there else None
    finally:
        db.close()
    return {"applied": applied, "versions": versions}


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("target", [("claimsfile", "zero"), ("assurance", "0090")])
def test_a_reverse_with_a_version_on_record_is_refused_with_nothing_unapplied(tmp_path, target):
    """Asked for by name, and as part of a reverse of what the app depends on."""
    given.put_on_record(given.file(), _operator())
    copy = _copy_of_this_database(tmp_path)
    before = _state(copy)
    assert ("claimsfile", FIRST) in before["applied"] and before["versions"] == 1

    refused = _migrate(copy, *target)

    assert refused.returncode != 0, refused.stdout
    assert "IrreversibleError" in refused.stderr and "refused before anything is unapplied" in refused.stderr
    assert _state(copy) == before, "a migrate that was refused unapplied something first"


@pytest.mark.django_db(transaction=True)
def test_a_reverse_with_no_version_on_record_is_allowed(tmp_path):
    copy = _copy_of_this_database(tmp_path)
    assert _state(copy)["versions"] == 0
    allowed = _migrate(copy, "claimsfile", "zero")
    assert allowed.returncode == 0, allowed.stderr
    after = _state(copy)
    assert ("claimsfile", FIRST) not in after["applied"] and after["versions"] is None


@pytest.mark.django_db
def test_the_refusal_reads_the_plan_for_a_backwards_step_of_the_first_migration_alone():
    given.put_on_record(given.file(), _operator())
    loader = MigrationLoader(None, ignore_no_migrations=True)
    first = loader.get_migration("claimsfile", FIRST)
    another = loader.get_migration("assurance", "0092_repair_contract_properties")
    receiver = signals.refuse_a_reverse_that_drops_a_recorded_version
    claims = apps.get_app_config("claimsfile")
    with pytest.raises(IrreversibleError, match="1 recorded version"):
        receiver(claims, plan=[(another, True), (first, True)], using="default")
    receiver(claims, plan=[(first, False)], using="default")
    receiver(claims, plan=[(another, True)], using="default")
    receiver(claims, plan=[], using="default")
    # Read once, on this app's signal: another app's is the same plan.
    receiver(apps.get_app_config("auth"), plan=[(first, True)], using="default")
