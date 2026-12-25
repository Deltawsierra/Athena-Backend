"""The claims-file table is there again after ``assurance`` is taken back and restored.

The first claims-file migration depends on an ``assurance`` one (the deployment a file is
about), so taking ``assurance`` back below it drops the claims-file table, and going
forward to the newest ``assurance`` migration alone does not bring it back. A restore goes
forward to every app's newest migration.
"""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.db.migrations.executor import MigrationExecutor

import claimsfile
from claimsfile import recording
from claimsfile.models import ClaimsFileVersion
from tests import claims_files

TABLE = ClaimsFileVersion._meta.db_table
FIRST = ("claimsfile", "0001_initial")


def _tables():
    return set(connection.introspection.table_names())


@pytest.mark.django_db(transaction=True)
def test_a_restore_to_every_newest_migration_brings_the_claims_files_table_back(settings):
    settings.CLAIMS_FILE_KEYRING = claims_files.published()
    graph = MigrationExecutor(connection).loader.graph
    (needed,) = [key for key in graph.node_map[FIRST].parents if key[0] == "assurance"]
    (below,) = [key for key in graph.node_map[needed].parents if key[0] == "assurance"]
    try:
        MigrationExecutor(connection).migrate([below])
        assert TABLE not in _tables()
        # The newest assurance migration alone leaves the table out.
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes("assurance"))
        assert TABLE not in _tables()
    finally:
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes())
    assert TABLE in _tables()
    assert claimsfile.read("product").state == "missing"
    admin = get_user_model().objects.create_user(username="recorder", password="x", role="admin")
    row = recording.record("product", claims_files.signed(claims_files.file()), by=admin)
    assert ClaimsFileVersion.objects.get().digest == row.digest
