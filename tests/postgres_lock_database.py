"""A pytest plugin, loaded only with ``-p tests.postgres_lock_database`` by
``tests/test_a_pause_waits_for_no_open_insert.py``, which runs
``tests/postgres_lock_cases.py`` under it.

It points the default database at the PostgreSQL server :data:`ADDRESS` names, before
pytest-django loads Django, and changes nothing else of the test settings. The cases
need a server with row locks: SQLite, which the suite runs on, has none, and Django
leaves the lock out of the statement there.

The address is ``postgresql://role@host:port/database``; ``?host=/a/directory`` names a
unix socket's directory instead. The role must be able to create a database: the cases
run in one of their own (``test_athena_locks_<pid>``), made for the run and dropped after
it, and the database the address names is only connected to in order to make it. Its name
does not match ``test_*.py``, so the suite never collects it.
"""

from __future__ import annotations

import os
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

#: The environment variable that names the PostgreSQL server these cases run on. The
#: tests' own: nothing but this module and the test that runs the cases reads it.
ADDRESS = "ATHENA_TEST_POSTGRES_URL"


def database(address: str) -> dict:
    """The ``DATABASES`` entry ``address`` names."""
    parts = urlsplit(address)
    if parts.scheme not in ("postgres", "postgresql"):
        raise pytest.UsageError(f"{ADDRESS} is not a postgresql:// address")
    query = parse_qs(parts.query)
    return {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": parts.path.lstrip("/") or "postgres",
        "USER": unquote(parts.username or ""),
        "PASSWORD": unquote(parts.password or ""),
        "HOST": query["host"][0] if "host" in query else (parts.hostname or ""),
        "PORT": str(parts.port or query.get("port", [""])[0]),
        "TEST": {"NAME": f"test_athena_locks_{os.getpid()}"},
    }


if os.environ.get(ADDRESS):
    from django.conf import settings

    settings.DATABASES = {"default": database(os.environ[ADDRESS])}
else:
    raise pytest.UsageError(f"{ADDRESS} names no PostgreSQL server")
