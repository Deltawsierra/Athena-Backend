"""A Stop that is a worker's first request waits for no import (the SAFETY RULE).

The first request of a process imported the URL configuration and everything behind it:
half a second of processor time, and over two seconds on a busy machine. It is loaded where
the request handler is built now, before the worker takes a request (safety.ready).

Each case runs in a process of its own: in this one everything is loaded already.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent

#: As a server starts: Django set up, the handler built, and then one request. Its database
#: is empty, in memory: a stop that finds no table has still loaded what it needs.
_WORKER = """
import io, json, sys
import django
django.setup()
from django.db import connections
connections.databases["default"]["NAME"] = ":memory:"  # never the file the settings name
at_setup = "assurance.views" in sys.modules
from django.core.wsgi import get_wsgi_application
application = get_wsgi_application()
before = set(sys.modules)
from rest_framework_simplejwt.tokens import AccessToken
token = AccessToken()
token["user_id"] = "1"
made = set(sys.modules) - before
body = json.dumps({"paused": True}).encode()
said = []
b"".join(application({
    "REQUEST_METHOD": "POST", "PATH_INFO": "/api/assurance/deployments/11111111-2222-4333-8444-555555555555/recompute/",
    "SERVER_NAME": "testserver", "SERVER_PORT": "80", "REMOTE_ADDR": "127.0.0.1", "wsgi.url_scheme": "http",
    "wsgi.input": io.BytesIO(body), "wsgi.errors": sys.stderr, "CONTENT_TYPE": "application/json",
    "CONTENT_LENGTH": str(len(body)), "HTTP_AUTHORIZATION": f"Bearer {token}",
}, lambda status, headers: said.append(status)))
print("SAID", json.dumps({"at_setup": at_setup, "answered": said[0], "loaded": sorted(set(sys.modules) - before - made),
                          "for_a_token": sorted(made)}))
"""


def _in_a_process_of_its_own(code, **env):
    env = {k: v for k, v in os.environ.items() if k != "DJANGO_SETTINGS_MODULE"} | env
    return subprocess.run(
        [sys.executable, "-c", code], cwd=_REPO, capture_output=True, text=True, timeout=300,
        env={"DJANGO_SETTINGS_MODULE": "tests.settings_test", "ATHENA_OWED_STOP_KEEPER": "off", **env},
    )


def test_a_workers_first_stop_loads_no_view_and_no_token_library():
    ran = _in_a_process_of_its_own(_WORKER)
    said = [line for line in ran.stdout.splitlines() if line.startswith("SAID ")]
    assert said, ran.stderr[-2000:]
    said = json.loads(said[0][len("SAID "):])
    assert said["at_setup"] is False  # an app's ready hook is too early, and a command's as well
    ours = {path.name for path in _REPO.iterdir() if (path / "__init__.py").exists()}
    late = [
        module for module in said["loaded"] + said["for_a_token"]
        if module.split(".")[0] in ours | {"jwt", "cryptography", "rest_framework", "rest_framework_simplejwt"}
    ]
    assert late == [], said["answered"]


def test_a_url_configuration_that_cannot_be_loaded_ends_the_start(tmp_path):
    """And says why, where it would have answered every request with a 500."""
    (tmp_path / "broken_urls.py").write_text("raise RuntimeError('this route module is broken')\n")
    ran = _in_a_process_of_its_own(
        "import django; django.setup()\n"
        "from django.conf import settings; settings.ROOT_URLCONF = 'broken_urls'\n"
        "from django.core.wsgi import get_wsgi_application; get_wsgi_application(); print('STARTED')\n",
        PYTHONPATH=str(tmp_path),
    )
    assert ran.returncode != 0 and "STARTED" not in ran.stdout
    assert "this route module is broken" in ran.stderr


@pytest.mark.parametrize("handler", ["django.core.handlers.wsgi.WSGIHandler", "django.core.handlers.asgi.ASGIHandler"])
def test_each_kind_of_server_loads_it_when_its_handler_is_built(monkeypatch, handler):
    from django.utils.module_loading import import_string

    loaded = []
    monkeypatch.setattr("audit.middleware.load_what_a_request_needs", lambda: loaded.append(1))
    import_string(handler)()
    assert loaded == [1]
