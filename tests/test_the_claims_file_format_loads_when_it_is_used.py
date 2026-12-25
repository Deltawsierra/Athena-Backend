"""The core's claims-file format loads when a claims file is first read or recorded, and
never with the URL configuration (the SAFETY RULE; docs/claims-file/record.md, section 7).

The URL configuration is loaded by whatever request a worker serves first, a stop
included. The routes and their views load with it, and the format, which brings the
core's receipt modules with it, does not. That moves a fault in the format from load time
to request time, so the second half holds what a request then meets: each of the three
routes refuses by its own code, the in-process read is a state, and no other request and
no take-down is touched.
"""

from __future__ import annotations

import ast
import dataclasses
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import mythos_core
import pytest
from django.contrib.auth import get_user_model
from django.core.management.base import CommandError
from mythos_core import claims_file as cf
from rest_framework.test import APIClient

import claimsfile
from assurance.models import AssuranceClaim
from claimsfile import reading, recording
from claimsfile.management.commands import record_claims_file
from claimsfile.models import ClaimsFileVersion
from tests import claims_files
from tests.test_a_claim_is_withdrawn_when_what_it_ran_on_changes import _claim, _ready_with_footings, _take_down
from tests.test_a_hung_recompute_never_holds_a_take_down import _warm
from tests.test_no_control_holds_back_a_stop import STOP_LATENCY_BOUND

REPO = Path(__file__).resolve().parent.parent
FORMAT = "mythos_core.claims_file"
User = get_user_model()


# ------------------------------------------------------------- what loads, and when

PROBE = """
import importlib, json, sys
import django
django.setup()
from django.urls import get_resolver
served = get_resolver().reverse_dict
for name in sys.argv[1:]:
    importlib.import_module(name)
from django.urls import reverse
reverse("claims-file-current", kwargs={"subject": "product"})
held = lambda: sorted(m for m in sys.modules if m.startswith("mythos_core.")
                      and (m == "mythos_core.claims_file" or m.endswith("_receipt")))
print(json.dumps(held()))
import mythos_core.claims_file
print(json.dumps(held()))
"""


@pytest.mark.parametrize(
    "modules",
    [
        (),
        ("claimsfile.api", "claimsfile.recording", "claimsfile.reading", "claimsfile.keyring", "claimsfile.models"),
    ],
    ids=["the url configuration", "every module of the app"],
)
def test_no_format_and_no_receipt_module_loads_before_a_claims_file_is_asked_for(modules):
    env = {**os.environ, "DJANGO_SETTINGS_MODULE": "tests.settings_test"}
    ran = subprocess.run(
        [sys.executable, "-c", PROBE, *modules], cwd=REPO, env=env, capture_output=True, text=True, timeout=300
    )
    assert ran.returncode == 0, ran.stderr[-2000:]
    before, after = (json.loads(line) for line in ran.stdout.strip().splitlines()[-2:])
    assert before == []
    # The probe would see one: the format brings these with it.
    assert {FORMAT, "mythos_core.exposure_receipt", "mythos_core.recovery_receipt"} <= set(after)


def test_every_module_of_the_app_imports_the_format_only_inside_a_function():
    at_load = []

    def visit(node, name):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            named = set()
            if isinstance(child, ast.Import):
                named = {alias.name for alias in child.names}
            elif isinstance(child, ast.ImportFrom):
                named = {child.module or "", *(f"{child.module}.{alias.name}" for alias in child.names)}
            at_load.extend((name, each) for each in named if each == FORMAT or each.startswith(f"{FORMAT}."))
            visit(child, name)

    checked = sorted((REPO / "claimsfile").rglob("*.py"))
    for path in checked:
        visit(ast.parse(path.read_text(encoding="utf-8")), str(path.relative_to(REPO)))
    assert len(checked) >= 10
    assert at_load == []


# -------------------------------------------------- a format that cannot be loaded


class _RaisesOnLoad:
    """An import finder under which the format's own code raises as it loads."""

    def find_spec(self, name, path=None, target=None):
        if name == FORMAT:
            raise RuntimeError("the format does not load")


@pytest.fixture(params=["absent", "raises"])
def broken(request, monkeypatch):
    """A function after which the format can no longer be imported."""

    def now():
        monkeypatch.delattr(mythos_core, "claims_file")
        if request.param == "absent":
            monkeypatch.setitem(sys.modules, FORMAT, None)
        else:
            monkeypatch.delitem(sys.modules, FORMAT)
            monkeypatch.setattr(sys, "meta_path", [_RaisesOnLoad(), *sys.meta_path])

    return now


@pytest.fixture(autouse=True)
def keys(settings):
    settings.CLAIMS_FILE_KEYRING = claims_files.published()


@pytest.fixture
def admin():
    return User.objects.create_user(username="recorder", password="x", role=User.Roles.ADMIN)


def _client(user):
    signed_in = APIClient()
    signed_in.force_authenticate(user=user)
    return signed_in


def _asked(client):
    """Each of the three routes, asked once."""
    base = "/api/claims-files/product"
    envelope = claims_files.signed(claims_files.after(claims_files.file()))
    return lambda: {
        "current": client.get(f"{base}/current"),
        "version": client.get(f"{base}/versions/1"),
        "versions": client.generic("POST", f"{base}/versions", envelope, content_type="application/json"),
    }


@pytest.mark.django_db
def test_each_route_refuses_by_its_own_code_when_the_format_cannot_be_loaded(admin, broken):
    recording.record("product", claims_files.signed(claims_files.file()), by=admin)
    analyst = User.objects.create_user(username="analyst", password="x", role=User.Roles.ANALYST)
    as_admin, as_analyst = _asked(_client(admin)), _asked(_client(analyst))
    broken()
    for route, answer in as_admin().items():
        assert answer.status_code == 503, route
        assert answer.json()["code"] == "format_unavailable", route
        assert "cannot be read now" in answer.json()["detail"], route
        assert answer["Cache-Control"] == "no-store", route
    assert ClaimsFileVersion.objects.count() == 1
    # Who may ask is decided first.
    assert {answer.status_code for answer in as_analyst().values()} == {403}


@pytest.mark.django_db
def test_a_read_in_this_service_is_a_state_when_the_format_cannot_be_loaded(admin, broken):
    recording.record("product", claims_files.signed(claims_files.file()), by=admin)
    assert claimsfile.read("product").state == "current"
    broken()
    # With a version recorded, and with none: neither reads as missing.
    for subject in ("product", "deployment:none"):
        read = claimsfile.read(subject)
        assert (read.state, read.file, read.reasons) == ("unreadable", None, ("record_not_read",)), subject


def test_the_reading_given_without_the_format_has_the_fields_of_the_cores():
    ours = [(field.name, field.default) for field in dataclasses.fields(reading.NotRead)]
    cores = [(field.name, field.default) for field in dataclasses.fields(cf.ClaimsFileReading)]
    assert ours == cores


@pytest.mark.django_db
def test_the_command_says_so_when_the_format_cannot_be_loaded(broken, tmp_path):
    path = tmp_path / "file.json"
    path.write_bytes(claims_files.signed(claims_files.file()))
    broken()
    with pytest.raises(CommandError, match="nothing was recorded: format_unavailable"):
        record_claims_file.Command().handle(path=str(path), as_user="nobody")


@pytest.mark.django_db(transaction=True)
def test_a_format_that_cannot_be_loaded_touches_no_other_request_and_no_take_down(admin, broken):
    dep, claim = _ready_with_footings()
    second = _claim(dep, 10)
    _warm(dep, claim)
    ask = _asked(_client(admin))
    broken()
    assert [answer.status_code for answer in ask().values()] == [503, 503, 503]
    other = _client(admin).get(f"/api/assurance/deployments/{dep.uuid}/")
    assert other.status_code == 200, other.content
    for each, status in ((claim, AssuranceClaim.ClaimStatus.REVOKED), (second, AssuranceClaim.ClaimStatus.CONTRADICTED)):
        began = time.monotonic()
        answer, _sqls = _take_down(dep, each, status)
        took = time.monotonic() - began
        assert answer.status_code == 200, answer.content
        assert took < STOP_LATENCY_BOUND, took
        each.refresh_from_db()
        assert each.status == status
