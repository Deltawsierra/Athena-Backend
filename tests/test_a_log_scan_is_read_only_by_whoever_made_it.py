"""
A stored log scan is read only by the user who submitted it.

``ThreatDetection`` keeps each scan's whole engine answer, which quotes the submitted log
lines, and it had no owner: GET /api/detection/defender/ and /defender/<pk>/ read
``ThreatDetection.objects.all()`` and named no permission of their own, so any signed-in
user could list and open every other user's scans.

A scan now carries the user who submitted it. The list and the detail name
``IsAuthenticated`` themselves and serve only the caller's own scans. Another user's scan
reads as not found (404), never 403, so its existence is not disclosed. A scan stored
before owners existed has no owner; it is served to an admin (the admin role or a
superuser, as everywhere in this API) and to nobody else. ``is_staff`` only opens the admin
site and opens no scan; an analyst is not an admin.

The engine is replaced by a stub, so these tests need none.
"""

import uuid

import pytest
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from rest_framework.permissions import IsAuthenticated
from rest_framework.test import APIClient

from detection.models import ThreatDetection
from detection.views import DefenderDetailAPIView, DefenderListAPIView

User = get_user_model()

LIST = "/api/detection/defender/"
TEXT = "/api/detection/defender/text/"
FILE = "/api/detection/defender/file/"
# The log line a stored answer quotes; written so that JSON does not escape it.
CANARY = "cnry-scan-line-7d41b9"
LINE = '203.0.113.9 - - [05/Sep/2026:02:00:00 +0000] "GET /?id=1\' OR 1=1-- HTTP/1.1" 200 512'

_BEFORE = ("detection", "0011_alter_cveclassifyresult_options_and_more")
_AFTER = ("detection", "0012_threatdetection_owner")


class _Engine:
    """Stands for the engine client: answers every log with one alert."""

    @classmethod
    def from_settings(cls):
        return cls()

    def defend_log_text(self, text):
        return {"alerts": [{"type": "sql_injection", "line": text[:40]}]}


@pytest.fixture()
def engine(monkeypatch):
    monkeypatch.setattr("detection.views.CyberEngineClient", _Engine)
    return _Engine


def _user(role=None, **extra):
    return User.objects.create_user(
        username=f"u-{uuid.uuid4().hex[:10]}", password=None, role=role or User.Roles.ANALYST, **extra
    )


def _client(user):
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _scan(owner, name="app.log"):
    return ThreatDetection.objects.create(
        file_name=name, detected=True, engine_response={"alerts": [{"line": CANARY}]}, owner=owner
    )


def _ids(response):
    assert response.status_code == 200, response.content
    body = response.json()
    rows = body["results"] if isinstance(body, dict) and "results" in body else body
    return {row["id"] for row in rows}


@pytest.mark.django_db
def test_a_signed_in_user_lists_only_the_scans_they_submitted():
    alice, bob = _user(), _user()
    mine = {_scan(alice).pk, _scan(alice).pk}
    _scan(bob)

    assert _ids(_client(alice).get(LIST)) == mine


@pytest.mark.django_db
def test_another_users_scan_reads_as_not_found_by_list_and_by_detail():
    alice, bob = _user(), _user()
    theirs = _scan(bob)

    client = _client(alice)
    assert theirs.pk not in _ids(client.get(LIST))
    response = client.get(f"{LIST}{theirs.pk}/")
    assert response.status_code == 404, response.content
    assert CANARY not in response.content.decode()


@pytest.mark.django_db
def test_the_owner_opens_their_own_scan_and_its_answer_does_not_name_them():
    alice = _user()
    mine = _scan(alice)

    response = _client(alice).get(f"{LIST}{mine.pk}/")

    assert response.status_code == 200, response.content
    assert set(response.json()) == {"id", "detected", "engine_response"}


@pytest.mark.django_db
def test_a_scan_stored_before_owners_existed_is_read_by_an_admin_and_by_nobody_else():
    admin, alice = _user(role=User.Roles.ADMIN), _user()
    legacy = _scan(None)

    assert legacy.pk in _ids(_client(admin).get(LIST))
    assert _client(admin).get(f"{LIST}{legacy.pk}/").status_code == 200

    # alice is an analyst: she reads the assurance graph, and still not this.
    assert legacy.pk not in _ids(_client(alice).get(LIST))
    assert _client(alice).get(f"{LIST}{legacy.pk}/").status_code == 404


@pytest.mark.django_db
def test_a_superuser_reads_an_ownerless_scan_and_admin_site_access_alone_does_not():
    root, site_only = _user(is_superuser=True), _user(is_staff=True)
    legacy = _scan(None)

    assert _client(root).get(f"{LIST}{legacy.pk}/").status_code == 200

    assert legacy.pk not in _ids(_client(site_only).get(LIST))
    assert _client(site_only).get(f"{LIST}{legacy.pk}/").status_code == 404


@pytest.mark.django_db
def test_an_admin_does_not_read_another_users_owned_scan():
    admin, bob = _user(role=User.Roles.ADMIN), _user()
    theirs = _scan(bob)

    assert theirs.pk not in _ids(_client(admin).get(LIST))
    assert _client(admin).get(f"{LIST}{theirs.pk}/").status_code == 404


@pytest.mark.django_db
def test_an_anonymous_caller_is_refused_on_list_and_detail_whatever_the_default_permission_is():
    # The views name their permission themselves, so the default does not decide it.
    assert DefenderListAPIView.permission_classes == [IsAuthenticated]
    assert DefenderDetailAPIView.permission_classes == [IsAuthenticated]

    scan = _scan(_user())
    anonymous = APIClient()
    for url in (LIST, f"{LIST}{scan.pk}/"):
        response = anonymous.get(url)
        assert response.status_code in (401, 403), (url, response.status_code)
        assert CANARY not in response.content.decode()


@pytest.mark.django_db
def test_a_new_text_scan_is_stored_with_its_submitter_as_owner(engine):
    alice = _user()

    response = _client(alice).post(TEXT, {"content": LINE}, format="json")

    assert response.status_code == 201, response.content
    assert ThreatDetection.objects.get(pk=response.json()["id"]).owner_id == alice.pk
    assert "owner" not in response.json()


@pytest.mark.django_db
def test_a_new_file_scan_is_stored_with_its_submitter_as_owner(engine):
    alice = _user()
    upload = SimpleUploadedFile("app.log", LINE.encode(), content_type="text/plain")

    response = _client(alice).post(FILE, {"uploaded_file": upload}, format="multipart")

    assert response.status_code == 201, response.content
    assert ThreatDetection.objects.get(pk=response.json()["id"]).owner_id == alice.pk
    assert "owner" not in response.json()


def _migrate(target):
    executor = MigrationExecutor(connection)
    executor.loader.build_graph()
    executor.migrate([target])
    return executor.loader.project_state([target]).apps


def _columns():
    with connection.cursor() as cursor:
        return {
            c.name: c.null_ok
            for c in connection.introspection.get_table_description(cursor, ThreatDetection._meta.db_table)
        }


@pytest.mark.django_db(transaction=True)
def test_the_migration_adds_one_nullable_column_and_changes_no_existing_row():
    head = MigrationExecutor(connection).loader.graph.leaf_nodes("detection")[0]
    try:
        old = _migrate(_BEFORE).get_model("detection", "ThreatDetection")
        before = _columns()
        row = old.objects.create(file_name="old.log", detected=True, engine_response={"alerts": [{"line": LINE}]})
        kept = old.objects.filter(pk=row.pk).values("file_name", "detected", "engine_response", "scanned_at").get()

        new = _migrate(_AFTER).get_model("detection", "ThreatDetection")
        after = _columns()

        assert set(after) - set(before) == {"owner_id"}
        assert {name: after[name] for name in before} == before
        assert after["owner_id"] is True
        assert new.objects.count() == 1
        moved = new.objects.filter(pk=row.pk).values("file_name", "detected", "engine_response", "scanned_at").get()
        assert moved == kept
        assert new.objects.get(pk=row.pk).owner_id is None
    finally:
        _migrate(head)
