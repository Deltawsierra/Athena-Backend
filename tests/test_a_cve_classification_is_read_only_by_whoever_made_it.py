"""
A stored CVE classification is read only by the user who submitted it.

``CVEClassifyResult`` keeps the submitted text whole (``input_text``) beside the engine's
answer, and it had no owner: the list, the detail, the PDF and the email routes under
/api/detection/cve/ read ``CVEClassifyResult.objects.all()``, so any signed-in user could
read every other user's classifications.

A classification now carries the user who submitted it. Every route that reads one by id
serves only the caller's own. Another user's reads as not found (404), never 403, so its
existence is not disclosed. One stored before owners existed has no owner; it is served to
an admin (the admin role or a superuser, as everywhere in this API) and to nobody else.
``is_staff`` only opens the admin site and opens no classification; an analyst is not an
admin.

The answer names exactly the fields it named before the owner existed, so the owner is
never returned, and nor is a column added later.

The engine is replaced by a stub, so these tests need none.
"""

import uuid

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from rest_framework.permissions import IsAuthenticated
from rest_framework.test import APIClient

from detection.models import CVEClassifyResult
from detection.serializers import CVEClassifyResultSerializer
from detection.views import (
    CVEClassifyAPIView,
    CVEClassifyDetailAPIView,
    CVEClassifyListAPIView,
    CVEEmailAPIView,
    CVEPDFAPIView,
)

User = get_user_model()

BASE = "/api/detection/cve/"
CLASSIFY = "/api/detection/cve/classify/"
# The submitted text a stored classification quotes; written so that JSON does not escape it.
CANARY = "cnry-cve-text-52a0e8"
#: What the answer named while the serializer read ``fields = "__all__"``.
FIELDS = {"id", "input_text", "engine_response", "classified_at"}

_BEFORE = ("detection", "0012_threatdetection_owner")
_AFTER = ("detection", "0013_cveclassifyresult_owner")


class _Engine:
    """Stands for the engine client: answers every text with one classification."""

    @classmethod
    def from_settings(cls):
        return cls()

    def classify_cve(self, text):
        return {"cwe": "CWE-89", "title": "SQL injection"}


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


def _result(owner):
    return CVEClassifyResult.objects.create(
        input_text=f"login form {CANARY}", engine_response={"title": "SQL injection"}, owner=owner
    )


def _ids(response):
    assert response.status_code == 200, response.content
    body = response.json()
    rows = body["results"] if isinstance(body, dict) and "results" in body else body
    return {row["id"] for row in rows}


def _reads(client, pk):
    """The status of every route that reads classification ``pk``."""
    return {
        "detail": client.get(f"{BASE}{pk}/").status_code,
        "pdf": client.get(f"{BASE}{pk}/pdf/").status_code,
        "email": client.post(f"{BASE}{pk}/email/", {"recipient_email": "a@example.test"}, format="json").status_code,
    }


@pytest.mark.django_db
def test_a_signed_in_user_lists_only_the_classifications_they_submitted():
    alice, bob = _user(), _user()
    mine = {_result(alice).pk, _result(alice).pk}
    _result(bob)

    assert _ids(_client(alice).get(BASE)) == mine


@pytest.mark.django_db
def test_another_users_classification_reads_as_not_found_by_list_detail_pdf_and_email():
    alice, bob = _user(), _user()
    theirs = _result(bob)

    client = _client(alice)
    assert theirs.pk not in _ids(client.get(BASE))
    assert _reads(client, theirs.pk) == {"detail": 404, "pdf": 404, "email": 404}
    response = client.get(f"{BASE}{theirs.pk}/")
    assert CANARY not in response.content.decode()


@pytest.mark.django_db
def test_the_owner_reads_their_own_classification_by_every_route():
    alice = _user()
    mine = _result(alice)

    # The email route is not implemented, and says so, for a row the caller may read.
    assert _reads(_client(alice), mine.pk) == {"detail": 200, "pdf": 200, "email": 501}


@pytest.mark.django_db
def test_a_classification_stored_before_owners_existed_is_read_by_an_admin_and_by_nobody_else():
    admin, analyst = _user(role=User.Roles.ADMIN), _user()
    legacy = _result(None)

    assert legacy.pk in _ids(_client(admin).get(BASE))
    assert _reads(_client(admin), legacy.pk) == {"detail": 200, "pdf": 200, "email": 501}

    assert legacy.pk not in _ids(_client(analyst).get(BASE))
    assert _reads(_client(analyst), legacy.pk) == {"detail": 404, "pdf": 404, "email": 404}


@pytest.mark.django_db
def test_a_superuser_reads_an_ownerless_classification_and_admin_site_access_alone_does_not():
    root, site_only = _user(is_superuser=True), _user(is_staff=True)
    legacy = _result(None)

    assert _client(root).get(f"{BASE}{legacy.pk}/").status_code == 200

    assert legacy.pk not in _ids(_client(site_only).get(BASE))
    assert _reads(_client(site_only), legacy.pk) == {"detail": 404, "pdf": 404, "email": 404}


@pytest.mark.django_db
def test_an_admin_does_not_read_another_users_owned_classification():
    admin, bob = _user(role=User.Roles.ADMIN), _user()
    theirs = _result(bob)

    assert theirs.pk not in _ids(_client(admin).get(BASE))
    assert _reads(_client(admin), theirs.pk) == {"detail": 404, "pdf": 404, "email": 404}


@pytest.mark.django_db
def test_an_anonymous_caller_is_refused_on_every_classification_route_whatever_the_default_permission_is():
    # The views name their permission themselves, so the default does not decide it.
    for view in (CVEClassifyAPIView, CVEClassifyListAPIView, CVEClassifyDetailAPIView, CVEPDFAPIView, CVEEmailAPIView):
        assert view.permission_classes == [IsAuthenticated], view

    pk = _result(_user()).pk
    anonymous = APIClient()
    for method, url in (
        ("get", BASE),
        ("get", f"{BASE}{pk}/"),
        ("get", f"{BASE}{pk}/pdf/"),
        ("post", f"{BASE}{pk}/email/"),
        ("post", CLASSIFY),
    ):
        response = getattr(anonymous, method)(url)
        assert response.status_code in (401, 403), (url, response.status_code)
        assert CANARY not in response.content.decode()


@pytest.mark.django_db
def test_a_new_classification_is_stored_with_its_submitter_as_owner_and_its_answer_does_not_name_them(engine):
    alice = _user()

    response = _client(alice).post(CLASSIFY, {"text": f"login form {CANARY}"}, format="json")

    assert response.status_code == 201, response.content
    assert CVEClassifyResult.objects.get(pk=response.json()["id"]).owner_id == alice.pk
    assert set(response.json()) == FIELDS


@pytest.mark.django_db
def test_the_answer_names_exactly_the_fields_it_named_before_owners_existed():
    alice = _user()
    mine = _result(alice)

    assert set(CVEClassifyResultSerializer.Meta.fields) == FIELDS
    assert set(CVEClassifyResultSerializer(mine).data) == FIELDS
    assert set(_client(alice).get(f"{BASE}{mine.pk}/").json()) == FIELDS


def _migrate(target):
    executor = MigrationExecutor(connection)
    executor.loader.build_graph()
    executor.migrate([target])
    return executor.loader.project_state([target]).apps


def _columns():
    with connection.cursor() as cursor:
        return {
            c.name: c.null_ok
            for c in connection.introspection.get_table_description(cursor, CVEClassifyResult._meta.db_table)
        }


@pytest.mark.django_db(transaction=True)
def test_the_migration_adds_one_nullable_column_and_changes_no_existing_row():
    head = MigrationExecutor(connection).loader.graph.leaf_nodes("detection")[0]
    try:
        old = _migrate(_BEFORE).get_model("detection", "CVEClassifyResult")
        before = _columns()
        row = old.objects.create(input_text=f"old {CANARY}", engine_response={"title": "SQL injection"})
        kept = old.objects.filter(pk=row.pk).values("input_text", "engine_response", "classified_at").get()

        new = _migrate(_AFTER).get_model("detection", "CVEClassifyResult")
        after = _columns()

        assert set(after) - set(before) == {"owner_id"}
        assert {name: after[name] for name in before} == before
        assert after["owner_id"] is True
        assert new.objects.count() == 1
        assert new.objects.filter(pk=row.pk).values("input_text", "engine_response", "classified_at").get() == kept
        assert new.objects.get(pk=row.pk).owner_id is None
    finally:
        _migrate(head)
