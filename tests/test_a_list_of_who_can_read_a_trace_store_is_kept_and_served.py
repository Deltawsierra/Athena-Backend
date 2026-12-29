"""The list of who can read a trace store, handed in over the routes: who may, its versions, what
stands beside it, the findings an admin asks for, and that nothing else moves the decision."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test.utils import CaptureQueriesContext
from django.db import connection
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.advisories import intake, packing
from assurance.advisories.models import SecretsFound
from assurance.models import Deployment, Finding
from assurance.records.models import TraceStoreAccess
from safety import stops

pytestmark = pytest.mark.django_db
FILE = b"kind,id,read,delete,belongs_to_the_ai,own_acts_in_it\nservice_key,app,yes,yes,yes,no\nperson,p-1,yes,,,yes\n"


def _client(name: str, role: str):
    user, one = get_user_model().objects.create_user(name, password=None, role=role), APIClient()
    one.force_authenticate(user=user)
    return user, one


@pytest.fixture
def world():
    ada, admin = _client("ada", "admin")
    dep = Deployment.objects.create(name="support assistant", owner=ada)
    return dep, admin, f"/api/assurance/deployments/{dep.uuid}/"


def _said(**more) -> dict:
    on = (timezone.now() - timedelta(days=2)).date().isoformat()
    return {"store": "support-traces", "product": "langfuse", "logs": "the support assistant", "read_out": {
        "on": on, "by": "p-7", "whole": {"service_key": True, "link": True}}, **more}


def _file(client, base, said, **more):
    return client.post(f"{base}trace-stores/", {
        "file": SimpleUploadedFile("who.csv", FILE), "said": json.dumps(said), **more}, format="multipart")


def _answer(store: dict, question: str) -> dict:
    return next(one for one in store["answers"] if one["question"] == question)


def test_an_admin_hands_it_in_who_may_read_the_system_reads_it_and_a_change_is_the_next_version(world):
    dep, admin, base = world
    (_, analyst), (_, other) = _client("reader", "analyst"), _client("other", "viewer")
    refused = (_file(analyst, base, _said()).status_code, _file(other, base, _said()).status_code,
               _file(admin, base, _said(), note="x").json()["code"])
    assert refused == (403, 404, "malformed") and not TraceStoreAccess.objects.exists()
    first = _file(admin, base, _said()).json()["store"]
    assert (first["listed"], first["word"]["version"]) == ({"person": 1, "group": 0, "service_key": 1, "link": 0}, 1)
    assert _answer(first, "ai_deletes_its_own_log")["who"] == [{"kind": "service_key", "id": "app"}]
    # What the next version does not say is not known: nothing is carried over from the one before.
    again = {**_said(), "read_out": None, "rows": []}
    assert admin.post(f"{base}trace-stores/", again, format="json").json()["code"] == "supersedes_not_head"
    second = admin.post(
        f"{base}trace-stores/", {**again, "supersedes": first["word"]["digest"], "why": "It was moved."}, format="json").json()["store"]
    assert (second["word"]["version"], _answer(second, "ai_deletes_its_own_log")["reads"]) == (2, "not known")
    rows = f"{base}trace-stores/support-traces/"
    assert (analyst.get(rows).json()["total"], analyst.get(rows, {"version": 1}).json()["total"]) == (0, 2)
    asked = analyst.get(rows, {"version": 1, "question": "deletes_what_proves_their_own_acts"}).json()["rows"]
    assert [(row["id"], row["reads"]) for row in asked] == [("app", "no"), ("p-1", "not known")]
    assert (other.get(rows).status_code, other.get(f"{base}trace-stores/").status_code) == (404, 404)
    assert analyst.get(rows, {"question": "x"}).status_code == 400


def test_a_refusal_repeats_no_secret_and_a_row_that_was_changed_reads_not_known(world):
    dep, admin, base = world
    secret = "sk-" + "lf-1234567890ab"  # pragma: allowlist secret - made up
    for body in ({**_said(), "rows": [{"kind": "service_key", "id": secret}]}, {**_said(), secret: 1}, {**_said(), "store": secret},
                 {**_said(), "why": secret}):
        answered = admin.post(f"{base}trace-stores/", body, format="json")
        assert answered.status_code == 400 and secret not in answered.content.decode()
    assert not TraceStoreAccess.objects.exists()
    _file(admin, base, _said())
    with connection.cursor() as cursor:
        cursor.execute("UPDATE assurance_tracestoreaccess SET store = 'support-trace2'")
    [store] = admin.get(f"{base}trace-stores/").json()["stores"]
    assert store["because"] and {one["reads"] for one in store["answers"]} == {"not known"}


def test_beside_a_store_stands_what_is_on_record_and_the_reads_do_not_grow_with_the_stores(world):
    dep, admin, base = world
    intake.record(b'[{"name": "langfuse", "version": "2.0.0"}, {"name": "arize-phoenix", "version": "4.0.0"}]', "pip", deployment=dep, place="agent host", by_ref="user:1")
    document = {"looked_at": {"whole": False, "records": 9}, "found": [{"kind": "aws_key"}], "examples": 0, "shapes": [],
                "more_found_than_written": False, "names": "none"}
    SecretsFound.objects.create(
        deployment=dep, place="trace export", file_sha256="0" * 64, whole=False, why="too_long", records=9, secrets=1,
        packed=packing.pack(document), digest=packing.digest_of(document), recorded_by_ref="user:1")
    store = _file(admin, base, _said(secrets_place="trace export")).json()["store"]
    secrets, versions = store["beside"]["secrets"], store["beside"]["versions"]
    assert (secrets["reads"], secrets["kinds"], secrets["read_whole"]) == ("found", ["aws_key"], False)
    assert [(part["product"], part["version"], part["answer"]) for part in versions["parts"]] == [("Langfuse", "2.0.0", "not_looked")]
    with CaptureQueriesContext(connection) as one:
        page = admin.get(f"{base}trace-stores/").json()
    # The AI is built with a store of which nobody handed anything in, so no question reads "no".
    assert page["without_a_list"] == ["Phoenix"] and "no" not in {asked["reads"] for asked in page["questions"]}
    for name in ("b", "c", "d"):
        assert _file(admin, base, _said(store=name)).status_code == 201
    with CaptureQueriesContext(connection) as four:
        admin.get(f"{base}trace-stores/")
    assert len(four) == len(one)


def test_findings_are_made_when_an_admin_asks_and_only_then_and_a_persons_word_on_one_stays(world):
    dep, admin, base = world
    _, analyst = _client("reader", "analyst")
    first = _file(admin, base, _said()).json()["store"]
    dep.refresh_from_db()
    before = dep.decision
    assert not Finding.objects.exists()
    assert analyst.post(f"{base}trace-store-findings/").status_code == 403
    assert admin.post(f"{base}trace-store-findings/").json()["created"] == 2
    found = Finding.objects.get(finding_type="trace_store.ai_deletes_its_own_log")
    # What is not known makes no finding, and a finding names nobody.
    assert set(Finding.objects.values_list("finding_type", flat=True)) == {
        "trace_store.ai_deletes_its_own_log", "trace_store.ai_reads_its_own_log"}
    assert "p-1" not in json.dumps(found.raw) and (found.severity, found.confidence) == ("high", None)
    dep.refresh_from_db()
    assert dep.decision != before
    found.status = Finding.Status.FALSE_POSITIVE
    found.save()
    again = admin.post(f"{base}trace-store-findings/").json()
    assert (again["created"], again["updated"], again["settled_by_a_person"]) == (0, 1, 1)
    found.refresh_from_db()
    assert found.status == Finding.Status.FALSE_POSITIVE
    # A list that no longer shows it closes nothing: it is named for a person.
    admin.post(f"{base}trace-stores/", {**_said(), "rows": [], "supersedes": first["word"]["digest"], "why": "Read again."}, format="json")
    [gone] = admin.post(f"{base}trace-store-findings/").json()["no_longer_shown"]
    assert Finding.objects.get(uuid=gone["finding"]).status == Finding.Status.OPEN


def test_no_stop_is_among_these_routes():
    for name in ("deployment-trace-stores", "deployment-trace-store-rows", "deployment-trace-store-findings"):
        assert name in stops.NOT_STOPS and name not in stops.EXEMPT_ROUTES
