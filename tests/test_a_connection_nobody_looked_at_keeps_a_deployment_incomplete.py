"""The coverage knows the routes into a deployment and its suppliers' ways in
(``assurance.records.connections``): one that is known and not looked at keeps it incomplete, one
nobody can list reads "not known", and the decision, which a revoke computes again, reads neither.
"""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.test.utils import CaptureQueriesContext

from assurance.decision import compute_decision
from assurance.models import Asset, DeclaredComponent, Deployment
from assurance.records.models import ConnectionList, ConnectionLook, SupplierSheet
from tests.test_an_incident_in_our_own_products_is_no_customer_finding import client_of

pytestmark = pytest.mark.django_db
MODEM = {"name": "the modem in hall 2", "leads_to": "the pump controller"}


@pytest.fixture
def world():
    users = get_user_model().objects
    admin, owner = (users.create_user(name, password=None, role=role) for name, role in (("ada", "admin"), ("owner", "viewer")))
    deployment = Deployment.objects.create(name="plant-assistant", owner=owner)
    DeclaredComponent.objects.create(deployment=deployment, kind="tool", name="pump", identifier="pump")
    asset = Asset.objects.create(deployment=deployment, kind="tool", name="pump", identifier="pump")
    from assurance.coverage import record_assessment

    record_assessment([asset], assessed_by="a test")
    return client_of(admin), client_of(owner), deployment


def _manifest(world) -> dict:
    return world[1].get(f"/api/assurance/deployments/{world[2].uuid}/coverage-manifest/").json()


def _post(world, body, more="", status=201):
    answer = world[0].post(f"/api/assurance/deployments/{world[2].uuid}/connections/{more}", body, format="json")
    assert answer.status_code == status, answer.content
    return answer.json()


def test_a_known_connection_nobody_looked_at_keeps_it_incomplete_until_somebody_does(world):
    before = _manifest(world)
    assert (before["verdict"], before["connections"]["reads"]) == ("complete", "not known"), "nobody has listed them"
    made = _post(world, {"kind": "route", "whole": "yes", "connections": [MODEM]})["connections"]
    after = _manifest(world)
    assert (after["verdict"], after["complete"], after["verdict_without_connections"]) == ("incomplete", False, "complete")
    assert after["summary"].endswith("/ Connections 0/1 -> INCOMPLETE")
    look = {"kind": "route", "name": MODEM["name"], "says": "looked_at", "how": "Dialled in from outside, no answer.",
            "rests_on": [{"kind": "elsewhere", "ref": "the technician's report"}]}
    assert _post(world, {**look, "name": "another modem"}, "looks/", 400)["code"] == "subject_unknown"
    _post(world, look, "looks/")
    assert _manifest(world)["verdict"] == "complete"
    # A list somebody says nobody can finish: what is missing reads "not known", and it is a gap again.
    listed = _post(world, {"kind": "route", "whole": "not_known", "connections": [MODEM], "why": "The old hall has no plan.",
                           "supersedes": made["kinds"][0]["digest"]})["connections"]
    assert (listed["kinds"][0]["reads"], listed["kinds"][0]["looked_at"]) == ("not known", 1)
    assert _manifest(world)["verdict"] == "incomplete"


def test_a_supplier_with_no_way_in_on_the_list_reads_not_known_and_the_decision_reads_no_connection(world):
    SupplierSheet(deployment=world[2], key="acme", supplier="Acme Support", version=1, copies=[], content_digest="x",
                  recorded_by_ref="user:1").save()
    _post(world, {"kind": "supplier_way_in", "whole": "yes", "connections": []})
    ways = _manifest(world)["connections"]["kinds"][1]
    assert ways["suppliers_without_a_way_in"] == [{"supplier": "Acme Support", "reads": "not known"}]
    _post(world, {"kind": "route", "whole": "yes", "connections": [MODEM]})
    with CaptureQueriesContext(connection) as asked:
        compute_decision(world[2])
    tables = {ConnectionList._meta.db_table, ConnectionLook._meta.db_table}
    assert asked.captured_queries and not any(table in query["sql"] for query in asked for table in tables)
