"""One customer's handovers are read by nobody else: not by another pair's key, not by another
customer's analyst, and a signed result counts for the tenant on the pair's own line alone."""

import json
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.utils import timezone
from mythos_core import handover as ho
from mythos_core import outcome as oc
from rest_framework.test import APIClient

from assurance.handovers.models import KeptResult, Reading, Refusal, Row
from assurance.models import AchillesScanResult
from tests.the_other_side import client, joined, own_engine, scan_result

pytestmark = pytest.mark.django_db
__all__ = ["joined", "own_engine"]


@pytest.fixture
def both(joined):
    """Each customer with one thread that was handed over and one that came in."""
    for system in joined.values():
        system.finding()
        at = timezone.now() - timedelta(hours=1)
        tenant = "northwind-test" if system is joined["northwind"] else "contoso-test"
        system.came = system.side.got_through(system.side.keep("s-1", at, oc.VIOLATED, tenant=tenant), at)
    call_command("fetch_handovers")
    for system in joined.values():
        system.ours = next(one["handover"] for one in system.get()["threads"] if one["opened_by"] == "checking")
        system.hand_over(system.ours)
    return joined


def test_another_pairs_key_reads_nothing_and_no_wrong_one_is_told_which(both):
    northwind, contoso = both["northwind"].side, both["contoso"].side
    wires = {
        "another pair's key": (northwind.pair, ho.wire_key(contoso.pair_key, contoso.pair)),
        "the pair's key itself": (northwind.pair, northwind.pair_key.hex()),
        "a pair nobody knows": ("5f0c1f0e-0000-4000-8000-000000000000", ho.wire_key(northwind.pair_key, northwind.pair)),
        "no key": (northwind.pair, ""),
    }
    answers = set()
    for pair, key in wires.values():
        said = APIClient(headers={"X-Handover-Key": key}).get("/api/handovers/out/", {"pair": pair})
        answers.add((said.status_code, said.content))
    assert answers == {(404, b'{"detail":"there is no such handover"}')}
    assert not Row.objects.filter(what="fetched").exists()
    assert [one["handover"] for one in northwind.fetch()] == [both["northwind"].ours]


def test_a_customers_analyst_sees_no_other_customers_thread(both, django_user_model):
    northwind, contoso = both["northwind"], both["contoso"]
    for more in ("", "offers/", f"{contoso.ours}/", f"{contoso.came}/words/"):
        assert northwind.client.get(f"{contoso.root}{more}").status_code == 404, more
    # Its own system's address with the other's thread in it is no way in either.
    assert northwind.client.get(f"{northwind.root}{contoso.came}/").status_code == 404
    assert northwind.client.post(f"{contoso.root}{contoso.came}/take-on/", {"document": "x"}, format="json").status_code == 404
    text = json.dumps([northwind.get(), northwind.get("offers/"), northwind.thread(northwind.came)])
    assert contoso.ours not in text and contoso.came not in text and contoso.side.pair not in text
    # The system's owner reads and says no yes; an administrator reads every one.
    owner = django_user_model.objects.create_user("owner", password=None, role="viewer")
    northwind.deployment.owner = owner
    northwind.deployment.save(update_fields=["owner"])
    assert client(owner).get(northwind.root).status_code == 200
    assert client(owner).post(f"{northwind.root}{northwind.came}/take-on/", {"document": "x"}, format="json").status_code == 403
    admin = client(django_user_model.objects.create_user("ada", password=None, role="admin"))
    assert admin.get(contoso.root).status_code == 200
    assert APIClient().get(northwind.root).status_code in (401, 403)


def test_a_signed_result_is_held_to_the_tenant_on_the_pairs_own_line(both, django_user_model, settings):
    northwind, contoso = both["northwind"], both["contoso"]
    assert not Refusal.objects.exists() and KeptResult.objects.count() == 2
    # The usual way in takes a result under that name too now, and only for the system it is of.
    admin = client(django_user_model.objects.create_user("ada", password=None, role="admin"))

    def post(system, **said):
        at = timezone.now() - timedelta(minutes=30)
        body = scan_result(f"s-{AchillesScanResult.objects.count() + 700}", at, oc.HELD, **said)
        where = f"/api/assurance/deployments/{system.deployment.uuid}/achilles-scan-results/"
        return admin.post(where, body, format="json")

    assert post(contoso).status_code == 400
    assert post(northwind, host="another.northwind.example").status_code == 400
    taken = post(northwind)
    assert (taken.status_code, taken.json()["signature"]["state"]) == (201, "checks"), taken.content
    settings.HANDOVER_PAIRS_FILE = ""
    assert post(northwind).status_code == 400


def test_the_handovers_go_with_their_customer_and_with_no_other(both):
    from assurance.customer_data.catalogue import CATALOGUE

    tables = {Row, Refusal, KeptResult, Reading}
    listed = {kind.label: (kind.does, kind.reach) for kind in CATALOGUE}
    for table in tables:
        assert listed[table._meta.label] == ("remove", "deployment")
    left = {table: table._base_manager.filter(deployment=both["contoso"].deployment).count() for table in tables}
    both["northwind"].deployment.delete()
    assert {table: table._base_manager.count() for table in tables} == left
