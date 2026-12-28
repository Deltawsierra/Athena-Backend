"""How much work got done while a customer's own system was out, from their order records
(``assurance.records.outages``)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance.models import Deployment

pytestmark = pytest.mark.django_db


def _hour(hour: int) -> str:
    return datetime(2026, 12, 1, hour, tzinfo=UTC).isoformat()


def _count(name, method, done, first, last, **more):
    return {"id": name, "process": "orders/north", "unit": "order", "method": method, "done": done, "from": _hour(first),
            "to": _hour(last), "basis": "observed", **more}


def test_what_paper_carried_stands_beside_a_usual_day_and_is_no_amount():
    ada, client = get_user_model().objects.create_user("ada", password=None, role="admin"), APIClient()
    client.force_authenticate(user=ada)
    url = f"/api/assurance/deployments/{Deployment.objects.create(name='order desk', owner=ada).uuid}/outages/"
    document = {"system": "the order system", "began_at": _hour(9), "ended_at": _hour(13), "source": "the order book",
                "counts": [_count("paper-1", "paper", 30, 9, 12)]}
    read = client.post(url, {"document": document}, format="json").json()["outage"]
    assert "not known, nobody counted this process" in read["figures"][0]["reads"]
    document["counts"].append(_count("usual-1", "usual", 80, 1, 3))
    head = {"outage": read["outage"], "supersedes": read["word"]["digest"], "why": "A usual day was counted."}
    read = client.post(url, {"document": document, **head}, format="json").json()["outage"]
    paper = next(one for one in read["figures"] if one["method"] == "paper")
    assert paper["reads"].startswith("orders/north, on paper: 30 order in 3.0 hours, 10.0 an hour, observed. That is 25.0 in every 100")
    assert (read["counted_within"], read["word"]["version"]) == (True, 2)
    document["counts"] = [_count("paper-1", "paper", 30, 9, 12, unit="EUR")]
    refused = client.post(url, {"document": document}, format="json")
    assert (refused.status_code, refused.json()["code"]) == (400, "count_malformed")
