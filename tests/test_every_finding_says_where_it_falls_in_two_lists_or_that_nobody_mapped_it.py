"""The tag of a published list on every finding (``assurance.standards``): with its edition and
whether anybody checked it; "not mapped" where no map holds the type; and never a page lost."""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance import standards
from assurance.models import Deployment, Finding

pytestmark = pytest.mark.django_db


def test_a_tag_carries_its_edition_and_a_gap_in_the_map_says_so(monkeypatch):
    ada, client = get_user_model().objects.create_user("ada", password=None, role="admin"), APIClient()
    client.force_authenticate(user=ada)
    dep = Deployment.objects.create(name="order desk", owner=ada)
    for kind in ("prompt_injection", "a_type_nobody_mapped"):
        Finding.objects.create(deployment=dep, fingerprint=kind, finding_type=kind, title=kind, severity="low")

    def served():
        return {one["finding_type"]: one["standards"]["lists"] for one in client.get("/api/assurance/findings/").json()["results"]}

    owasp, nist = served()["prompt_injection"]
    assert (owasp["edition"], owasp["tags"][0]["id"], owasp["tags"][0]["title"]) == ("2026", "ASI01", "Agent Goal Hijack")
    assert nist["standing"] == "draft" and not owasp["tags"][0]["checked"]
    assert "nobody has checked this" in owasp["tags"][0]["says"][0]
    assert [one["reads"] for one in served()["a_type_nobody_mapped"]] == ["not mapped", "not mapped"]

    def broken():
        raise ValueError("moved")

    monkeypatch.setattr(standards, "_maps", broken)
    assert [one["reads"] for one in served()["prompt_injection"]] == ["not known", "not known"]
