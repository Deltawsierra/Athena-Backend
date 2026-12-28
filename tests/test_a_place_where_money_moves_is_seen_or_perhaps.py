"""The money finder's words: a declared permission or a recorded provider is "seen", a name alone is
"perhaps" however clear it looks, and what no record speaks of is asked. A dropped place stays
away until its record says something else."""

from __future__ import annotations

import json

import pytest

from assurance.economics.engine import money_places as words
from assurance.economics.engine import pack_registry
from assurance.economics.money_places import find
from assurance.models import Asset, Finding, Provider
from tests.test_economics_pack_builds import (  # noqa: F401 - fixtures
    _client,
    deployment,
    people,
)


def test_a_name_is_never_seen_and_a_word_counts_only_whole():
    seen, perhaps = words.SEEN, words.PERHAPS
    assert words.in_permissions(["payments:send"])["payments"][0] == seen
    assert words.in_permissions(["createRefunds"])["refunds"][0] == seen
    for unclear in ("payments:read", "file_transfer", "sort_order", "rate_limit"):
        assert {word for word, _ in words.in_permissions([unclear]).values()} == {
            perhaps
        }, unclear
    assert words.in_permissions(["payload", "border", "delimiter"]) == {}
    held = {t.template_id for p in pack_registry.PACKS.values() for t in p.templates}
    assert {
        template for k in words.KINDS.values() for (_, template), _ in k.fits
    } <= held


@pytest.mark.django_db
def test_what_is_dropped_comes_back_only_when_its_record_changed(deployment, people):  # noqa: F811
    cloud = Provider.objects.create(name="Some AI", kind="model_provider")
    Asset.objects.create(
        deployment=deployment,
        kind="model",
        name="writer",
        identifier="m1",
        provider=cloud,
    )
    tool = Asset.objects.create(
        deployment=deployment, kind="tool", name="refund tool", identifier="t1"
    )
    Finding.objects.create(
        deployment=deployment,
        fingerprint="f",
        finding_type="x",
        title="Voucher code can be reused",
        severity="high",
    )
    found = find(deployment)
    assert {
        (p["kind"], p["word"], p["record"]["table"]) for p in found["proposals"]
    } == {
        ("metered_ai", "seen", "part"),
        ("refunds", "perhaps", "part"),
        ("discounts", "perhaps", "finding"),
    }
    assert {p["kind"] for p in found["asked"]} == set(words.KINDS) - {
        "metered_ai",
        "refunds",
        "discounts",
    }

    analyst = _client(people["analyst"])
    path = f"/api/assurance/deployments/{deployment.uuid}/economics/money-places/"
    (place,) = [p for p in found["proposals"] if p["kind"] == "refunds"]
    body = {
        "place": place["place"],
        "record_digest": place["record_digest"],
        "decision": "dropped",
        "reason": "Only an old name.",
    }
    assert (
        _client(people["viewer"])
        .post(path, json.dumps(body), content_type="application/json")
        .status_code
        == 403
    )
    assert (
        analyst.post(
            path, json.dumps(body), content_type="application/json"
        ).status_code
        == 201
    )
    tool.save()  # seen again, unchanged
    assert "refunds" not in {p["kind"] for p in find(deployment)["proposals"]}
    tool.metadata = {"permissions": ["refunds:create"]}
    tool.save()
    (back,) = [p for p in find(deployment)["proposals"] if p["kind"] == "refunds"]
    assert (
        back["word"],
        back["standing"],
        back["decision"]["record_changed_since"],
    ) == ("seen", "waits", True)
    assert (
        analyst.post(
            path, json.dumps(body), content_type="application/json"
        ).status_code
        == 409
    )
