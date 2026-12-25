"""A list that is refused is answered with one entry for each item sent, in the order they were
sent, and ``{}`` for an item with nothing wrong. Callers of these routes read it so."""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from rest_framework import serializers as rest
from rest_framework.test import APIClient

from assurance import serializers
from assurance.models import ApprovedWorkflow, AuthorityChain, DeclaredComponent, Deployment, WorkflowChainOutcome

WORKFLOW = {"slug": "refunds", "name": "Refunds"}
COMPONENT = {"kind": "model", "name": "The model"}
OUTCOME = {"workflow": "refunds", "status": "held"}


@pytest.fixture
def base():
    owner = get_user_model().objects.create_user(username="lists", password="pw", role="admin")
    deployment = Deployment.objects.create(name="lists", owner=owner, environment="development")
    client = APIClient()
    client.force_authenticate(owner)
    return client, f"/api/assurance/deployments/{deployment.uuid}/"


@pytest.mark.django_db
@pytest.mark.parametrize("method, route, key, good, bad, wrong", [
    ("put", "approved-workflows/", "workflows", WORKFLOW, {"name": "No slug"}, {"slug"}),
    ("post", "chain-outcomes/", "outcomes", OUTCOME, {"status": "held"}, {"workflow"}),
    ("post", "authority-chains/", "chains", None, {"workflow": "refunds"}, {"hops"}),
    ("put", "declared-architecture/", "components", COMPONENT, {"kind": "model", "name": " "}, {"name"}),
], ids=["approved workflows", "chain outcomes", "authority chains", "declared components"])
def test_a_refused_list_is_answered_item_by_item(base, method, route, key, good, bad, wrong):
    client, url = base
    sent = [good, bad, good] if good else [bad, {"hops": []}, bad]
    answer = getattr(client, method)(url + route, {key: sent}, format="json")
    assert answer.status_code == 400, answer.content[:300]
    said = answer.json()
    assert isinstance(said, list) and len(said) == 3, said
    if good:
        assert said[0] == said[2] == {} and set(said[1]) == wrong, said
    else:
        assert set(said[0]) == set(said[2]) == wrong and "workflow" in said[1], said
    assert not any(model.objects.exists() for model in (ApprovedWorkflow, WorkflowChainOutcome, AuthorityChain, DeclaredComponent))


@pytest.mark.django_db
@pytest.mark.parametrize("route, bad, wrong", [
    ("chain-outcomes/", {"status": "held"}, "workflow"), ("authority-chains/", {"workflow": "refunds"}, "hops")])
def test_one_item_sent_alone_is_answered_with_its_own_fields(base, route, bad, wrong):
    client, url = base
    answer = client.post(url + route, bad, format="json")
    assert answer.status_code == 400 and set(answer.json()) == {wrong}


@pytest.mark.django_db
def test_a_list_inside_an_item_is_answered_the_same_way(base):
    client, url = base
    tools = [{"kind": "tool", "identifier": "pay"}, {"kind": "tool"}]
    answer = client.put(url + "approved-workflows/", {"workflows": [{**WORKFLOW, "tools": tools}]}, format="json")
    assert answer.status_code == 400
    [workflow] = answer.json()
    assert workflow["tools"][0] == {} and set(workflow["tools"][1]) == {"identifier"}, workflow


@pytest.mark.django_db
def test_what_is_no_list_is_answered_as_it_was(base):
    refused = serializers.DeclaredComponentSerializer(data={"kind": "model"}, many=True)
    assert not refused.is_valid() and set(refused.errors) == {"non_field_errors"}


def test_every_serializer_a_route_takes_a_list_with_answers_so():
    """One written later that takes a list has to say which shape its refusal has."""
    import ast
    from pathlib import Path

    taken = set()
    for path in Path(serializers.__file__).parent.glob("*.py"):
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id.endswith("Serializer"):
                words = {word.arg: word.value for word in call.keywords}
                if "many" in words and ("data" in words or "write_only" in words):
                    taken.add(call.func.id)
    assert taken == {"ApprovedWorkflowSerializer", "WorkflowChainOutcomeSerializer", "AuthorityChainSerializer",
                     "DeclaredComponentSerializer", "ToolApprovalSerializer"}
    for name in taken:
        listed = getattr(serializers, name)(many=True)
        assert isinstance(listed, serializers.RefusedInPlace) and isinstance(listed, rest.ListSerializer), name
