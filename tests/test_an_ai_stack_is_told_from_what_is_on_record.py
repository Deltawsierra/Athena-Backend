"""A deployment's AI stack is told from what is on record, and its secrets by place alone.

Held here: the AI parts of a list are picked out by exact id, each with what its newest
reading says; a list nobody has read, and a reading that is old, never say a part is fine; a
document that holds more of a secret than its kind, its name and its place is not recorded;
a person sees their own deployments; and none of it is on a stop's path.

Every deployment and every secret here is made up. The package names are real, because they
are what is matched, and the versions and the warnings about them are not.
"""

from __future__ import annotations

import copy
import json
from datetime import timedelta

import pytest
from django.core.management.base import CommandError
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.advisories import (
    ai_products,
    ai_stack,
    intake,
    lists,
    packing,
    readings,
    secrets_found,
)
from assurance.advisories.models import AdvisoryReading, SecretsFound
from assurance.models import Deployment
from safety import stops
from tests import (
    test_a_component_list_and_an_advisory_copy_are_kept_as_they_came as kept,
)
from tests import test_no_stop_waits_on_a_claims_file as fence
from tests.test_a_component_list_and_an_advisory_copy_are_kept_as_they_came import (
    User,
    _keep,
    _list,
    _run,
    _written,
)
from tests.test_an_advisory_copy_is_read_within_its_bounds_or_refused import (
    _affected,
    _record,
)

pytestmark = pytest.mark.django_db
#: The fixtures of the file that holds the lists and the copies.
deployment, folder, typed = kept.deployment, kept.folder, kept.typed

TRACE = "0af7651916cd43dd8448eb211c80319c"  # pragma: allowlist secret


def _recent(**over):
    changed = (timezone.now() - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return _record(modified=changed, **over)


def _warnings():
    """Made-up warnings about two real packages."""
    return [
        _recent(id="MADEUP-1", aliases=[], affected=[_affected(name="litellm", events=[("introduced", "0"), ("fixed", "9.9")])]),
        _recent(id="MAL-0000-1", aliases=[], affected=[
            {"package": {"ecosystem": "PyPI", "name": "chromadb"}, "versions": ["8.8.8"]}]),
    ]


def _stack(deployment, now=None):
    return ai_stack.stack(deployment, now=now or timezone.now())


def _said(stack):
    return {one["component"]: (one["kind"], one["part"], one["answer"], one["reason"]) for one in stack["parts"]}


OWNED = [("litellm", "9.8"), ("qdrant-client", "1.0"), ("chromadb", "8.8.8"), ("langchain_core", "3.0"), ("kelp", "1.0")]


def test_each_ai_part_is_told_with_what_the_warnings_say_of_it(folder, deployment):
    _keep(_warnings(), fetched_at=timezone.now())
    _list(deployment, OWNED)
    list(readings.read_lists(as_of=timezone.now()))
    stack = _stack(deployment)
    assert _said(stack) == {
        "litellm": ("gateway", "whole", "affected", "in_range"),
        "chromadb": ("vector_store", "whole", "affected", "version_listed"),
        "qdrant-client": ("vector_store", "client", "nothing_published", "none_names_it"),
        "langchain_core": ("agent_framework", "whole", "nothing_published", "none_names_it"),
    }
    assert [one["answer"] for one in stack["parts"][:2]] == ["affected"] * 2, "the worst first"
    [warned] = [one for one in stack["parts"] if one["component"] == "litellm"]
    assert warned["version"] == "9.8" and warned["advisories"][0]["fixed_in"] == ["9.9"]
    [planted] = [one for one in stack["parts"] if one["component"] == "chromadb"]
    assert planted["advisories"][0]["kinds"] == ["malicious_release"], "a release an attacker published is told as one"
    assert stack["counts"] == {"affected": 2, "nothing_published": 2} and stack["parts_in_all"] == 4
    [place] = stack["places"]
    assert (place["components"], place["ai_parts"], place["whole"]) == (5, 4, "not_said")
    assert place["copies"][0]["standing"] == "fresh" and place["read_at"] is not None
    assert "trace_store_contents" in stack["not_read"], "and it says what nobody looked at"


def test_a_list_nobody_has_read_since_it_came_is_not_looked_at(folder, deployment):
    _keep(_warnings(), fetched_at=timezone.now())
    _list(deployment, [("litellm", "9.9")])
    list(readings.read_lists(as_of=timezone.now()))
    assert _said(_stack(deployment))["litellm"][2:] == ("not_affected", "past_the_fix")
    _list(deployment, [("litellm", "9.8")])
    stack = _stack(deployment)
    assert _said(stack)["litellm"][2:] == ("not_looked", "waiting") and stack["places"][0]["read_at"] is None


def test_an_old_reading_still_accuses_and_acquits_nothing(folder, deployment):
    _keep(_warnings(), fetched_at=timezone.now())
    _list(deployment, OWNED)
    list(readings.read_lists(as_of=timezone.now()))
    said = _said(_stack(deployment, timezone.now() + timedelta(days=8)))
    assert said["litellm"][2:] == ("affected", "in_range")
    assert said["qdrant-client"][2:] == said["langchain_core"][2:] == ("not_looked", "reading_old")


def test_a_name_that_may_not_be_the_public_package_is_a_question(folder, deployment):
    _keep(_warnings(), fetched_at=timezone.now())
    raw = json.dumps([{"name": "litellm", "version": "9.8", "editable_project_location": "/srv/x"}]).encode()
    intake.record(raw, "pip", deployment=deployment, place="agent host", by_ref="user:1")
    list(readings.read_lists(as_of=timezone.now()))
    [part] = _stack(deployment)["parts"]
    assert (part["id_basis"], part["answer"]) == ("guessed", "product_not_matched")


def test_every_id_of_the_table_is_spelled_as_a_list_spells_it():
    for product_id in [one for row in ai_products._ROWS for one in row[3]]:
        kind, _, rest = product_id.removeprefix("pkg:").partition("/")
        assert kind in ("pypi", "npm")
        if kind == "pypi":
            raw, form = json.dumps([{"name": rest, "version": "1"}]).encode(), "pip"
        else:
            name = rest.replace("%40", "@")
            address = f"https://registry.npmjs.org/{name}/-/x-1.0.0.tgz"
            raw, form = json.dumps({"dependencies": {name: {"version": "1.0.0", "resolved": address}}}).encode(), "npm"
        [component] = lists.read_list(raw, form).components
        assert component.product_id == product_id
    ids = [one for row in ai_products._ROWS for one in row[3]]
    assert len(ids) == len(set(ids)) == len(ai_products.PRODUCTS)
    assert {one.kind for one in ai_products.PRODUCTS.values()} == set(ai_products.KINDS)
    assert ai_products.CHECKED is None, "said on the page until a person has held each id to its index"


# ------------------------------------------------------------------ secrets, by place


FOUND = {
    "schema": "achilles.handed-in-secrets/1",
    "looked_at": {"sha256": "ab" * 32, "bytes": 900, "format": "jsonl", "records": 12, "records_not_readable": 0,
                  "whole": True, "why": None},
    "shapes": ["assigned_secret", "github_token"],
    "found": [{"kind": "github_token", "name": "marker 0123456789", "times": 3, "records": 2, "places": [
        {"record": 2, "trace": TRACE, "field": "spans[1].metadata.llm.input_messages.0.content"},
        {"record": 9, "trace": None, "field": "keys[key]"}]}],
    "more_found_than_written": False, "examples": 1, "names": "lasting",
}


def _with(*path, value):
    changed = copy.deepcopy(FOUND)
    at = changed
    for step in path[:-1]:
        at = at[step]
    at[path[-1]] = value
    return json.dumps(changed).encode()


def test_what_was_found_is_kept_by_kind_and_place_and_the_newest_file_is_served(deployment):
    for times in (3, 2):
        secrets_found.record(_with("found", 0, "times", value=times), deployment=deployment, place="export", by_ref="user:1")
    [served] = _stack(deployment)["secrets"]
    assert served["secrets"] == 1 and served["found"][0]["times"] == 2 and served["looked_at"]["whole"] is True
    assert SecretsFound.objects.count() == 2, "the one before it stays on record"


PLACE = ("found", 0, "places", 0)
PLANTED = "ghp_" + "Zq7" * 13


@pytest.mark.parametrize("raw, code", [
    (_with("found", 0, "value", value=PLANTED), "says_too_much"),
    (_with("found", 0, "name", value=PLANTED), "says_too_much"),
    (_with("found", 0, "name", value="marker 0123456789 " + PLANTED), "says_too_much"),
    (_with("found", 0, "kind", value=PLANTED), "says_too_much"),
    (_with(*PLACE, "field", value=f"spans.{PLANTED}"), "says_too_much"),
    (_with(*PLACE, "field", value="ada@example.com"), "says_too_much"),
    (_with(*PLACE, "trace", value=PLANTED), "says_too_much"),
    (_with(*PLACE, "length", value=40), "says_too_much"),
    (_with("note", value=PLANTED), "says_too_much"),
    (_with("shapes", value=[PLANTED]), "says_too_much"),
    (_with("schema", value="achilles.other/1"), "wrong_format"),
    (_with("names", value=PLANTED), "wrong_format"),
    (_with("examples", value=True), "wrong_format"),
    (_with(*PLACE, "field", value="a." * 900), "wrong_format"),
    (_with("looked_at", "whole", value=False), "does_not_add_up"),
    (_with("looked_at", "records_not_readable", value=1), "does_not_add_up"),
    (_with("found", 0, "times", value=1), "does_not_add_up"),
    (_with("found", 0, "kind", value="another_kind"), "does_not_add_up"),
    (b"{", "not_readable"),
    (b'{"schema": 1, "schema": 2}', "not_readable"),
    (b"[]", "wrong_format"),
])
def test_a_document_that_says_more_than_where_is_refused_and_not_quoted(deployment, raw, code):
    with pytest.raises(secrets_found.SecretsRefused) as refused:
        secrets_found.record(raw, deployment=deployment, place="export", by_ref="user:1")
    assert refused.value.code == code and PLANTED not in str(refused.value)
    assert not SecretsFound.objects.exists()


def test_a_document_past_its_bound_is_refused(deployment, monkeypatch):
    monkeypatch.setattr(secrets_found, "MAX_BYTES", len(json.dumps(FOUND)) - 1)
    with pytest.raises(secrets_found.SecretsRefused, match="over the size"):
        secrets_found.read(json.dumps(FOUND).encode())


def test_the_command_records_the_document_and_says_whether_the_file_was_read_whole(deployment, typed, tmp_path):
    options = ["--deployment", str(deployment.uuid), "--place", "trace export", "--as"]
    said = _run("import_secrets_found", _written(tmp_path, json.dumps(FOUND).encode()), *options, "cid")
    assert "1 secret(s) in 12 record(s), read whole" in said
    cut = copy.deepcopy(FOUND)
    cut["looked_at"].update(whole=False, why="too_long")
    said = _run("import_secrets_found", _written(tmp_path, json.dumps(cut).encode()), *options, "cid")
    assert "not read whole (too_long)" in said
    assert _stack(deployment)["secrets"][0]["looked_at"]["whole"] is False
    for raw, who, says in ((b"{}", "cid", "wrong_format"), (json.dumps(FOUND).encode(), "dov", "only an admin")):
        with pytest.raises(CommandError, match=says):
            _run("import_secrets_found", _written(tmp_path, raw), *options, who)
    assert SecretsFound.objects.count() == 2


# ------------------------------------------------------------------ the route


def _get(user, deployment):
    client = APIClient()
    client.force_authenticate(user)
    return client.get(f"/api/assurance/deployments/{deployment.uuid}/ai-stack/")


def test_a_person_reads_the_stack_of_a_deployment_they_may_see_and_no_other(deployment):
    _list(deployment, OWNED)
    owner = User.objects.create_user("eve", role="viewer")
    theirs = Deployment.objects.create(name="harbour", owner=owner)
    assert _get(deployment.owner, deployment).json()["parts_in_all"] == 4
    answered = _get(owner, theirs)
    assert answered.status_code == 200 and answered["Cache-Control"] == "no-store"
    assert answered.json()["parts"] == [] and answered.json()["places"] == []
    assert _get(owner, deployment).status_code == 404
    assert APIClient().get(f"/api/assurance/deployments/{deployment.uuid}/ai-stack/").status_code in (401, 403)


def test_more_places_than_are_served_is_said(deployment, monkeypatch):
    monkeypatch.setattr(ai_stack, "MAX_PLACES", 2)
    monkeypatch.setattr(ai_stack, "MAX_PARTS", 1)
    for at in range(3):
        _list(deployment, [("litellm", f"{at}")], place=f"host {at}")
    stack = _stack(deployment)
    assert [one["place"] for one in stack["places"]] == ["host 2", "host 1"] and stack["more_places"] is True
    assert len(stack["parts"]) == 1 and stack["parts_in_all"] == 2


def test_no_stop_is_on_this_route_and_none_loads_what_it_reads(monkeypatch):
    assert "deployment-ai-stack" in stops.NOT_STOPS and "deployment-ai-stack" not in stops.STOP_ROUTES
    names = ("ai_stack", "ai_products", "secrets_found", "api")
    monkeypatch.setattr(fence, "FENCED", tuple(f"assurance.advisories.{name}" for name in names))
    sources = fence._sources()
    assert fence._fenced_paths(sources, fence._stop_modules(sources)) == []


def test_a_reading_of_another_list_is_never_told_of_this_one(folder, deployment):
    first, second = _list(deployment, [("litellm", "1")]), _list(deployment, [("litellm", "2")], place="gateway image")
    content = {"named": [], "rest": [{"answer": "nothing_published", "reason": "none_names_it", "at": [0]}],
               "advisories": {}, "schema": readings.CONTENT_SCHEMA}
    AdvisoryReading.objects.create(owned_list=first, as_of=timezone.now(), rule="sha256:x", copies=[], counts={},
                                   packed=packing.pack(content), digest="sha256:x")
    said = {one["place"]: one["reason"] for one in _stack(deployment)["parts"]}
    assert said == {first.place: "none_names_it", second.place: "waiting"}
