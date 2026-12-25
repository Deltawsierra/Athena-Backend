"""What one deployment could reach as of an instant is served, and so is the path one
recorded chain took, with nothing a reader has to infer.

The graph's edge history (``AuthorityEdgeVersion``, ``assurance/edge_history.py``) was
read only inside the authority chain rule, and a chain's hops named their components by
reference and cited the history row they rest on only in prose. Three GET routes on the
deployment now serve it (``assurance/edge_history_reads.py``,
``authority_chain_records.chain_detail_payload``):

- ``edge-history/?at=``: every edge in force at one instant, each with the row it rests
  on and the names its nodes had then, from the ``component`` rows in force then only;
- ``edge-history/changes/?kind=&source=&target=``: every recorded change of one edge,
  oldest first;
- ``authority-chains/<chain>/``: one chain as the list serves it, with the component
  each hop end resolved to, the history rows each reading rests on and the dispatch
  instant, as the rule itself read them.

These tests hold that each one maps what is recorded and nothing else, says unknown
where nothing is recorded, refuses a bad parameter with a code and a sentence, is
bounded, answers a person not signed in and a deployment or chain they cannot read as
the authority reads beside it answer, writes nothing, and never holds a stop back.

On master these routes do not exist, so every test below that reads one fails there.
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timedelta, timezone as dt_timezone

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import resolve
from rest_framework.permissions import IsAuthenticated
from rest_framework.test import APIClient

from assurance import authority_chain_records, edge_history_reads
from assurance.models import Asset, AuthorityChain, AuthorityEdgeVersion, Deployment
from assurance.views import DeploymentViewSet
from pentest.models import PentestScan
from safety import stops
from tests import signed_chains
from tests.test_spine_authority_chain import WF, _chain_body, _post, _world

pytestmark = pytest.mark.django_db

User = get_user_model()

T0 = datetime(2026, 10, 1, 9, 0, tzinfo=dt_timezone.utc)

#: An observed effect's outcome id, which the chain `_record_everything` records cites.
CITED = "5e" * 16
CITING = f"chain-outcomes/{CITED}/citing-chains"

ROUTES = ("edge-history", "edge-history/changes", "authority-chains/<chain>", CITING)
#: The authority read beside them, whose answers they mirror.
NEIGHBOUR = "authority-chains"


def at(minutes: int) -> datetime:
    return T0 + timedelta(minutes=minutes)


def stamp(instant: datetime) -> str:
    """An aware datetime as the API renders one (DRF's encoder: ISO 8601, ``Z``)."""
    return instant.isoformat().replace("+00:00", "Z")


def _user(name: str, role=None):
    return User.objects.create_user(username=name, password="x", role=role or User.Roles.VIEWER)


def _client(user) -> APIClient:
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _deployment(owner, name="support-agent") -> Deployment:
    return Deployment.objects.create(name=name, owner=owner)


def _url(deployment_or_uuid, route: str, chain="") -> str:
    key = getattr(deployment_or_uuid, "uuid", deployment_or_uuid)
    return f"/api/assurance/deployments/{key}/{route.replace('<chain>', str(chain))}/"


def _naming(kind, identifier, name) -> str:
    return json.dumps([kind, identifier, name], separators=(",", ":"))


def _rows(dep, *rows):
    """History rows on ``dep``, written as the history writes them: ``(kind, source,
    target, in_force, noticed_at)``. Returns them with their ids."""
    return AuthorityEdgeVersion.objects.bulk_create(
        AuthorityEdgeVersion(deployment=dep, kind=k, source=s, target=t, in_force=f, noticed_at=n)
        for k, s, t, f, n in rows
    )


AGENT, TOOL, ACCOUNT, GONE = (str(uuid.UUID(int=i)) for i in (1, 2, 3, 4))


def _history(dep):
    """A small history: begun at minute 0; an agent and a tool named then; the agent
    declares the tool from minute 0 and stops at minute 20; the tool is renamed at minute
    10; the agent acts as an account that was never named; the tool declares a
    permission and its permissions."""
    return _rows(
        dep,
        ("begun", "", "", True, at(0)),
        ("component", AGENT, _naming("agent", "support-agent", "support-agent"), True, at(0)),
        ("component", TOOL, _naming("mcp_server", "crm-mcp", "crm-mcp"), True, at(0)),
        ("invokes", AGENT, TOOL, True, at(0)),
        ("identity", AGENT, ACCOUNT, True, at(0)),
        ("declares", TOOL, "", True, at(0)),
        ("action", TOOL, "customer:update", True, at(0)),
        ("tool_gap", AGENT, json.dumps(["billing", ["unresolved"]], separators=(",", ":")), True, at(0)),
        ("component", TOOL, _naming("mcp_server", "crm-mcp", "crm-mcp"), False, at(10)),
        ("component", TOOL, _naming("mcp_server", "crm-mcp", "crm-renamed"), True, at(10)),
        ("invokes", AGENT, TOOL, False, at(20)),
    )


def _by_kind(body):
    return {e["kind"]: e for e in body["edges"]}


# ------------------------------------------------------------- edges in force at


def test_the_edges_in_force_at_an_instant_are_served_with_the_rows_they_rest_on_and_the_names_they_had_then():
    viewer = _user("viewer")
    dep = _deployment(viewer)
    rows = _history(dep)
    client = _client(viewer)

    body = client.get(_url(dep, "edge-history"), {"at": stamp(at(5))}).json()

    assert (body["at"], body["begun"], body["covered"]) == (stamp(at(5)), stamp(at(0)), True)
    edges = _by_kind(body)
    invokes = rows[3]
    assert edges["invokes"] == {
        "record": str(invokes.id),
        "kind": "invokes",
        "source": {"uuid": AGENT, "kind": "agent", "name": "support-agent"},
        "target": {"uuid": TOOL, "kind": "mcp_server", "name": "crm-mcp"},
        "in_force_from": stamp(at(0)),
        "noticed_at": stamp(at(0)),
    }
    assert edges["action"]["target"] == {"permission": "customer:update"}
    assert edges["declares"]["target"] is None
    assert edges["tool_gap"]["target"] == {"gap": {"reference": "billing", "reasons": ["unresolved"]}}
    assert {"kind": "mcp_server", "identifier": "crm-mcp", "name": "crm-mcp"} in [
        e["target"]["component"] for e in body["edges"] if e["kind"] == "component"
    ]
    assert (body["returned"], body["total"], body["truncated"], body["next_offset"], body["unreadable"]) == (
        7, 7, False, None, 0,
    )

    later = _by_kind(client.get(_url(dep, "edge-history"), {"at": stamp(at(15))}).json())
    # Renamed at minute 10: the name the history recorded then, not before and not now.
    assert later["invokes"]["target"]["name"] == "crm-renamed"
    assert later["invokes"]["in_force_from"] == stamp(at(0))

    gone = client.get(_url(dep, "edge-history"), {"at": stamp(at(20))}).json()
    assert "invokes" not in _by_kind(gone), "an edge taken out of force at the instant is not in force at it"


def test_a_node_no_component_row_names_at_the_instant_is_served_unnamed():
    viewer = _user("viewer")
    dep = _deployment(viewer)
    _history(dep)
    Asset.objects.create(deployment=dep, kind="service_account", name="svc-x", identifier="svc-x")

    edges = _by_kind(_client(viewer).get(_url(dep, "edge-history"), {"at": stamp(at(5))}).json())

    # The account exists as an asset now; the history never named it, so neither does the read.
    assert edges["identity"]["target"] == {"uuid": ACCOUNT, "kind": None, "name": None}


def test_a_history_that_never_began_and_an_instant_before_it_began_say_unknown_not_empty():
    viewer = _user("viewer")
    never = _deployment(viewer, name="never")
    later = _deployment(viewer, name="later")
    _rows(later, ("begun", "", "", True, at(30)), ("invokes", AGENT, TOOL, True, at(30)))
    client = _client(viewer)

    for dep, began in ((never, None), (later, stamp(at(30)))):
        answer = client.get(_url(dep, "edge-history"), {"at": stamp(at(10))})
        assert answer.status_code == 200, answer.content
        body = answer.json()
        assert (body["begun"], body["covered"], body["edges"], body["total"], body["returned"]) == (
            began, False, None, None, 0,
        )
        assert body["truncated"] is False and body["next_offset"] is None

    covered = client.get(_url(later, "edge-history"), {"at": stamp(at(30))}).json()
    assert covered["covered"] is True and [e["kind"] for e in covered["edges"]] == ["invokes"]


@pytest.mark.parametrize(
    ("query", "code"),
    [
        ({}, "at_missing"),
        ({"at": [stamp(at(0)), stamp(at(1))]}, "at_repeated"),
        ({"at": "2026-10-01"}, "at_not_an_instant"),
        ({"at": "2026-10-01T09:00:00"}, "at_not_an_instant"),
        ({"at": "2026-10-01T09:00Z"}, "at_not_an_instant"),
        ({"at": "2026-10-01 09:00:00Z"}, "at_not_an_instant"),
        ({"at": "2026-13-01T09:00:00Z"}, "at_not_an_instant"),
        ({"at": "yesterday"}, "at_not_an_instant"),
        ({"at": ""}, "at_not_an_instant"),
    ],
)
def test_at_must_be_one_full_iso_instant_with_an_offset_or_it_is_refused_with_a_code_and_a_sentence(query, code):
    viewer = _user("viewer")
    dep = _deployment(viewer)
    _history(dep)

    answer = _client(viewer).get(_url(dep, "edge-history"), query)

    assert answer.status_code == 400, answer.content
    body = answer.json()
    assert body["code"] == code
    assert body["error"].endswith(".") and "!" not in body["error"]


def test_an_instant_with_any_offset_reads_the_same_moment():
    viewer = _user("viewer")
    dep = _deployment(viewer)
    _history(dep)
    client = _client(viewer)

    utc = client.get(_url(dep, "edge-history"), {"at": "2026-10-01T09:05:00Z"}).json()
    shifted = client.get(_url(dep, "edge-history"), {"at": "2026-10-01T11:05:00.000000+02:00"}).json()

    assert shifted["edges"] == utc["edges"]


def test_the_page_is_bounded_in_a_stable_order_and_says_when_something_was_left_out():
    viewer = _user("viewer")
    dep = _deployment(viewer)
    size = edge_history_reads.PAGE_SIZE
    total = size + 7
    _rows(
        dep,
        ("begun", "", "", True, at(0)),
        *(("action", TOOL, f"perm:{i:04d}", True, at(0) + timedelta(seconds=i)) for i in range(total)),
    )
    client = _client(viewer)

    first = client.get(_url(dep, "edge-history"), {"at": stamp(at(60))}).json()
    assert (first["returned"], first["total"], first["truncated"], first["page_size"], first["next_offset"]) == (
        size, total, True, size, size,
    )
    second = client.get(_url(dep, "edge-history"), {"at": stamp(at(60)), "offset": str(first["next_offset"])}).json()
    assert (second["returned"], second["truncated"], second["next_offset"]) == (7, False, None)
    served = [e["target"]["permission"] for e in first["edges"] + second["edges"]]
    assert served == [f"perm:{i:04d}" for i in range(total)], "every edge once, oldest first"
    again = client.get(_url(dep, "edge-history"), {"at": stamp(at(60))}).json()
    assert again["edges"] == first["edges"]
    assert client.get(_url(dep, "edge-history"), {"at": stamp(at(60)), "offset": "-1"}).status_code == 400


def test_a_row_whose_target_cannot_be_read_is_served_as_unreadable_and_counted():
    viewer = _user("viewer")
    dep = _deployment(viewer)
    _rows(
        dep,
        ("begun", "", "", True, at(0)),
        ("tool_gap", AGENT, "not json", True, at(0)),
        ("component", GONE, "[1,2]", True, at(0)),
    )

    body = _client(viewer).get(_url(dep, "edge-history"), {"at": stamp(at(1))}).json()

    assert body["unreadable"] == 2 and body["returned"] == 2
    for edge in body["edges"]:
        assert edge["target"] is None
        assert edge["unreadable"] == "the recorded target of this row could not be read, so it is not shown"


# ------------------------------------------------------------- changes of one edge


def test_every_change_of_one_edge_is_served_oldest_first():
    viewer = _user("viewer")
    dep = _deployment(viewer)
    rows = _history(dep)
    _rows(dep, ("invokes", AGENT, TOOL, True, at(40)))
    client = _client(viewer)

    body = client.get(_url(dep, "edge-history/changes"), {"kind": "invokes", "source": AGENT, "target": TOOL}).json()

    back = AuthorityEdgeVersion.objects.get(deployment=dep, kind="invokes", noticed_at=at(40))
    assert body["changes"] == [
        {"record": str(rows[3].id), "in_force": True, "noticed_at": stamp(at(0))},
        {"record": str(rows[10].id), "in_force": False, "noticed_at": stamp(at(20))},
        {"record": str(back.id), "in_force": True, "noticed_at": stamp(at(40))},
    ]
    assert (body["kind"], body["source"], body["target"], body["begun"]) == ("invokes", AGENT, TOOL, stamp(at(0)))
    assert (body["returned"], body["total"], body["truncated"]) == (3, 3, False)

    declares = client.get(_url(dep, "edge-history/changes"), {"kind": "declares", "source": TOOL, "target": ""}).json()
    assert [c["in_force"] for c in declares["changes"]] == [True]
    none = client.get(_url(dep, "edge-history/changes"), {"kind": "reach", "source": AGENT, "target": TOOL}).json()
    assert none["changes"] == [] and none["total"] == 0


def test_a_change_read_of_a_deployment_whose_history_never_began_says_unknown():
    viewer = _user("viewer")
    dep = _deployment(viewer)

    body = _client(viewer).get(
        _url(dep, "edge-history/changes"), {"kind": "invokes", "source": AGENT, "target": TOOL}
    ).json()

    assert (body["begun"], body["changes"], body["total"]) == (None, None, None)


@pytest.mark.parametrize(
    ("query", "code"),
    [
        ({"source": AGENT, "target": TOOL}, "kind_missing"),
        ({"kind": "invokes", "target": TOOL}, "source_missing"),
        ({"kind": "invokes", "source": AGENT}, "target_missing"),
        ({"kind": ["invokes", "reach"], "source": AGENT, "target": TOOL}, "kind_repeated"),
        ({"kind": "begun", "source": AGENT, "target": TOOL}, "kind_not_an_edge_kind"),
        ({"kind": "acts_as", "source": AGENT, "target": TOOL}, "kind_not_an_edge_kind"),
        ({"kind": "invokes", "source": "", "target": TOOL}, "source_not_a_source"),
        ({"kind": "invokes", "source": "a" * 65, "target": TOOL}, "source_not_a_source"),
    ],
)
def test_a_change_read_names_one_edge_once_or_it_is_refused_with_a_code_and_a_sentence(query, code):
    viewer = _user("viewer")
    dep = _deployment(viewer)

    answer = _client(viewer).get(_url(dep, "edge-history/changes"), query)

    assert answer.status_code == 400, answer.content
    assert answer.json()["code"] == code


def test_a_change_read_is_bounded_and_pages_with_an_offset():
    viewer = _user("viewer")
    dep = _deployment(viewer)
    size = edge_history_reads.PAGE_SIZE
    _rows(
        dep,
        ("begun", "", "", True, at(0)),
        *(("invokes", AGENT, TOOL, i % 2 == 0, at(0) + timedelta(seconds=i)) for i in range(size + 3)),
    )
    client = _client(viewer)
    query = {"kind": "invokes", "source": AGENT, "target": TOOL}

    first = client.get(_url(dep, "edge-history/changes"), query).json()
    second = client.get(_url(dep, "edge-history/changes"), {**query, "offset": str(first["next_offset"])}).json()

    assert (first["returned"], first["total"], first["truncated"], first["next_offset"]) == (size, size + 3, True, size)
    assert (second["returned"], second["truncated"], second["next_offset"]) == (3, False, None)
    noticed = [c["noticed_at"] for c in first["changes"] + second["changes"]]
    assert noticed == sorted(noticed)
    assert len({c["record"] for c in first["changes"] + second["changes"]}) == size + 3


# --------------------------------------------------------------- one chain by uuid


def _detail(client, dep, chain_uuid):
    return client.get(_url(dep, "authority-chains/<chain>", chain_uuid))


@pytest.mark.usefixtures("engine_keyring")
def test_one_chain_is_served_with_what_each_hop_resolved_to_and_the_history_rows_its_readings_rest_on():
    dep, client, permit, _ = _world()
    effect_at = datetime.now(dt_timezone.utc) - timedelta(seconds=30)
    effect = signed_chains.record_observed_effect(dep, WF, permit.outcome_id, effect_at)
    body = _chain_body(client, dep, permit)
    body["effect_outcome_id"] = effect.outcome_id
    posted = _post(client, dep, body)
    assert posted.status_code == 201, posted.content
    listed = posted.json()["chains"][0]
    assert listed["verdict"] == "proven", listed

    answer = _detail(client, dep, listed["uuid"])

    assert answer.status_code == 200, answer.content
    chain = answer.json()
    assert chain["dispatch_at"] == effect_at.isoformat()
    # The list's own payload, with the additions beside it and nothing of it changed.
    for key, value in listed.items():
        if key != "hops":
            assert chain[key] == value, key
    uuids = {a.identifier: str(a.uuid) for a in Asset.objects.filter(deployment=dep)}
    resolved = {h["relation"]: h["resolved"] for h in chain["hops"]}
    assert resolved["under_policy"] == {"source_uuid": uuids["support-agent"], "target_uuid": None}
    assert resolved["invokes"] == {"source_uuid": None, "target_uuid": uuids["crm-mcp"]}
    assert resolved["through_identity"] == {"source_uuid": uuids["crm-mcp"], "target_uuid": uuids["svc-x"]}
    assert resolved["performs"] == {"source_uuid": uuids["svc-x"], "target_uuid": None}
    for served, plain in zip(chain["hops"], listed["hops"], strict=True):
        assert {k: v for k, v in served.items() if k not in ("resolved", "proven_by", "reasons")} == {
            k: v for k, v in plain.items() if k not in ("proven_by", "reasons")
        }
        for mine, theirs in zip(served["proven_by"] + served["reasons"], plain["proven_by"] + plain["reasons"],
                                strict=True):
            assert {k: mine[k] for k in theirs} == theirs

    def rests_on(relation, code):
        hop = next(h for h in chain["hops"] if h["relation"] == relation)
        return next(r for r in hop["proven_by"] if r["code"] == code)

    rows = AuthorityEdgeVersion.objects.filter(deployment=dep)
    identity = rests_on("through_identity", "identity_in_force_at_dispatch")
    assert identity["record"] == str(
        rows.get(kind="identity", source=uuids["support-agent"], target=uuids["svc-x"]).id
    )
    assert identity["records"] == [identity["record"]]
    assert f"edge history row {identity['record']}" in identity["detail"]
    reach = rests_on("invokes", "reach_in_force_at_dispatch")
    assert reach["record"] == str(rows.get(kind="invokes", source=uuids["support-agent"], target=uuids["crm-mcp"]).id)
    action = rests_on("performs", "action_in_force_at_dispatch")
    assert action["records"] == [str(rows.get(kind="action", source=uuids["crm-mcp"], target="customer:update").id)]
    gate = rests_on("performs", "gate_permit")
    assert (gate["record"], gate["records"]) == (None, []), "a reading that rests on no history row names none"


@pytest.mark.usefixtures("engine_keyring")
def test_a_chain_that_records_no_dispatch_serves_no_dispatch_instant_and_no_history_row():
    dep, client, permit, _ = _world()
    posted = _post(client, dep, _chain_body(client, dep, permit))
    assert posted.status_code == 201, posted.content

    chain = _detail(client, dep, posted.json()["chains"][0]["uuid"]).json()

    assert chain["dispatch_at"] is None
    readings = [r for h in chain["hops"] for r in h["proven_by"] + h["reasons"]]
    assert readings and all((r["record"], r["records"]) == (None, []) for r in readings)


@pytest.mark.usefixtures("engine_keyring")
def test_a_chain_of_another_deployment_or_none_is_answered_as_an_unknown_one():
    dep, client, permit, _ = _world()
    mine = _post(client, dep, _chain_body(client, dep, permit)).json()["chains"][0]["uuid"]
    other, other_client, other_permit, _ = _world()
    theirs = _post(other_client, other, _chain_body(other_client, other, other_permit)).json()["chains"][0]["uuid"]

    assert _detail(client, dep, mine).status_code == 200
    unknown = _detail(client, dep, uuid.uuid4())
    assert unknown.status_code == 404
    for asked in (theirs, "not-a-uuid", str(uuid.uuid4()).upper()):
        answer = _detail(client, dep, asked)
        assert (answer.status_code, answer.json()) == (404, unknown.json()), asked


# ---------------------------------------------------------- who may read, and how


def _record_everything(dep):
    _history(dep)
    AuthorityChain.objects.bulk_create(
        [AuthorityChain(deployment=dep, workflow=WF, effect="e", hops=[], digest="sha256:" + "0" * 64,
                        effect_outcome_id=CITED)]
    )
    return str(AuthorityChain.objects.get(deployment=dep).uuid)


_QUERY = {
    "edge-history": {"at": stamp(at(5))},
    "edge-history/changes": {"kind": "invokes", "source": AGENT, "target": TOOL},
    "authority-chains/<chain>": {},
    CITING: {},
}


@pytest.mark.parametrize("route", ROUTES)
def test_a_person_not_signed_in_is_answered_401_as_the_authority_chains_read_answers_them(route):
    dep = _deployment(_user("owner"))
    chain = _record_everything(dep)
    anonymous = APIClient()

    answer = anonymous.get(_url(dep, route, chain), _QUERY[route])

    theirs = anonymous.get(_url(dep, NEIGHBOUR))
    assert answer.status_code == 401
    assert (theirs.status_code, theirs.json()) == (answer.status_code, answer.json())


@pytest.mark.parametrize("route", ROUTES)
def test_a_deployment_the_person_cannot_read_is_answered_as_the_authority_chains_read_answers_it(route):
    theirs = _deployment(_user("owner"))
    chain = _record_everything(theirs)
    outsider = _client(_user("outsider"))

    for target in (theirs, uuid.uuid4(), "not-a-uuid"):
        for query in ({}, _QUERY[route], {"at": "nonsense", "kind": "x"}):
            answer = outsider.get(_url(target, route, chain), query)
            other = outsider.get(_url(target, NEIGHBOUR), query)
            assert answer.status_code == 404, (target, query, answer.content)
            assert (other.status_code, other.json()) == (answer.status_code, answer.json()), (target, query)
            assert AGENT not in answer.content.decode(), "nothing recorded on their deployment is served"


@pytest.mark.usefixtures("engine_keyring")
@pytest.mark.parametrize("route", ROUTES)
def test_whoever_reads_the_authority_chains_reads_these(route):
    owner = _user("owner")
    dep = _deployment(owner)
    chain = _record_everything(dep)
    for reader in (owner, _user("analyst", User.Roles.ANALYST), _user("admin", User.Roles.ADMIN)):
        client = _client(reader)
        assert client.get(_url(dep, route, chain), _QUERY[route]).status_code == 200, reader.username
        assert client.get(_url(dep, NEIGHBOUR)).status_code == 200, reader.username


@pytest.mark.parametrize(
    ("name", "route"),
    [("edge_history", "edge-history"), ("edge_history_changes", "edge-history-changes"),
     ("authority_chain", "authority-chain"), ("citing_chains", "citing-chains")],
)
def test_each_read_is_a_get_with_the_viewsets_own_authentication_and_permission_and_no_stop(name, route):
    read = getattr(DeploymentViewSet, name)
    assert read.detail is True and dict(read.mapping) == {"get": name}
    assert "authentication_classes" not in read.kwargs and "permission_classes" not in read.kwargs
    assert DeploymentViewSet.permission_classes == [IsAuthenticated]
    path = {"edge-history": "edge-history", "edge-history-changes": "edge-history/changes",
            "authority-chain": f"authority-chains/{uuid.uuid4()}", "citing-chains": CITING}[route]
    match = resolve(_url(uuid.uuid4(), path))
    assert match.func.cls is DeploymentViewSet
    assert match.url_name == f"deployment-{route}"
    assert match.url_name not in stops.STOP_ROUTES
    assert stops.NOT_STOPS[match.url_name].keys() == {"GET"}


_WRITES = ("INSERT", "UPDATE", "DELETE", "REPLACE")


@pytest.mark.usefixtures("engine_keyring")
@pytest.mark.parametrize("route", ROUTES)
def test_no_write_method_is_accepted_and_a_read_writes_and_locks_nothing(route):
    admin = _user("admin", User.Roles.ADMIN)
    dep = _deployment(admin)
    chain = _record_everything(dep)
    client = _client(admin)
    before = (AuthorityEdgeVersion.objects.count(), AuthorityChain.objects.count())

    for method in ("post", "put", "patch", "delete"):
        answer = getattr(client, method)(_url(dep, route, chain), {}, format="json")
        assert answer.status_code == 405, (method, answer.content)
    with CaptureQueriesContext(connection) as read:
        assert client.get(_url(dep, route, chain), _QUERY[route]).status_code == 200

    statements = [q["sql"] for q in read.captured_queries]
    assert not [s for s in statements if s.lstrip().upper().startswith(_WRITES)], statements
    assert not [s for s in statements if "FOR UPDATE" in s.upper()], statements
    assert (AuthorityEdgeVersion.objects.count(), AuthorityChain.objects.count()) == before


#: Each read, held open where it reads: the module function it is answered by.
_HELD = {
    "edge-history": (edge_history_reads, "edges_at"),
    "edge-history/changes": (edge_history_reads, "edge_changes"),
    "authority-chains/<chain>": (authority_chain_records, "chain_detail_payload"),
    CITING: (authority_chain_records, "chain_payload"),
}


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("engine_keyring")
@pytest.mark.parametrize("route", sorted(_HELD))
def test_a_stop_is_answered_while_a_read_is_held_open(route, monkeypatch):
    """SAFETY. ``transaction=True`` IS THE TEST: under the ordinary fixture every test
    runs inside an atomic block. The read is held open mid-read on another thread, and
    the scan's Stop is sent meanwhile: it is answered (202) and saved while the read is
    still held, and the read held no transaction. Every transaction here takes the
    database's write lock, so a read holding one would have kept the Stop waiting until
    it let go; this bounds no wall clock."""
    analyst = _user("ann", User.Roles.ANALYST)
    dep = _deployment(analyst)
    chain = _record_everything(dep)
    scan = PentestScan.objects.create(
        user=analyst, target_url="https://offline.invalid/", consent=True, status=PentestScan.STATUS_PENDING
    )
    module, name = _HELD[route]
    real = getattr(module, name)
    inside, release = threading.Event(), threading.Event()
    seen = {}

    def held(*args, **kwargs):
        if not inside.is_set():
            seen["atomic"] = connection.in_atomic_block
            inside.set()
            release.wait(timeout=30)
        return real(*args, **kwargs)

    monkeypatch.setattr(module, name, held)
    out = {}

    def reading():
        try:
            out["status"] = _client(analyst).get(_url(dep, route, chain), _QUERY[route]).status_code
        except Exception as exc:  # noqa: BLE001 - reported by the assertion below
            out["error"] = exc
        finally:
            connection.close()

    thread = threading.Thread(target=reading)
    thread.start()
    try:
        assert inside.wait(timeout=30), f"the read never reached {name}: {out}"
        stop = _client(analyst).post(f"/api/pentest/scans/{scan.uuid}/stop/", {}, format="json")
        still_held = thread.is_alive() and not release.is_set()
    finally:
        release.set()
        thread.join(timeout=60)
    assert stop.status_code == 202, stop.content
    assert stop.json()["stop_saved"] is True
    assert still_held, "the Stop was answered only once the read had let go"
    assert seen["atomic"] is False, "the read held a transaction while it read"
    scan.refresh_from_db()
    assert scan.stop_requested_at is not None
    assert out == {"status": 200}, out
