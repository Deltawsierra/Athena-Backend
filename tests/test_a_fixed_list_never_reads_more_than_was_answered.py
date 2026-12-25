"""A list whose items were fixed before anything was answered, and what it reads as.

``assurance/records/fixed_lists.py`` is the one reader (pure), ``lists.py`` the one writer
and ``api.py`` the routes. Held here:

- an item nobody answered, and an answer whose evidence no longer stands, read
  ``not_checked``, never ``yes``; a list with one of them never reads ``PASS``;
- a list that is not as it was fixed is unreadable, which is not empty;
- an answer names a record of this deployment that stands, ``not_checked`` included;
- a change is a new version, answered from nothing, and the old one keeps its answers;
- the words of the checklist and of the fraud follow-through are ``docs/fixed-lists/v1.md``,
  and a later version of them changes no list on record; no answer to a computed list is typed;
- an item that does not apply says why, counts apart, and is never a ``yes``;
- a deployment the caller cannot see is 404 for every method, and only an admin writes.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import uuid
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError, connection, transaction
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from assurance.models import AssuranceClaim, Deployment, Evidence, Finding, Unknown
from assurance.records import evidence as ev
from assurance.records import fixed_lists as fl
from assurance.records import lists
from assurance.records.models import FixedList, ListAnswer

REPO = Path(__file__).resolve().parent.parent

ITEMS = ({"id": "logs", "text": "The logs of the window are kept."}, {"id": "owner", "text": "An owner is named."})
TEMPLATE = fl.Template(version="v1", items=ITEMS)


# ------------------------------------------------------------------ the pure reader


def _fixed(items=ITEMS, **over):
    values = {
        "deployment": "d-1", "finding": "", "purpose": fl.CHECKLIST, "key": "release", "version": 1,
        "supersedes": None, "terms": {}, "items": [dict(item) for item in items], "template_version": "v1", **over,
    }
    unsigned = fl.Fixed(**values)
    return fl.Fixed(**{**values, "content_digest": fl.digest(unsigned)})


def _said(item, answer, stands=True, evidence=({"kind": "evidence", "ref": "e-1"},)):
    return fl.Answer(item=item, answer=answer, evidence=list(evidence), stands=stands, by="user:1", at="2026-01-05")


def _word(*answers, runs=0):
    return fl.read(_fixed(), answers, runs=runs)["release"]


def test_an_item_nobody_answered_reads_not_checked_and_never_yes():
    reading = fl.read(_fixed(), [_said("logs", "yes")])
    logs, owner = reading["items"]
    assert (logs["answer"], logs["because"]) == ("yes", None)
    assert (owner["answer"], owner["evidence"], owner["because"]) == ("not_checked", None, "no answer is recorded")
    assert (reading["yes"], reading["no"], reading["not_checked"]) == (1, 0, 1)
    assert reading["reads"] == "1 yes, 0 no, 1 not checked"


def test_a_list_with_one_item_not_checked_never_reads_pass():
    assert _word(_said("logs", "yes"), _said("owner", "not_checked")) == "AUDIT_INCOMPLETE"
    assert _word(_said("logs", "yes")) == "AUDIT_INCOMPLETE"


def test_a_list_answered_yes_on_every_item_with_evidence_reads_pass():
    assert _word(_said("logs", "yes"), _said("owner", "yes")) == "PASS"


def test_the_word_is_the_first_line_that_applies():
    assert _word() == "NOT_RUN"
    assert _word(runs=1) == "AUDIT_INCOMPLETE"
    assert _word(_said("logs", "no")) == "FAIL"
    assert _word(_said("logs", "no"), _said("owner", "not_checked")) == "FAIL"
    # The latest answer to an item is the one read.
    assert _word(_said("logs", "no"), _said("owner", "yes"), _said("logs", "yes")) == "PASS"


def test_an_answer_whose_evidence_no_longer_resolves_reads_not_checked():
    for was in ("yes", "no"):
        reading = fl.read(_fixed(), [_said("logs", was, stands=False), _said("owner", "yes")])
        logs = reading["items"][0]
        assert (logs["answer"], logs["recorded_answer"]) == ("not_checked", was)
        assert logs["because"] == "a record this answer names no longer stands"
        assert reading["release"] == "AUDIT_INCOMPLETE"


def test_an_answer_that_cannot_be_read_reads_not_checked():
    for odd in (_said("logs", "maybe"), _said("logs", "yes", evidence=())):
        reading = fl.read(_fixed(), [odd, _said("owner", "yes")])
        assert reading["items"][0]["answer"] == "not_checked" and reading["release"] == "AUDIT_INCOMPLETE"
        assert reading["items"][0]["because"] == "the recorded answer cannot be read"


def test_an_answer_to_an_item_the_list_does_not_hold_is_named_and_counts_for_nothing():
    reading = fl.read(_fixed(), [_said("elsewhere", "yes")])
    assert reading["answers_to_no_item"] == ["elsewhere"]
    assert reading["release"] == "NOT_RUN" and reading["yes"] == 0


@pytest.mark.parametrize("over", [
    {"items": []}, {"items": None}, {"items": [{"id": "logs"}]}, {"items": [*ITEMS, ITEMS[0]]},
    {"items": [dict(ITEMS[0], text="A line\nbroken")]}, {"items": [dict(ITEMS[0], id="Not A Name")]},
    {"items": [{"id": f"i{n}", "text": "x"} for n in range(101)]}, {"purpose": "wishes"},
    {"content_digest": "sha256:" + "0" * 64}, {"version": 2},
], ids=lambda over: next(iter(over)))
def test_a_list_that_is_not_as_it_was_fixed_is_unreadable_and_not_empty(over):
    good = _fixed()
    tampered = fl.Fixed(**{**good.__dict__, **over})
    reading = fl.read(tampered, [_said("logs", "yes"), _said("owner", "yes")])
    assert reading["readable"] is False and reading["release"] == "AUDIT_INCOMPLETE"
    assert reading["yes"] is reading["no"] is reading["not_checked"] is reading["items"] is None
    assert reading["reads"].startswith("this list cannot be read: ")


def test_a_digest_is_over_everything_a_version_says_and_no_two_versions_share_one():
    said = {
        "deployment": "d-2", "finding": "f-1", "purpose": fl.FRAUD_FOLLOW_THROUGH, "key": "other", "version": 2,
        "supersedes": "sha256:" + "1" * 64, "terms": {"a": 1}, "items": [ITEMS[0]], "template_version": "v2",
    }
    digests = {fl.digest(_fixed())} | {fl.digest(_fixed(**{name: value})) for name, value in said.items()}
    assert len(digests) == 1 + len(said)


def test_the_reader_is_pure():
    tree = ast.parse((REPO / "assurance" / "records" / "fixed_lists.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
    assert imported == {"__future__", "hashlib", "json", "re", "collections.abc", "dataclasses", "mythos_core.status"}


# ----------------------------------------------------------------------- the routes


@pytest.fixture
def people(db):
    User = get_user_model()
    return {
        name: User.objects.create_user(name, password=None, role=role)
        for name, role in (("ada", "admin"), ("ann", "analyst"), ("vic", "viewer"), ("oto", "viewer"))
    }


@pytest.fixture
def deployment(people):
    return Deployment.objects.create(name="payments-agent", owner=people["vic"])


@pytest.fixture
def words(monkeypatch):
    """Words for both templated lists, for this test alone: none are set in the code."""
    monkeypatch.setitem(fl.TEMPLATES, fl.CHECKLIST, TEMPLATE)
    monkeypatch.setitem(fl.TEMPLATES, fl.FRAUD_FOLLOW_THROUGH, TEMPLATE)


def _client(user=None):
    client = APIClient()
    if user is not None:
        client.force_authenticate(user)
    return client


def _url(deployment, fixed_list=None):
    base = f"/api/assurance/deployments/{deployment.uuid}/fixed-lists/"
    return base if fixed_list is None else f"{base}{fixed_list}/answers/"


def _fix(user, deployment, **over):
    body = {"purpose": "checklist", "key": "release", "template_version": "v1", **over}
    return _client(user).post(_url(deployment), body, format="json")


def _evidence(deployment, finding=None):
    finding = finding or Finding.objects.create(
        deployment=deployment, fingerprint=uuid.uuid4().hex, finding_type="x", title="x", severity="low")
    return Evidence.objects.create(finding=finding, classification="technically_verified")


def _named(record, kind="evidence"):
    return [{"kind": kind, "ref": str(record.uuid)}]


def _answer(user, deployment, fixed_list, item, answer, evidence):
    return _client(user).post(
        _url(deployment, fixed_list), {"item": item, "answer": answer, "evidence": evidence}, format="json")


def _refused(response, code, status):
    assert (response.status_code, response.json()["code"]) == (status, code), response.content
    assert response.json()["recorded"] is False


def test_a_list_is_fixed_answered_and_read_with_its_counts(people, deployment, words):
    fixed = _fix(people["ada"], deployment)
    assert fixed.status_code == 201, fixed.content
    row = fixed.json()["list"]
    assert (row["version"], row["in_force"], row["supersedes"], row["fixed_by"]) == (1, True, None, f"user:{people['ada'].pk}")
    assert row["reading"]["release"] == "NOT_RUN" and row["reading"]["not_checked"] == 2

    seen = _evidence(deployment)
    for item in ("logs", "owner"):
        answered = _answer(people["ada"], deployment, row["uuid"], item, "yes", _named(seen))
        assert answered.status_code == 201, answered.content
    assert answered.json()["list"]["reading"]["release"] == "PASS"

    # Every role that sees the deployment reads the same.
    for name in ("ada", "ann", "vic"):
        page = _client(people[name]).get(_url(deployment)).json()
        assert (page["fixed_list_count"], page["returned"], page["truncated"]) == (1, 1, False)
        [read] = page["fixed_lists"]
        assert read["reading"]["reads"] == "2 yes, 0 no, 0 not checked"
        assert read["reading"]["items"][0]["evidence"] == _named(seen)
    answers = _client(people["vic"]).get(_url(deployment, row["uuid"])).json()
    assert [one["item"] for one in answers["answers"]] == ["owner", "logs"] and answers["answer_count"] == 2


def test_an_answer_with_no_evidence_id_is_refused_not_checked_included(people, deployment, words):
    fixed = _fix(people["ada"], deployment).json()["list"]["uuid"]
    for said in ("yes", "no", "not_checked"):
        _refused(_answer(people["ada"], deployment, fixed, "logs", said, []), "evidence_required", 400)
    _refused(
        _client(people["ada"]).post(_url(deployment, fixed), {"item": "logs", "answer": "not_checked"}, format="json"),
        "evidence_required", 400)
    # The record that says why it was not checked is what it names.
    gap = Unknown.objects.create(deployment=deployment, fingerprint="g", question="Were the logs kept?")
    answered = _answer(people["ada"], deployment, fixed, "logs", "not_checked", _named(gap, "unknown"))
    assert answered.status_code == 201, answered.content
    # And a gap is never why an answer is yes or no.
    for said in ("yes", "no"):
        _refused(_answer(people["ada"], deployment, fixed, "logs", said, _named(gap, "unknown")),
                 "evidence_answers_nothing", 400)
    assert ListAnswer.objects.count() == 1


def test_evidence_that_is_gone_moves_the_reading_and_keeps_the_answer(people, deployment, words):
    fixed = _fix(people["ada"], deployment).json()["list"]["uuid"]
    seen, other = _evidence(deployment), _evidence(deployment)
    assert _answer(people["ada"], deployment, fixed, "owner", "yes", _named(seen)).status_code == 201
    assert _answer(people["ada"], deployment, fixed, "logs", "yes", _named(seen) + _named(other)).status_code == 201
    other.delete()
    [row] = _client(people["vic"]).get(_url(deployment)).json()["fixed_lists"]
    logs, owner = row["reading"]["items"]
    assert (logs["answer"], logs["recorded_answer"], owner["answer"]) == ("not_checked", "yes", "yes")
    assert row["reading"]["release"] == "AUDIT_INCOMPLETE"


def test_another_deployments_record_is_refused_exactly_as_one_that_does_not_exist(people, deployment, words):
    fixed = _fix(people["ada"], deployment).json()["list"]["uuid"]
    theirs = Deployment.objects.create(name="another")
    gap = Unknown.objects.create(deployment=theirs, fingerprint="g", question="?")
    for kind, ref in ((ev.EVIDENCE, _evidence(theirs).uuid), (ev.FINDING, _evidence(theirs).finding.uuid),
                      (ev.UNKNOWN, gap.uuid), (ev.CHAIN_OUTCOME, uuid.uuid4())):
        said = []
        for asked in (str(ref), str(uuid.uuid4())):
            refused = _answer(people["ada"], deployment, fixed, "logs", "not_checked", [{"kind": kind, "ref": asked}])
            _refused(refused, "evidence_unknown", 400)
            said.append(refused.json()["detail"].replace(asked, "<ref>"))
        assert said[0] == said[1]
    _refused(_answer(people["ada"], deployment, fixed, "logs", "yes", [{"kind": "effect_receipt", "ref": "r-1"}]),
             "evidence_unknown", 400)


@pytest.mark.parametrize("evidence", [
    "e", {"kind": "evidence"}, [{"kind": "evidence", "ref": "nope"}], [{"kind": "wish", "ref": str(uuid.uuid4())}],
    [{"kind": "evidence", "ref": str(uuid.UUID(int=7)), "note": "x"}], [{"kind": [], "ref": {}}], [None],
    [{"kind": "evidence", "ref": str(uuid.UUID(int=n))} for n in range(11)],
    [{"kind": "evidence", "ref": str(uuid.UUID(int=7))}] * 2, [{"kind": "effect_receipt", "ref": "r" * 33}],
])
def test_evidence_that_cannot_be_read_is_refused(people, deployment, words, evidence):
    fixed = _fix(people["ada"], deployment).json()["list"]["uuid"]
    _refused(_answer(people["ada"], deployment, fixed, "logs", "yes", evidence), "evidence_malformed", 400)
    assert not ListAnswer.objects.exists()


def test_a_change_is_a_new_version_answered_from_nothing_and_the_old_one_keeps_its_answers(
        people, deployment, words, monkeypatch):
    first = _fix(people["ada"], deployment).json()["list"]
    seen = _evidence(deployment)
    assert _answer(people["ada"], deployment, first["uuid"], "logs", "no", _named(seen)).status_code == 201
    _refused(_fix(people["ada"], deployment, supersedes=first["content_digest"]), "nothing_changed", 409)

    monkeypatch.setitem(fl.TEMPLATES, fl.CHECKLIST, fl.Template(version="v2", items=ITEMS[:1]))
    _refused(_fix(people["ada"], deployment, supersedes=first["content_digest"]), "template_version_not_current", 409)
    for wrong in (None, "sha256:" + "0" * 64, 7):
        _refused(_fix(people["ada"], deployment, template_version="v2", supersedes=wrong), "supersedes_not_head", 409)
    second = _fix(people["ada"], deployment, template_version="v2", supersedes=first["content_digest"])
    assert second.status_code == 201, second.content
    assert (second.json()["list"]["version"], second.json()["list"]["reading"]["release"]) == (2, "NOT_RUN")

    rows = _client(people["ann"]).get(_url(deployment)).json()["fixed_lists"]
    assert [(row["version"], row["in_force"], row["reading"]["release"]) for row in rows] == [
        (2, True, "NOT_RUN"), (1, False, "FAIL")]
    _refused(_answer(people["ada"], deployment, first["uuid"], "logs", "yes", _named(seen)), "list_superseded", 409)


def test_the_first_version_of_a_list_supersedes_none(people, deployment, words):
    _refused(_fix(people["ada"], deployment, supersedes="sha256:" + "0" * 64), "supersedes_not_head", 409)


def test_no_list_is_fixed_while_its_words_are_not_set_and_a_read_says_so(people, deployment, monkeypatch):
    for purpose in fl.TEMPLATED:
        monkeypatch.delitem(fl.TEMPLATES, purpose)
    for purpose, over in (("checklist", {}), ("fraud_follow_through", {"finding": str(_evidence(deployment).finding.uuid)})):
        _refused(_fix(people["ada"], deployment, purpose=purpose, **over), "template_not_set", 409)
    templates = _client(people["vic"]).get(_url(deployment)).json()["templates"]
    assert templates == {
        purpose: {"version": None, "items": None, "reads": "the words of this list are not set, so none can be fixed yet"}
        for purpose in ("checklist", "fraud_follow_through")
    }
    assert not FixedList.objects.exists()


def test_the_items_of_a_templated_list_are_the_templates_word_for_word(people, deployment, words):
    moved = [dict(ITEMS[0], text="The logs of the window are kept"), dict(ITEMS[1])]
    _refused(_fix(people["ada"], deployment, items=moved), "items_not_the_template", 400)
    assert _fix(people["ada"], deployment, items=[dict(item) for item in ITEMS]).status_code == 201


def test_a_list_of_running_copies_cannot_be_fixed_here_yet(people, deployment):
    _refused(_fix(people["ada"], deployment, purpose="running_copies"), "purpose_not_open", 409)


@pytest.mark.parametrize("purpose", fl.COMPUTED)
def test_nobody_types_an_answer_to_a_computed_list(people, deployment, purpose):
    row = FixedList(deployment=deployment, purpose=purpose, key="k", version=1, items=[dict(ITEMS[0])], fixed_by_ref="user:1")
    row.content_digest = fl.digest(lists.as_fixed(row, deployment))
    row.save()
    _refused(_answer(people["ada"], deployment, row.uuid, "logs", "yes", _named(_evidence(deployment))),
             "answers_are_computed", 409)


def test_a_fraud_list_is_its_incidents_and_so_is_the_evidence_of_its_answers(people, deployment, words):
    incident, elsewhere = _evidence(deployment), _evidence(deployment)
    theirs = _evidence(Deployment.objects.create(name="another"))
    ask = {"purpose": "fraud_follow_through", "key": "incident-1"}
    _refused(_fix(people["ada"], deployment, **ask), "finding_required", 400)
    for unknown in (str(theirs.finding.uuid), str(uuid.uuid4())):
        _refused(_fix(people["ada"], deployment, finding=unknown, **ask), "finding_unknown", 400)
    _refused(_fix(people["ada"], deployment, finding=str(incident.finding.uuid)), "finding_not_taken", 400)
    fixed = _fix(people["ada"], deployment, finding=str(incident.finding.uuid), **ask)
    assert fixed.status_code == 201, fixed.content
    fixed = fixed.json()["list"]
    assert fixed["finding"] == str(incident.finding.uuid)
    for named in (_named(elsewhere), _named(incident.finding, "finding")):
        _refused(_answer(people["ada"], deployment, fixed["uuid"], "logs", "yes", named), "evidence_not_of_the_incident", 400)
    assert _answer(people["ada"], deployment, fixed["uuid"], "logs", "yes", _named(incident)).status_code == 201


@pytest.mark.parametrize("body, code", [
    ({"item": "logs", "answer": "yes", "note": "x"}, "field_unrecognised"), ({"item": "logs"}, "field_missing"),
    ({"item": "nowhere", "answer": "yes"}, "item_unknown"), ({"item": {"a": 1}, "answer": "yes"}, "item_unknown"),
    ({"item": "logs", "answer": "pass"}, "answer_unknown"), ({"item": "logs", "answer": []}, "answer_unknown"),
    ([], "malformed"),
])
def test_an_answer_this_service_cannot_read_is_refused_by_its_code(people, deployment, words, body, code):
    fixed = _fix(people["ada"], deployment).json()["list"]["uuid"]
    if isinstance(body, dict):
        body = {**body, "evidence": _named(_evidence(deployment))}
    _refused(_client(people["ada"]).post(_url(deployment, fixed), body, format="json"), code, 400)


@pytest.mark.parametrize("over, code", [
    ({"purpose": "wishes"}, "purpose_unknown"), ({"purpose": ["checklist"]}, "purpose_unknown"),
    ({"key": "Not A Key"}, "key_malformed"), ({"key": "k" * 65}, "key_malformed"), ({"key": None}, "key_malformed"),
    ({"fixed_at": "2020-01-01"}, "field_unrecognised"),
])
def test_a_list_this_service_cannot_read_is_refused_by_its_code(people, deployment, words, over, code):
    _refused(_fix(people["ada"], deployment, **over), code, 400)


def test_a_body_is_strict_json_of_a_bounded_length(people, deployment, words):
    client = _client(people["ada"])

    def send(raw, content_type="application/json"):
        return client.post(_url(deployment), raw, content_type=content_type)

    for raw in ('{"purpose": "checklist", "purpose": "running_copies"}', '{"key": NaN}', "", "[" * 100_00, b"\xff"):
        _refused(send(raw), "malformed", 400)
    _refused(send(json.dumps({"key": "x" * (64 * 1024)})), "body_too_large", 413)
    assert send("purpose=checklist", "application/x-www-form-urlencoded").status_code == 415


def test_a_deployment_the_caller_cannot_see_is_404_for_every_method_and_only_an_admin_writes(people, deployment, words):
    fixed = _fix(people["ada"], deployment).json()["list"]["uuid"]
    other = Deployment.objects.create(name="another", owner=people["oto"])
    body = {"purpose": "checklist", "key": "release", "template_version": "v1"}
    answer = {"item": "logs", "answer": "yes", "evidence": _named(_evidence(deployment))}
    stranger = _client(people["oto"])
    for url in (_url(deployment), _url(deployment, fixed), _url(Deployment(uuid=uuid.uuid4()))):
        assert stranger.get(url).status_code == 404
        assert stranger.post(url, body, format="json").status_code == 404
    # A list is found under its own deployment and no other, an admin's asking included.
    for name in ("ada", "oto"):
        assert _client(people[name]).get(_url(other, fixed)).status_code == 404
    assert _client(people["ada"]).post(_url(other, fixed), answer, format="json").status_code == 404
    for name in ("ann", "vic"):
        for url, posted in ((_url(deployment), body), (_url(deployment, fixed), answer)):
            assert _client(people[name]).post(url, posted, format="json").status_code == 403
    assert _client().get(_url(deployment)).status_code == 401
    assert (FixedList.objects.count(), ListAnswer.objects.count()) == (1, 0)


def test_a_page_says_what_it_leaves_out_and_takes_a_fixed_number_of_queries(people, deployment, words, monkeypatch):
    from assurance.records import api

    monkeypatch.setattr(api, "PAGE_SIZE", 2)
    seen = _evidence(deployment)
    for key in ("a", "b", "c"):
        fixed = _fix(people["ada"], deployment, key=key).json()["list"]["uuid"]
        assert _answer(people["ada"], deployment, fixed, "logs", "yes", _named(seen)).status_code == 201
    client = _client(people["ann"])
    with CaptureQueriesContext(connection) as asked:
        page = client.get(_url(deployment)).json()
    assert ([row["key"] for row in page["fixed_lists"]], page["fixed_list_count"], page["truncated"]) == (["c", "b"], 3, True)
    assert len(asked) <= 9, [query["sql"][:90] for query in asked]
    rest = client.get(_url(deployment) + "?offset=2").json()
    assert ([row["key"] for row in rest["fixed_lists"]], rest["truncated"]) == (["a"], False)
    assert [row["key"] for row in client.get(_url(deployment) + "?key=b&purpose=checklist").json()["fixed_lists"]] == ["b"]
    for query in ("?offset=-1", "?offset=x", "?offset=" + "9" * 40, "?purpose=wishes", "?key=A B"):
        assert client.get(_url(deployment) + query).status_code == 400, query
    assert client.get(_url(deployment))["Cache-Control"] == "no-store"


def test_a_tampered_row_is_served_as_unreadable_and_cannot_be_answered(people, deployment, words):
    fixed = _fix(people["ada"], deployment).json()["list"]["uuid"]
    FixedList._base_manager.filter(uuid=fixed).update(items=[dict(ITEMS[0])])
    [row] = _client(people["vic"]).get(_url(deployment)).json()["fixed_lists"]
    assert row["reading"]["readable"] is False and row["reading"]["items"] is None
    assert row["reading"]["reads"] == "this list cannot be read: it is not as it was fixed"
    _refused(_answer(people["ada"], deployment, fixed, "logs", "yes", _named(_evidence(deployment))), "list_unreadable", 409)


def test_two_versions_fixed_at_the_same_moment_are_one_version_and_a_refusal(people, deployment, words, monkeypatch):
    real = lists.person_ref

    def another_first(pk):  # after this one read the version in force, and before it writes
        monkeypatch.setattr(lists, "person_ref", real)
        assert _fix(people["ada"], deployment).status_code == 201
        return real(pk)

    monkeypatch.setattr(lists, "person_ref", another_first)
    _refused(_fix(people["ada"], deployment), "raced", 409)
    assert FixedList.objects.count() == 1


@pytest.mark.parametrize("version, supersedes", [(1, "sha256:" + "0" * 64), (2, None), (0, None)])
def test_the_database_refuses_a_version_out_of_its_place(deployment, version, supersedes):
    with pytest.raises(IntegrityError), transaction.atomic():
        FixedList.objects.create(
            deployment=deployment, purpose="checklist", key="k", version=version, supersedes=supersedes, items=[],
            content_digest="", fixed_by_ref="user:1")


def test_nothing_recorded_here_moves_a_decision_a_finding_or_a_claim(people, deployment, words):
    seen = _evidence(deployment)
    before = (
        Deployment.objects.filter(pk=deployment.pk).values().get(), Finding.objects.filter(pk=seen.finding_id).values().get(),
        AssuranceClaim.objects.count(),
    )
    fixed = _fix(people["ada"], deployment).json()["list"]["uuid"]
    assert _answer(people["ada"], deployment, fixed, "logs", "no", _named(seen)).status_code == 201
    assert before == (
        Deployment.objects.filter(pk=deployment.pk).values().get(), Finding.objects.filter(pk=seen.finding_id).values().get(),
        AssuranceClaim.objects.count(),
    )


# ----------------------------------------------------------------- an item that does not apply


def test_an_item_that_does_not_apply_counts_apart_and_never_as_a_yes():
    aside = fl.Answer(item="owner", answer="not_applicable", reason="Nobody owns it: it is retired.", by="user:1")
    reading = fl.read(_fixed(), [_said("logs", "yes"), aside])
    assert [reading[word] for word in fl.ANSWERS] == [1, 0, 0, 1] and reading["release"] == "PASS"
    assert reading["reads"] == "1 yes, 0 no, 0 not checked, 1 not applicable"
    owner = reading["items"][1]
    assert (owner["answer"], owner["reason"], owner["evidence"], owner["because"]) == (
        "not_applicable", "Nobody owns it: it is retired.", [], None)
    # With every line set aside nothing was shown, and with one not checked it is not complete.
    both = [aside, fl.Answer(item="logs", answer="not_applicable", reason="No log is kept.")]
    assert fl.read(_fixed(), both)["release"] == "AUDIT_INCOMPLETE"
    assert _word(aside, _said("logs", "not_checked")) == "AUDIT_INCOMPLETE"
    assert _word(aside, _said("logs", "no")) == "FAIL"
    # One with no reason is no answer that can be read, and one whose record is gone has fallen.
    assert fl.read(_fixed(), [fl.Answer(item="owner", answer="not_applicable")])["items"][1]["because"] == fl.NOT_READ
    fallen = fl.Answer(item="owner", answer="not_applicable", reason="x", evidence=[{"kind": "evidence", "ref": "e"}])
    assert fl.read(_fixed(), [fallen])["items"][1]["because"] == fl.FALLEN


def _aside(user, deployment, fixed_list, **over):
    body = {"item": "logs", "answer": "not_applicable", "reason": "No log is kept there.", **over}
    return _client(user).post(_url(deployment, fixed_list), body, format="json")


def test_not_applicable_needs_a_reason_and_no_other_answer_takes_one(people, deployment, words):
    fixed, ada = _fix(people["ada"], deployment).json()["list"]["uuid"], people["ada"]
    for none in (None, "", "   "):
        _refused(_aside(ada, deployment, fixed, reason=none), "reason_required", 400)
    for odd in ("two\nlines", "x" * 501):
        _refused(_aside(ada, deployment, fixed, reason=odd), "reason_malformed", 400)
    for said in ("yes", "no", "not_checked"):
        _refused(_aside(ada, deployment, fixed, answer=said, evidence=_named(_evidence(deployment))), "reason_not_taken", 400)
    assert not ListAnswer.objects.exists()
    answered = _aside(ada, deployment, fixed)
    assert answered.status_code == 201, answered.content
    assert answered.json()["list"]["reading"]["items"][0]["reason"] == "No log is kept there."
    [row] = _client(people["vic"]).get(_url(deployment, fixed)).json()["answers"]
    assert (row["answer"], row["reason"], row["evidence"]) == ("not_applicable", "No log is kept there.", [])
    # It may name records too, and then they are held as any other's.
    _refused(_aside(ada, deployment, fixed, evidence=[{"kind": "evidence", "ref": str(uuid.uuid4())}]), "evidence_unknown", 400)


@pytest.mark.parametrize("answer, reason", [("not_applicable", ""), ("yes", "because")])
def test_the_database_holds_a_reason_to_the_answer_it_is_for(people, deployment, words, answer, reason):
    fixed = FixedList.objects.get(uuid=_fix(people["ada"], deployment).json()["list"]["uuid"])
    with pytest.raises(IntegrityError), transaction.atomic():
        ListAnswer.objects.create(
            list=fixed, item_id="logs", answer=answer, reason=reason, evidence=[], answered_by_ref="user:1")


# --------------------------------------------------------------------- the words in force

#: The words of each version, by the SHA-256 of its items. A word changed under its version
#: fails here: it is a new version, with a page and a digest of its own.
WORDS = {
    ("checklist", "v1"): "2179532a5b0fb5f771c82f3adcf92fbad941cb3d472a8f58167def4a1b070000",
    ("fraud_follow_through", "v1"): "a8bd60d818ac69d16c19238a6b0a7fa37a8803a8d16f5304b813f0a19645ac72",
}


def test_the_words_in_force_are_the_page_s_and_a_changed_word_is_a_new_version():
    assert {(purpose, template.version) for purpose, template in fl.TEMPLATES.items()} <= set(WORDS)
    assert set(fl.TEMPLATES) == set(fl.TEMPLATED)
    for purpose, template in fl.TEMPLATES.items():
        items = [dict(item) for item in template.items]
        digest = hashlib.sha256(json.dumps(items, sort_keys=True).encode()).hexdigest()
        assert digest == WORDS[purpose, template.version], purpose
        page = (REPO / "docs" / "fixed-lists" / f"{template.version}.md").read_text(encoding="utf-8")
        section = page.split(f"(`{purpose}`)\n", 1)[1].split("\n## ", 1)[0]
        assert items == [{"id": name, "text": text} for name, text in re.findall(r"^- `([^`]+)`: (.+)$", section, re.M)]
        assert fl.items_refusal(items) is None and all(item["text"].endswith(".") for item in items)
    assert [len(fl.TEMPLATES[purpose].items) for purpose in fl.TEMPLATED] == [9, 6]


def test_the_lists_are_fixed_and_answered_in_the_words_in_force(people, deployment):
    served = _client(people["vic"]).get(_url(deployment)).json()["templates"]
    assert served["checklist"]["version"] == "v1" and len(served["checklist"]["items"]) == 9
    incident = _evidence(deployment)
    for purpose, over in (("checklist", {}), ("fraud_follow_through", {"finding": str(incident.finding.uuid)})):
        fixed = _fix(people["ada"], deployment, purpose=purpose, key=purpose, **over)
        assert fixed.status_code == 201, fixed.content
        row = fixed.json()["list"]
        assert (row["template_version"], row["items"] if "items" in row else [
            {"id": item["id"], "text": item["text"]} for item in row["reading"]["items"]]) == ("v1", served[purpose]["items"])
        first = served[purpose]["items"][0]["id"]
        assert _answer(people["ada"], deployment, row["uuid"], first, "yes", _named(incident)).status_code == 201


def test_a_later_version_of_the_words_changes_no_list_on_record_and_no_answer(people, deployment, monkeypatch):
    fixed, seen = _fix(people["ada"], deployment).json()["list"], _evidence(deployment)
    assert _answer(people["ada"], deployment, fixed["uuid"], "stop-tried", "yes", _named(seen)).status_code == 201
    before = _client(people["vic"]).get(_url(deployment, fixed["uuid"])).json()
    later = [dict(item) for item in fl.TEMPLATES["checklist"].items if item["id"] != "stop-tried"]
    later[0]["text"] = "What was tested is written down."
    monkeypatch.setitem(fl.TEMPLATES, "checklist", fl.Template(version="v2", items=tuple(later)))
    assert _client(people["vic"]).get(_url(deployment, fixed["uuid"])).json() == before
    # It is still in force, in the words it was fixed under, and still answered in them.
    assert _aside(people["ada"], deployment, fixed["uuid"], item="stop-tried").status_code == 201
    row = FixedList.objects.get(uuid=fixed["uuid"])
    assert (row.template_version, row.items[0]["text"]) == ("v1", "What was tested, and what was left out, is written down.")
