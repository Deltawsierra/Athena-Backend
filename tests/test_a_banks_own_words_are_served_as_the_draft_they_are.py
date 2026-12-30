"""The words the core ships reach an administrator unchanged, or not at all."""

from __future__ import annotations

import sys
from dataclasses import replace

import pytest
from django.contrib.auth import get_user_model
from mythos_core import sector_words as core
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db

URL = "/api/assurance/sector-words/"


def _get(role="admin", query=""):
    client = APIClient()
    users = get_user_model().objects
    client.force_authenticate(
        user=users.create_user(
            username=f"{role}{users.count()}", password="x", role=role
        )
    )
    return client.get(URL + query)


def test_an_administrator_reads_what_the_core_ships_with_its_digest():
    answer = _get()
    assert answer.status_code == 200
    body = answer.json()
    held = core.shipped()[-1]
    assert body["what_this_is"] == core.WHAT_THIS_IS and body["words_are"] == ["ours"]
    (served,) = body["files"]
    assert served["sha256"] == core.SHIPPED[served["file"]]
    assert "our_paper" not in served and held.our_paper not in answer.content.decode()
    assert [(w["term"], w["meaning"], w["says"]) for w in served["words"]] == [
        (w.term, w.meaning, w.says) for w in held.words
    ]
    assert [(p["id"], p["read_as"], p["not_held"]) for p in served["publications"]] == [
        (p.id, p.read_as, list(p.not_held)) for p in held.publications
    ]


def test_the_newest_version_is_served_and_an_older_one_only_when_asked_for(monkeypatch):
    held = core.shipped()[-1]
    pins = {"a.json": "1" * 64, "b.json": "2" * 64}
    versions = {"a.json": 1, "b.json": 2}
    monkeypatch.setattr(core, "SHIPPED", pins)
    monkeypatch.setattr(
        core,
        "shipped",
        lambda pins: tuple(replace(held, version=versions[name]) for name in pins),
    )
    assert [one["version"] for one in _get().json()["files"]] == [2]
    older = _get(query="?version=1").json()
    assert [one["file"] for one in older["files"]] == ["a.json"] and older[
        "versions"
    ] == [1, 2]


def test_a_version_no_file_holds_is_said():
    answer = _get(query="?version=99")
    assert answer.status_code == 404 and answer.json()["code"] == "no_such_version"


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_only_an_administrator_reads_it(role):
    assert _get(role).status_code == 403


def test_a_file_that_is_not_the_pinned_one_gives_a_sentence_and_no_part_of_a_list(
    monkeypatch,
):
    # A second file beside the good one: nothing of the good one is served either.
    monkeypatch.setattr(core, "SHIPPED", {**core.SHIPPED, "banking-9.json": "0" * 64})
    answer = _get()
    assert answer.status_code == 503
    assert set(answer.json()) == {"code", "detail"}


def test_a_core_without_the_words_is_said_in_plain_words(monkeypatch):
    monkeypatch.setitem(sys.modules, "mythos_core.sector_words", None)
    monkeypatch.delattr(sys.modules["mythos_core"], "sector_words")
    answer = _get()
    assert answer.status_code == 404
    assert answer.json()["code"] == "no_words"
