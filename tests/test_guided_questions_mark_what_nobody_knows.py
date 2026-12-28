"""Every ready scenario can be asked about in plain words; an answer that nobody knows is open or
marked, never a figure by itself; a practice in ranges is its person's alone."""

from __future__ import annotations

import json

import pytest

from assurance.economics.engine import guided as g
from assurance.economics.engine import pack_registry, practice
from assurance.economics.engine.guided_words import STARTS, WORDS
from assurance.economics.engine.parameter_set import parse_document
from tests.test_economics_pack_builds import _client, people  # noqa: F401 - fixtures

EVERY = [(p, t) for p in pack_registry.PACKS.values() for t in p.templates]


def test_every_ready_scenario_asks_each_figure_once_and_its_draft_is_readable():
    read = set()
    for pack, chosen in EVERY:
        asked = g.questions(pack, chosen)
        names = [q.name for q in asked]
        assert names[0] == "frequency" and len(set(names)) == len(names), (
            chosen.template_id
        )
        assert g.effect_of(pack, chosen)
        read |= set(names)
        said = {
            q.name: g.read_answer(q, {"exact": "1", "stands_in": "a made-up book"})
            for q in asked
        }
        assert g.missing(asked, chosen, said) == []
        made = g.draft(
            pack, asked, said, "USD", dict.fromkeys(names, "x"), "2026-12-28"
        )
        parse_document(made["parameter_set"])
        assert all(q.as_dict("USD")["asks"].endswith(("?", ".")) for q in asked)
    assert read == set(WORDS) and set(STARTS) < read


def test_not_known_is_open_or_marked_and_an_opinion_of_an_ai_has_no_way_in():
    pack, chosen = g.scenario("mythos.economics.ai-pack/v1", "ai_runaway_bill")
    asked = {q.name: q for q in g.questions(pack, chosen)}
    opened = {
        name: g.read_answer(q, {"not_known": "leave_open"}) for name, q in asked.items()
    }
    assert not {"low", "likeliest", "high"} & set().union(*opened.values())
    assert [
        m["question"] for m in g.missing(tuple(asked.values()), chosen, opened)
    ] == ["ai_price_per_unit"]
    with pytest.raises(g.GuidedRefused, match="guided_no_starting_value"):
        g.read_answer(asked["ai_price_per_unit"], {"not_known": "starting_value"})
    for body in (
        {"exact": "1", "stands_in": "x", "source": "ai"},
        {"exact": "1"},
        {"low": "1", "high": "2", "likeliest": "1"},
    ):
        with pytest.raises(g.GuidedRefused, match="guided_malformed"):
            g.read_answer(asked["hours_until_noticed"], body)
    pack, chosen = g.scenario(
        "mythos.economics.banking-pack/v1", "customer_service_ai_misstatement"
    )
    assert (
        not g.SECOND_OPINION["on"]
        and [q for q in g.questions(pack, chosen) if q.where == "pack_input"] == []
    )


@pytest.mark.django_db
def test_a_practice_is_shown_to_its_person_alone(people):  # noqa: F811
    path = "/api/assurance/economics/range-practice/"
    truth = {i: a for i, _, _, a, _ in practice.TEN}
    given = {
        i: {"low": a, "high": a} if n < 6 else {"low": "1", "high": "2"}
        for n, (i, a) in enumerate(truth.items())
    }
    viewer = _client(people["viewer"])
    assert not any(
        t in viewer.get(path).content.decode() for t in ("384400", "42195", "source")
    )
    marked = viewer.post(path, json.dumps(given), content_type="application/json")
    assert marked.status_code == 201 and (
        marked.json()["held"],
        marked.json()["of"],
    ) == (6, 10)
    assert len(viewer.get(path).json()["yours"]) == 1
    assert _client(people["admin"]).get(path).json()["yours"] == []
