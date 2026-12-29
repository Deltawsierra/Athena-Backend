"""Who can read what an AI was asked: each rule of the list that is handed in and of what it answers."""

from __future__ import annotations

from datetime import date

import pytest

from assurance.records import trace_access as ta
from assurance.records.trace_words import MAKERS

TODAY = date(2026, 12, 29)
WHOLE = dict.fromkeys(ta.KINDS, True)


def _key(name: str, **says) -> dict:
    return {"kind": "service_key", "id": name, **says}


def _answers(*rows, today=TODAY, on="2026-12-20", whole=WHOLE, **said) -> dict:
    document = ta.check(
        {"product": "langfuse", "read_out": {"on": on, "by": "the platform team", "whole": whole}, **said}, list(rows), today)
    return {one["question"]: one for one in ta.answers(document, today)}


def _who(answer: dict) -> tuple:
    return answer["reads"], [one["id"] for one in answer["who"]], answer["not_known"]


def test_a_missing_field_is_not_known_and_a_no_needs_every_row():
    can = {"kind": "person", "id": "p-1", "read": True, "sees": "everything"}
    assert _who(_answers(can, {"kind": "person", "id": "p-2"})["reads_everything"]) == ("yes", ["p-1"], 1)
    assert _who(_answers({"kind": "person", "id": "p-2"})["reads_everything"]) == ("not known", [], 1)
    assert _who(_answers({"kind": "person", "id": "p-2", "read": True})["reads_everything"]) == ("not known", [], 1)
    assert _who(_answers({"kind": "person", "id": "p-2", "read": False})["reads_everything"]) == ("no", [], 0)
    # Nobody said that every link is on the list, so that none is there is no "no".
    links = _answers(whole={**WHOLE, "link": None})["links_open_to_anybody"]
    assert (links["reads"], links["of"], links["all_listed"]) == ("not known", 0, None)
    assert _answers()["links_open_to_anybody"]["reads"] == "no"


def test_days_are_counted_to_the_day_the_list_was_read_out():
    used = {"kind": "person", "id": "p-1", "read": True, "last_used_on": "2026-06-01"}
    # Read out in June, the use was new. That December has come says nothing of what happened since.
    assert _answers(used, on="2026-06-10")["reads_and_has_not"]["reads"] == "no"
    assert _who(_answers(used)["reads_and_has_not"]) == ("yes", ["p-1"], 0)
    assert _who(_answers(used, on=None)["reads_and_has_not"]) == ("not known", [], 1)
    never = {**used, "last_used_on": "never"}
    assert _answers({**never, "made_on": "2026-12-01"})["reads_and_has_not"]["reads"] == "no"
    assert _answers(never)["reads_and_has_not"]["reads"] == "yes"
    with pytest.raises(ta.AccessRefused, match="row 1: last_used_on is after the day"):
        _answers({**used, "last_used_on": "2026-12-21"})


def test_keys_links_the_ai_itself_and_who_can_delete_what_proves_their_acts():
    answers = _answers(
        _key("app", read=False, delete=True, belongs_to_the_ai=True, own_acts_in_it=True, shared=True, made_on="2024-01-01",
             ends_on="never"),
        _key("reports", read=True, delete=False, belongs_to_the_ai=False, made_on="2026-11-01", ends_on="2027-01-31"),
        _key("ended", read=True, delete=True, belongs_to_the_ai=True, own_acts_in_it=True, shared=True, made_on="2020-01-01",
             ends_on="2026-01-01"),
        {"kind": "person", "id": "p-1", "read": True, "delete": True},
        {"kind": "link", "id": "the demo", "opens_without_sign_in": True},
        {"kind": "link", "id": "the old demo", "opens_without_sign_in": True, "ends_on": "2026-02-01"})
    # A key that ended before the list was read out opens nothing.
    assert _who(answers["keys_shared"]) == ("yes", ["app"], 1)
    assert _who(answers["keys_old"]) == ("yes", ["app"], 0)
    assert _who(answers["keys_without_an_end"]) == ("yes", ["app"], 0)
    assert _who(answers["ai_reads_its_own_log"]) == ("no", [], 0)
    assert _who(answers["ai_deletes_its_own_log"]) == ("yes", ["app"], 0)
    assert _who(answers["deletes_what_proves_their_own_acts"]) == ("yes", ["app"], 1)
    assert _who(answers["links_open_to_anybody"]) == ("yes", ["the demo"], 0)
    assert answers["ai_deletes_its_own_log"]["true_for"] == "2026-12-20"


@pytest.mark.parametrize(("kept", "stated", "reads"), [
    (400, 90, "yes"), ("without_end", 90, "yes"), (90, 90, "no"), (None, 90, "not known"), ("without_end", None, "not known")])
def test_kept_longer_than_was_stated(kept, stated, reads):
    assert _answers(kept_days=kept, stated_days=stated)["kept_longer_than_stated"]["reads"] == reads


def test_a_store_nobody_read_out_or_long_ago_says_so_and_a_store_without_a_list_takes_the_no():
    nobody = ta.answers(ta.check({"product": "phoenix"}, [], TODAY), TODAY)
    assert {one["question"]: one["reads"] for one in nobody} == {
        **dict.fromkeys(ta.QUESTIONS, "not known"), "not_read_out": "yes"}
    assert _answers(on="2026-09-01")["not_read_out"]["reads"] == "yes"
    assert _answers()["not_read_out"]["reads"] == "no"
    assert _answers(on=None)["not_read_out"]["reads"] == "not known"
    fine = [("a", list(_answers().values()))]
    assert ta.together(fine, 0)[5]["reads"] == "no"
    assert ta.together(fine, 1)[5]["reads"] == "not known"
    assert {one["reads"] for one in ta.together([], 0)} == {"not known"}


# Made up, and put together here so that no line of this file holds one.
SECRETS = [
    "sk-" + "lf-1234567890ab", "gh" + "p_a1B2c3D4e5F6g7H8", "AK" + "IA" + "ABCDEFGH12345678", "a1b2c3d4" * 4, "ey" + "JhbGciOiJIUzI1",
    "pass" + "word: hunter2", "https://" + "logs.example/public/traces/1",
]


@pytest.mark.parametrize("secret", SECRETS)
def test_a_text_that_looks_like_a_secret_is_refused_and_not_repeated(secret):
    said = {"product": "langfuse", "read_out": {"on": "2026-12-20"}}
    for given, rows in (
        (said, [_key(secret)]), (said, [_key("app", shared=secret)]), ({**said, "logs": secret}, []), ({**said, "product": secret}, []),
        (said, [{"kind": secret, "id": "app"}]), ({**said, "read_out": {"by": secret}}, []), ({**said, "kept_days": secret}, []),
    ):
        with pytest.raises(ta.AccessRefused) as refused:
            ta.check(given, rows, TODAY)
        assert refused.value.code == "looks_like_a_secret" and secret not in str(refused.value)
    # A field's or a column's own name is never repeated either.
    for reading in (lambda: ta.check({**said, secret: 1}, [], TODAY), lambda: ta.check(said, [_key("app", **{secret: 1})], TODAY),
                    lambda: ta.rows_of_file(f"kind,id,{secret}\n".encode())):
        with pytest.raises(ta.AccessRefused) as refused:
            reading()
        assert secret not in str(refused.value)


def test_what_people_and_keys_are_called_is_taken_as_it_is():
    names = ["ada@example.com", "0f8fad5b-d9cb-469f-a165-70867728950e", "auth0|5f7c8ec7c33c6c004bbafe82", "...1234", "=1+1", "<b>x</b>",
             "arn:aws:iam::123456789012:role/reports", "sso-readers-europe-west-2026"]
    document = ta.check({"product": "another", "read_out": {}}, [{"kind": "person", "id": name} for name in names], TODAY)
    assert [row["id"] for row in document["rows"]] == names
    # What opens a link is no name of it, although a person may be called by such a number.
    with pytest.raises(ta.AccessRefused, match="a word of your own"):
        ta.check({"product": "another", "read_out": {}}, [{"kind": "link", "id": names[1]}], TODAY)


def test_a_file_reads_as_the_list_does_within_its_bounds():
    file = "\ufeffid,kind,read,sees,last_used_on\r\napp,service_key,yes,everything,not known\r\np-1,person,no,,never\r\n".encode()
    rows = ta.rows_of_file(file)
    document = ta.check({"product": "langfuse", "read_out": {"on": "2026-12-20"}}, rows, TODAY)
    assert document["rows"] == [
        {"kind": "service_key", "id": "app", "read": True, "sees": "everything"},
        {"kind": "person", "id": "p-1", "read": False, "last_used_on": "never"}]
    refused = {
        "a file is at most": lambda: ta.rows_of_file(b"x" * (ta.MAX_FILE_BYTES + 1)),
        "more than 1000 rows": lambda: ta.rows_of_file(b"kind,id\n" + b"link,x\n" * (ta.MAX_ROWS + 1)),
        "on the list twice": lambda: _answers(_key("a"), _key("a")),
        "shared is not said of people": lambda: _answers({"kind": "person", "id": "a", "shared": True}),
        "kind is one of": lambda: _answers({"kind": ["link"], "id": "a"}),
        "on one line": lambda: _answers(_key("a\u202eb")),
        "in read_out when": lambda: ta.check({"product": "langfuse"}, [_key("a")], TODAY),
    }
    for says, reading in refused.items():
        with pytest.raises(ta.AccessRefused, match=says):
            reading()


def test_a_makers_word_stands_only_for_what_a_page_that_was_read_says():
    for one in MAKERS.values():
        assert bool(one["words"]) <= bool(one["read"]) and bool(one["read"]) == bool(one["read_on"])
        assert all(set(may) == set(ta.MAY) and set(may.values()) <= {"yes", "no", None} for may in one["words"].values())
