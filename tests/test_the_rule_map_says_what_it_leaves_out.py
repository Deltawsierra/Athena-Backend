"""The rule map (``assurance.rule_map``, ``assurance.rule_map_export``, ``assurance.rule_map_api``).

It is switched off as delivered, administrators alone read it, every page and every row of
what they take away says it is a draft no lawyer has read, a rule we hold no evidence for
says so, and a rule that changed, or that nobody looked at in time, says that by itself.

The rules here are made up. No map of a real rule belongs in this repository.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import subprocess
import sys
import threading
from datetime import date
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.core.management import CommandError, call_command
from rest_framework.test import APIClient

from assurance import rule_map, rule_map_api, rule_map_export
from tests.pdf_text import read_pdf

REPO = Path(__file__).resolve().parent.parent
MAP = "/api/assurance/rule-map/"
EXPORT = f"{MAP}export/"
READ_ON = date(2031, 3, 1)
DIGEST = "sha256:" + "0" * 64


def _rule(rule_id, name, **more):
    return {
        "id": rule_id, "name": name, "kind": "rule", "binds": "Whoever keeps a door.", "addresses": [f"https://rules.example/{rule_id}"],
        "in_force_since": "1 January 2030", "read_on": "2031-03-01", "read_by": "a person", "version": "Edition 4",
        "text_digest": "sha256:" + "a" * 64, "read_again_by": "2031-03-31", "coming": [], **more,
    }


def _row(rule, number, *, ours=True, **more):
    record = {
        "what": "The made-up ledger of doors opened.", "how_to_get_it": "By API, as JSON.",
        "source": {"repository": "Made-Up", "file": "doors/private_place.py", "line": 7, "holds": "class Door"},
    }
    return {
        "rule": rule, "number": number, "title": "Doors opened", "read_on": "2031-03-01", "asks": "Keep a list of the doors opened.", "nothing_of_ours": not ours,
        "records": [record] if ours else [], "not_shown": ["Doors opened by hand."] if ours else [],
        "customer_does": "Counts its own doors.", **more,
    }


def _map(**more):
    return {
        "schema": rule_map.SCHEMA, "map_version": 1, "supersedes": None, "written_on": "2031-03-01",
        "written_against": {"Made-Up": "b" * 40}, "counsel": None,
        "rules": [_rule("door-rule", "The Door Rule"), _rule("window-rule", "The Window Rule")],
        "rows": [_row("door-rule", "D 1"), _row("door-rule", "D 2", ours=False),
                 _row("window-rule", "W 1", ours=False)],
        "periods": [{"rule": "door-rule", "number": "D 1", "the_rule_says": '"for four years"',
                     "we_keep": "No period is set."}],
        "readings": [], **more,
    }


def _raw(document):
    return json.dumps(document).encode()


def _served(document, today=READ_ON):
    return rule_map.served(rule_map.parse(_raw(document)), DIGEST, today)


def _states(document, today=READ_ON):
    return {rule["id"]: rule["state"] for rule in _served(document, today)["rules"]}


def _pages(served):
    """The words of each page, in order."""
    return [" ".join(" ".join(page).split()) for page in read_pdf(rule_map_export.render_pdf(served)).shown]


def _reading(rule="door-rule", **more):
    return {"rule": rule, "read_on": "2031-03-20", "read_by": "a person", "version": "Edition 4",
            "text_digest": "sha256:" + "a" * 64, "read_again_by": "2031-04-19", "coming": [], **more}


@pytest.fixture(autouse=True)
def _switched_off(monkeypatch):
    monkeypatch.delenv(rule_map.FILE_ENV, raising=False)
    monkeypatch.delenv(rule_map.DIGEST_ENV, raising=False)
    monkeypatch.setattr(rule_map, "_held", {})


@pytest.fixture
def switch_on(tmp_path, monkeypatch):
    def on(document):
        raw = _raw(document) if isinstance(document, dict) else document
        (tmp_path / "map.json").write_bytes(raw)
        monkeypatch.setenv(rule_map.FILE_ENV, str(tmp_path / "map.json"))
        monkeypatch.setenv(rule_map.DIGEST_ENV, hashlib.sha256(raw).hexdigest())
    return on


def _client(role):
    user = get_user_model().objects.create_user(username=f"map-{role}", password="x", role=role)
    client = APIClient()
    client.force_authenticate(user)
    return client


@pytest.fixture
def admin(db):
    return _client("admin")


# ------------------------------------------------------------- the switch, and who reads


def test_as_delivered_the_map_is_off_and_shows_no_rule(admin):
    body = admin.get(MAP).json()
    assert body == {"switched_on": False, "detail": rule_map_api.SWITCHED_OFF}
    refused = admin.get(EXPORT)
    assert refused.status_code == 409 and refused.json()["code"] == "rule_map_off"


@pytest.mark.django_db
@pytest.mark.parametrize("path", [MAP, EXPORT])
def test_only_an_administrator_reads_or_exports_it(switch_on, path):
    switch_on(_map())
    assert APIClient().get(path).status_code in (401, 403)
    for role in ("viewer", "analyst"):
        assert _client(role).get(path).status_code == 403
    answer = _client("admin").get(path)
    assert answer.status_code == 200 and answer["Cache-Control"] == "no-store"


@pytest.mark.parametrize("which", [rule_map.FILE_ENV, rule_map.DIGEST_ENV])
def test_half_a_switch_shows_nothing_and_says_what_is_missing(admin, switch_on, monkeypatch, which):
    switch_on(_map())
    monkeypatch.delenv(which)
    body = admin.get(MAP).json()
    assert body["unreadable"]["code"] == "half_switched" and "rows" not in body


def test_a_file_that_is_not_the_one_whose_digest_was_typed_is_not_shown(admin, switch_on, monkeypatch):
    switch_on(_map())
    monkeypatch.setenv(rule_map.DIGEST_ENV, "f" * 64)
    assert admin.get(MAP).json()["unreadable"]["code"] == "another_file"
    refused = admin.get(EXPORT)
    assert refused.status_code == 409 and refused.json()["code"] == "rule_map_unreadable"


def test_a_file_that_is_no_plain_file_is_never_waited_for(admin, tmp_path, monkeypatch):
    monkeypatch.setenv(rule_map.FILE_ENV, str(tmp_path))
    monkeypatch.setenv(rule_map.DIGEST_ENV, "f" * 64)
    assert admin.get(MAP).json()["unreadable"]["code"] == "not_a_file"


def test_where_a_record_stands_in_our_source_is_served_to_nobody(admin, switch_on):
    switch_on(_map())
    for answer in (admin.get(MAP), admin.get(EXPORT, {"output": "json"}), admin.get(EXPORT)):
        assert answer.status_code == 200
        assert b"private_place" not in answer.content and b"class Door" not in answer.content


def test_the_command_says_what_a_map_would_show_and_refuses_what_the_service_would(tmp_path):
    good, bad, said = tmp_path / "map.json", tmp_path / "bad.json", io.StringIO()
    good.write_bytes(_raw(_map()))
    call_command("check_rule_map", str(good), stdout=said)
    assert rule_map.DRAFT_NOTICE in said.getvalue()
    assert f"{rule_map.DIGEST_ENV}=sha256:{hashlib.sha256(good.read_bytes()).hexdigest()}" in said.getvalue()
    bad.write_bytes(_raw(_map(rows=[])))
    with pytest.raises(CommandError, match="This file would not be shown. rows"):
        call_command("check_rule_map", str(bad))


# ------------------------------------------------------------- what the document says


@pytest.mark.parametrize("rows", [1, 200])
def test_every_page_carries_the_notice_and_every_rules_version(rows):
    document = _map(rows=[_row("window-rule", "W 1", ours=False),
                          *(_row("door-rule", f"D {i}") for i in range(max(rows - 1, 1)))])
    pages = _pages(_served(document))
    assert len(pages) >= (1 if rows == 1 else 10)
    for number, page in enumerate(pages, 1):
        assert rule_map.DRAFT_NOTICE in page
        assert "The Door Rule: Edition 4. Read 2031-03-01. State: draft." in page
        assert "The Window Rule: Edition 4. Read 2031-03-01. State: draft." in page
        assert f"Page {number}" in page


def test_a_row_lifted_out_of_the_json_still_says_it_is_a_draft():
    document = rule_map_export.json_document(_served(_map()))
    for row in (*document["rows"], *document["periods"]):
        assert row["notice"] == rule_map.DRAFT_NOTICE
        assert row["rule_version"] == "Edition 4" and row["state"] == "draft"


def test_a_rule_we_hold_no_evidence_for_says_so():
    served = _served(_map())
    door, window = served["rules"]
    assert door["no_evidence"] is None and door["rows_with_nothing_of_ours"] == 1
    assert "We hold no record" in window["no_evidence"]
    text = " ".join(_pages(served))
    assert window["no_evidence"] in text and text.count(rule_map.NOTHING_OF_OURS) == 2


def test_each_rule_says_what_kind_of_text_it_is_and_whom_it_binds():
    served = _served(_map(rows=[_row("door-rule", "D 1"), _row("window-rule", "W 1", ours=False, read_on=None)],
                          rules=[_rule("door-rule", "The Door Rule", kind="guidance", binds="Nobody by itself."),
                                 _rule("window-rule", "The Window Rule")]))
    text = " ".join(_pages(served))
    for said in ("Guidance: no regulation", "Nobody by itself.", "Rule: a regulation with the force of law", "Doors opened",
                 "Read at its source on 2031-03-01.", "Not checked at its source on 2031-03-01."):
        assert said in text, said
    row = rule_map_export.json_document(served)["rows"][0]
    assert (row["rule_kind"], row["rule_binds"]) == ("guidance", "Nobody by itself.")


def test_a_map_of_the_first_form_still_loads_and_is_said_not_to_name_these():
    document = _map(schema=rule_map.SCHEMA_1)
    for rule in document["rules"]:
        del rule["kind"], rule["binds"]
    for row in document["rows"]:
        del row["title"], row["read_on"]
    served = _served(document)
    assert served["rules"][0]["kind"] is None and served["rows"][0]["read_at_source"] is None
    assert rule_map.NOT_SAID in " ".join(_pages(served))


def test_a_map_of_five_regulators_fits_with_every_rule_named_on_every_page():
    names = [f"regulator-{n}" for n in range(12)]
    served = _served(_map(rules=[_rule(name, f"The Rule of {name}") for name in names], periods=[],
                          rows=[_row(name, f"{name} {i}") for name in names for i in range(8)]))
    for page in _pages(served):
        assert rule_map.DRAFT_NOTICE in page and all(f"The Rule of {name}: Edition 4." in page for name in names)
    with pytest.raises(rule_map.RuleMapUnreadable) as refused:
        too_many = [f"r{n}" for n in range(rule_map.MAX_RULES + 1)]
        rule_map.parse(_raw(_map(rules=[_rule(r, r) for r in too_many], rows=[_row(r, r) for r in too_many], periods=[])))
    assert refused.value.where == "rules"


def test_the_download_is_named_a_draft(admin, switch_on):
    switch_on(_map())
    assert 'filename="DRAFT-evidence-beside-the-rules-v1.pdf"' in admin.get(EXPORT)["Content-Disposition"]
    assert "DRAFT-" in admin.get(EXPORT, {"output": "json"})["Content-Disposition"]
    assert admin.get(EXPORT, {"output": "csv"}).status_code == 400


def test_every_text_is_text_in_both_documents():
    hostile = '<b onclick="x">=1+1</b>&amp;'
    document = _map()
    document["rows"][0]["asks"] = hostile
    served = _served(document)
    assert json.loads(rule_map_export.json_bytes(served))["rows"][0]["asks"] == hostile
    # The page draws a line in pieces, so the two are compared with no space in either.
    assert "".join(hostile.split()) in "".join("".join(_pages(served)).split())


def test_a_letter_the_page_cannot_draw_is_named_and_not_dropped():
    document = _map()
    document["rows"][0]["asks"] = "Keep a list of 門 opened."
    assert "[U+9580]" in " ".join(_pages(_served(document)))


def test_two_exports_are_not_made_at_once(admin, switch_on):
    switch_on(_map())
    assert rule_map_api._making.acquire(blocking=False)
    try:
        busy = admin.get(EXPORT)
    finally:
        rule_map_api._making.release()
    assert busy.status_code == 503 and busy.json()["code"] == "export_busy" and busy["Retry-After"] == "5"
    assert admin.get(EXPORT).status_code == 200


# ------------------------------------------------------------- a rule that changed


@pytest.mark.parametrize("found", [{"version": "Edition 5"}, {"text_digest": "sha256:" + "c" * 64}])
def test_a_reading_that_found_another_rule_drops_its_rows_and_leaves_the_others(found):
    served = _served(_map(readings=[_reading(**found)]), date(2031, 3, 21))
    assert [rule["state"] for rule in served["rules"]] == ["out_of_date", "draft"]
    document = rule_map_export.json_document(served)
    assert {row["rule"] for row in document["rows"]} == {"window-rule"} and document["periods"] == []
    assert document["rules"][0]["left_out"].startswith("OUT OF DATE")
    text = " ".join(_pages(served))
    assert rule_map_export.LEFT_OUT in text and "Keep a list of the doors opened." in text  # the window's row
    assert "D 1" not in text


def test_an_older_reading_that_agrees_never_makes_a_changed_rule_current_again():
    changed = _reading(version="Edition 5")
    for readings in ([changed, _reading(read_on="2031-03-10", read_again_by="2031-04-09")],
                     [changed, _reading(read_on="2031-03-25", read_again_by="2031-04-24")]):
        assert _states(_map(readings=readings), date(2031, 3, 26))["door-rule"] == "out_of_date"


def test_a_rule_nobody_looks_at_says_so_by_the_date_alone():
    assert _states(_map(), date(2031, 3, 31))["door-rule"] == "draft"
    assert _states(_map(), date(2031, 4, 1))["door-rule"] == "not_checked"
    # A new reading that found the same rule moves the day on, for that rule alone.
    assert _states(_map(readings=[_reading()]), date(2031, 4, 1)) == {"door-rule": "draft", "window-rule": "not_checked"}


@pytest.mark.parametrize("kind, of, state", [
    ("adopted_not_in_force", "this_rule", "out_of_date"),
    ("adopted_not_in_force", "neighbour", "not_checked"),
    ("proposed", "this_rule", "not_checked"),
])
def test_a_date_to_watch_passes_with_nobody_acting(kind, of, state):
    coming = [{"kind": kind, "of": of, "what": "The doors get numbers.", "address": "https://rules.example/n",
               "date": "2031-03-15"}]
    document = _map(rules=[_rule("door-rule", "The Door Rule", coming=coming), _rule("window-rule", "The Window Rule")])
    assert _states(document, date(2031, 3, 14))["door-rule"] == "draft"
    assert _states(document, date(2031, 3, 15))["door-rule"] == state


def test_a_reading_dated_after_today_checks_nothing():
    ahead = _reading(read_on="2031-04-20", read_again_by="2031-05-20")
    assert _states(_map(readings=[ahead]), date(2031, 4, 10))["door-rule"] == "not_checked"


# ------------------------------------------------------------- counsel


def _read(document):
    return {**document, "counsel": {"name": "A. Lawyer", "read_on": "2031-03-02",
                                    "content_digest": rule_map.content_digest(document)}}


def test_a_map_nobody_of_counsel_read_never_says_it_was_read():
    assert "Read by" not in json.dumps(_served(_map()))


def test_counsels_reading_stands_until_one_letter_changes():
    document = _read(_map())
    served = _served(document)
    assert set(_states(document).values()) == {"read_by_counsel"}
    assert served["notice"].startswith("Read by A. Lawyer on 2031-03-02.") and "approved" not in json.dumps(served)
    assert rule_map_export.file_stem(served) == "evidence-beside-the-rules-v1"
    changed = copy.deepcopy(document)
    changed["rows"][0]["asks"] += "."
    with pytest.raises(rule_map.RuleMapUnreadable) as refused:
        rule_map.parse(_raw(changed))
    assert refused.value.code == "counsel_stale"


def test_an_overdue_rule_makes_a_read_map_a_draft_again():
    served = _served(_read(_map()), date(2031, 4, 1))
    assert served["notice"] == rule_map.DRAFT_NOTICE
    assert rule_map_export.file_stem(served).startswith("DRAFT-")


# ------------------------------------------------------------- what the form refuses


@pytest.mark.parametrize("word", ["meets", "Compliant", "covers", "certified"])
def test_a_row_that_hands_out_a_verdict_is_refused_and_a_quotation_is_not(word):
    document = _map()
    document["rows"][0]["customer_does"] = f"Reads that it {word} the rule."
    with pytest.raises(rule_map.RuleMapUnreadable) as refused:
        rule_map.parse(_raw(document))
    assert refused.value.code == "verdict" and refused.value.where == "rows[0].customer_does"
    document["rows"][0]["customer_does"] = f'Reads the words "{word} the rule" for itself.'
    rule_map.parse(_raw(document))


@pytest.mark.parametrize("change, where", [
    (lambda d: d["rows"][0].update(not_shown=[]), "rows[0].not_shown"),
    (lambda d: d["rows"][1].update(nothing_of_ours=False), "rows[1].nothing_of_ours"),
    (lambda d: d["rows"][0].pop("not_shown"), "rows[0]"),
    (lambda d: d["rows"][0].update(score=3), "rows[0]"),
    (lambda d: d["rules"][0].update(kind="advice"), "rules[0].kind"),
    (lambda d: d["rules"][0].pop("binds"), "rules[0]"),
    (lambda d: d["rules"][0].update(binds="Whoever complies."), "rules[0].binds"),
    (lambda d: d["rows"][0].pop("read_on"), "rows[0]"),
    (lambda d: d["rows"].pop(), "rows"),
    (lambda d: d["rows"].append(d["rows"][0]), "rows"),
    (lambda d: d["rules"][0].update(read_again_by="2031-04-30"), "rules[0].read_again_by"),
    (lambda d: d["rules"][0].update(read_on="1 March 2031"), "rules[0].read_on"),
    (lambda d: d.update(readings=[_reading(read_on="2031-02-20", read_again_by="2031-03-10")]), "readings[0].read_on"),
    (lambda d: d["written_against"].update({"Made-Up": "main"}), "written_against.Made-Up"),
])
def test_a_map_that_leaves_something_unsaid_is_refused_by_name(change, where):
    document = _map()
    change(document)
    with pytest.raises(rule_map.RuleMapUnreadable) as refused:
        rule_map.parse(_raw(document))
    assert refused.value.where == where


# ------------------------------------------------------------- a stop


def test_a_fault_in_the_map_leaves_every_stop_served():
    """The module is made to fail as it loads. Its two routes are gone and every other route
    of the assurance, the stops among them, is there."""
    script = (
        "import os, sys, django\n"
        "os.environ['DJANGO_SETTINGS_MODULE'] = 'tests.settings_test'\n"
        "sys.modules['assurance.rule_map'] = None\n"
        "django.setup()\n"
        "from django.urls import NoReverseMatch, get_resolver, reverse\n"
        "from safety.stops import STOP_ROUTES\n"
        "for name in ('rule-map', 'rule-map-export'):\n"
        "    try:\n        reverse(name)\n    except NoReverseMatch:\n        continue\n"
        "    raise SystemExit(name + ' is served')\n"
        "from tests.test_no_control_holds_back_a_stop import walk\n"
        "missing = sorted(set(STOP_ROUTES) - set(walk()))\n"
        "assert not missing, missing\n"
        "print('served')\n"
    )
    done = subprocess.run([sys.executable, "-c", script], cwd=REPO, capture_output=True, text=True, timeout=180)
    assert done.returncode == 0 and done.stdout.strip().endswith("served"), done.stderr[-2000:]


@pytest.mark.django_db
def test_a_stop_is_answered_while_an_export_is_being_made(switch_on, monkeypatch):
    """The export is held inside its making. An operator's access is taken away meanwhile."""
    switch_on(_map())
    client = _client("admin")
    leaver = get_user_model().objects.create_user(username="map-leaver", password="x", role="analyst")
    making, go_on, answered = threading.Event(), threading.Event(), {}
    real = rule_map_export.render_pdf

    def held(served):
        making.set()
        go_on.wait(30)
        return real(served)

    monkeypatch.setattr(rule_map_export, "render_pdf", held)
    monkeypatch.setattr(rule_map_api._RuleMapAPIView, "permission_classes", [])
    export = threading.Thread(target=lambda: answered.update(export=APIClient().get(EXPORT).status_code))
    export.start()
    try:
        assert making.wait(30)
        assert client.delete(f"/api/accounts/users/{leaver.pk}/").status_code in (200, 202, 204)
        assert "export" not in answered
    finally:
        go_on.set()
        export.join(30)
    assert answered["export"] == 200
