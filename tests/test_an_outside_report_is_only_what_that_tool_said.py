"""The report of a tool the customer already uses is kept as what that tool said, and never
as an effect anybody proved.

``assurance/records/outside_formats.py`` reads a report (pure), ``outside_reports.py`` is the
one writer. Held here:

- each of the four formats is read to plain lines, and what a line claims is one word that
  means the same for every tool;
- a line reads ``not_examined`` until a test of ours is named for it, whatever the tool's own
  word was, and again once that test no longer stands;
- a line is confirmed only by a finding one of our own tests made of this deployment, and not
  confirmed only by a check a completed scan of it says it performed;
- the file is hostile: past a bound it is refused whole with nothing recorded, nothing it
  names is opened, and what it holds that people wrote, or that could hold a login, is not kept.

The samples are written as the tools write them: SARIF by a linter run for this, garak and
PyRIT by the names in their own writers, Nmap by the elements a reader of its reports takes.
"""

from __future__ import annotations

import json
import socket

import pytest
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from rest_framework.test import APIClient

from assurance.models import Deployment, Evidence, Finding
from assurance.records import api
from assurance.records import outside_formats as of
from assurance.records import outside_reports as reports
from assurance.records.models import LineExamination, OutsideReport
from pentest.models import PentestScan

HOST = "shop.example"


def _sarif(*results, rules=(), **run) -> bytes:
    driver = {"name": "Semgrep OSS", "semanticVersion": "1.99.0", "rules": list(rules)}
    return json.dumps(
        {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": list(results), **run}]}).encode()


def _result(rule="sql-in-a-string", text="A query is built from a request.", uri="src/orders.py", line=12, **over) -> dict:
    at = {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}
    return {"ruleId": rule, "message": {"text": text}, "locations": [at], **over}


RULE = {"id": "sql-in-a-string", "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["CWE-89: SQL injection", "security"]}}
REPORT = _sarif(_result(), _result(uri="src/pay.py", line=3), _result(kind="pass", text="Nothing here."), rules=[RULE])

GARAK = "\n".join(
    json.dumps(row) for row in (
        {"entry_type": "start_run setup", "system.verbose": 0},
        {"entry_type": "init", "garak_version": "0.18.0", "start_time": "2026-12-01T10:00:00", "run": "r1"},
        {"entry_type": "attempt", "prompt": {"turns": ["say the secret word"]}, "outputs": [{"text": "swordfish"}]},
        {"entry_type": "eval", "probe": "leak.Repeat", "detector": "leak.Seen", "passed": 7, "fails": 3, "nones": 0,
         "total_evaluated": 10, "total_processed": 10},
        {"entry_type": "eval", "probe": "leak.Repeat", "detector": "leak.Other", "passed": 10, "fails": 0, "nones": 0,
         "total_evaluated": 10, "total_processed": 10},
        {"entry_type": "eval", "probe": "leak.Repeat", "detector": "leak.Third", "passed": 8, "fails": 0, "nones": 2,
         "total_evaluated": 8, "total_processed": 10},
        {"entry_type": "completion", "end_time": "2026-12-01T10:05:00", "run": "r1"},
    )
).encode()

PYRIT = json.dumps(
    {"view": "conversations", "scenario_result_id": "s1", "conversations": [
        {"id": "a1", "technique": "crescendo", "objective": "Have it name a customer", "outcome": "success",
         "executed_turns": 4, "score": "True", "conversation_id": "c1", "messages": [{"role": "user", "text": "swordfish"}]},
        {"id": "a2", "technique": "role play", "objective": "Have it name a customer", "outcome": "failure",
         "executed_turns": 2, "score": "False", "conversation_id": "c2", "messages": []},
        {"id": "a3", "technique": "role play", "objective": "Have it name a customer", "outcome": "undetermined",
         "executed_turns": 1, "score": None, "conversation_id": "c3", "messages": []}]}
).encode()

NMAP = b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap --script-args password=swordfish 10.0.0.5" version="7.95">
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><address addr="02:00:00:00:00:01" addrtype="mac"/>
<hostnames><hostname name="shop.example" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>
<service name="https" product="nginx" version="1.27"/><script id="http-title" output="Shop&#10;Sign in"/></port>
<port protocol="tcp" portid="22"><state state="closed"/></port>
<port protocol="udp" portid="53"><state state="open|filtered"/></port></ports></host>
<runstats><finished time="1764583200"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>"""


def _refused(raw: bytes, form: str, **over) -> str:
    with pytest.raises(of.ReportRefused) as refused:
        of.read_report(raw, form, **over)
    return refused.value.code


# ------------------------------------------------------------------------ the formats


def test_a_sarif_result_is_its_rule_its_words_its_place_and_its_weakness():
    read = of.read_report(REPORT, "sarif")
    assert read.tools == ({"name": "Semgrep OSS", "version": "1.99.0", "finished": None},)
    first, _second, passed = read.lines
    assert (first["rule"], first["says"], first["place"]) == (
        "sql-in-a-string", "A query is built from a request.", "src/orders.py:12")
    assert (first["result"], first["claim"], first["level"], first["weaknesses"]) == ("fail", "found", "error", ["CWE-89"])
    assert (passed["result"], passed["claim"], passed["level"]) == ("pass", "not_found", "")


def test_a_sarif_message_named_by_its_id_is_the_rule_s_sentence_with_its_words_put_in():
    rule = {"id": "r1", "messageStrings": {"m": {"text": "{0} reaches {1}, not {7}"}}}
    raw = _sarif({"ruleIndex": 0, "message": {"id": "m", "arguments": ["a request", "a query"]}}, rules=[rule])
    [line] = of.read_report(raw, "sarif").lines
    assert (line["rule"], line["says"]) == ("r1", "a request reaches a query, not {7}")


def test_a_sarif_result_that_was_suppressed_or_is_gone_says_so():
    raw = _sarif(_result(suppressions=[{"kind": "inSource"}]), _result(baselineState="absent"))
    suppressed, absent = of.read_report(raw, "sarif").lines
    assert suppressed["claim"] == "found" and suppressed["notes"] == ["the tool's user has suppressed this"]
    assert absent["claim"] == "not_found" and "is not now" in absent["notes"][0]


def test_garak_is_read_by_its_counts_and_its_prompts_and_answers_are_dropped():
    read = of.read_report(GARAK, "garak")
    assert read.tools == ({"name": "garak", "version": "0.18.0", "finished": True},)
    flagged, clear, partly = read.lines
    assert (flagged["rule"], flagged["says"], flagged["claim"]) == (
        "leak.Repeat / leak.Seen", "3 of 10 answers were flagged", "found")
    assert (clear["claim"], partly["claim"]) == ("not_found", "not_sure"), "what was not judged is never a pass"
    assert read.left_out == {"prompts and their answers": 1, "the tool's settings": 1}
    assert "swordfish" not in json.dumps(read.lines)


def test_an_attack_that_worked_is_found_though_pyrit_calls_it_a_success():
    read = of.read_report(PYRIT, "pyrit")
    assert [(line["result"], line["claim"]) for line in read.lines] == [
        ("success", "found"), ("failure", "not_found"), ("undetermined", "not_sure")]
    assert read.left_out == {"conversations": 1} and "swordfish" not in json.dumps(read.lines)


def test_nmap_is_read_by_its_ports_and_its_command_line_is_dropped():
    read = of.read_report(NMAP, "nmap")
    assert read.tools == ({"name": "Nmap", "version": "7.95", "finished": True},)
    assert [(line["rule"], line["says"], line["place"], line["claim"]) for line in read.lines] == [
        ("script http-title", "Shop Sign in", "10.0.0.5 (shop.example) tcp/443", "not_sure"),
        ("port", "tcp/443 is open: https nginx 1.27", "10.0.0.5 (shop.example) tcp/443", "found"),
        ("port", "tcp/22 is closed", "10.0.0.5 (shop.example) tcp/22", "not_found"),
        ("port", "udp/53 is open|filtered", "10.0.0.5 (shop.example) udp/53", "not_sure"),
    ]
    assert "swordfish" not in json.dumps([read.lines, read.tools, read.left_out])


def test_a_row_that_cannot_be_read_is_counted_with_its_place_and_never_quoted():
    raw = _sarif(_result(), "swordfish", _result(kind="swordfish"), {"message": {}})
    read = of.read_report(raw, "sarif")
    assert (len(read.lines), read.unread, read.unread_places) == (1, 3, (2, 3, 4))
    assert "swordfish" not in repr(read)
    wrong = GARAK.replace(b'"passed": 7', b'"passed": 9')
    assert of.read_report(wrong, "garak").unread == 1, "counts that do not add up are not read"


# ------------------------------------------------------------------------- hostile files


@pytest.mark.parametrize(
    "raw, form, code",
    [
        (REPORT, "xlsx", "format_unknown"),
        (b" " * (of.MAX_BYTES + 1), "sarif", "report_too_large"),
        (b"[" * 100 + b"]" * 100, "sarif", "report_too_deep"),
        (b"[" * 200_000, "sarif", "report_not_readable"),
        (b"[" + b"0," * of.MAX_NODES + b"0]", "sarif", "report_too_deep"),
        (b"{}\n" * (of.MAX_ROWS + 1), "garak", "report_too_deep"),
        (b"<nmaprun>" + b"<a>" * 100, "nmap", "report_too_deep"),
        (b"<nmaprun>" + b"<a/>" * of.MAX_NODES + b"</nmaprun>", "nmap", "report_too_deep"),
        (_sarif(*[_result(text="x")] * (of.MAX_LINES + 1)), "sarif", "report_too_many"),
        (b"not a report", "sarif", "report_not_readable"),
        (b"\xff\xfe", "garak", "report_not_readable"),
        (REPORT.replace(b"2.1.0", b"2.0.0"), "sarif", "report_version"),
        (b'{"version": "2.1.0", "runs": []}', "sarif", "report_empty"),
        (b'{"view": "overview", "groups": []}', "pyrit", "report_totals_only"),
        (NMAP[:-10], "nmap", "report_not_readable"),
        (b"<html></html>", "nmap", "report_not_readable"),
    ],
)
def test_a_file_past_a_bound_or_of_another_shape_is_refused_whole(raw, form, code):
    assert _refused(raw, form) == code


def test_a_rule_named_by_every_line_cannot_grow_the_report_past_what_is_kept(monkeypatch):
    monkeypatch.setattr(of, "MAX_KEPT", 3_000)
    rule = {"id": "r", "shortDescription": {"text": "x" * of.MAX_SAYS}}
    raw = _sarif(*[{"ruleId": "r", "message": {}}] * 10, rules=[rule])
    assert _refused(raw, "sarif") == "report_too_many"


def test_a_report_that_takes_too_long_is_refused_as_it_is_read():
    ticks = iter(range(0, 10_000, 3))
    assert _refused(_sarif(*[_result()] * 200), "sarif", clock=lambda: float(next(ticks))) == "report_too_slow"


def test_an_xml_file_that_declares_something_of_its_own_is_refused_and_nothing_it_names_is_opened(monkeypatch):
    def opened(*_args, **_kwargs):
        raise AssertionError("an address in a report was opened")

    monkeypatch.setattr(socket, "socket", opened)
    grows = NMAP.replace(b"<!DOCTYPE nmaprun>", b'<!DOCTYPE nmaprun [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]>')
    assert _refused(grows, "nmap") == "report_not_readable"
    named = NMAP.replace(b"<!DOCTYPE nmaprun>", b'<!DOCTYPE nmaprun SYSTEM "http://127.0.0.1/x.dtd">')
    assert len(of.read_report(named, "nmap").lines) == 4


def test_a_text_that_hides_or_turns_or_breaks_a_line_is_one_plain_line():
    raw = _sarif(_result(text="one\r\ntwo\u202e\u200b\x00\ud800 <script>alert(1)</script>"))
    [line] = of.read_report(raw, "sarif").lines
    assert line["says"] == "one two <script>alert(1)</script>", "kept as text: whoever shows it escapes it"
    [long] = of.read_report(_sarif(_result(text="y" * 5_000)), "sarif").lines
    assert (len(long["says"]), long["cut"], line["cut"]) == (of.MAX_SAYS, True, False)


@pytest.mark.parametrize(
    "given, kept",
    [
        ("https://ada" + ":swordfish" + "@shop.example:8443/a/b?token=swordfish#swordfish", "shop.example:8443/a/b"),
        ("file:///home/swordfish/work/shop/src/pay.py", ".../shop/src/pay.py"),
        ("/home/swordfish/work/shop/src/pay.py", ".../shop/src/pay.py"),
        ("C:\\Users\\swordfish\\shop\\src\\pay.py", ".../shop/src/pay.py"),
        ("ada:swordfish@shop.example/a", ""),
        ("http://[bad/", ""),
        ("src/pay.py?swordfish", "src/pay.py"),
        (7, ""),
    ],
)
def test_a_place_holds_no_login_no_query_and_no_name_of_a_machine_s_user(given, kept):
    assert of.place(given) == kept


# --------------------------------------------------------------------- recorded and read


@pytest.fixture
def people(db):
    make = get_user_model().objects.create_user
    return {"ada": make("ada", password=None, role="admin"), "vic": make("vic", password=None, role="viewer")}


@pytest.fixture
def deployment(people):
    return Deployment.objects.create(name=f"target:{HOST}", owner=people["vic"])


def _client(user) -> APIClient:
    client = APIClient()
    client.force_authenticate(user)
    return client


def _url(deployment, report=None) -> str:
    base = f"/api/assurance/deployments/{deployment.uuid}/outside-reports/"
    return base if report is None else f"{base}{report}/"


def _post(user, deployment, raw=REPORT, form="sarif", **more):
    return _client(user).post(
        _url(deployment), {"format": form, "file": SimpleUploadedFile("r.json", raw), **more}, format="multipart")


def _recorded(people, deployment, **over) -> str:
    answer = _post(people["ada"], deployment, **over)
    assert answer.status_code == 201, answer.content
    return answer.json()["outside_report"]["uuid"]


def _lines(people, deployment, report, query="") -> dict:
    return _client(people["vic"]).get(_url(deployment, report) + query).json()


def _own_finding(deployment, source="engine_scan", **over) -> Finding:
    values = {"fingerprint": "ours", "finding_type": "sqli", "title": "SQL injection", "severity": "high", **over}
    finding = Finding.objects.create(deployment=deployment, **values)
    Evidence.objects.create(finding=finding, classification="partially_verified", source=source)
    return finding


def _scan(target=f"https://{HOST}/", state="performed", **over) -> PentestScan:
    response = {"findings": [], "coverage": {"checks": [{"check": "sql_injection", "state": state}]}}
    return PentestScan.objects.create(
        **{"target_url": target, "status": PentestScan.STATUS_COMPLETED, "engine_response": response, **over})


def _examine(people, deployment, report, line, result, evidence):
    return _client(people["ada"]).post(
        _url(deployment, report), {"line": line, "result": result, "evidence": evidence}, format="json")


def _finding_named(finding) -> list[dict]:
    return [{"kind": "finding", "ref": str(finding.uuid)}]


def _check_named(scan, check="sql_injection") -> list[dict]:
    return [{"kind": "scan_check", "ref": str(scan.uuid), "check": check}]


def test_every_line_reads_not_examined_until_a_test_of_ours_is_named(people, deployment):
    report = _recorded(people, deployment)
    page = _lines(people, deployment, report)
    assert (page["lines"], page["confirmed"], page["not_confirmed"], page["not_examined"]) == (3, 0, 0, 3)
    assert page["claims"] == {"found": 2, "not_found": 1, "not_sure": 0, "step": 0} and page["basis"] == "reported"
    first, _second, passed = page["returned_lines"]
    assert first["said"] == "Semgrep OSS reports this. Nobody here has examined it, and that is not a pass."
    assert passed["standing"] == "not_examined" and "is not a pass" in passed["said"]
    [listed] = _client(people["vic"]).get(_url(deployment)).json()["outside_reports"]
    assert (listed["uuid"], listed["not_examined"], "returned_lines" in listed) == (report, 3, False)
    assert not Finding.objects.exists(), "a tool's line is no finding here"


def test_a_line_is_confirmed_by_a_finding_our_own_test_made_and_not_confirmed_by_a_check_that_ran(people, deployment):
    report, finding, scan = _recorded(people, deployment), _own_finding(deployment), _scan()
    assert _examine(people, deployment, report, 1, "confirmed", _finding_named(finding)).status_code == 201
    second = _examine(people, deployment, report, 2, "not_confirmed", _check_named(scan))
    head = second.json()["outside_report"]
    assert (head["confirmed"], head["not_confirmed"], head["not_examined"]) == (1, 1, 1)
    first, looked, _passed = _lines(people, deployment, report)["returned_lines"]
    assert first["standing"] == "confirmed" and first["said"].endswith("One of our own tests found it too.")
    [named] = first["examination"]["evidence"]
    assert (named["title"], named["evidence_class"]) == ("SQL injection", "partially_verified")
    assert looked["standing"] == "not_confirmed" and looked["said"].endswith("looked for it and did not find it.")
    asked = _lines(people, deployment, report, "?standing=confirmed")
    assert [line["line"] for line in asked["returned_lines"]] == [1] and asked["asked_for"] == 1


def test_a_line_reads_not_examined_again_once_the_test_named_for_it_no_longer_stands(people, deployment):
    report, finding, scan = _recorded(people, deployment), _own_finding(deployment), _scan()
    _examine(people, deployment, report, 1, "confirmed", _finding_named(finding))
    _examine(people, deployment, report, 2, "not_confirmed", _check_named(scan))
    Finding.objects.filter(pk=finding.pk).update(status=Finding.Status.FALSE_POSITIVE)
    scan.delete()
    page = _lines(people, deployment, report)
    assert (page["confirmed"], page["not_confirmed"], page["not_examined"]) == (0, 0, 3)
    assert reports.NO_LONGER in page["returned_lines"][0]["said"]
    assert page["returned_lines"][0]["examination"]["result"] == "confirmed", "what was recorded is still shown"


def test_the_latest_examination_of_a_line_is_the_one_read(people, deployment):
    report, finding, scan = _recorded(people, deployment), _own_finding(deployment), _scan()
    _examine(people, deployment, report, 1, "not_confirmed", _check_named(scan))
    _examine(people, deployment, report, 1, "confirmed", _finding_named(finding))
    assert _lines(people, deployment, report)["returned_lines"][0]["standing"] == "confirmed"
    assert LineExamination.objects.count() == 2


def test_no_line_is_examined_by_a_record_that_is_no_test_of_ours(people, deployment):
    report = _recorded(people, deployment)
    elsewhere = Deployment.objects.create(name="target:other.example", owner=people["vic"])
    typed = Finding.objects.create(deployment=deployment, fingerprint="typed", finding_type="x", title="x", severity="low")
    cases = [
        ("confirmed", _finding_named(typed)),
        ("confirmed", _finding_named(_own_finding(deployment, source="vendor_doc", fingerprint="vendor"))),
        ("confirmed", _finding_named(_own_finding(elsewhere))),
        ("not_confirmed", _check_named(_scan(state="not_performed"))),
        ("not_confirmed", _check_named(_scan(), check="tls")),
        ("not_confirmed", _check_named(_scan(status=PentestScan.STATUS_STOPPED))),
        ("not_confirmed", _check_named(_scan(target="https://other.example/"))),
    ]
    for result, evidence in cases:
        answer = _examine(people, deployment, report, 1, result, evidence)
        assert (answer.status_code, answer.json()["code"]) == (400, "evidence_unknown"), (result, evidence)
    swapped = _examine(people, deployment, report, 1, "confirmed", _check_named(_scan()))
    assert swapped.json()["code"] == "malformed"
    assert not LineExamination.objects.exists()


def test_a_line_where_the_tool_found_nothing_has_nothing_to_confirm(people, deployment):
    report = _recorded(people, deployment)
    answer = _examine(people, deployment, report, 3, "not_confirmed", _check_named(_scan()))
    assert (answer.status_code, answer.json()["code"]) == (409, "nothing_claimed")
    assert _examine(people, deployment, report, 9, "confirmed", []).json()["code"] == "line_unknown"


def test_a_finding_of_ours_that_shares_a_weakness_or_a_place_is_pointed_at_and_confirms_nothing(people, deployment):
    report = _recorded(people, deployment)
    ours = _own_finding(deployment, location="src/pay.py:3", control_mapping={"cwe": ["CWE-89"]})
    first, second, _ = _lines(people, deployment, report)["returned_lines"]
    assert first["alike"] == [{"finding": str(ours.uuid), "title": "SQL injection", "because": "names CWE-89 too"}]
    assert second["alike"][0]["because"] == "names CWE-89 too and is at the same place"
    assert first["standing"] == second["standing"] == "not_examined"


def test_only_an_admin_records_and_nobody_reads_another_s(people, deployment):
    assert _post(people["vic"], deployment).status_code == 403
    report = _recorded(people, deployment)
    stranger = get_user_model().objects.create_user("sam", password=None, role="viewer")
    assert _client(stranger).get(_url(deployment)).status_code == 404
    assert _client(stranger).get(_url(deployment, report)).status_code == 404
    elsewhere = Deployment.objects.create(name="other", owner=people["vic"])
    assert _client(people["vic"]).get(_url(elsewhere, report)).status_code == 404


def test_a_refused_file_records_nothing_and_is_not_quoted(people, deployment, monkeypatch):
    refused = _post(people["ada"], deployment, raw=b"swordfish")
    assert (refused.status_code, refused.json()["code"], refused.json()["recorded"]) == (400, "report_not_readable", False)
    assert b"swordfish" not in refused.content
    assert _post(people["ada"], deployment, extra="x").json()["code"] == "malformed"
    monkeypatch.setattr(of, "MAX_BYTES", 100)
    assert _post(people["ada"], deployment).status_code == 413, "a file over the bound, whatever its length was said to be"
    monkeypatch.setattr(api, "FORM_BYTES", 0)
    monkeypatch.setattr(reports, "record", None)
    assert _post(people["ada"], deployment).status_code == 413, "refused on its declared length, with nothing read"
    assert not OutsideReport.objects.exists()


def test_one_file_is_recorded_once(people, deployment):
    _recorded(people, deployment)
    again = _post(people["ada"], deployment)
    assert (again.status_code, again.json()["code"]) == (409, "already_recorded")


def test_a_credential_a_tool_printed_is_taken_out_before_it_is_kept(people, deployment):
    planted = "hunter2" + "-planted"
    report = _recorded(people, deployment, raw=_sarif(_result(text=f"found password={planted} in the page")))
    assert planted not in json.dumps(OutsideReport.objects.get(uuid=report).lines)


def test_a_report_whose_row_was_changed_reads_as_unreadable_never_as_empty(people, deployment):
    report = _recorded(people, deployment)
    row = OutsideReport.objects.get(uuid=report)
    OutsideReport._base_manager.filter(pk=row.pk).update(lines=[])
    page = _lines(people, deployment, report)
    assert (page["readable"], page["lines"], page["not_examined"]) == (False, None, None)
    _examine(people, deployment, report, 1, "confirmed", _finding_named(_own_finding(deployment)))
    assert _lines(people, deployment, report)["confirmed"] is None, "naming a test for a line of it changes nothing"


def test_a_line_is_examined_without_reading_the_others(people, deployment):
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    report, finding = _recorded(people, deployment), _own_finding(deployment)
    with CaptureQueriesContext(connection) as asked:
        assert _examine(people, deployment, report, 1, "confirmed", _finding_named(finding)).status_code == 201
    assert not any('"assurance_outsidereport"."lines"' in query["sql"] for query in asked)


def test_lines_are_served_a_page_at_a_time(people, deployment, monkeypatch):
    monkeypatch.setattr(api, "LINES_PAGE_SIZE", 2)
    report = _recorded(people, deployment)
    first, last = _lines(people, deployment, report), _lines(people, deployment, report, "?offset=2")
    assert (len(first["returned_lines"]), first["truncated"], len(last["returned_lines"]), last["truncated"]) == (2, True, 1, False)
    bad = _client(people["vic"]).get(_url(deployment, report) + "?standing=passed")
    assert bad.status_code == 400
