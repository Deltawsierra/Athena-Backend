"""A scan's findings leave as a SARIF 2.1.0 log that says how well each is known.

The log is held to the schema OASIS publishes (``tests/fixtures/sarif``, an unmodified copy with
its notices beside it), read here by the few words of JSON Schema it uses: a word this reader does
not know fails the test. What a schema cannot say is asked by hand, each with its section.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.ingest import ingest_scan
from assurance.models import EvidenceClass, Finding
from pentest.models import Engagement, PentestScan

pytestmark = pytest.mark.django_db

User = get_user_model()
SCHEMA_FILE = Path(__file__).parent / "fixtures" / "sarif" / "sarif-schema-2.1.0.json"
#: Of the file as OASIS serves it: the licence lets it be copied, not changed.
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
SCHEMA = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
_SAYS_NOTHING = {"$schema", "id", "title", "description", "default", "definitions", "format"}
_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "number": (int, float),
          "null": type(None)}

CHECKS = [{"check": "sql_injection", "state": "performed"}, {"check": "csrf", "state": "performed"}]
PROVEN = {
    "type": "sql_injection", "severity": "critical", "exploit_like": True, "confidence": 0.9, "cvss_score": 9.8,
    "details": "SQL injection via 'q' on https://app.example/search", "payload": "' OR 1=1 --",
    "explanation": "Anyone can read the database.", "signature_recommendation": "Use bound parameters.",
    "evidence": {"endpoint": "https://app.example/search?q=1", "parameter": "q"},
    "proof": {"method": "GET", "page": "https://app.example/search?q=%27"},
}
SIGN = {"type": "xss", "severity": "high", "tier": "confirmed", "message": "Possible reflected input",
        "evidence": {"url": "https://app.example/", "param": "name"}}
NOTE = {"type": "missing_header", "severity": "info", "message": "No Referrer-Policy"}


def _wrong(value, schema, at="$"):
    """Every place of ``value`` that ``schema`` refuses."""
    if "$ref" in schema:
        return _wrong(value, SCHEMA["definitions"][schema["$ref"].removeprefix("#/definitions/")], at)
    found = []
    for word, asked in schema.items():
        if word in _SAYS_NOTHING:
            continue
        if word == "type":
            names = asked if isinstance(asked, list) else [asked]
            fits = [n for n in names if isinstance(value, _TYPES[n]) and (n == "boolean" or not isinstance(value, bool))]
            bad = not fits
        elif word == "enum":
            bad = value not in asked
        elif word == "pattern":
            bad = isinstance(value, str) and not re.search(asked, value)
        elif word == "minimum":
            bad = isinstance(value, (int, float)) and value < asked
        elif word == "maximum":
            bad = isinstance(value, (int, float)) and value > asked
        elif word == "minItems":
            bad = isinstance(value, list) and len(value) < asked
        elif word == "uniqueItems":
            bad = asked and isinstance(value, list) and len({json.dumps(v, sort_keys=True) for v in value}) < len(value)
        elif word == "required":
            bad = isinstance(value, dict) and not set(asked) <= set(value)
        elif word in ("anyOf", "oneOf"):
            fit = sum(1 for one in asked if not _wrong(value, one, at))
            bad = fit < 1 or (word == "oneOf" and fit > 1)
        elif word == "properties":
            bad = False
            if isinstance(value, dict):
                for name in asked.keys() & value.keys():
                    found += _wrong(value[name], asked[name], f"{at}.{name}")
        elif word == "additionalProperties":
            more = value.keys() - schema.get("properties", {}).keys() if isinstance(value, dict) else ()
            bad = asked is False and bool(more)
            if isinstance(asked, dict):
                for name in more:
                    found += _wrong(value[name], asked, f"{at}.{name}")
        elif word == "items":
            bad = False
            for i, one in enumerate(value if isinstance(value, list) else ()):
                found += _wrong(one, asked, f"{at}[{i}]")
        else:
            raise AssertionError(f"the schema asks {word!r}, which this reader does not know")
        if bad:
            found.append(f"{at}: {word}")
    return found


def _user(role="analyst"):
    return User.objects.create_user(username=f"u-{uuid.uuid4().hex[:10]}", password=None, role=role)


def _scan(owner, rows, *, engagement=None, **more):
    answer = {"results": rows, **({"coverage": {"checks": more.pop("checks")}} if "checks" in more else {})}
    return PentestScan.objects.create(**{
        "user": owner, "engagement": engagement, "target_url": "https://app.example/", "consent": True,
        "status": PentestScan.STATUS_COMPLETED, "engine_response": answer, **more})


def _get(user, scan):
    client = APIClient()
    client.force_authenticate(user=user)
    return client.get(f"/api/pentest/scans/{scan.uuid}/sarif/")


def _run(user, scan) -> dict:
    """The one run of the log as it is downloaded, once it holds to the schema and the standard."""
    answer = _get(user, scan)
    assert answer.status_code == 200, answer.content[:300]
    assert answer["Content-Type"] == "application/sarif+json"
    assert answer["Content-Disposition"] == f'attachment; filename="scan_{scan.uuid}.sarif"'
    log = json.loads(answer.content)
    assert _wrong(log, SCHEMA) == []
    run = log["runs"][0]
    results = run.get("results", [])
    for one in results:
        assert one["kind"] == "fail" or one["level"] == "none"  # 3.27.9, 3.27.10
        assert run["tool"]["driver"]["rules"][one["ruleIndex"]]["id"] == one["ruleId"]  # 3.27.6
        assert all("physicalLocation" not in place for place in one["locations"])
    assert len({"suppressions" in one for one in results}) <= 1  # 3.27.23: all of a run or none
    called = run["invocations"][0]
    if any(n["level"] == "error" for n in called["toolExecutionNotifications"]):  # 3.20.21
        assert called["executionSuccessful"] is False
    return run


def _said(run) -> dict[str, str]:
    return {n["descriptor"]["id"]: n["message"]["text"] for n in run["invocations"][0]["toolExecutionNotifications"]}


def test_the_schema_is_the_one_oasis_publishes_and_this_reader_refuses_by_it():
    assert hashlib.sha256(SCHEMA_FILE.read_bytes()).hexdigest() == SCHEMA_SHA256
    good = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}}]}
    assert _wrong(good, SCHEMA) == []
    assert _wrong({"version": "2.0.0", "runs": [{"tool": {"driver": {}, "more": 1}, "results": [{"kind": "bad"}]}]}, SCHEMA)


def test_seen_suspected_accepted_and_false_stay_apart():
    owner = _user("admin")
    lapsed = {"type": "csrf", "severity": "medium", "message": "No token on the form"}
    carried = {"type": "cors", "severity": "medium", "message": "Any origin is allowed"}
    wrong = {"type": "open_port", "severity": "low", "message": "Port 8080 answers"}
    scan = _scan(owner, [PROVEN, SIGN, NOTE, lapsed, carried, wrong], checks=CHECKS)
    ingest_scan(scan)
    now = timezone.now()
    for kind, status, until in (("cors", "accepted", now + timedelta(days=9)), ("csrf", "accepted", now - timedelta(days=1)),
                                ("open_port", "false_positive", None)):
        Finding.objects.filter(finding_type=kind).update(
            status=status, risk_accepted_until=until, risk_accepted_severity="medium" if until else "")
    run = _run(owner, scan)
    got = {one["ruleId"]: one for one in run["results"]}

    assert {name: (one["kind"], one["level"], one["properties"]["severity"]) for name, one in got.items()} == {
        "sql_injection": ("fail", "error", "critical"), "xss": ("review", "none", "high"),
        "missing_header": ("informational", "none", "info"), "csrf": ("review", "none", "medium"),
        "cors": ("review", "none", "medium"), "open_port": ("review", "none", "low"),
    }
    assert got["xss"]["properties"]["levelIfSeen"] == "error"  # its tier is a score, no proof
    # What was seen is ours to say; how well it is known is the register's, and never "confirmed".
    assert {got[name]["properties"]["standing"] for name in ("sql_injection", "xss")} == {"effect_seen_in_the_answer", "suspected"}
    for name, grade in (("sql_injection", "Partially verified"), ("missing_header", "Configuration verified")):
        row = Finding.objects.get(finding_type=name)
        assert got[name]["properties"]["registerGrade"] == EvidenceClass(row.evidence_class).label == grade
    assert "confirmed" not in json.dumps(run).lower()
    assert got["sql_injection"]["webRequest"] == {"method": "GET", "target": "https://app.example/search?q=•••"}
    assert {name for name, one in got.items() if one["suppressions"]} == {"cors", "open_port"}
    assert "accepted the risk until" in got["cors"]["suppressions"][0]["justification"]
    assert "does not stand" in got["csrf"]["properties"]["riskAcceptance"]
    assert "1 accepted as a risk and 1 recorded as a false positive" in _said(run)["results-suppressed"]
    assert run["properties"]["scan"]["id"] == str(scan.uuid) and run["invocations"][0]["executionSuccessful"] is True


def test_only_who_may_read_the_report_gets_the_log_and_no_decision_of_another_s_system():
    owner, other = _user("viewer"), _user("viewer")
    scan = _scan(owner, [SIGN])
    assert APIClient().get(f"/api/pentest/scans/{scan.uuid}/sarif/").status_code == 401
    assert _get(other, scan).status_code == 404
    for state in (PentestScan.STATUS_PENDING, PentestScan.STATUS_FAILED, PentestScan.STATUS_UNKNOWN):
        assert _get(owner, _scan(owner, [], status=state)).status_code == 409

    # Two accounts scanned one host: its register is the first one's.
    ingest_scan(scan)
    Finding.objects.update(status="false_positive")
    assert _run(owner, scan)["results"][0]["suppressions"]
    run = _run(other, _scan(other, [SIGN]))
    assert "suppressions" not in run["results"][0] and "decisions-not-read" in _said(run)
    assert not {"status", "findingId"} & run["results"][0]["properties"].keys()
    assert run["results"][0]["properties"]["registerGrade"] == "not graded, or not yours to read"
    assert run["properties"]["findings"]["falsePositives"] is None


def test_no_secret_leaves_and_a_finding_s_text_is_only_text():
    owner = _user()
    scan = _scan(
        owner,
        [{"type": "leak](https://evil.example)", "severity": "high",
          "message": "See [here](https://evil.example/{0}) password=hunter2secret",
          "details": "Key AKIAIOSFODNN7EXAMPLE, Authorization: Bearer zzTOPzz9 at https://app.example/a?sid=s3ss10n",  # pragma: allowlist secret
          "payload": "-----BEGIN PRIVATE KEY-----\nMIIabc/def\n-----END PRIVATE KEY-----",  # pragma: allowlist secret
          "evidence": {"url": "https://bob:pw4bob@app.example/a?sid=s3ss10n#frag9", "matched": ["only in the record"]}}],  # pragma: allowlist secret
        target_url="https://bob:pw4bob@app.example/a?token=tok3nvalue",  # pragma: allowlist secret
        checks=[{"check": "leak", "state": "not_performed", "detail": "token=tok3nvalue was refused"}],
    )
    run = _run(owner, scan)
    whole = json.dumps(run, ensure_ascii=False)
    for secret in ("hunter2secret", "AKIAIOSFODNN7EXAMPLE", "zzTOPzz9", "s3ss10n", "MIIabc", "pw4bob", "tok3nvalue", "frag9",  # pragma: allowlist secret
                   "only in the record"):
        assert secret not in whole, secret
    text = run["results"][0]["message"]["text"]
    assert "](" not in text and "{{0}}" in text
    assert "[redacted]" in run["redactionTokens"]


def test_an_empty_log_says_how_much_was_looked_at():
    owner = _user()
    clean = _run(owner, _scan(owner, [], checks=CHECKS))
    assert clean["results"] == [] and clean["properties"]["coverage"]["everyCheckRan"] is True
    assert "Of 2 checks, 2 ran in full" in _said(clean)["coverage"]

    part = _run(owner, _scan(owner, [], checks=[*CHECKS, {"check": "idor", "state": "not_performed", "detail": "No sign-in."}]))
    assert part["properties"]["coverage"]["counts"]["didNotRun"] == 1
    assert _said(part)["check-not-whole"] == "The check idor did not run: No sign-in."

    silent = _run(owner, _scan(owner, []))
    assert silent["properties"]["coverage"]["known"] is False and "says nothing" in _said(silent)["coverage"]

    # No list that can be read is no empty list (3.14.23).
    unread = _run(owner, _scan(owner, ["a row"]))
    assert "results" not in unread and unread["invocations"][0]["executionSuccessful"] is False


def test_a_stopped_scan_says_so():
    owner = _user()
    scan = _scan(owner, [SIGN], status=PentestScan.STATUS_STOPPED, error_message="Stopped on the engine: by the operator")
    run = _run(owner, scan)
    assert run["invocations"][0]["executionSuccessful"] is False and run["properties"]["finished"] is False
    assert "stopped before it finished. Stopped on the engine: by the operator" in _said(run)["scan-stopped"]
    assert run["properties"]["scan"]["status"] == "stopped" and len(run["results"]) == 1
    halted = _run(owner, _scan(owner, [SIGN, {"type": "scan_incomplete", "internal": True}], checks=CHECKS))
    assert halted["invocations"][0]["executionSuccessful"] is False and "scan-not-whole" in _said(halted)


def test_a_finding_keeps_its_fingerprint_from_scan_to_scan():
    owner = _user()
    now = timezone.now()
    first, second = (Engagement.objects.create(
        created_by=owner, name=name, status="running", scope_hosts=["app.example"],
        testing_window_start=now - timedelta(hours=1), testing_window_end=now + timedelta(hours=1)) for name in ("one", "two"))

    def prints(rows, **more):
        return [one["partialFingerprints"]["athenaFinding/v1"] for one in _run(owner, _scan(owner, rows, **more))["results"]]

    sign = {**PROVEN, "exploit_like": False, "details": "Possible SQL injection via 'q'", "severity": "high"}
    other = {**PROVEN, "evidence": {**PROVEN["evidence"], "parameter": "page"}}
    told = {"type": "leak", "severity": "low", "message": "password=first is in the page"}
    before = prints([sign, other, NOTE, told], engagement=first)
    after = prints([NOTE, PROVEN, other, {**told, "message": "password=second is in the page"}], engagement=second,
                   target_url="https://app.example/?token=another1")
    assert before == [after[1], after[2], after[0], after[3]]
    assert len(set(before)) == 4 and all(re.fullmatch("[0-9a-f]{64}", one) for one in before)
