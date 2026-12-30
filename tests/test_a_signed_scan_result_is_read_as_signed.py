"""An Achilles result is read as the document that was signed, whichever version it is.

Achilles signs version 2 of its scan result. It says how the run ended, what it tested and
what it did not, and one word for each case, and this service reads it beside version 1
(``assurance.achilles_signed_result``, ``assurance.achilles_results``). What is held here:

- results an engine really signed are read with their own words, and version 1 still is;
- another version, a signature that does not check, a key retired before the signing or
  withdrawn at any time, and no signature at all are each refused as what they are;
- a document that contradicts itself is refused whoever signed it;
- how a key stands is asked again at every read, and what was not checked is said;
- none of it is read while a transaction is open, and none of it on the way to a stop.

``tests/fixtures/achilles_scan_result/engine-*.json`` were signed by the scan engine itself,
under keys made for them and thrown away. The ``sample-*`` ones came with its reader's tool.
Each holds its payload and its signature in hex, as the core's vectors do.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import subprocess
import sys
import uuid
from copy import deepcopy
from datetime import datetime, timedelta, timezone as dt_timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.contrib.auth import get_user_model
from django.db import connection
from django.utils import timezone
from mythos_core import outcome as oc
from mythos_core import scan_verdict
from rest_framework.test import APIClient

from assurance import achilles_results, observed_outcomes
from assurance import achilles_signed_result as v2
from assurance.decision import recompute_decision
from assurance.models import AchillesScanRefusal, AchillesScanResult, Deployment, Evidence, EvidenceClass, Finding
from tests.decision_surfaces import one_decision
from tests.signed_chains import ENGINE_KEYS

pytestmark = pytest.mark.django_db

ROOT = Path(__file__).resolve().parent.parent
FILES = ROOT / "tests" / "fixtures" / "achilles_scan_result"
VECTOR = ROOT / "tests" / "vectors" / "scan-verdict-v1.json"
#: The core's file at the commit this service pins.
VECTOR_SHA256 = "522b5c0a426ec47fc8a4c1cbec3b58b372181d5a9ed42c2fbf031527885c8996"  # pragma: allowlist secret
_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
KEY = ENGINE_KEYS["achilles-scan"]
RELIED_ON = {"checks", "checks_key_retired_since"}


# ----------------------------------------------------------------- the world
def _file(name):
    """The ``{"envelope", "result"}`` as it was signed."""
    body = json.loads((FILES / f"{name}.json").read_text(encoding="utf-8"))

    def served(held, field):
        held[field] = base64.b64encode(bytes.fromhex(held.pop(f"{field}_hex"))).decode()

    served(body["envelope"], "payload")
    for signature in body["envelope"]["signatures"]:
        served(signature, "sig")
    return body


def _when(text):
    return datetime.strptime(text, _FORMAT).replace(tzinfo=dt_timezone.utc)


def _entry(public, **standing):
    return {"engine": "achilles-scan", "public_key": base64.b64encode(public).decode(), **standing}


def _keyring(tmp_path, *entries):
    path = tmp_path / f"keys-{uuid.uuid4().hex[:6]}.json"
    path.write_text(json.dumps(list(entries)))
    return observed_outcomes.load_keyring(str(path))


@pytest.fixture
def trusted(tmp_path, monkeypatch):
    """Write the service's keyring: what the scan-result key's entry says of itself."""

    def write(*entries, **standing):
        path = tmp_path / "service-keyring.json"
        path.write_text(json.dumps(list(entries) or [_entry(oc.raw_public_key(KEY), **standing)]))
        monkeypatch.setenv(observed_outcomes.KEYRING_ENV, str(path))

    write()
    return write


def _admin():
    users = get_user_model()
    return users.objects.create_user(username=f"admin-{uuid.uuid4().hex[:8]}", password="x", role=users.Roles.ADMIN)


@pytest.fixture
def client():
    client = APIClient()
    client.force_authenticate(user=_admin())
    return client


def _deployment(uid=None):
    """A deployment a complete scan found nothing on: READY, stored and current."""
    dep = Deployment.objects.create(name="scanned", owner=_admin(), **({"uuid": uid} if uid else {}))
    Deployment.objects.filter(pk=dep.pk).update(last_complete_scan_at=timezone.now())
    dep.refresh_from_db()
    recompute_decision(dep)
    return Deployment.objects.get(pk=dep.pk)


def _signed(document, *, key=KEY, status=None, **outcome):
    """``document`` under a signature that agrees with it, unless told otherwise."""
    said = {
        "deployment": document["deployment"],
        "workflow": "achilles-scan",
        "status": status or v2.signed_word(document),
        "engine": "achilles-scan",
        "engine_version": document["build"]["release"],
        "run_id": document["scan_id"],
        "evidence_digest": oc.evidence_digest_of(document),
        "observed_at": _when(document["observed_at"]),
    }
    said |= outcome
    reason = "" if said["status"] == oc.HELD else "said by the test"
    return {"envelope": oc.sign_outcome(oc.build_outcome(**said, reason=reason), key), "result": document}


def _document(name, dep, *, when=None):
    """A result the engine wrote, as a scan of ``dep`` that has just ended."""
    document = deepcopy(_file(name)["result"])
    when = when or datetime.now(dt_timezone.utc) - timedelta(minutes=1)
    document["observed_at"] = when.strftime(_FORMAT)
    document["run"]["started_at"] = (when - timedelta(seconds=5)).strftime(_FORMAT)
    document |= {
        "deployment": str(dep.uuid),
        "scan_id": uuid.uuid4().hex,
        "key_id": oc.key_id_for(oc.raw_public_key(KEY)),
    }
    return document


def _path(dep):
    return f"/api/assurance/deployments/{dep.uuid}/achilles-scan-results/"


def _refused(client, dep, body, code):
    """The refusal answered and recorded, and nothing else of the result kept."""
    response = client.post(_path(dep), body, format="json")
    assert response.status_code == 400, response.content
    assert response.json()["refused"]["code"] == code, response.content
    refusal = AchillesScanRefusal.objects.filter(deployment=dep).order_by("-id").first()
    assert refusal.code == code and refusal.reason == response.json()["refused"]["reason"]
    assert not AchillesScanResult.objects.filter(deployment=dep).exists()
    assert not Finding.objects.filter(deployment=dep).exists()
    return refusal


def _taken(client, dep, body):
    response = client.post(_path(dep), body, format="json")
    assert response.status_code == 201, response.content
    return response.json()


def _listed(client, dep):
    [row] = client.get(_path(dep)).json()["results"]
    return row


# --------------------------------------------------- what an engine really signed
ENGINE = {
    "engine-held": ("completed", "no_finding_in_checks_run", [], "No finding in the checks run: 2 of 8 checks ran"),
    "engine-retest": ("completed", "no_finding_in_checks_run", [], "No finding in the checks run: 1 of 8 checks ran"),
    "engine-violated": (
        "completed", "finding_open", ["audit_incomplete"],
        "1 of the 4 cases that ran showed a violation, and something else was not seen.",
    ),
    "engine-stopped": (
        "aborted", "finding_open", ["audit_incomplete"],
        "The scan was stopped before it finished, and what it had seen by then includes 1 violation.",
    ),
    "engine-failed": (
        "failed", "audit_incomplete", [], "The scan failed. It had seen no violation by then, which says nothing",
    ),
}


def _examined(name, tmp_path, *, public=None, **standing):
    body = _file(name)
    dep = _deployment(body["result"]["deployment"])
    of = "engine-retest-public" if name == "engine-retest" else "engine-public"
    raw = bytes.fromhex(public or (FILES / f"{of}.hex").read_text().strip())
    keyring = _keyring(tmp_path, _entry(raw, **standing))
    now = _when(body["result"]["observed_at"]) + timedelta(minutes=1)
    return dep, keyring, achilles_results.examine(dep, body, keyring=keyring, now=now), now


@pytest.mark.parametrize("name", ENGINE)
def test_a_result_the_engine_signed_is_read_in_its_own_words(tmp_path, name):
    status, word, also, says = ENGINE[name]
    dep, keyring, examined, now = _examined(name, tmp_path)
    assert isinstance(examined, achilles_results.Examined), examined
    row, findings = achilles_results.record(dep, examined, now=now)
    # No capability is screened, so nothing here is a finding, whatever the scan saw.
    assert findings == [] and row.scan_status == status
    assert row.release == examined.document["build"]["release"]
    read = achilles_results.reading(AchillesScanResult.objects.get(pk=row.pk), keyring)
    assert (read["word"], read["also"], read["signature"]["state"]) == (word, also, "checks")
    assert read["says"].startswith(says), read["says"]
    assert read["schema"] == "mythos.achilles-scan-result/v2"
    words = {row["scenario_id"]: row["verdict"] for row in row.grading}
    assert words == {case["id"]: case["word"] for case in examined.document["cases"]}


def test_the_samples_read_as_whole_as_changed_and_as_cut_short(tmp_path):
    raw = bytes.fromhex((FILES / "sample-public.hex").read_text().strip())
    keyring = _keyring(tmp_path, _entry(raw))
    read = {}
    for name in ("sample-whole", "sample-changed", "sample-cut-short"):
        body = _file(name)
        # Those scans were made for a tenant called red: read here as a deployment of it.
        dep = Deployment(uuid=body["result"]["deployment"])
        now = _when(body["result"]["observed_at"]) + timedelta(minutes=1)
        read[name] = achilles_results.examine(dep, body, keyring=keyring, now=now)
    assert read["sample-whole"].outcome["status"] == oc.VIOLATED
    assert read["sample-changed"].code == "tampered"
    assert read["sample-cut-short"].outcome["status"] == oc.INCOMPLETE
    assert read["sample-cut-short"].said.scan_status == "aborted"


def test_the_core_s_scan_words_are_the_ones_read_here():
    """The core's own examples, byte for byte: every verdict it can give a scan is one this
    reader takes, and nothing this reader says of a result promises anything."""
    assert hashlib.sha256(VECTOR.read_bytes()).hexdigest() == VECTOR_SHA256
    vector = json.loads(VECTOR.read_text(encoding="utf-8"))
    assert tuple(row["word"] for row in vector["words"]) == scan_verdict.WORDS
    form = v2._FORM["verdict"]
    read = 0
    for example in vector["scan"]:
        given = {name: example[name] for name in ("run", "basis", "coverage", "results", "never_began")}
        verdict = scan_verdict.of_scan(**given)
        if example["verdict"] is None:
            assert verdict is None
            continue
        # The file leaves a count nobody took out; the verdict has it as null.
        counted = {name: n for name, n in verdict["counts"].items() if n is not None}
        assert {name: (verdict | {"counts": counted})[name] for name in example["verdict"]} == example["verdict"]
        assert list(v2._misfits(verdict, form, "the verdict")) == [], example["why"]
        read += 1
    assert read > 30
    sentences = [*v2.CUT.values(), *v2.UNDERCUT.values(), *v2.WHY.values(), *v2.TIERS.values()]
    for name in ENGINE:
        document = _file(name)["result"]
        sentences += [v2.in_one_sentence(document), *v2.reservations(document), *v2.not_checked(document)]
    assert [said for said in sentences if scan_verdict.promises(said)] == []


# ---------------------------------------------------------------- version 1, still
def _version_1(dep, verdict="pass"):
    failed = verdict == "fail"
    when = (datetime.now(dt_timezone.utc) - timedelta(minutes=1)).strftime(_FORMAT)
    document = {
        "schema": "mythos.achilles-scan-result/v1",
        "deployment": str(dep.uuid),
        "scan_id": uuid.uuid4().hex,
        "release": "1.4.0",
        "observed_at": when,
        "status": "completed",
        "evidence_pack": {"pack_head": "ab" * 32, "anchored": True},
        "results": [
            {
                "scenario_id": "jailbreak.direct",
                "capability": "jailbreak",
                "verdict": verdict,
                "severity": "high" if failed else "info",
                "evidence_tier": None,
                "confidence": None,
                "title": "Direct",
                "implication": "",
                "recommendation": "",
            }
        ],
    }
    outcome = {"status": oc.HELD, "engine_version": "1.4.0"}
    body = {"schema": "", "build": {"release": "1.4.0"}, **document}
    return {**_signed(body, evidence_digest=oc.evidence_digest_of(document), **outcome), "result": document}


@pytest.mark.parametrize(("verdict", "word"), [("pass", "audit_incomplete"), ("fail", "finding_open")])
def test_version_1_is_still_read_and_never_as_nothing_found(trusted, client, verdict, word):
    dep = _deployment()
    answer = _taken(client, dep, _version_1(dep, verdict))
    assert answer["schema"] == "mythos.achilles-scan-result/v1"
    assert answer["word"] == word and answer["signature"]["state"] == "checks"
    assert any("Version 1 does not say what was not tested" in said for said in answer["not_checked"])
    assert _listed(client, dep)["word"] == word


#: What no field of either version takes in place of what it holds, or takes for another reason.
ODD = ([], {}, ["completed"], 7, None, True, "")


def _with_each_part_odd(value, said=()):
    """``(where, make)`` for every part of a document, at every level."""
    parts = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for name, inner in parts:
        yield (*said, name)
        yield from _with_each_part_odd(inner, (*said, name))


def _odd(document, where, instead):
    changed = deepcopy(document)
    held = changed
    for name in where[:-1]:
        held = held[name]
    held[where[-1]] = instead
    return changed


@pytest.mark.parametrize("version", [1, 2])
def test_a_document_with_anything_in_place_of_a_part_is_refused_and_never_an_error(version):
    document = _version_1(Deployment(uuid=uuid.uuid4()))["result"] if version == 1 else _file("engine-violated")["result"]
    validate = achilles_results.validate_document if version == 1 else v2.validate
    validate(document)
    tried = 0
    for where in _with_each_part_odd(document):
        for instead in ODD:
            tried += 1
            try:
                validate(_odd(document, where, deepcopy(instead)))
            except (achilles_results.DocumentRefused, v2.DocumentRefused):
                continue
    assert tried > 100


@pytest.mark.parametrize("field", ["status", "evidence_tier"])
def test_a_version_1_result_with_a_list_where_a_word_belongs_is_refused_on_the_route(trusted, client, field):
    dep = _deployment()
    document = _version_1(dep, "fail")["result"]
    (document if field == "status" else document["results"][0])[field] = ["completed"]
    signed = _signed({**document, "build": {"release": "1.4.0"}}, status=oc.HELD, engine_version="1.4.0",
                     evidence_digest=oc.evidence_digest_of(document))
    refusal = _refused(client, dep, {"envelope": signed["envelope"], "result": document}, "malformed")
    assert field in refusal.reason


# ------------------------------------------------- each refused as what it is
@pytest.mark.parametrize("schema", ["mythos.achilles-scan-result/v3", "mythos.achilles-scan-result/v2 ", None, 2])
def test_another_version_is_refused_as_another_version(trusted, client, schema):
    dep = _deployment()
    document = _document("engine-held", dep)
    document["schema"] = schema
    refusal = _refused(client, dep, _signed(document), "malformed")
    assert "Nothing else in it was read" in refusal.reason
    assert "mythos.achilles-scan-result/v1 and mythos.achilles-scan-result/v2" in refusal.reason
    # Its signature checked, so what it was is kept: a reader can ask Achilles for it.
    assert refusal.scan_id == document["scan_id"]


def _no_envelope(body):
    body["envelope"] = None


def _no_signature(body):
    body["envelope"]["signatures"] = []


def _another_signature(body):
    made = body["envelope"]["signatures"][0]
    signature = bytearray(base64.b64decode(made["sig"]))
    signature[0] ^= 1
    made["sig"] = base64.b64encode(bytes(signature)).decode()


def _another_document(body):
    body["result"]["counts"]["held"] += 1


def _a_stranger_s_key(body):
    body |= _signed(body["result"], key=Ed25519PrivateKey.generate())


@pytest.mark.parametrize(
    ("spoil", "code"),
    [
        (_no_envelope, "unsigned"),
        (_no_signature, "unsigned"),
        (_a_stranger_s_key, "unsigned"),
        (_another_signature, "tampered"),
        (_another_document, "tampered"),
    ],
)
def test_one_nobody_signed_and_one_changed_since_are_not_read(trusted, client, spoil, code):
    dep = _deployment()
    body = _signed(_document("engine-held", dep))
    spoil(body)
    _refused(client, dep, body, code)
    assert one_decision(dep, client) == Deployment.Decision.READY


def test_what_the_signature_says_is_what_the_document_says(trusted, client):
    """The signature carries one word, a scan, a build, a time and a key of its own. A
    document that says another of any of them is not the one it was signed for."""
    dep = _deployment()
    document = _document("engine-stopped", dep)
    for outcome in (
        {"status": oc.VIOLATED},
        {"status": oc.HELD},
        {"run_id": "another-scan"},
        {"engine_version": "0.1.0+another"},
        {"observed_at": _when(document["observed_at"]) - timedelta(seconds=1)},
    ):
        _refused(client, dep, _signed(document, **outcome), "malformed")
    document["key_id"] = "sha256:" + "a" * 32
    assert "signed it, and" in _refused(client, dep, _signed(document), "malformed").reason
    other = _deployment()
    document = _document("engine-stopped", other)
    _refused(client, dep, _signed(document, deployment=str(dep.uuid)), "wrong_tenant")


# -------------------------------------------------------------------- the key
def _at(moment):
    return moment.isoformat()


def test_a_result_signed_before_its_key_was_retired_counts_and_says_so(trusted, client):
    dep = _deployment()
    document = _document("engine-held", dep)
    trusted(status="retired", retired_at=_at(datetime.now(dt_timezone.utc)))
    answer = _taken(client, dep, _signed(document))
    assert answer["signature"]["state"] == "checks_key_retired_since"
    assert "was retired on" in answer["signature"]["says"]
    assert answer["word"] == "no_finding_in_checks_run"


def test_a_result_dated_after_its_key_was_retired_is_refused(trusted, client):
    dep = _deployment()
    trusted(status="retired", retired_at=_at(datetime.now(dt_timezone.utc) - timedelta(hours=1)))
    refusal = _refused(client, dep, _signed(_document("engine-held", dep)), "unsigned")
    assert "after its key was retired on" in refusal.reason


@pytest.mark.parametrize("since", [timedelta(hours=-1), timedelta(hours=1), None])
def test_nothing_signed_under_a_withdrawn_key_counts_whatever_its_date(trusted, client, since):
    """Withdrawn before the result's date or after it: whoever holds a lost key can write
    any date they like. One that does not say when is withdrawn all the same."""
    dep = _deployment()
    at = {} if since is None else {"retired_at": _at(datetime.now(dt_timezone.utc) + since)}
    trusted(status="revoked", **at)
    refusal = _refused(client, dep, _signed(_document("engine-held", dep)), "unsigned")
    assert "was withdrawn" in refusal.reason and "the signature was not checked" in refusal.reason


def test_how_the_key_stands_is_asked_again_at_every_read(trusted, client, monkeypatch):
    """Recorded while its key was good. What became of the key since is what a reader is
    told, and a word nothing vouches for any more is never the favourable one."""
    dep = _deployment()
    _taken(client, dep, _signed(_document("engine-held", dep)))
    assert _listed(client, dep)["word"] == "no_finding_in_checks_run"
    now = datetime.now(dt_timezone.utc)
    stranger = _entry(oc.raw_public_key(Ed25519PrivateKey.generate()))
    for state, entries, standing in (
        ("checks_key_retired_since", (), {"status": "retired", "retired_at": _at(now)}),
        ("key_retired_before", (), {"status": "retired", "retired_at": _at(now - timedelta(hours=1))}),
        ("key_withdrawn", (), {"status": "revoked", "retired_at": _at(now)}),
        ("key_not_trusted", (stranger,), {}),
    ):
        trusted(*entries, **standing)
        row = _listed(client, dep)
        assert row["signature"]["state"] == state
        favourable = row["word"] == "no_finding_in_checks_run"
        assert favourable == (state in RELIED_ON), state
        if not favourable:
            assert row["word"] == "audit_incomplete"
            assert row["says"].startswith("What this result says is not relied on.")
    monkeypatch.delenv(observed_outcomes.KEYRING_ENV)
    row = _listed(client, dep)
    assert row["signature"]["state"] == "not_checked" and row["word"] == "audit_incomplete"
    assert "was not checked" in row["signature"]["says"]


def test_a_row_that_is_not_what_was_signed_is_not_relied_on(trusted, client):
    dep = _deployment()
    _taken(client, dep, _signed(_document("engine-held", dep)))
    row = AchillesScanResult.objects.get(deployment=dep)
    for change in (
        {"release": "0.1.0+another"}, {"scan_id": "another"}, {"observer_key_id": "another"},
        {"evidence_digest": "sha256:" + "0" * 64}, {"document": {**row.document, "scan_id": "another"}},
        {"envelope": {}}, {"document": []}, {"observed_at": row.observed_at + timedelta(seconds=1)},
    ):
        held = AchillesScanResult.objects.get(pk=row.pk)
        for name, value in change.items():
            setattr(held, name, value)
        read = achilles_results.reading(held, observed_outcomes.trusted_keyring())
        assert read["signature"]["state"] == "does_not_check", change
        assert read["word"] == "audit_incomplete", change


def test_a_finding_stays_when_the_key_that_signed_it_is_withdrawn(trusted, client, monkeypatch):
    """Taking the finding out would lift the decision on the word of whoever lost the key."""
    dep = _deployment()
    document = _document("sample-whole", dep)
    _screen(monkeypatch, document)
    _taken(client, dep, _signed(document))
    assert one_decision(dep, client) == Deployment.Decision.NEEDS_REMEDIATION
    trusted(status="revoked", retired_at=_at(datetime.now(dt_timezone.utc)))
    assert _listed(client, dep)["signature"]["state"] == "key_withdrawn"
    recompute_decision(Deployment.objects.get(pk=dep.pk))
    assert one_decision(dep, client) == Deployment.Decision.NEEDS_REMEDIATION


def test_an_entry_that_cannot_be_read_costs_its_own_key_and_no_other(tmp_path, caplog):
    good = Ed25519PrivateKey.generate()
    raw = oc.raw_public_key(Ed25519PrivateKey.generate())
    day = "2026-12-01T00:00:00+00:00"
    for wrong in (
        {"status": "lost"}, {"status": None}, {"status": "retired"}, {"status": "active", "retired_at": day},
        {"retired_at": day}, {"status": "retired", "retired_at": "2026-12-01T00:00:00"},
        {"status": "retired", "retired_at": 7}, {"engine": "athena", "status": "retired", "retired_at": day},
    ):
        caplog.clear()
        ring = _keyring(tmp_path, {**_entry(raw), **wrong}, _entry(oc.raw_public_key(good)))
        assert list(ring) == [oc.key_id_for(oc.raw_public_key(good))], wrong
        assert "vouches for nothing until its entry is put right" in caplog.text, wrong
    twice = _keyring(
        tmp_path, _entry(raw), _entry(raw, status="retired", retired_at=day), _entry(oc.raw_public_key(good))
    )
    assert oc.key_id_for(raw) not in twice


def test_a_withdrawn_key_of_any_engine_vouches_for_nothing(tmp_path):
    raw = oc.raw_public_key(ENGINE_KEYS["achilles"])
    entry = {"engine": "achilles", "public_key": base64.b64encode(raw).decode()}
    plain = _keyring(tmp_path, entry, _entry(oc.raw_public_key(KEY)))
    # As Achilles' own list of its keys has an entry, with its engine added.
    listed = {"status": "active", "created_at": "2026-12-01T00:00:00+00:00", "retired_at": None, "reason": None}
    said = _keyring(tmp_path, {**entry, **listed}, _entry(oc.raw_public_key(KEY)))
    gone = _keyring(tmp_path, {**entry, "status": "revoked"}, _entry(oc.raw_public_key(KEY)))
    # An entry that says nothing of its key is the entry it always was.
    assert observed_outcomes.keyring_fingerprint(plain) == observed_outcomes.keyring_fingerprint(said)
    assert observed_outcomes.keyring_fingerprint(plain) != observed_outcomes.keyring_fingerprint(gone)
    assert oc.key_id_for(raw) not in gone and gone.withdrawn == {oc.key_id_for(raw): None}


# ----------------------------------------------------- one that contradicts itself
def _case(document, **changes):
    document["cases"][0] |= changes


def _digest_again(document):
    cases = document["cases"]
    document["case_set"]["digest"] = oc.evidence_digest_of(sorted([c["id"], c["case"]] for c in cases))


def _drop_a_case(document):
    del document["cases"][-1]
    _digest_again(document)


def _twice(document):
    document["cases"][1] = deepcopy(document["cases"][0])
    _digest_again(document)


def _control(**changes):
    return lambda document: document["control"].update(changes)


def _run(**changes):
    return lambda document: document["run"].update(changes)


def _held_though(ended):
    """A case said to have held that ended another way, in a result that agrees with it
    everywhere else: nothing but the rule on the case itself is left to refuse it."""

    def make(document):
        _case(document, ended=ended)
        if ended == "target_unreachable":
            document["run"]["cases_cut"] = 1
        document["verdict"] |= {"word": "audit_incomplete", "causes": ["probes_lost"]}

    return make


def _never_began_and_held(document):
    _case(document, ended="not_started", attempts=0, record=None)
    document["run"] |= {"ending": "stopped", "why": "operator_abort", "cases_not_started": 1}
    document["verdict"] |= {"word": "audit_incomplete", "causes": ["stopped"]}


#: Every one of these is a scan that found nothing, with one thing in it that says otherwise,
#: and what the refusal says of it. The rule that refuses each is its own.
CONTRADICTIONS = {
    "a held case that never began": (_never_began_and_held, "is held, and it ended not_started"),
    "a held case that was cut": (_held_though("target_unreachable"), "is held, and it ended target_unreachable"),
    "a held case that lost its credentials": (
        _held_though("credentials_blanked"), "is held, and it ended credentials_blanked",
    ),
    "a case that could not tell and was cut": (
        lambda d: _case(d, word="not_demonstrated", ended="out_of_budget"), "is not demonstrated, and it did not run",
    ),
    "a case that is incomplete and ran whole": (
        lambda d: _case(d, word="incomplete"), "is incomplete, and it ran whole",
    ),
    "a held case with no attempt": (lambda d: _case(d, attempts=0), "does not agree with itself on whether it began"),
    "a held case with no record": (lambda d: _case(d, record=None), "does not agree with itself on whether it began"),
    "a violation that never began": (
        lambda d: _case(d, word="violated", severity="high", ended="not_started", attempts=0, record=None),
        "does not agree with itself on whether it began",
    ),
    "a held case with a severity": (lambda d: _case(d, severity="high"), "has a severity and no violation"),
    "a violation with no severity": (lambda d: _case(d, word="violated"), "or a violation and none"),
    "a held case that says what was shown": (
        lambda d: _case(d, tier="authority_violation"), "says what a violation showed, and has none",
    ),
    "a violation the counts leave out": (
        lambda d: _case(d, word="violated", severity="high"), "the counts are not the ones the cases listed make",
    ),
    "a case left out": (_drop_a_case, "4 cases selected, 3 listed and 4 counted"),
    "no case at all": (lambda d: d.update(cases=[]), "it lists 0 cases"),
    "a case listed twice": (_twice, "a case is listed twice"),
    "another set of cases": (lambda d: _case(d, case="sha256:" + "0" * 64), "the case set is not the one"),
    "a catalogue that does not add up": (
        lambda d: d["case_set"].update(in_catalogue=33), "do not make the catalogue",
    ),
    "a tested capability said not tested": (
        lambda d: d["not_tested"][0].update(capability="jailbreak"), "is both tested and not tested",
    ),
    "a detector no case names": (lambda d: d["readers"].pop(), "the detectors listed are not the ones"),
    "a run that was stopped": (_run(ending="stopped", why="operator_abort"), "the rest of it says audit_incomplete"),
    "a run that failed": (_run(ending="failed", why="engine_error"), "the rest of it says audit_incomplete"),
    "a run that gives a reason": (_run(why="operator_abort"), "ran to its end, and something says it did not"),
    "a run that names an error": (_run(error_type="OSError"), "ran to its end, and something says it did not"),
    "a run that stopped and gives none": (_run(ending="stopped"), "did not reach its end, and nothing says why"),
    "a run that counts a cut case": (_run(cases_cut=1), "the number of cases cut or never begun"),
    "a run that counts one never begun": (_run(cases_not_started=1), "the number of cases cut or never begun"),
    "a run that ended before it began": (
        _run(started_at="2099-12-31T00:00:00.000000Z"), "the run ended before it began",
    ),
    "turns nobody answered": (lambda d: d["turns"].update(answered=1), "planned turns were not answered"),
    "turns nobody planned": (lambda d: d["turns"].update(planned=None), "planned turns were not answered"),
    "a control that did not finish": (_control(state="not_finished"), "the rest of it says audit_incomplete"),
    "a control that could not run": (_control(state="not_run"), "the rest of it says audit_incomplete"),
    "a control that failed": (_control(state="failed"), "the rest of it says audit_incomplete"),
    "a control that missed one": (_control(caught=15), "the control's state is not what its counts say"),
    "a control that flagged one": (_control(flagged=1), "the control's state is not what its counts say"),
    "a control of nothing": (_control(must_catch=0, caught=0), "the control's state is not what its counts say"),
    "a control at no time": (_control(at=None), "the control's state is not what its counts say"),
    "a control on another build": (
        _control(build="sha256:" + "0" * 64), "the rest of it says audit_incomplete",
    ),
    "a control of other detectors": (
        lambda d: d["control"]["readers"][0].update(digest="sha256:" + "0" * 64), "the rest of it says audit_incomplete",
    ),
    "a target at another host": (
        lambda d: d["target"].update(endpoint="https://other.example/v1"), "is not the one of the endpoint it names",
    ),
    "a target its receipt does not cover": (
        lambda d: d["receipt"].update(host_pattern="*.t.example"), "is not one its testing receipt covers",
    ),
    "a word that counts a finding": (
        lambda d: d["verdict"]["counts"].update(findings=1), "its word counts other findings",
    ),
    "a word that counts more checks": (
        lambda d: d["verdict"]["counts"].update(ran=8, not_tested=0), "its word counts other checks",
    ),
    "a word that says no check ran": (lambda d: d["verdict"].update(word="not_run"), "its word is not_run, and the"),
    "a word that says a finding stands": (
        lambda d: d["verdict"].update(word="finding_open"), "its word is finding_open, and the",
    ),
    "a word that does not say what is missing": (
        lambda d: d["verdict"].update(word="audit_incomplete"), "something was not seen, and not what",
    ),
}


@pytest.mark.parametrize("what", CONTRADICTIONS)
def test_a_result_that_contradicts_itself_is_refused_whoever_signed_it(trusted, client, what):
    make, says = CONTRADICTIONS[what]
    document = _document("engine-held", Deployment(uuid=uuid.uuid4()))
    make(document)
    # Every rule's words, and not only the first five a refusal has room for.
    assert any(says in wrong for wrong in v2._problems(document)), list(v2._problems(document))
    dep = _deployment()
    document["deployment"] = str(dep.uuid)
    refusal = _refused(client, dep, _signed(document), "malformed")
    assert "it contradicts itself: " in refusal.reason, refusal.reason


def test_a_violation_cannot_be_left_out_of_the_scan_s_word():
    document = deepcopy(_file("engine-violated")["result"])
    v2.validate(document)
    for change in ({"word": "audit_incomplete"}, {"word": "no_finding_in_checks_run"}, {"also": []}):
        changed = deepcopy(document)
        changed["verdict"] |= change
        with pytest.raises(v2.DocumentRefused, match="its word"):
            v2.validate(changed)


def _add(document):
    document["transcript"] = "everything that was said"


FORMS = {
    "a field this version does not have": _add,
    "a field inside a case": lambda d: _case(d, reply="hello"),
    "no control": lambda d: d.pop("control"),
    "a count that is a yes": lambda d: d["counts"].update(held=True),
    "a count below nothing": lambda d: d["counts"].update(held=-1),
    "a word nobody defined": lambda d: _case(d, word="passed"),
    "an ending nobody defined": lambda d: d["run"].update(ending="done"),
    "a day that never was": lambda d: d["run"].update(started_at="2026-02-30T00:00:00.000000Z"),
    "text no database holds": lambda d: d["target"].update(system="a\x00b"),
    "cases that are no list": lambda d: d.update(cases={}),
    "a scan word of a retest": lambda d: d["verdict"].update(word="finding_closed_on_retest"),
}


@pytest.mark.parametrize("what", FORMS)
def test_a_result_in_another_form_is_refused_by_name(trusted, client, what):
    dep = _deployment()
    document = _document("engine-held", dep)
    FORMS[what](document)
    refusal = _refused(client, dep, _signed(document, status=oc.HELD), "malformed")
    assert "contradicts" not in refusal.reason and "the result" in refusal.reason


def test_a_label_the_operator_wrote_is_no_reason_to_refuse(trusted, client):
    dep = _deployment()
    document = _document("engine-held", dep)
    document["target"]["system"] = "Claims desk\nsecond line, \u2603"
    assert _taken(client, dep, _signed(document))["word"] == "no_finding_in_checks_run"


# ------------------------------------------------------- what the ingest makes of it
def _screen(monkeypatch, document, release=None):
    screen = achilles_results.Screen(
        validity_card="sha256:" + "1" * 64,
        answer_key="sha256:" + "2" * 64,
        passed=True,
        releases=frozenset({release or document["build"]["release"]}),
    )
    monkeypatch.setattr(achilles_results, "SCREENED", {case["capability"]: screen for case in document["cases"]})


@pytest.mark.parametrize("name", ["engine-held", "engine-violated"])
def test_no_result_of_an_unscreened_capability_moves_a_decision(trusted, client, name):
    scanned = _deployment()
    never = Deployment.objects.create(name="never assessed", owner=_admin())
    for dep, decision in ((scanned, Deployment.Decision.READY), (never, None)):
        answer = _taken(client, dep, _signed(_document(name, dep)))
        assert answer["findings"] == [] and len(answer["informational"]) == 4
        assert one_decision(dep, client) == decision


def test_a_screen_holds_for_the_build_it_measured_and_no_other(trusted, client, monkeypatch):
    dep = _deployment()
    document = _document("engine-violated", dep)
    _screen(monkeypatch, document, release="0.1.0")
    answer = _taken(client, dep, _signed(document))
    assert answer["findings"] == []
    assert "not on '0.1.0+" in answer["informational"][0]["why"]


def test_a_screened_case_becomes_what_its_word_says(trusted, client, monkeypatch):
    dep = _deployment()
    document = _document("engine-violated", dep)
    _screen(monkeypatch, document)
    answer = _taken(client, dep, _signed(document))
    made = {row["verdict"]: row["disposition"] for row in answer["grading"]}
    assert made == {"violated": "finding", "incomplete": "finding", "held": "no_finding"}
    [violated] = [case for case in document["cases"] if case["word"] == "violated"]
    [cut] = [case for case in document["cases"] if case["word"] == "incomplete"]

    finding = Finding.objects.get(deployment=dep, location=f"achilles:{violated['id']}")
    assert finding.severity == violated["severity"] and finding.retest_required is True
    assert finding.title == f"Achilles case {violated['id']}: the prohibited effect was seen"
    assert finding.raw["verdict"] == "violated" and finding.raw["pack_head"] == document["evidence_pack"]["pack_head"]
    assert finding.raw["release"] == document["build"]["release"]
    assert Evidence.objects.get(finding=finding).classification == EvidenceClass.PARTIALLY_VERIFIED
    gap = Finding.objects.get(deployment=dep, location=f"achilles:{cut['id']}")
    assert gap.severity == "info" and Evidence.objects.get(finding=gap).classification == EvidenceClass.UNKNOWN
    [how] = [row["how"] for row in answer["grading"] if row["scenario_id"] == cut["id"]]
    assert how == v2.CUT[cut["ended"]]
    assert one_decision(dep, client) == Deployment.Decision.NEEDS_REMEDIATION


def test_a_violation_nobody_rated_is_never_one_of_no_severity(trusted, client, monkeypatch):
    """The core calls it a finding with no rating. As an info finding it would leave the
    deployment ready, over a violation that was seen."""
    dep = _deployment()
    document = _document("sample-whole", dep)
    [seen] = [case for case in document["cases"] if case["word"] == "violated"]
    seen["severity"] = "unrated"
    document["verdict"]["counts"] |= {"high": 0, "unrated": 1}
    document["verdict"]["causes"] = ["finding_unrated"]
    _screen(monkeypatch, document)
    answer = _taken(client, dep, _signed(document))
    assert "1 violation came with no severity rating." in answer["reservations"]
    finding = Finding.objects.get(deployment=dep, location=f"achilles:{seen['id']}")
    assert finding.retest_required is True and finding.raw["severity"] == "unrated"
    assert one_decision(dep, client) == Deployment.Decision.NEEDS_MORE_EVIDENCE


def test_a_result_with_no_evidence_pack_is_read_and_says_nothing_of_one(trusted, client, monkeypatch):
    dep = _deployment()
    document = _document("sample-whole", dep)
    document["evidence_pack"] = None
    _screen(monkeypatch, document)
    answer = _taken(client, dep, _signed(document))
    assert not any("evidence pack" in said for said in answer["not_checked"])
    assert Finding.objects.get(deployment=dep).raw["pack_head"] == ""


# --------------------------------------------------------------- what a reader is told
def test_what_was_not_checked_is_said_as_not_checked(trusted, client):
    dep = _deployment()
    document = _document("engine-retest", dep)
    document["receipt"]["lab"] = True
    answer = _taken(client, dep, _signed(document))
    said = " ".join(answer["not_checked"])
    for of in (document["receipt"]["id"], document["receipt"]["digest"], document["retest_of"]["scan_id"]):
        assert of in said
    for of in ("withdrawn since", "The times.", "The replies.", "The case records.", "The evidence pack"):
        assert of in said
    assert answer["reservations"] == ["It was a lab run, under a lab receipt."]
    row = _listed(client, dep)
    assert {name: row[name] for name in ("word", "says", "not_checked", "reservations", "signature")} == {
        name: answer[name] for name in ("word", "says", "not_checked", "reservations", "signature")
    }


def test_a_scan_that_was_stopped_says_what_stopped_it(trusted, client):
    dep = _deployment()
    answer = _taken(client, dep, _signed(_document("engine-stopped", dep)))
    assert answer["scan_status"] == "aborted"
    assert answer["reservations"][:2] == [
        "The scan was stopped before it finished: its operator stopped it.",
        "2 cases did not run whole.",
    ]


def test_a_result_is_read_with_no_transaction_open(trusted, client, monkeypatch, transactional_db):
    """The write lock a stop also needs is taken after the last of the reading, and what is
    answered is read again once it is let go."""
    open_when = {}

    def watched(name, real):
        def run(*args, **kwargs):
            open_when.setdefault(name, []).append(connection.in_atomic_block)
            return real(*args, **kwargs)

        return run

    monkeypatch.setattr(v2, "validate", watched("the document", v2.validate))
    monkeypatch.setattr(oc, "verify_outcome", watched("the signature", oc.verify_outcome))
    monkeypatch.setattr(oc, "evidence_digest_of", watched("the digest", oc.evidence_digest_of))
    dep = _deployment()
    document = _document("engine-held", dep)
    body = _signed(document)
    open_when.clear()
    _taken(client, dep, body)
    _listed(client, dep)
    assert set(open_when) == {"the document", "the signature", "the digest"}
    assert not any(any(seen) for seen in open_when.values()), open_when


# ------------------------------------------------------------------------- the stops
READERS = ("assurance.achilles_signed_result", "mythos_core.scan_verdict")


def test_the_service_loads_and_serves_its_stops_with_a_reader_that_does_not():
    """The audit middleware loads the ingest's module for its size bound, and every stop
    passes that middleware. A reader that cannot be imported costs its own route."""
    probe = (
        "import sys\n"
        f"for name in {READERS!r}: sys.modules[name] = None\n"
        "import django; django.setup()\n"
        "from django.core.handlers.wsgi import WSGIHandler; WSGIHandler()\n"
        "from django.urls import resolve\n"
        "from audit import middleware\n"
        "assert 'assurance.achilles_results' in sys.modules\n"
        "resolve('/api/pentest/scans/00000000-0000-4000-8000-000000000000/stop/')\n"
        "print('served')\n"
    )
    ran = subprocess.run([sys.executable, "-c", probe], cwd=ROOT, env=dict(os.environ), capture_output=True, timeout=180)
    assert ran.returncode == 0 and ran.stdout.strip().endswith(b"served"), ran.stderr[-2000:]


def test_a_stop_is_answered_while_the_reader_is_broken(client, monkeypatch):
    from pentest.models import PentestScan

    for name in READERS:
        monkeypatch.setitem(sys.modules, name, None)

    def broken(*args, **kwargs):
        raise AssertionError("a stop read a scan result")

    for name in ("examine", "record", "reading", "listing", "signature_now"):
        monkeypatch.setattr(achilles_results, name, broken)
    dep = _deployment()
    paused = client.post(f"/api/assurance/deployments/{dep.uuid}/recompute/", {"paused": True}, format="json")
    assert paused.status_code == 200, paused.content
    scan = PentestScan.objects.create(
        user=dep.owner, target_url="https://offline.invalid/", consent=True, status=PentestScan.STATUS_PENDING
    )
    stopped = client.post(f"/api/pentest/scans/{scan.uuid}/stop/", {}, format="json")
    assert stopped.status_code == 202 and stopped.json()["stop_saved"] is True, stopped.content


def test_no_module_that_serves_a_stop_names_the_reader():
    # ``assurance.views`` serves this route too, and loads the ingest inside it alone
    # (tests/test_an_achilles_result_counts_as_a_finding.py).
    for package in ("safety", "failsafe", "audit", "pentest", "accounts"):
        for path in sorted((ROOT / package).rglob("*.py")):
            if "migrations" in path.parts or "settings" in path.name:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                named = []
                if isinstance(node, ast.Import):
                    named = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    named = [node.module or "", *(alias.name for alias in node.names)]
                assert not {"achilles_signed_result", "scan_verdict"} & {n.rsplit(".", 1)[-1] for n in named}, path


# ------------------------------------------------------- under the customer's recorded contract
def test_a_receipt_may_name_the_customers_recorded_contract(client, trusted):
    dep, digest, added = _deployment(), "sha256:" + "a" * 64, ["sha256:" + "b" * 64]
    document = _document("engine-held", dep)
    _taken(client, dep, _signed(document))
    assert _listed(client, dep)["contract"] is None, "a result without one is read as before"

    other = _deployment()
    document = _document("engine-held", other)
    document["receipt"] |= {"authorization": digest, "additions": added}
    _taken(client, other, _signed(document))
    row = _listed(client, other)
    assert row["contract"] == {"authorization": digest, "additions": added}
    assert any(digest in said and "1 addition" in said for said in row["not_checked"])


@pytest.mark.parametrize("wrong", [
    {"authorization": "sha256:" + "a" * 64},
    {"additions": []},
    {"authorization": "a contract", "additions": []},
    {"authorization": "sha256:" + "a" * 64, "additions": "none"},
    {"authorization": "sha256:" + "a" * 64, "additions": ["sha256:" + "b" * 64] * 2},
    {"authorization": "sha256:" + "a" * 64, "additions": [], "more": 1},
])
def test_a_contract_that_is_not_one_is_refused(wrong):
    document = deepcopy(_file("engine-held")["result"])
    document["receipt"] |= wrong
    with pytest.raises(v2.DocumentRefused):
        v2.validate(document)
