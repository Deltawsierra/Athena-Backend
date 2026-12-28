"""The collector for somebody else's sign-in service (``collectors/idp/collect_sign_ins.py``).

- a finished sign-in of an exported log becomes one signed record the intake takes, once;
- an entry it cannot read is named by its place and never by what it holds, and reading opens no
  connection.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mythos_core import outcome as oc

from assurance import identity_evidence as ie
from assurance import observed_outcomes
from assurance.models import Deployment, IdentityEvidence

PROGRAM = Path(__file__).resolve().parent.parent / "collectors" / "idp" / "collect_sign_ins.py"
spec = importlib.util.spec_from_file_location("collect_sign_ins", PROGRAM)
program = importlib.util.module_from_spec(spec)
spec.loader.exec_module(program)
ISSUER = "https://acme.example.com"


def _event(n, *, kind="user.authentication.sso", result="SUCCESS", at=None):
    return {"uuid": f"event-{n}", "eventType": kind, "outcome": {"result": result}, "actor": {"id": f"person-{n}"},
            "published": (at or datetime.now(UTC) - timedelta(hours=1)).isoformat()}


@pytest.mark.django_db
def test_a_log_becomes_records_the_intake_takes_once_and_says_what_it_could_not_read(tmp_path, monkeypatch, capsys):
    deployment = Deployment.objects.create(name="support-agent")
    log, key, out = tmp_path / "log.jsonl", tmp_path / "key.pem", tmp_path / "records.jsonl"
    lines = [_event(1), _event(2), _event(1), _event(3, result="FAILURE"), _event(4, kind="user.session.start"),
             {**_event(5), "actor": {"id": "", "alternateId": "planted-name"}}, _event(6, at=datetime.now(UTC) + timedelta(days=1))]
    log.write_text("\n".join(json.dumps(one) for one in lines) + "\nplanted-line\n")

    def no_network(*_args, **_kwargs):
        raise AssertionError("reading a log opened a connection")

    monkeypatch.setattr(socket, "socket", no_network)
    assert program.main(["new-key", str(key)]) == program.DONE
    filed = json.loads(capsys.readouterr().out)["for_the_keyring"]
    ended = program.main([
        "read", str(log), "--format", "okta", "--issuer", ISSUER, "--deployment", str(deployment.uuid), "--session-hours", "8",
        "--key", str(key), "--out", str(out)])
    printed = capsys.readouterr().out
    said = json.loads(printed)
    assert ended == program.IN_PART and "planted" not in printed
    assert (said["entries"], said["signed"], said["could_not_read"]) == (8, 2, 3)
    assert said["left_out"] == {program.NOT_FINISHED: 1, program.FAILED: 1, "the same entry again": 1}
    assert [one["place"] for one in said["could_not_read_where"]] == ["line 6", "line 7", "line 8"]

    public = base64.b64decode(filed["public_key"])
    entry = {"engine": filed["engine"], "public_key": filed["public_key"], "issuers": [ISSUER]}
    ring = tmp_path / "ring.json"
    ring.write_text(json.dumps([entry]))
    monkeypatch.setenv("ASSURANCE_OUTCOME_KEYRING", str(ring))
    keyring = observed_outcomes.load_keyring()
    assert oc.key_id_for(public) in keyring

    def post(url, record, token):
        assert url.startswith("https://service.example.com/api/assurance/") and token == "t"
        _row, refusal = ie.ingest(deployment, ie.AUTHENTICATION, record["envelope"], record["evidence"], keyring=keyring)
        return (201, "") if refusal is None else (400, refusal.reason)

    records = out.read_text().splitlines()
    first = program.send(records, "https://service.example.com", "t", post)
    assert (first["sent"], first["there_already"], first["not_sent"]) == (2, 0, 0), first
    again = program.send(records, "https://service.example.com", "t", post)
    assert (again["sent"], again["there_already"]) == (0, 2)
    assert set(IdentityEvidence.objects.values_list("principal", flat=True)) == {
        f"oidc:{ISSUER}#person-1", f"oidc:{ISSUER}#person-2"}


@pytest.mark.parametrize("form, entry", [
    ("entra", {"id": "e", "userId": "u", "createdDateTime": "2026-12-01T16:03:35Z", "status": {"errorCode": 0}}),
    ("keycloak", {"type": "LOGIN", "userId": "u", "sessionId": "s", "time": 1796141015000}),
])
def test_the_other_two_logs_are_read(form, entry):
    _event_id, person, at = program.FORMATS[form](entry)
    assert (person, at) == ("u", datetime(2026, 12, 1, 16, 3, 35, tzinfo=UTC))
