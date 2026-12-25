"""
A log scan or a CVE classification the engine could not answer says what KIND of failure
it was, in this service's words, and never the engine's.

An ``EngineError`` message carries the engine's host and port, and up to 500 characters
of whatever body it answered with (``ai_engine/services/cyberengine_client.py``). The two
log-scan routes and the CVE route answered 502 with that message, so any signed-in user
read an internal address, a traceback, or a page a proxy wrote. The assurance receipt's
route had the same fault and names the kind instead; these three now do too.

The log names the kind, the status and the cause's type. It does not repeat the engine's
body either: a validation refusal quotes the submitted text back.

The engine is a stubbed transport under the real client, so what is asserted is what a
failing engine produces.
"""

import uuid

import pytest
import requests
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from rest_framework.test import APIClient

from ai_engine.services import cyberengine_client as cec
from detection.models import CVEClassifyResult, ThreatDetection
from safety import outbound

pytestmark = pytest.mark.django_db

HOST = "engine-7.internal.example"
BASE = f"http://{HOST}:8443"
#: What a failing engine writes in its body, and the submitted text it quotes back.
BODY = "Traceback: /srv/engine/private/keys.py line 40, upstream 10.9.8.7"
SUBMITTED = "cnry-submitted-5b1f2c sshd: Failed password"


def _answer(status, body):
    answer = requests.Response()
    answer.status_code = status
    answer._content = body.encode("utf-8")
    answer.url = f"{BASE}/api/defend-log/text"
    return answer


def _unreachable(*args, **kwargs):
    raise requests.ConnectionError(f"HTTPConnectionPool(host='{HOST}', port=8443): Failed to resolve '{HOST}'")


class _Transport:
    """``safety.outbound`` as the engine client sees it, its POST replaced. The module
    itself is left alone: the defender middleware asks the engine through it too."""

    def __init__(self, post):
        self.post = post

    def __getattr__(self, name):
        return getattr(outbound, name)


#: name -> (what the transport does, the kind, the engine's status, words the answer holds)
FAILURES = {
    "unreachable": (_unreachable, cec.ENGINE_UNREACHABLE, None, "did not answer"),
    "refused": (
        lambda *a, **k: _answer(500, f'{{"detail": "{BODY}", "input": "{SUBMITTED}"}}'),
        cec.ENGINE_REFUSED,
        500,
        "refused this request",
    ),
    "unreadable": (
        lambda *a, **k: _answer(200, f"<html>{BODY} {SUBMITTED}</html>"),
        cec.ENGINE_UNREADABLE,
        200,
        "could not read",
    ),
}


def _text(client):
    return client.post("/api/detection/defender/text/", {"content": SUBMITTED}, format="json")


def _file(client):
    upload = SimpleUploadedFile("auth.log", SUBMITTED.encode(), content_type="text/plain")
    return client.post("/api/detection/defender/file/", {"uploaded_file": upload}, format="multipart")


def _cve(client):
    return client.post("/api/detection/cve/classify/", {"text": SUBMITTED}, format="json")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(
        cec.CyberEngineClient, "from_settings",
        classmethod(lambda cls: cls(base_url=BASE, api_key="test-only")),
    )
    user = get_user_model().objects.create_user(username=f"u-{uuid.uuid4().hex[:8]}", password=None, role="analyst")
    client = APIClient()
    client.force_authenticate(user=user)
    return client


@pytest.mark.parametrize("ask", [_text, _file, _cve], ids=["text", "file", "cve"])
@pytest.mark.parametrize("name", FAILURES)
def test_an_engine_failure_is_answered_by_its_kind_and_never_in_the_engines_words(
    client, monkeypatch, caplog, name, ask
):
    transport, kind, engine_status, said = FAILURES[name]
    monkeypatch.setattr(cec, "outbound", _Transport(transport))

    with caplog.at_level("DEBUG"):
        answer = ask(client)

    assert answer.status_code == 502, answer.content
    text = answer.content.decode()
    for leaked in (HOST, "8443", "Traceback", "/srv/engine", "10.9.8.7", SUBMITTED):
        assert leaked not in text, f"the answer quotes the engine: {text}"
    body = answer.json()
    assert (body["kind"], body["engine_status"]) == (kind, engine_status), body
    assert said in body["error"] and "nothing is recorded" in body["error"], body
    # Nothing is recorded, as the answer says.
    assert not ThreatDetection.objects.exists() and not CVEClassifyResult.objects.exists()
    # The operator's log names the kind, and quotes neither the body nor the submitted text.
    ours = [r.getMessage() for r in caplog.records if r.name == "detection.views"]
    assert len(ours) == 1 and kind in ours[0], ours
    assert BODY not in caplog.text and SUBMITTED not in caplog.text


def test_a_kind_this_service_has_no_words_for_is_still_not_the_engines_words(client, monkeypatch):
    """A failure kind added to the client later falls back to a sentence of ours."""

    def later(self, text):
        raise cec.EngineError(f"{BODY} at {HOST}", kind=cec.ENGINE_RUN_FAILED)

    monkeypatch.setattr(cec.CyberEngineClient, "classify_cve", later)
    answer = _cve(client)
    assert answer.status_code == 502
    assert answer.json()["kind"] == cec.ENGINE_RUN_FAILED
    assert BODY not in answer.content.decode() and HOST not in answer.content.decode()
    assert "nothing is recorded" in answer.json()["error"]
