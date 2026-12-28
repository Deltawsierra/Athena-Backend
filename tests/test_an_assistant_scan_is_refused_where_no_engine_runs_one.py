"""An assistant's test is refused before it starts where the engine has no route for one.

Athena-Engine lost its LLM scan when the tests of an assistant moved to Achilles. This backend
went on posting to it: each launch passed every check, was recorded as a scan, and was then
marked failed by the engine's 404. The engine is asked first, by a GET that launches nothing.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
import requests
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from ai_engine.services import cyberengine_client as cec
from assurance.models import Asset
from pentest.models import Engagement, PentestScan

pytestmark = pytest.mark.django_db


class _Engine:
    """In place of ``outbound``: the launch route answers a GET with ``status``."""

    ANSWER_LIMIT = cec.outbound.ANSWER_LIMIT
    logins_in = staticmethod(cec.outbound.logins_in)

    def __init__(self, status):
        self.status, self.sent = status, []

    def _answer(self, method, url):
        self.sent.append((method, url.rsplit("/api/", 1)[-1]))
        if self.status is None:
            raise requests.ConnectionError("refused")
        response = requests.Response()
        response.status_code, response._content = self.status if method == "GET" else 200, b'{"results": []}'
        return response

    def get(self, url, **_kwargs):
        return self._answer("GET", url)

    def post(self, url, **_kwargs):
        return self._answer("POST", url)


@pytest.fixture
def launch(monkeypatch):
    user = get_user_model().objects.create_user(username="analyst-a", password=None, role="analyst")
    now = timezone.now()
    engagement = Engagement.objects.create(
        created_by=user, name="Q3", status="running", scope_hosts=["offline.invalid"],
        testing_window_start=now - timedelta(hours=1), testing_window_end=now + timedelta(hours=1),
    )
    monkeypatch.setattr("pentest.views.target_is_out_of_bounds", lambda url: None)
    monkeypatch.setattr("pentest.views.preflight.check", lambda *a, **k: {"verdict": "unchanged"})
    monkeypatch.setattr("pentest.views.render_scan_pdf_bytes", lambda scan: b"%PDF-")
    monkeypatch.setattr("pentest.views.save_pdf_to_scan", lambda scan, pdf: None)
    client = APIClient()
    client.force_authenticate(user)

    def launched(status):
        engine = _Engine(status)
        monkeypatch.setattr(cec, "outbound", engine)
        return engine, client.post("/api/pentest/llm-scan/", {
            "target_name": "a model", "adapter": "openai_style", "base_url": "https://offline.invalid/v1/chat",
            "consent": True, "engagement_id": engagement.pk,
        }, format="json")

    return launched


def test_an_engine_without_the_route_starts_nothing_and_records_no_scan(launch):
    engine, answer = launch(404)
    assert answer.status_code == 501, answer.content
    body = answer.json()
    assert body["code"] == "engine_tests_no_assistants"
    assert body["error"].startswith("Nothing was started and no scan was recorded") and "Achilles" in body["error"]
    assert engine.sent == [("GET", "llm-scan")]
    assert not PentestScan.objects.exists() and not Asset.objects.exists()


def test_an_engine_that_cannot_be_asked_starts_nothing_either(launch):
    engine, answer = launch(None)
    assert answer.status_code == 502, answer.content
    assert answer.json()["error"].startswith("Nothing was started")
    assert engine.sent == [("GET", "llm-scan")]
    assert not PentestScan.objects.exists()


def test_an_engine_that_has_the_route_is_sent_the_launch_as_before(launch):
    engine, answer = launch(405)
    assert answer.status_code == 200, answer.content
    assert engine.sent == [("GET", "llm-scan"), ("POST", "llm-scan")]
    assert PentestScan.objects.get().status == PentestScan.STATUS_COMPLETED
