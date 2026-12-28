"""
A report that could not be mailed is recorded by the kind of failure, in this service's
words. The scan kept the mail server's own text and its read served it: that text names the
server, and may quote the recipient, the sender or the account it was signed in with.

Both launches mail a report, the scan's and the model scan's, and record the same.
"""

from __future__ import annotations

import smtplib
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.core.mail import EmailMessage
from django.utils import timezone
from rest_framework.test import APIClient

from pentest.models import Engagement, PentestScan

pytestmark = pytest.mark.django_db

RECIPIENT = "ciso@customer.example"
RELAY = "relay-7.internal.example said 10.9.8.7 queue full for reports@platform.example"
LEAKED = ("relay-7", "10.9.8.7", "queue full", "reports@platform.example", RECIPIENT)
UNSURE = "may or may not have been sent"

FAILURES = {
    "recipient": (smtplib.SMTPRecipientsRefused({RECIPIENT: (550, RELAY.encode())}),
                  "the mail server refused the recipient (SMTPRecipientsRefused)"),
    "sender": (smtplib.SMTPSenderRefused(553, RELAY.encode(), "reports@platform.example"),
               "the mail server refused the sender (SMTPSenderRefused)"),
    "sign-in": (smtplib.SMTPAuthenticationError(535, RELAY.encode()),
                "the mail server refused this service's sign-in (SMTPAuthenticationError)"),
    "message": (smtplib.SMTPDataError(554, RELAY.encode()), "the mail server refused the message (SMTPDataError)"),
    "greeting": (smtplib.SMTPConnectError(421, RELAY.encode()),
                 "no connection to the mail server could be made (SMTPConnectError)"),
    "connection": (ConnectionRefusedError(111, RELAY),
                   "no connection to the mail server could be made (ConnectionRefusedError)"),
    "cut off": (smtplib.SMTPServerDisconnected(RELAY), UNSURE),
    "timeout": (TimeoutError(RELAY), UNSURE),
    "other": (RuntimeError(RELAY), "the report could not be mailed (RuntimeError)"),
}


def _scan(client, engagement):
    return client.post("/api/pentest/scan/", {
        "url": "https://offline.invalid/", "consent": True, "engagement_id": engagement.pk,
        "recipient_email": RECIPIENT,
    }, format="json")


def _llm(client, engagement):
    return client.post("/api/pentest/llm-scan/", {
        "target_name": "a model", "adapter": "openai_style", "base_url": "https://offline.invalid/v1/chat",
        "consent": True, "engagement_id": engagement.pk, "recipient_email": RECIPIENT,
    }, format="json")


@pytest.fixture
def launch(monkeypatch):
    """Launch with the engine's answer clean and the mail server failing as told."""
    User = get_user_model()
    user = User.objects.create_user("analyst", password=None, role=User.Roles.ANALYST)
    now = timezone.now()
    engagement = Engagement.objects.create(
        created_by=user, name="Q3", status="running", scope_hosts=["offline.invalid"],
        testing_window_start=now - timedelta(hours=1), testing_window_end=now + timedelta(hours=1))
    client = APIClient()
    client.force_authenticate(user)
    engine = "ai_engine.services.cyberengine_client.CyberEngineClient"
    monkeypatch.setattr("pentest.views.target_is_out_of_bounds", lambda url: None)
    monkeypatch.setattr("pentest.views.preflight.check", lambda *args, **kwargs: {"verdict": "unchanged"})
    monkeypatch.setattr("pentest.views.render_scan_pdf_bytes", lambda scan: b"%PDF-")
    monkeypatch.setattr("pentest.views.save_pdf_to_scan", lambda scan, pdf: None)
    monkeypatch.setattr("pentest.views.deliver_owed_stop", lambda *args, **kwargs: None)
    monkeypatch.setattr(f"{engine}.run_scan", lambda self, *args, **kwargs: {"results": []})
    monkeypatch.setattr(f"{engine}.serves_llm_scans", lambda self: True)
    monkeypatch.setattr(f"{engine}.run_llm_scan", lambda self, *args, **kwargs: {"results": []})

    def launched(which, failure):
        def fail(self, fail_silently=False):
            raise failure

        monkeypatch.setattr(EmailMessage, "send", fail)
        answer = which(client, engagement)
        assert answer.status_code == 200, answer.content
        scan = PentestScan.objects.get()
        return scan, answer, client.get(f"/api/pentest/scans/{scan.uuid}/")

    return launched


@pytest.mark.parametrize("which", [_scan, _llm], ids=["scan", "llm"])
@pytest.mark.parametrize("name", FAILURES)
def test_a_failed_mailing_is_told_by_its_kind_and_never_in_the_mail_servers_words(launch, which, name, caplog):
    failure, said = FAILURES[name]
    scan, answer, read = launch(which, failure)

    assert scan.status == PentestScan.STATUS_COMPLETED and scan.email_sent is False
    assert scan.error_message.startswith("Email failed: "), scan.error_message
    assert said in scan.error_message and type(failure).__name__ in scan.error_message
    assert read.json()["error_message"] == scan.error_message
    # It says what to do next, and the log says which scan.
    assert f"POST /api/pentest/scans/{scan.uuid}/email/ to send it again" in scan.error_message
    assert str(scan.uuid) in caplog.text and type(failure).__name__ in caplog.text
    shown = {"the answer": answer.content.decode(), "the scan's read": read.content.decode(),
             "the stored reason": scan.error_message, "the log": caplog.text}
    assert {where: leaked for where, text in shown.items() for leaked in LEAKED if leaked in text} == {}, shown


@pytest.mark.parametrize("which", [_scan, _llm], ids=["scan", "llm"])
def test_the_report_can_be_sent_again_as_the_failure_says(launch, which, monkeypatch):
    """A model scan kept its recipient only once a report had reached it, so the report of
    one that failed to could not be sent again: it said no recipient was provided."""
    scan, _answer, _read = launch(which, ConnectionRefusedError(111, RELAY))
    sent = []
    monkeypatch.setattr(EmailMessage, "send", lambda self, fail_silently=False: sent.append(self.to))
    client = APIClient()
    client.force_authenticate(scan.user)
    answer = client.post(f"/api/pentest/scans/{scan.uuid}/email/")
    assert answer.status_code == 200, answer.content
    assert sent == [[RECIPIENT]]


@pytest.mark.parametrize("name", FAILURES)
def test_a_report_sent_again_that_fails_is_logged_by_its_kind(launch, name, monkeypatch, caplog):
    """The route answered the type alone, and wrote the mail server's text into the log."""
    failure, said = FAILURES[name]
    scan, _answer, _read = launch(_scan, ConnectionRefusedError(111, "first"))
    caplog.clear()

    def fail(self, fail_silently=False):
        raise failure

    monkeypatch.setattr(EmailMessage, "send", fail)
    client = APIClient()
    client.force_authenticate(scan.user)
    answer = client.post(f"/api/pentest/scans/{scan.uuid}/email/")
    assert answer.status_code == 502, answer.content
    assert type(failure).__name__ in answer.json()["error"]
    assert str(scan.uuid) in caplog.text and said in caplog.text and type(failure).__name__ in caplog.text
    # The record's traceback is text too.
    shown = answer.content.decode() + caplog.text
    assert [leaked for leaked in LEAKED if leaked in shown] == []
