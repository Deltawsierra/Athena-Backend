"""
The answers the console is tested against are the ones these routes give.

The Penetration Testing page read the scans list as a bare array of ``{id, target, date}``.
The route answers a page, ``{count, next, previous, results}``, of ``{uuid, target_url,
created_at, ...}`` rows, so the page could list none of them, and its tests agreed with it
because they were written against the same made-up shape.

``tests/fixtures/console/`` holds what the routes really answer. This test asks each route
and compares; the console's own tests (``npm test``) read the same files. A serializer that
changes fails here, and the file it then needs fails the console until it reads it.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from pentest.models import Engagement, PentestScan

pytestmark = pytest.mark.django_db

SAMPLES = Path(__file__).resolve().parent / "fixtures" / "console"
START = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)


@pytest.fixture
def analyst():
    User = get_user_model()
    return User.objects.create_user("analyst", password=None, role=User.Roles.ANALYST)


@pytest.fixture
def client(analyst):
    client = APIClient()
    client.force_authenticate(analyst)
    return client


def _the_samples_are(tmp_path, **served):
    """Each body in ``served`` is the one held under its name (``_`` for ``-``)."""
    drifted = []
    for name, body in served.items():
        sample = SAMPLES / f"{name.replace('_', '-')}.json"
        now = tmp_path / sample.name
        now.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
        if not sample.exists() or json.loads(sample.read_text(encoding="utf-8")) != body:
            drifted.append(f"{now} -> {sample}")
    assert drifted == [], (
        "These routes no longer answer what the console is tested against. Copy each answer over its "
        "sample, then run npm test and make the console read it."
    )


def _read(client, path):
    answer = client.get(path)
    assert answer.status_code == 200, answer.content
    return answer.json()


def _scan(analyst, engagement, number, **values):
    """Scan ``number``, created that many hours after ``START``."""
    created = START + timedelta(hours=number)
    scan = PentestScan.objects.create(
        uuid=uuid.UUID(int=number), user=analyst, engagement=engagement, consent=True,
        **{"target_url": "https://app.customer.example/login", **values})
    # Past auto_now_add, and past what each mark_* would stamp.
    PentestScan.objects.filter(pk=scan.pk).update(created_at=created)
    return scan


def test_the_scans_list(analyst, client, settings, tmp_path):
    """Every state a scan is listed in, over two pages: the newest first."""
    settings.REST_FRAMEWORK = {**settings.REST_FRAMEWORK, "PAGE_SIZE": 3}
    engagement = Engagement.objects.create(
        pk=42, created_by=analyst, name="Spring test", client_name="Customer plc", status="running",
        scope_hosts=["customer.example"])
    S = PentestScan
    _scan(analyst, engagement, 1, status=S.STATUS_COMPLETED, verdict=S.VERDICT_READY_RESTRICTED,
          engine_response={"results": [{"type": "xss", "severity": "medium"}]}, engine_run_id="run-1")
    _scan(analyst, engagement, 2, status=S.STATUS_FAILED, engine_run_id="run-2", collected_at=START + timedelta(hours=3),
          error_message="Failed on the engine (OperationalError). The engine's own log says why.")
    _scan(analyst, engagement, 3, status=S.STATUS_STOPPED, engine_run_id="run-3", collected_at=START + timedelta(hours=4),
          stop_requested_at=START + timedelta(hours=3), stop_delivered_at=START + timedelta(hours=3),
          stop_detail="The engine is stopping run run-3.", error_message="Stopped on the engine: stopped by an operator")
    _scan(analyst, engagement, 4, status=S.STATUS_UNKNOWN,
          error_message="No answer the engine wrote came back, so whether this started anything is unknown.")
    _scan(analyst, None, 5, status=S.STATUS_PENDING, engine_run_id="run-5", stop_requested_at=START + timedelta(hours=6),
          stop_detail="The engine could not be reached.", target_url="https://" + "scanner:pw" + "@app.customer.example/login")

    first, second = _read(client, "/api/pentest/scans/"), _read(client, "/api/pentest/scans/?page=2")
    assert first["next"] and second["previous"], "one page: the samples would not show how another is named"
    _the_samples_are(tmp_path, scans_page_1=first, scans_page_2=second)


def test_a_report_there_is_none_of(analyst, client, tmp_path):
    scan = _scan(analyst, None, 2, status=PentestScan.STATUS_FAILED,
                 error_message="Failed on the engine (OperationalError). The engine's own log says why.")
    refused = client.get(f"/api/pentest/scans/{scan.uuid}/pdf/")
    assert refused.status_code == 409, refused.content
    _the_samples_are(tmp_path, scan_pdf_409=refused.json())


def test_the_engagements_list(analyst, client, tmp_path):
    for number, status in ((42, "running"), (43, "planned")):
        Engagement.objects.create(
            pk=number, created_by=analyst, name=f"Test {number}", client_name="Customer plc", status=status,
            scope_hosts=["customer.example"], testing_window_start=START, testing_window_end=START + timedelta(days=30))
    Engagement.objects.update(created_at=START, updated_at=START)
    rows = _read(client, "/api/pentest/engagements/")
    assert {row.pop("created_by") for row in rows} == {analyst.pk}  # this database's own number
    _the_samples_are(tmp_path, engagements=rows)


def _engine_says(monkeypatch, outcome):
    """A launch, or one sent again, meets ``outcome``: raised, or answered."""
    def run_scan(self, *args, **kwargs):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr("pentest.views.target_is_out_of_bounds", lambda url: None)
    monkeypatch.setattr("pentest.views.preflight.check", lambda *args, **kwargs: {"verdict": "ok"})
    monkeypatch.setattr("pentest.views.deliver_owed_stop", lambda *args, **kwargs: None)
    monkeypatch.setattr("ai_engine.services.cyberengine_client.CyberEngineClient.run_scan", run_scan)


def _launched(client, engagement, monkeypatch, outcome):
    """What the scan launch answers when the engine client says ``outcome``."""
    _engine_says(monkeypatch, outcome)
    answer = client.post("/api/pentest/scan/", {
        "url": "https://app.customer.example/login", "consent": True, "engagement_id": engagement.pk,
    }, format="json")
    assert answer.status_code == 202, answer.content
    # The id is made by the launch: the one value that differs from run to run.
    scan_id = answer.json()["scan_id"]
    return json.loads(answer.content.decode().replace(scan_id, str(uuid.UUID(int=6))))


def test_a_launch_that_answers_before_the_scan_has_ended(analyst, client, monkeypatch, tmp_path):
    from ai_engine.services.cyberengine_client import LaunchOutcomeUnknown, ScanStillRunning

    engagement = Engagement.objects.create(
        created_by=analyst, name="Spring test", status="running", scope_hosts=["customer.example"],
        testing_window_start=START, testing_window_end=datetime.now(UTC) + timedelta(days=1))
    said = "The run had not ended when this answer was written."
    lost = "No answer the engine wrote came back, so whether this started anything is unknown."
    _the_samples_are(
        tmp_path,
        launch_202_pending=_launched(client, engagement, monkeypatch, ScanStillRunning(said, "run-6", told=said)),
        launch_202_unknown=_launched(client, engagement, monkeypatch, LaunchOutcomeUnknown(lost, told=lost)),
    )


#: What Athena-Engine's POST /api/classify-cve answers (engine/core.py ``classify_cve``): a
#: label with its confidence and how to read it, and with no model loaded, an error. Never a
#: severity, a score, a root cause, a CWE, a file, a fix or a cost.
CLASSES = ["auth_bypass", "path_traversal", "rce", "sqli", "xss"]
CLASSIFIED = {"label": "sqli", "confidence": 0.31, "informative": True, "engine_version": "ml-v1",
              "baseline": 0.2, "classes": CLASSES}
NO_SIGNAL = {**CLASSIFIED, "label": "rce", "confidence": 0.2, "informative": False}
NO_MODEL = {"label": None, "confidence": 0.0, "informative": False, "engine_version": "ml-v1",
            "error": "CVE model is not loaded"}


def test_a_cve_classification_and_the_list_of_them(client, monkeypatch, tmp_path):
    from detection.models import CVEClassifyResult

    said = iter([CLASSIFIED, NO_SIGNAL, NO_MODEL])
    monkeypatch.setattr(
        "ai_engine.services.cyberengine_client.CyberEngineClient.classify_cve", lambda self, text: next(said))
    answers = []
    for number, text in enumerate(("SQL injection in the login form", "zzzz", "Cross-site scripting"), start=1):
        answer = client.post("/api/detection/cve/classify/", {"text": text}, format="json")
        assert answer.status_code == 201, answer.content
        # The number and the time are this database's own.
        made = CVEClassifyResult.objects.filter(pk=answer.json()["id"])
        made.update(id=number, classified_at=START + timedelta(hours=number))
        answers.append({**answer.json(), "id": number, "classified_at": "2026-01-05T10:00:00Z"})
    _the_samples_are(tmp_path, cve_classify=answers[0], cve_list=_read(client, "/api/detection/cve/"))


def _unknown_scan(analyst):
    """A scan whose launch's answer was lost, under an engagement that still authorises it."""
    engagement = Engagement.objects.create(
        created_by=analyst, name="Spring test", status="running", scope_hosts=["customer.example"],
        testing_window_start=START, testing_window_end=datetime.now(UTC) + timedelta(days=1))
    return _scan(analyst, engagement, 4, status=PentestScan.STATUS_UNKNOWN)


def test_a_stop_of_a_scan_whose_outcome_is_unknown(analyst, client, tmp_path):
    answer = client.post(f"/api/pentest/scans/{_unknown_scan(analyst).uuid}/stop/")
    assert answer.status_code == 202, answer.content
    said = answer.json()
    # When this ran, when it was tried, and when this backend tries it again by itself.
    for name, at in (("requested_at", "00"), ("last_tried_at", "00"), ("next_try_at", "01")):
        assert said["stop"][name], name
        said["stop"][name] = f"2026-01-05T14:00:{at}Z"
    _the_samples_are(tmp_path, scan_stop_202=said)


def test_what_the_engine_said_of_a_scan_whose_outcome_is_unknown(analyst, client, monkeypatch, tmp_path):
    from ai_engine.services.cyberengine_client import LaunchOutcomeUnknown

    scan = _unknown_scan(analyst)
    route = f"/api/pentest/scans/{scan.uuid}/reconcile/"
    monkeypatch.setattr("pentest.views.render_scan_pdf_bytes", lambda scan: b"%PDF-")
    monkeypatch.setattr("pentest.views.save_pdf_to_scan", lambda scan, pdf: None)

    lost = "No answer the engine wrote came back, so whether this started anything is unknown."
    _engine_says(monkeypatch, LaunchOutcomeUnknown(lost, told=lost))
    still_unknown = client.post(route)
    Engagement.objects.update(status="paused")
    refused = client.post(route)
    Engagement.objects.update(status="running")
    _engine_says(monkeypatch, {"results": []})
    ended = client.post(route)
    assert [answer.status_code for answer in (still_unknown, refused, ended)] == [202, 409, 200], ended.content
    _the_samples_are(tmp_path, reconcile_202=still_unknown.json(), reconcile_409=refused.json(), reconcile_200=ended.json())


def test_the_roles_the_console_offers_the_question_to_are_the_ones_the_route_allows(analyst):
    """The scan is not there, so an account the route allows is told so, and another is refused."""
    offered = re.search(
        r"ASKING_ROLES[^=]*= \[([^\]]*)\]",
        (SAMPLES.parents[2] / "frontend/src/lib/scan-actions.ts").read_text(encoding="utf-8"))
    User = get_user_model()
    allowed = set()
    for role in User.Roles.values:
        asker = APIClient()
        asker.force_authenticate(User.objects.create_user(f"a-{role}", password=None, role=role))
        answer = asker.post(f"/api/pentest/scans/{uuid.UUID(int=9)}/reconcile/")
        assert answer.status_code in (403, 404), answer.content
        if answer.status_code == 404:
            allowed.add(role)
    assert allowed and set(re.findall(r'"(\w+)"', offered.group(1))) == allowed
