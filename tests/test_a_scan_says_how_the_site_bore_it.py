"""What the engine says of how the site bore a scan (``coverage.site``) is kept and served, and a scan
the engine ended for the site reads as ended by Athena: on the record, in its SARIF log and in its
report, never as somebody's stop and never as a scan that found nothing."""

from __future__ import annotations

import copy

import pytest

from pentest.models import PentestScan
from tests import test_a_launch_says_the_kind_of_an_engine_failure as launches
from tests import test_a_pending_scan_is_collected_and_a_stopped_run_is_never_ingested as collects
from tests.test_a_scan_leaves_as_a_sarif_log import _run, _said, _scan, _user

pytestmark = pytest.mark.django_db
engine, world = collects.engine, launches.world

WHY = ("The site took 9.0 seconds to answer, where it took 0.20 before the scan (45 times as long), and did not "
       "recover after 3 pauses, so the scan was ended.")
ENDED = {"state": "ended", "says": WHY, "seconds_before": 0.2, "troubles": 1, "seconds_between_requests": 0.0,
         "extra_requests": 6, "extra_connections": 0}
SLOWED = {**ENDED, "state": "slowed", "seconds_between_requests": 0.25,
          "says": "The site had trouble 1 time during the scan. Each time the scan paused until the site answered as before."}
BY_ATHENA = "Ended by Athena because your site had trouble. " + WHY


def _partial(site):
    held = copy.deepcopy(collects.PARTIAL)
    held["coverage"]["site"] = site
    return held


def test_a_scan_ended_for_the_site_reads_so_on_the_record_and_in_the_log(engine):
    client, scan, run_id, _ = collects._pending_scan(engine)
    collects._end(engine, run_id, "aborted", reason=WHY, result=_partial(ENDED))
    body = collects._collect(client, scan).json()
    assert body["status"] == "stopped" and body["verdict"] is None
    assert body["error_message"].startswith(BY_ATHENA) and "no clean result" in body["error_message"]
    assert body["site"] == {**ENDED, "ended_the_scan": True}
    assert body["engine_response"]["coverage"]["site"] == ENDED
    scan.refresh_from_db()
    run = _run(scan.user, scan)
    said = _said(run)
    assert "scan-stopped" not in said and said["scan-ended-for-the-site"].startswith(BY_ATHENA)
    assert run["properties"]["coverage"]["site"]["state"] == "ended" and run["properties"]["finished"] is False
    assert "was ended by Athena because your site had trouble" in client.get(f"/api/pentest/scans/{scan.uuid}/pdf/").json()["error"]


def test_a_stop_that_came_while_the_site_had_trouble_stays_that_stop(engine):
    client, scan, run_id, _ = collects._pending_scan(engine)
    collects._end(engine, run_id, "aborted", reason="stopped by an operator", result=_partial(ENDED))
    body = collects._collect(client, scan).json()
    assert body["error_message"] == "Stopped on the engine: stopped by an operator"
    assert body["site"]["ended_the_scan"] is False and body["site"]["says"] == WHY


def test_a_launch_that_waited_for_such_a_run_records_the_same(world):
    client, engagement, say = world
    say(launches._running, launches._ended("aborted", reason=WHY, result=_partial(ENDED)))
    answer = launches._scan(client, engagement)
    scan = PentestScan.objects.get(uuid=answer.json()["scan_id"])
    assert scan.status == "stopped" and scan.error_message.startswith(BY_ATHENA)
    assert scan.engine_response["coverage"]["site"] == ENDED


def test_a_slower_scan_says_it_in_the_log_and_the_report_and_an_older_engine_says_nothing():
    from pentest.utils import _render_scan_pdf_bytes_reportlab, render_scan_pdf_bytes
    from tests.pdf_text import read_pdf

    owner, checks = _user(), [{"check": "csrf", "state": "performed"}]
    scan = _scan(owner, [])
    scan.engine_response = {"results": [], "coverage": {"checks": checks, "site": SLOWED, "notes": [SLOWED["says"]]}}
    scan.save()
    notice = next(n for n in _run(owner, scan)["invocations"][0]["toolExecutionNotifications"] if n["descriptor"]["id"] == "site")
    assert (notice["level"], notice["message"]["text"]) == ("warning", SLOWED["says"])
    for made in (render_scan_pdf_bytes(scan), _render_scan_pdf_bytes_reportlab(scan)):
        text = " ".join(" ".join(" ".join(page) for page in read_pdf(made).shown).split())
        assert text.count("How your site bore the scan: " + SLOWED["says"]) == 1
    before = _scan(owner, [], checks=checks)
    assert "site" not in _said(_run(owner, before)) and "site" not in _run(owner, before)["properties"]["coverage"]
