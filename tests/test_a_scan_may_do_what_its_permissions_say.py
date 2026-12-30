"""What a scan may do is asked in this service at the moment of use, by one rule: a ceiling can only say
no, a scan's own setting goes before the default, a lock beats both, and what cannot be read is off. No
stop reads any of it."""

from __future__ import annotations

import itertools
from datetime import timedelta
from uuid import uuid4

import pytest
from django.contrib.auth import get_user_model
from django.core.mail import EmailMessage
from django.db import DatabaseError, connection
from django.db.models.query import QuerySet
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.dispatch import dispatch_for_blocking_decision, maybe_dispatch_finding
from assurance.models import Deployment, DispatchPolicy
from assurance.scan_permissions import asking, changing, rule
from assurance.scan_permissions.models import (
    ScanPermissionDefault,
    ScanPermissionSet,
    ScanPermissionSetting,
    ScanPermissionUse,
    ScanSignIn,
)
from pentest.models import Engagement, PentestScan
from tests import test_assurance_connector_dispatch as tickets

pytestmark = pytest.mark.django_db

TABLES = (ScanPermissionDefault, ScanPermissionSetting, ScanPermissionUse, ScanPermissionSet, ScanSignIn)
ENGINE = "ai_engine.services.cyberengine_client.CyberEngineClient"
HOST = "offline.invalid"


class World:
    def __init__(self, monkeypatch):
        User = get_user_model()
        self.monkeypatch = monkeypatch
        self.boss = User.objects.create_user("admin-1", password=None, role=User.Roles.ADMIN)
        self.analyst = User.objects.create_user("analyst-1", password=None, role=User.Roles.ANALYST)
        self.viewer = User.objects.create_user("viewer-1", password=None)
        now = timezone.now()
        self.engagement = Engagement.objects.create(
            created_by=self.boss,
            name="Q3",
            status="running",
            scope_hosts=[HOST],
            testing_window_start=now - timedelta(hours=1),
            testing_window_end=now + timedelta(hours=1),
        )
        self.launched, self.mailed, self.during = [], [], None
        monkeypatch.setattr("pentest.views.target_is_out_of_bounds", lambda url: None)
        monkeypatch.setattr("pentest.views.preflight.check", self.preflight)
        monkeypatch.setattr("pentest.views.render_scan_pdf_bytes", lambda scan: b"%PDF-")
        monkeypatch.setattr("pentest.views.save_pdf_to_scan", lambda scan, pdf: None)
        monkeypatch.setattr(f"{ENGINE}.run_scan", lambda client, url, **kwargs: self.run(url, **kwargs))
        monkeypatch.setattr(EmailMessage, "send", lambda mail, fail_silently=False: self.mailed.append(mail.to))
        self.at_preflight = lambda: None

    def preflight(self, *args, **kwargs):
        self.at_preflight()
        return {"verdict": "unchanged"}

    def run(self, url, **kwargs):
        self.launched.append(url)
        if self.during:
            self.during(PentestScan.objects.latest("pk"))
        return {"results": []}

    def ask(self, who, method, path, body=None):
        client = APIClient()
        client.force_authenticate(who)
        return getattr(client, method)(f"/api/{path}", body, format="json")

    def start(self, who=None, **more):
        return self.ask(
            who or self.boss,
            "post",
            "pentest/scan/",
            {"url": f"https://{HOST}/", "consent": True, "engagement_id": self.engagement.pk, **more},
        )

    def default(self, name, who=None, version=None, **body):
        if version is None:
            version = asking.default_of(name).version
        return self.ask(who or self.boss, "put", f"assurance/scan-permissions/defaults/{name}/", {"version": version, **body})

    def set(self, scan, name, on, who=None, version=0, **body):
        return self.ask(
            who or self.boss,
            "put",
            f"assurance/scan-permissions/scans/{scan.uuid}/{name}/",
            {"on": on, "version": version, **body},
        )

    def panel(self, scan, who=None):
        return self.ask(who or self.boss, "get", f"assurance/scan-permissions/scans/{scan.uuid}/").json()

    def scan(self, status=PentestScan.STATUS_PENDING, **more):
        return PentestScan.objects.create(
            user=self.boss, engagement=self.engagement, target_url=f"https://{HOST}/", consent=True, status=status, **more
        )

    def unreadable(self):
        """The tables cannot be read or written; everything else can."""
        whole = QuerySet._fetch_all

        def fetch(rows):
            if rows.model in TABLES:
                raise DatabaseError("made up")
            return whole(rows)

        def nothing(rows, *args, **kwargs):
            if rows.model in TABLES:
                raise DatabaseError("made up")
            return found(rows, *args, **kwargs)

        found = QuerySet.exists
        self.monkeypatch.setattr(QuerySet, "_fetch_all", fetch)
        self.monkeypatch.setattr(QuerySet, "exists", nothing)
        for table in TABLES:
            self.monkeypatch.setattr(table, "save", lambda *a, **k: (_ for _ in ()).throw(DatabaseError("made up")))


@pytest.fixture
def world(monkeypatch):
    return World(monkeypatch)


def test_the_rule_is_what_its_formula_says_in_every_case():
    three = (None, True, False)
    for stopped, installation, order, locked, scan, system, on in itertools.product(
        (False, True), three, three, (False, True), three, three, (False, True)
    ):
        if locked and on:
            continue
        got = rule.decide(
            rule.Default(on, locked), stopped=stopped, installation=installation, order=order, scan=scan, system=system
        )
        chosen = next((one for one in (scan, system) if one is not None), on)
        assert got.on == (not stopped and installation is not False and order is not False and not locked and chosen)
        # A ceiling nobody asked is said, never passed over.
        assert got.not_asked == tuple(n for n, asked in (("installation", installation), ("order", order)) if asked is None)
        assert rule.said(got)
        # A customer's own setting chooses where a system's does: below every ceiling, above the default.
        assert scan is not None or got.on == rule.decide(
            rule.Default(on, locked), stopped=stopped, installation=installation, order=order, customer=system
        ).on
    assert rule.decide(None, scan=True) == rule.Decision(False, rule.UNREADABLE, ("installation", "order"))


def test_with_nothing_stored_the_shipped_defaults_hold_and_everybody_signed_in_reads_them(world):
    served = world.ask(world.viewer, "get", "assurance/scan-permissions/").json()
    assert {one["id"]: (one["on"], one["stored"]) for one in served["permissions"]} == {
        rule.PENETRATION: (True, False),
        rule.VULNERABILITY: (True, False),
        rule.SIGN_IN: (False, False),
        rule.WRONG_PASSWORDS: (False, False),
        rule.NO_MARK: (False, False),
        rule.RETEST: (True, False),
        rule.EMAIL: (False, False),
        rule.TICKETS: (False, False),
        rule.ALERTS: (False, False),
        rule.TOLD: (False, False),
    }
    assert "only where the recorded contract allows it" in " ".join(served["not_asked"])
    assert "not signed" in " ".join(served["not_asked"]) and served["you"] == {
        "may_change_defaults": False,
        "may_turn_off_in_a_scan": False,
    }
    assert APIClient().get("/api/assurance/scan-permissions/").status_code in (401, 403)


def test_a_kind_that_is_off_starts_nothing_and_an_administrator_may_allow_one_scan(world):
    assert world.default(rule.VULNERABILITY, on=False).status_code == 200
    refused = world.start(test_type="vulnerability_scan")
    assert (refused.status_code, refused.json()["reason"]) == (409, "permission_off")
    assert not PentestScan.objects.exists() and not world.launched
    assert world.start(test_type="penetration_test").status_code == 200
    asked = {"permissions": {rule.VULNERABILITY: {"on": True, "why": "Practice system"}}, "test_type": "vulnerability_scan"}
    assert world.start(world.analyst, **asked).status_code == 403
    assert len(world.launched) == 1
    assert world.start(**asked).status_code == 200 and len(world.launched) == 2
    # A lock beats the scan's own setting.
    assert world.default(rule.VULNERABILITY, locked=True).status_code == 200
    assert world.start(**asked).status_code == 409 and len(world.launched) == 2


def test_a_kind_turned_off_after_the_start_was_let_through_sends_no_launch(world):
    world.at_preflight = lambda: world.default(rule.PENETRATION, on=False)
    answer = world.start()
    assert (answer.status_code, answer.json()["reason"]) == (409, "permission_off") and not world.launched
    scan = PentestScan.objects.get()
    assert scan.status == PentestScan.STATUS_FAILED and "Nothing was started" in scan.error_message
    # One whose launch was lost is asked again before it is sent again.
    lost = world.scan(PentestScan.STATUS_UNKNOWN)
    assert world.ask(world.boss, "post", f"pentest/scans/{lost.uuid}/reconcile/").status_code == 409
    lost.refresh_from_db()
    assert not world.launched and lost.status == PentestScan.STATUS_UNKNOWN


def test_an_address_typed_for_a_scan_mails_its_report_as_before_and_a_lock_holds_it(world):
    assert world.start(recipient_email="ciso@customer.example").status_code == 200
    assert world.mailed == [["ciso@customer.example"]]
    # From before there were permissions: the address is still the yes, on the day of the update.
    old = world.scan(PentestScan.STATUS_COMPLETED, recipient_email="old@customer.example")
    assert world.ask(world.boss, "post", f"pentest/scans/{old.uuid}/email/").status_code == 200
    assert world.default(rule.EMAIL, locked=True).status_code == 200
    assert world.ask(world.boss, "post", f"pentest/scans/{old.uuid}/email/").status_code == 409
    assert world.start(recipient_email="ciso@customer.example").status_code == 200
    held = PentestScan.objects.latest("pk")
    assert len(world.mailed) == 2 and not held.email_sent and "locked off for every scan" in held.error_message
    assert asking.lines_of_scan(held) == [asking.NOT_DONE, "The report was not emailed. Locked off for every scan."]
    assert [one["permission"] for one in world.panel(held)["not_done"]] == [rule.EMAIL]


def test_off_while_a_scan_runs_acts_at_the_next_use_and_on_never_widens_it(world):
    def off_and_on(scan):
        assert world.set(scan, rule.EMAIL, False, who=world.boss, version=1).status_code == 200
        refused = world.set(scan, rule.EMAIL, True, version=2, why="Changed my mind")
        assert (refused.status_code, refused.json()["code"]) == (409, "scan_runs")

    world.during = off_and_on
    assert world.start(recipient_email="ciso@customer.example").status_code == 200 and not world.mailed

    # The default, turned off and on again while the scan runs, stays off for that scan and counts for the next.
    world.during = None
    world.default(rule.EMAIL, on=True, why="All of them")
    world.during = lambda scan: (world.default(rule.EMAIL, on=False), world.default(rule.EMAIL, on=True, why="Again"))
    world.start(recipient_email="ciso@customer.example")
    assert not world.mailed
    world.during = None
    world.start(recipient_email="ciso@customer.example")
    assert len(world.mailed) == 1


def test_who_may_change_what_and_what_needs_a_reason(world):
    done = world.scan(PentestScan.STATUS_COMPLETED)
    PentestScan.objects.filter(pk=done.pk).update(user=world.analyst)
    assert world.default(rule.EMAIL, who=world.analyst, on=True, why="x").status_code == 403
    assert world.default(rule.EMAIL, on=True).json()["code"] == "why_missing"
    assert world.default(rule.EMAIL, on=True, locked=True, why="x").json()["code"] == "locks_off_only"
    assert world.set(done, rule.TICKETS, True, who=world.analyst, why="x").json()["code"] == "administrators_only"
    assert world.set(done, rule.EMAIL, False, who=world.viewer).status_code == 404
    # Off is free, for whoever may start scans, with no reason and no version.
    assert (
        world.ask(
            world.analyst, "put", f"assurance/scan-permissions/scans/{done.uuid}/{rule.EMAIL}/", {"on": False}
        ).status_code
        == 200
    )
    # An administrator opens it.
    assert world.default(rule.TICKETS, who_may="starters").status_code == 200
    assert world.set(done, rule.TICKETS, True, who=world.analyst, why="They asked").status_code == 200
    assert world.default(rule.TICKETS, locked=True).status_code == 200
    assert world.set(done, rule.TICKETS, None, who=world.analyst, version=1).status_code == 200
    assert world.default(rule.TICKETS, locked=False).json()["code"] == "why_missing"
    changes = world.ask(world.boss, "get", "assurance/scan-permissions/history/").json()["changes"]
    assert [(c["title"], c["by"], c["why"]) for c in changes][-1] == ("Email the report", "analyst-1", "")
    assert {c["why"] for c in changes} == {"", "They asked"} and len(changes) == ScanPermissionDefault.objects.count() + 3


def test_two_people_at_once_and_the_second_is_told(world):
    assert world.default(rule.EMAIL, version=0, on=True, why="First").status_code == 200
    second = world.default(rule.EMAIL, version=0, who_may="admins")
    assert (second.status_code, second.json()["code"]) == (409, "changed_meanwhile")
    # The same where both passed the check: the table takes one row of a version.
    row = ScanPermissionDefault.objects.get()
    with pytest.raises(changing.ChangeRefused, match="meanwhile"):
        changing._insert(
            ScanPermissionDefault(
                permission=row.permission,
                version=1,
                on=False,
                who_may="admins",
                was_on=True,
                was_locked=False,
                was_who_may="admins",
                changed_by_ref="user:1",
            )
        )
    assert ScanPermissionDefault.objects.count() == 1


def test_a_default_turned_off_leaves_the_scans_that_differ_unless_they_are_ended_too(world):
    scan = world.scan(PentestScan.STATUS_COMPLETED)
    world.default(rule.EMAIL, on=True, why="All")
    world.default(rule.EMAIL, on=False)
    assert world.set(scan, rule.EMAIL, True, why="This one").status_code == 200

    def differ():
        served = world.ask(world.boss, "get", "assurance/scan-permissions/").json()["permissions"]
        return next(one for one in served if one["id"] == rule.EMAIL)["scans"]["count"]

    assert differ() == 1 and asking.ask(rule.EMAIL, scan=scan).on
    ended = world.default(rule.EMAIL, on=False, end_own=True)
    assert ended.json()["ended"] == 1 and differ() == 0 and not asking.ask(rule.EMAIL, scan=scan).on


@tickets.with_key
def test_a_system_with_automatic_tickets_on_keeps_them_and_a_scan_can_differ(world):
    dep = Deployment.objects.create(name="till", owner=world.boss)
    tickets._jira_binding(dep)
    DispatchPolicy.objects.create(deployment=dep, enabled=True, min_severity="high")
    scan = world.scan(PentestScan.STATUS_COMPLETED)

    def opened(title, **more):
        wire = tickets.FakeTransport(tickets.FakeResponse(201, {"key": "SEC-1"}))
        maybe_dispatch_finding(tickets._finding(dep, title=title, **more), transport_factory=lambda: wire)
        return len(wire.calls)

    assert opened("a") == 1
    served = world.ask(world.boss, "get", "assurance/scan-permissions/").json()["permissions"]
    served = next(one for one in served if one["id"] == rule.TICKETS)
    assert [(one["name"], one["on"]) for one in served["systems"]["named"]] == [("till", True)] and not served["on"]
    assert world.set(scan, rule.TICKETS, False).status_code == 200
    assert opened("b", scan=scan) == 0 and "Tickets were not opened by themselves. Off for this scan." in asking.lines_of_scan(
        scan
    )
    # Its old address still switches it, and the change is kept with who and when.
    path = f"assurance/deployments/{dep.uuid}/dispatch-policy/"
    assert world.ask(world.boss, "put", path, {"enabled": False}).json()["automatic_tickets"]["on"] is False
    assert opened("c") == 0 and ScanPermissionSetting.objects.filter(subject="system", on=False, was_on=True).count() == 1
    # A system that had them switched off stays off when the default is turned on.
    world.default(rule.TICKETS, on=True, why="All systems")
    assert opened("d") == 0
    # One whose thresholds are set and nothing said of this follows the default, as a system with no setting.
    other = Deployment.objects.create(name="desk", owner=world.boss)
    tickets._jira_binding(other)
    assert world.ask(world.boss, "put", f"assurance/deployments/{other.uuid}/dispatch-policy/", {"min_severity": "low"}).status_code == 200
    assert asking.ask(rule.TICKETS, deployment=other) == rule.Decision(True, rule.DEFAULT, ("installation", "order"))


@tickets.with_key
def test_a_ticket_that_waits_is_asked_again_right_before_it_is_sent(world):
    dep = Deployment.objects.create(name="till", owner=world.boss)
    tickets._jira_binding(dep)
    DispatchPolicy.objects.create(deployment=dep, enabled=True, min_severity="high")
    finding = tickets._finding(dep)
    wire = tickets.FakeTransport()

    def turned_off_on_the_way():
        world.default(rule.TICKETS, locked=True)
        return wire

    assert maybe_dispatch_finding(finding, transport_factory=turned_off_on_the_way) == []
    assert not wire.calls and not finding.dispatch_attempts.exists()


@tickets.with_key
def test_unreadable_refuses_a_start_and_holds_an_email_and_a_ticket(world):
    dep = Deployment.objects.create(name="till", owner=world.boss, decision=Deployment.Decision.PAUSED)
    tickets._jira_binding(dep)
    DispatchPolicy.objects.create(deployment=dep, enabled=True, min_severity="high", on_blocking_decision=True)
    finding = tickets._finding(dep)
    done = world.scan(PentestScan.STATUS_COMPLETED, recipient_email="ciso@customer.example")
    world.unreadable()
    refused = world.start()
    assert (refused.status_code, refused.json()["reason"]) == (409, "permissions_not_read")
    assert "Stop works" in refused.json()["error"] and not world.launched and PentestScan.objects.count() == 1
    assert world.ask(world.boss, "post", f"pentest/scans/{done.uuid}/email/").status_code == 409 and not world.mailed
    wire = tickets.FakeTransport()
    [attempt] = dispatch_for_blocking_decision(dep, transport_factory=lambda: wire)
    assert (
        attempt.finding_id == finding.pk and attempt.outcome == attempt.Outcome.FAILED and not wire.calls
    )  # tried again later
    assert asking.lines_of_scan(done) == [asking.NOT_KNOWN]


def test_every_stop_goes_through_while_the_permissions_cannot_be_read_and_reads_none_of_them(world, monkeypatch):
    dep = Deployment.objects.create(name="till", owner=world.boss)
    DispatchPolicy.objects.create(deployment=dep, enabled=True, on_blocking_decision=True)
    scan, other = world.scan(engine_run_id="run-1"), world.scan(engine_run_id="run-2")
    world.start()  # a kind on record, so that there is something to read
    sent = []
    monkeypatch.setattr(f"{ENGINE}.abort_scan", lambda self, run, **kwargs: sent.append(run) or {"detail": "in force"})
    world.unreadable()
    with CaptureQueriesContext(connection) as asked:
        assert world.ask(world.boss, "post", f"pentest/scans/{scan.uuid}/stop/").status_code == 200
        assert (
            world.ask(world.boss, "patch", f"pentest/engagements/{world.engagement.pk}/", {"status": "paused"}).status_code
            == 200
        )
        paused = world.ask(world.boss, "post", f"assurance/deployments/{dep.uuid}/recompute/", {"paused": True})
        assert paused.status_code == 200, paused.content
        gone = world.ask(world.boss, "delete", f"auth/users/{world.analyst.pk}/")
        assert gone.status_code != 500
    other.refresh_from_db()
    dep.refresh_from_db()
    assert dep.decision == Deployment.Decision.PAUSED
    assert sent[0] == "run-1" and other.stop_requested_at is not None
    assert not [one["sql"] for one in asked.captured_queries if "scanpermission" in one["sql"].lower()]


def test_the_switch_of_a_system_goes_off_while_the_permissions_cannot_be_read_and_not_on(world):
    """Switching automatic tickets off is a stop (safety.stops): one row of the system's own, first."""
    dep = Deployment.objects.create(name="till", owner=world.boss)
    DispatchPolicy.objects.create(deployment=dep, enabled=True)
    path = f"assurance/deployments/{dep.uuid}/dispatch-policy/"
    world.unreadable()
    off = world.ask(world.boss, "put", path, {"enabled": False})
    assert (off.status_code, off.json()["enabled"], off.json()["automatic_tickets"]["on"]) == (200, False, False)
    assert DispatchPolicy.objects.get().enabled is False
    assert world.ask(world.boss, "put", path, {"enabled": True}).status_code == 409
    assert DispatchPolicy.objects.get().enabled is False


def test_what_the_assistant_may_read_can_differ_for_one_customer_and_is_no_scans_to_say(world):
    mine, other = uuid4(), uuid4()

    def put(on, who=None, customer=mine, name=rule.ALERTS, **body):
        path = f"assurance/scan-permissions/customers/{customer}/{name}/"
        return world.ask(who or world.boss, "put", path, {"on": on, **body})

    def stands(customer=mine):
        served = world.ask(world.viewer, "get", f"assurance/scan-permissions/?customer={customer}")
        return served.json()["customer"]["permissions"][rule.ALERTS]["on"]

    assert put(True, version=0).json()["code"] == "why_missing"
    assert put(True, world.analyst, version=0, why="Mine").status_code == 403
    assert put(True, name=rule.TOLD, version=0, why="x").json()["code"] == "not_per_customer"
    assert put(True, version=0, why="They asked").status_code == 200
    assert (stands(), stands(other)) == (True, False)
    named = lambda who: next(  # noqa: E731
        one["customers"]["named"]
        for one in world.ask(who, "get", "assurance/scan-permissions/").json()["permissions"]
        if one["id"] == rule.ALERTS
    )
    assert [one["uuid"] for one in named(world.boss)] == [str(mine)] and named(world.viewer) == []
    # Off is free, and a lock beats a customer's own yes.
    assert put(False, world.viewer).status_code == 403 and put(False, world.analyst).status_code == 200 and not stands()
    assert put(True, version=2, why="Again").status_code == 200 and stands()
    assert world.default(rule.ALERTS, locked=True).status_code == 200 and not stands()
    assert put(True, customer=other, version=0, why="x").json()["code"] == "locked"
    world.default(rule.ALERTS, locked=False, why="Allowed again")
    assert stands() and world.default(rule.ALERTS, on=False, end_own=True).json()["ended"] == 1 and not stands()
    changes = world.ask(world.boss, "get", "assurance/scan-permissions/history/").json()["changes"]
    assert [one["ref"] for one in changes if one["of"] == "customer"] == [str(mine)] * 4
    # No scan asks either of the two, so none has a setting of it.
    scan = world.scan()
    assert not {rule.ALERTS, rule.TOLD} & {one["id"] for one in world.panel(scan)["permissions"]}
    assert world.set(scan, rule.TOLD, False).json()["code"] == "not_per_scan"
    assert world.start(permissions={rule.ALERTS: False}).json()["reason"] == "not_per_scan" and not world.launched
    world.unreadable()
    assert asking.ask(rule.ALERTS, customer=mine) == rule.decide(None)


@override_settings(ASSURANCE_AUTO_DISPATCH_ENABLED=False)
def test_a_permission_turned_off_ends_no_scan(world):
    running = world.scan(engine_run_id="run-1")
    world.default(rule.PENETRATION, locked=True)
    world.set(running, rule.EMAIL, False)
    running.refresh_from_db()
    assert running.status == PentestScan.STATUS_PENDING and running.stop_requested_at is None
