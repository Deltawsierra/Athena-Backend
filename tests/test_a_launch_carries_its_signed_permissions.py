"""A launch carries what its scan may do, signed for the engine; a change while it runs only ever takes away;
a sign-in goes to the engine alone; and a Stop waits for none of it."""

from __future__ import annotations

import json
import logging
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.apps import apps
from django.db import DatabaseError
from mythos_core import scan_permissions as core
from mythos_core.outcome import raw_public_key

from ai_engine.services import cyberengine_client as engine
from assurance.scan_permissions import asking, rule, signing
from assurance.scan_permissions.models import ScanPermissionSet, ScanSignIn
from pentest import views
from pentest.models import PentestScan
from tests.test_a_scan_may_do_what_its_permissions_say import ENGINE, HOST, World

pytestmark = pytest.mark.django_db

KEY = Ed25519PrivateKey.generate()
RING = core.set_keyring([raw_public_key(KEY)], other_roles={})
WORD = "Correct-Horse-Battery"
SIGN_IN = {
    "enabled": True,
    "login_url": f"https://{HOST}/login",
    "authenticated_marker": "Sign out",
    "identities": [{"name": "test account", "login_fields": {"user": "tester-one", "password": WORD}}],
}
ON = {"sign_in": {"on": True, "why": "The shop is behind a login"}}


class Signed(World):
    """The world of the permissions, with an engine that takes a signed set."""

    def __init__(self, monkeypatch, settings):
        super().__init__(monkeypatch)
        settings.SCAN_PERMISSIONS_SIGNING_KEY = KEY.private_bytes_raw().hex()
        settings.SCAN_PERMISSIONS_CUSTOMER = "northwind"
        settings.ASSURANCE_CREDENTIAL_KEY = Fernet.generate_key().decode()
        settings.FAILSAFE_POLL_TOKEN = "the engine's own"
        self.understood, self.sent, self.answers = {"permissions"}, [], []
        monkeypatch.setattr(f"{ENGINE}.understands", lambda client: frozenset(self.understood))
        monkeypatch.setattr(signing, "_said", None)
        monkeypatch.setattr(views, "FULL_QUEUE_WAITS", (0.0, 0.0))

    def run(self, url, **sent):
        self.sent.append(sent)
        answer = self.answers.pop(0) if self.answers else engine.ScanStillRunning("going", run_id=str(uuid4()))
        if isinstance(answer, Exception):
            raise answer
        return answer

    def told(self, envelope, launch_id):
        """What the engine reads of a set, by the core's own reader."""
        return core.read_set(
            envelope, RING, ships=rule.SHIPS, product="athena", customer="northwind", launch_id=launch_id, target_host=HOST
        )

    def engine_asks(self, launch_id, since=0, token="the engine's own"):
        return self.client.get(
            f"/api/pentest/engine/scan-permissions/{launch_id}/?since={since}", HTTP_X_FAILSAFE_POLL_TOKEN=token
        )


@pytest.fixture
def world(monkeypatch, settings, client):
    made = Signed(monkeypatch, settings)
    made.client = client
    return made


def test_the_rule_is_the_cores_own_and_the_set_names_the_engines_four():
    assert rule.decide is core.decide
    assert dict(rule.SHIPS) == {"sign_in": False, "wrong_passwords": False, "no_mark": False, "retest": True}


def test_an_engine_that_takes_no_signed_set_starts_what_asks_for_none_and_nothing_else(world):
    world.understood = set()
    refused = world.start(auth=SIGN_IN, permissions=ON)
    assert (refused.status_code, refused.json()["reason"]) == (409, "engine_cannot")
    assert not world.sent and not PentestScan.objects.exists()
    page = {one["id"]: one for one in world.ask(world.boss, "get", "assurance/scan-permissions/").json()["permissions"]}
    assert page["sign_in"]["cannot"] == signing.NOT_UNDERSTOOD
    assert world.start().status_code == 202
    assert "permissions" not in world.sent[0] and "auth" not in world.sent[0]


def test_a_target_no_set_can_name_is_scanned_as_before_and_signed_in_to_by_nobody(world):
    world.engagement.scope_hosts = ["shop_one.invalid"]
    world.engagement.save()
    url = "https://shop_one.invalid/"
    assert world.start(url=url).status_code == 202 and "permissions" not in world.sent[0]
    refused = world.start(url=url, auth={**SIGN_IN, "login_url": f"{url}login"}, permissions=ON)
    assert refused.json()["reason"] == "engine_cannot" and len(world.sent) == 1


def test_a_launch_carries_its_signed_set_and_the_sign_in_goes_to_the_engine_alone(world, caplog):
    caplog.set_level(logging.DEBUG)
    assert world.start(auth=SIGN_IN).json()["reason"] == "permission_off"
    assert world.start(permissions=ON).json()["reason"] == "sign_in_missing"
    away = {**SIGN_IN, "login_url": "https://elsewhere.invalid/login"}
    assert world.start(auth=away, permissions=ON).json()["reason"] == "sign_in_malformed"
    # Only an administrator, as shipped.
    world.engagement.created_by = world.analyst
    world.engagement.save()
    assert world.start(world.analyst, auth=SIGN_IN, permissions=ON).status_code == 403
    assert not world.sent

    answer = world.start(auth=SIGN_IN, permissions=ON)
    scan, sent = PentestScan.objects.get(), world.sent[0]
    read = world.told(sent["permissions"], sent["idempotency_key"])
    assert read.read and sent["idempotency_key"] == scan.launch_key
    assert read.applied() == {
        "sign_in": {"on": True, "level": "scan"}, "retest": {"on": True, "level": "default"},
        "wrong_passwords": {"on": False, "level": "order"}, "no_mark": {"on": False, "level": "order"},
    }
    assert sent["auth"]["identities"] == SIGN_IN["identities"]
    assert (sent["no_mark"], sent["wrong_passwords"]) == (False, False)
    # In no answer, no log and no row, encrypted or not: the engine has it.
    page = world.ask(world.boss, "get", f"pentest/scans/{scan.uuid}/")
    rows = [str(list(model.objects.values_list())) for model in apps.get_models()]
    for text in (answer.content.decode(), page.content.decode(), json.dumps(world.panel(scan)), caplog.text, *rows):
        assert WORD not in text and "tester-one" not in text
    assert not ScanSignIn.objects.exists()


def test_what_the_contract_would_have_to_cover_is_turned_on_for_nobody(world):
    for name in ("wrong_passwords", "no_mark"):
        assert world.default(name, on=True, why="They said it is fine").json()["code"] == "cannot_be_turned_on"
        assert world.start(permissions={name: {"on": True, "why": "just once"}}).json()["reason"] == "not_covered"
    assert not world.sent


def test_the_engine_is_given_each_change_that_takes_away_and_none_that_adds(world):
    world.start(auth=SIGN_IN, permissions=ON)
    scan = PentestScan.objects.get()
    launch = scan.launch_key
    assert world.engine_asks(launch, token="a guess").status_code == 401
    assert world.engine_asks("athena-backend-pentest-scan-unknown").status_code == 404
    assert world.engine_asks(launch, since=0).status_code == 200
    assert world.engine_asks(launch, since=1).status_code == 304

    # Off in the panel: signed at once, and what the engine reads has it off.
    assert world.set(scan, "sign_in", False, version=1).status_code == 200
    assert world.panel(scan)["signed"]["revision"] == 2
    second = world.engine_asks(launch, since=1).json()
    assert set(second) == {"set"} and not world.told(second["set"], launch).may("sign_in")
    # On again: refused in the scan, and as a default it counts from the next launch.
    assert world.set(scan, "sign_in", True, version=2, why="again").json()["code"] == "scan_runs"
    assert world.default("sign_in", on=True, why="for all").status_code == 200
    assert world.engine_asks(launch, since=2).status_code == 304

    # A default turned off reaches the run with nobody passing it on.
    assert world.default("retest", on=False).status_code == 200
    assert world.panel(scan)["signed"]["due"] is True
    third = world.told(world.engine_asks(launch, since=2).json()["set"], launch)
    assert third.revision == 3 and not third.may("retest") and not third.may("sign_in")


def test_what_cannot_be_read_is_no_answer_to_the_engine(world):
    world.start()
    launch = PentestScan.objects.get().launch_key
    world.unreadable()
    assert world.engine_asks(launch, since=1).status_code == 503


def test_a_full_queue_is_tried_again_under_a_new_key_and_a_new_set_and_a_stop_ends_the_wait(world):
    full = engine.EngineError("full", kind=engine.ENGINE_REFUSED, status=429)
    world.answers = [full]
    assert world.start(auth=SIGN_IN, permissions=ON).status_code == 202
    first, second = world.sent
    assert first["idempotency_key"] != second["idempotency_key"] == PentestScan.objects.get().launch_key
    assert world.told(second["permissions"], second["idempotency_key"]).may("sign_in")
    assert second["auth"] == first["auth"]

    # A Stop pressed while it waits: nothing more goes out, and nothing of the Stop is left owed.
    world.sent.clear()

    def full_and_stopped(url, **sent):
        world.sent.append(sent)
        scan = PentestScan.objects.latest("pk")
        assert world.ask(world.boss, "post", f"pentest/scans/{scan.uuid}/stop/").status_code == 202
        raise full

    world.run = full_and_stopped
    assert world.start().status_code == 403
    assert len(world.sent) == 1 and PentestScan.objects.latest("pk").stop_owed is False


def test_a_launch_with_no_answer_is_sent_again_as_it_was_or_not_at_all(world):
    world.answers = [engine.LaunchOutcomeUnknown("no answer", told="No answer came.")]
    world.start(auth=SIGN_IN, permissions=ON)
    scan, first = PentestScan.objects.get(), world.sent[0]
    row = ScanSignIn.objects.get(scan_ref=scan.uuid)
    assert WORD not in row.secret_ciphertext
    assert world.ask(world.boss, "post", f"pentest/scans/{scan.uuid}/reconcile/").status_code == 202
    again = world.sent[1]
    assert (again["permissions"], again["auth"], again["idempotency_key"]) == (
        first["permissions"], first["auth"], first["idempotency_key"])
    assert not ScanSignIn.objects.exists()

    # Turned off since: it is not sent again, and whether the first started is still not known.
    world.answers = [engine.LaunchOutcomeUnknown("no answer", told="No answer came.")]
    world.start(auth=SIGN_IN, permissions=ON)
    scan = PentestScan.objects.latest("pk")
    world.set(scan, "sign_in", False, version=1)
    sent = len(world.sent)
    refused = world.ask(world.boss, "post", f"pentest/scans/{scan.uuid}/reconcile/")
    assert (refused.status_code, refused.json()["status"], len(world.sent)) == (409, "unknown", sent)


def test_a_retest_is_signed_for_its_own_launch_and_refused_where_it_is_off(world):
    world.start()
    scan = PentestScan.objects.get()
    body = {"url": f"https://{HOST}/basket", "engagement_id": world.engagement.pk, "scan": str(scan.uuid)}

    def permit(**more):
        return world.ask(world.boss, "post", "pentest/retests/permissions/", {**body, **more})

    # An engine that takes no set: a plain retest goes as it did, and one that signs in does not go.
    takes, world.understood = world.understood, set()
    plain = permit()
    assert (plain.status_code, plain.json()["launch_id"], plain.json()["permissions"]) == (200, None, None) and plain.json()["why"]
    assert permit(sign_in=ON["sign_in"]).json()["reason"] == "engine_cannot"
    world.understood = takes

    one, two = permit().json(), permit(sign_in=ON["sign_in"]).json()
    assert one["launch_id"] != two["launch_id"]
    assert not world.told(one["permissions"], one["launch_id"]).may("sign_in")
    assert world.told(two["permissions"], two["launch_id"]).may("sign_in")
    # Its own yes stands while the default is off, and a lock on the default ends it.
    assert world.engine_asks(two["launch_id"], since=1).status_code == 304
    world.default("sign_in", on=False, locked=True)
    assert not world.told(world.engine_asks(two["launch_id"], since=1).json()["set"], two["launch_id"]).may("sign_in")
    assert permit(sign_in=ON["sign_in"]).json()["reason"] == "locked"

    assert world.set(scan, "retest", False).status_code == 200
    assert permit().json()["reason"] == "permission_off"
    assert permit(scan=None).status_code == 201
    world.understood = set()
    assert permit().json()["reason"] == "permission_off"


def test_a_stop_pressed_while_a_set_is_signed_goes_out_at_once_and_nothing_starts(world, monkeypatch):
    signs, pressed = signing.first, []

    def slow(*args, **kwargs):
        scan = PentestScan.objects.get()
        pressed.append(world.ask(world.boss, "post", f"pentest/scans/{scan.uuid}/stop/").status_code)
        return signs(*args, **kwargs)

    monkeypatch.setattr(signing, "first", slow)
    assert world.start(auth=SIGN_IN, permissions=ON).status_code == 403
    assert pressed == [202] and not world.sent


def test_a_stop_reaches_the_run_while_the_engine_cannot_be_given_a_set(world, monkeypatch):
    world.start()
    scan, stopped = PentestScan.objects.get(), []
    world.unreadable()
    monkeypatch.setattr(signing, "_key", lambda: (_ for _ in ()).throw(signing.NoKey("made up")))
    monkeypatch.setattr(f"{ENGINE}.abort_scan", lambda client, run, reason=None: stopped.append(run) or {"detail": "in force"})
    assert world.ask(world.boss, "post", f"pentest/scans/{scan.uuid}/stop/").status_code == 200
    assert stopped == [scan.engine_run_id]


def test_a_scan_kept_from_a_check_it_was_set_to_run_is_never_clean_and_the_report_says_so(world):
    row = {"check": "sign_in", "because": "permission_off", "permission": "sign_in", "level": "scan", "at": "2026-12-30T10:00:00Z"}
    found = {"results": [], "not_tested": [{**row, "asked": False}]}
    assert PentestScan.derive_verdict(found) == PentestScan.VERDICT_READY
    found["not_tested"][0]["asked"] = True
    assert PentestScan.derive_verdict(found) is None and PentestScan.scan_was_incomplete(found)
    scan = world.scan(status=PentestScan.STATUS_COMPLETED, engine_response=found)
    assert asking.lines_of_scan(scan) == [
        asking.NOT_TESTED,
        "What is behind the sign-in was not tested to the end. Sign in to the tested system was turned off while the scan ran.",
    ]
    assert world.panel(scan)["not_tested"][0]["asked"] is True


def test_a_set_that_cannot_be_kept_is_not_sent(world, monkeypatch):
    monkeypatch.setattr(ScanPermissionSet, "save", lambda *a, **k: (_ for _ in ()).throw(DatabaseError("made up")))
    refused = world.start()
    assert (refused.status_code, refused.json()["reason"]) == (409, "permissions_not_read") and not world.sent
