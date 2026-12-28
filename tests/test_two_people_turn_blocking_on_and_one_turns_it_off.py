"""Two named people turn the gateway's blocking on, for what they listed and until a day; one
person turns it off at once; and everything else is watching, with the reason.
"""

from __future__ import annotations

import hashlib
import json
import time
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.contrib.auth import get_user_model
from django.http import HttpResponse
from django.test import RequestFactory
from django.utils import timezone
from mythos_core import approval_statement as signed
from mythos_core.outcome import key_id_for, raw_public_key
from rest_framework.test import APIClient

from audit import gateway_api, gateway_approval, middleware
from audit import gateway_record as gr
from audit.models import GatewayRecord, GatewayWatched
from failsafe.models import FailsafeStopMark
from safety import gateway, stops
from safety.models import GatewayModeChange

ENGINE = "engine-lab-1"
TENANT = "client-a"
RULES = "sha256:" + "a" * 64
KEYS = {name: Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32) for n, name in enumerate(("dana", "eli", "fay"), 1)}
URL = "/api/audit/gateway/"
User = get_user_model()


def _approvers(**changes) -> dict:
    people = {
        name: {"public_key": raw_public_key(key).hex(), "status": "active", "obligations": [gr.OBLIGATION], "controls": []}
        for name, key in KEYS.items()}
    for name, change in changes.items():
        people[name] = {**people[name], **change}
    return {"schema": signed.APPROVERS_SCHEMA, "audience": ENGINE,
            "tenants": {TENANT: {"hmac_until": None, "approvers": people}}}


@pytest.fixture
def trusted(tmp_path, monkeypatch):
    path = tmp_path / "approvers.json"
    path.write_text(json.dumps(_approvers()))
    monkeypatch.setenv(gateway_approval.APPROVERS_ENV, str(path))
    monkeypatch.setattr(gateway, "watches_by_setting", lambda: False)
    monkeypatch.setattr(gateway_approval, "_was_here_before", lambda: False)
    monkeypatch.setattr(gateway_approval, "_rules", RULES)
    return path


@pytest.fixture(autouse=True)
def _memory(monkeypatch):
    """This process's memory of its own, as a process that serves has it before its first reading."""
    for name, value in {"_OFF": [False], "_READ": [False], "_PRESSES": [0], "_OWED": []}.items():
        monkeypatch.setattr(gateway, name, value)


def _read(now=None):
    """What is on record, read as the keeper reads it."""
    off = GatewayModeChange.objects.filter(why="turned_off").order_by("-at").values_list("at", flat=True).first()
    return gateway_approval.read(off, now)


def _look():
    gateway.look()
    return gateway.standing(True)


def _off(at=None):
    GatewayModeChange(at=at or timezone.now(), before="ENFORCING", mode="SHADOW", why="turned_off", by_username="fay").save()


def _nonce(name: str) -> str:
    """A nonce of its own for each ``name``: the core takes none that is one block repeated."""
    return hashlib.sha256(name.encode()).hexdigest()[:32]


def _document(**changes) -> dict:
    now = timezone.now()
    return {
        "schema": gr.SCHEMA, "audience": ENGINE, "tenant": TENANT, "gateway": gr.GATEWAY, "blocks": ["sql_injection"],
        "rules_digest": RULES, "watched": {}, "starts_at": signed.spelled_instant(now - timedelta(minutes=5)),
        "ends_at": signed.spelled_instant(now + timedelta(days=30)), "drafted_by": "user:1", "nonce": _nonce("one"),
        **changes}


def _sign(document, name, *, ago=timedelta(0), decision="approve", **changes):
    key = KEYS[name]
    said = {**gr.draft(document, name), **changes}
    said["expires_at"] = signed._instant(said["expires_at"], "expires_at")
    statement = signed.build_statement(
        decision=decision, approver_key=key_id_for(raw_public_key(key)), issued_at=timezone.now() - ago, **said)
    return signed.sign_statement(statement, key)


def _put(document, *names, ago=timedelta(0)) -> GatewayRecord:
    from audit.models import GatewaySignature

    row = GatewayRecord(document=document, digest=gr.digest(document), drafted_by_ref="user:1",
                        drafted_at=timezone.now() - ago)
    row.save()
    for name in names:
        GatewaySignature(
            record=row, envelope=_sign(document, name, ago=ago), key_id=key_id_for(raw_public_key(KEYS[name])),
            approver=name, received_from_ref="user:1", received_at=timezone.now() - ago).save()
    return row


def _client(role="admin", name=None):
    client = APIClient()
    client.force_authenticate(User.objects.create_user(name or f"{role}-1", password=None, role=role))
    return client


# ----------------------------------------------------------------- what counts


@pytest.mark.django_db
def test_two_peoples_signatures_block_and_one_or_none_only_watches(trusted):
    assert _read().why == "no_record"
    _put(_document(nonce=_nonce("two")), "dana")
    assert (_read().mode, _read().why) == ("SHADOW", "one_signature")
    _put(_document(), "dana", "eli")
    standing = _read()
    assert standing and (standing.why, standing.signers, standing.blocks) == ("in_force", ("dana", "eli"), ("sql_injection",))


@pytest.mark.django_db
def test_whatever_is_missing_ended_changed_or_unreadable_watches_and_says_why(trusted, monkeypatch):
    _put(_document(), "dana", "eli")
    assert _read()
    now = timezone.now()
    assert _read(now + timedelta(days=31)).why == "expired"
    monkeypatch.setattr(gateway_approval, "_rules", "sha256:" + "b" * 64)
    assert _read().why == "rules_changed"
    monkeypatch.setattr(gateway_approval, "_rules", RULES)

    trusted.write_text(json.dumps(_approvers(eli={"status": "revoked"})))
    assert _read().why == "one_signature"
    trusted.write_text(json.dumps(_approvers(eli={"obligations": ["another"]})))
    assert _read().why == "one_signature"
    trusted.write_text("{")
    assert _read().why == "approvers_unreadable"
    monkeypatch.delenv(gateway_approval.APPROVERS_ENV)
    assert _read().why == "approvers_unreadable"


@pytest.mark.django_db
def test_a_record_with_a_changed_word_is_not_the_one_that_was_signed(trusted):
    row = _put(_document(), "dana", "eli")
    changed = {**row.document, "blocks": ["sql_injection", "xss"]}
    GatewayRecord._base_manager.filter(pk=row.pk).update(document=changed)
    assert not _read()
    GatewayRecord._base_manager.filter(pk=row.pk).update(document={**row.document, "extra": 1})
    assert _read().why == "unreadable"


def test_a_no_and_a_statement_about_something_else_do_not_count(trusted):
    document, now = _document(), timezone.now()
    keyring, tenant = gateway_approval.approvers(now)
    assert tenant == TENANT
    good = _sign(document, "dana")
    assert gr.why_not_counted(good, document, keyring, at=now + timedelta(seconds=1)) is None
    for changes in ({"scope": "refuse: everything"}, {"destination": "another"}, {"policy_version": "sha256:" + "c" * 64}):
        assert gr.why_not_counted(_sign(document, "dana", **changes), document, keyring, at=now + timedelta(seconds=1)) \
            == "signed_for_another_record", changes
    # The same key twice is one person.
    twice = gr.standing(document, [good, _sign(document, "dana")], keyring, at=now + timedelta(seconds=1))
    assert twice.why == "one_signature"


@pytest.mark.django_db
def test_an_operators_key_that_stops_the_engine_cannot_also_approve(trusted, settings):
    settings.FAILSAFE_OPERATOR_KEYS = {"op": raw_public_key(KEYS["dana"]).hex()}
    _put(_document(), "dana", "eli")
    assert _read().why == "approvers_unreadable"


# ------------------------------------------------------------------- turned off


@pytest.mark.django_db
def test_one_person_turns_it_off_and_only_two_later_signatures_bring_it_back(trusted):
    _put(_document(), "dana", "eli", ago=timedelta(minutes=2))
    assert _look()
    answer = _client("analyst").post(URL + "watch/")
    assert (answer.status_code, answer.json()["in_force"]) == (200, True)
    assert gateway.standing(True).why == "turned_off"
    # A restart: this process's memory is gone, and the row is not.
    gateway._OFF[0], gateway._READ[0] = False, False
    assert gateway.standing(True).why == "not_read_yet"
    assert _look().why == "turned_off"
    time.sleep(0.01)
    _put(_document(nonce=_nonce("three")), "dana", "eli")
    assert _look()


@pytest.mark.django_db
def test_one_later_signature_does_not_bring_it_back(trusted):
    _off()
    time.sleep(0.01)
    _put(_document(), "dana")
    assert _look().why == "one_signature"


@pytest.mark.django_db
def test_an_off_while_the_record_is_being_read_is_not_undone_by_that_reading(trusted, monkeypatch):
    _put(_document(), "dana", "eli", ago=timedelta(minutes=2))
    read, person = gateway_approval.read, User.objects.create_user("gil", password=None, role="analyst")

    def and_a_press_meanwhile(off_at):
        found = read(off_at)
        gateway.watch_now(person)
        return found

    monkeypatch.setattr(gateway_approval, "read", and_a_press_meanwhile)
    assert _look().why == "turned_off"


@pytest.mark.django_db
def test_a_stop_of_the_engine_ends_the_record_and_the_two_sign_again(trusted):
    _put(_document(), "dana", "eli", ago=timedelta(minutes=2))
    assert _read()
    now = timezone.now()
    FailsafeStopMark.objects.create(
        engine_id=ENGINE, created_at=now, stop_uuid="00000000-0000-4000-8000-000000000001", action="pause", last_ready_at=now)
    assert _read().why == "engine_stopped"


def test_the_off_is_a_stop_and_turning_on_is_none():
    request = RequestFactory().post(URL + "watch/", data=b"anything", content_type="text/plain")
    assert stops.is_stop(request)
    assert "gateway-watch" in stops.STOP_ROUTES and stops.SHOWN_BY["gateway-watch"] == ("gateway-mode",)
    assert {"gateway-records", "gateway-signatures"} <= set(stops.NOT_STOPS)


# ------------------------------------------------------------- what a request meets


class Engine:
    """An engine that keeps to the list it is given and names it back."""

    def __init__(self, **answer):
        self.answer, self.asked = answer, []

    def __call__(self, ctx, deadline):
        self.asked.append(ctx)
        listed = ctx.get("blocks")
        refuse = bool(listed) and "sql_injection" in listed and "OR%20'1'" in ctx["query"]
        return {
            "allow": not refuse, "action": "block" if refuse else "allow", "reason": "listed_type" if refuse else "ok",
            "matched": ["sql_injection"] if "OR" in ctx["query"] else [], "mode": ctx["mode"], "prevents_dispatch": refuse,
            "rules_digest": RULES, **({"blocks": listed} if listed else {}), **self.answer}, None


def _gateway(monkeypatch, engine):
    gate = middleware.DefenderMiddleware(lambda request: HttpResponse("served"))
    monkeypatch.setattr(gate, "monitor_only", False)
    monkeypatch.setattr(gate, "operator_key", "k")
    monkeypatch.setattr(gate, "_call_engine", engine)
    return gate


#: On a read that is no way to a stop: those are never refused (safety.stops.WAYS_TO_A_STOP).
ATTACK = "/api/assurance/findings/?q=1'%20OR%20'1'='1"


@pytest.mark.django_db
def test_the_gateway_refuses_what_is_listed_while_the_record_stands_and_nothing_after(trusted, monkeypatch):
    _put(_document(), "dana", "eli", ago=timedelta(minutes=2))
    assert _look()
    engine = Engine()
    gate = _gateway(monkeypatch, engine)
    assert gate(RequestFactory().get(ATTACK)).status_code == 403
    assert (engine.asked[-1]["mode"], engine.asked[-1]["blocks"]) == ("ENFORCING", ["sql_injection"])
    assert gate(RequestFactory().get("/api/assurance/findings/")).status_code == 200
    gateway.watch_now(User.objects.create_user("gil", password=None, role="analyst"))
    assert gate(RequestFactory().get(ATTACK)).status_code == 200
    assert engine.asked[-1]["mode"] == "SHADOW" and "blocks" not in engine.asked[-1]


@pytest.mark.django_db
@pytest.mark.parametrize("answer", [
    {"allow": False, "action": "block", "reason": "malicious_signal", "prevents_dispatch": True, "blocks": None},
    {"allow": False, "action": "block", "reason": "ip_temporarily_blocked", "blocks": ["sql_injection", "xss"],
     "prevents_dispatch": True},
])
def test_an_engine_that_does_not_keep_to_the_list_blocks_nothing(trusted, monkeypatch, answer):
    _put(_document(), "dana", "eli", ago=timedelta(minutes=2))
    assert _look()
    gate = _gateway(monkeypatch, Engine(**answer))
    assert gate(RequestFactory().get(ATTACK)).status_code == 200
    assert gate._recent_failures


def test_a_mode_that_cannot_be_read_or_is_old_watches_and_never_fails_a_request(monkeypatch):
    gate = _gateway(monkeypatch, Engine(allow=False, action="block", reason="malicious_signal"))
    assert gateway.standing(True).why == "not_read_yet"
    assert gate(RequestFactory().get(ATTACK)).status_code == 200
    # A process that serves, and has not been able to read for a while.
    monkeypatch.setattr(gateway, "_WANTED", [True])
    monkeypatch.setattr(gateway, "_READ", [True])
    monkeypatch.setattr(gateway, "_READ_AT", [time.monotonic() - 60])
    assert gateway.standing(True).why == "stale"
    assert gate(RequestFactory().get(ATTACK)).status_code == 200
    monkeypatch.setattr(gateway, "standing", lambda allowed: 1 / 0)
    assert gate(RequestFactory().get(ATTACK)).status_code == 200


def test_a_stop_is_handed_on_with_the_mode_broken_the_record_hung_and_the_engine_silent(monkeypatch):
    """The rule: no gateway, in any state, stands before a stop."""
    def hangs(*args, **kwargs):
        time.sleep(30)

    gate = _gateway(monkeypatch, hangs)
    monkeypatch.setattr(gateway, "standing", hangs)
    monkeypatch.setattr(gateway_approval, "seen", hangs)
    for method, path, body in (
        ("post", URL + "watch/", {}), ("post", "/api/pentest/scans/00000000-0000-4000-8000-000000000001/stop/", {}),
        ("post", "/api/failsafe/commands/", {"action": "pause", "engine_id": "e"}),
        ("post", "/api/failsafe/commands/", {"action": "stand_down", "engine_id": "e"}),
        ("post", "/api/failsafe/commands/", {"action": "terminate", "engine_id": "e"}),
    ):
        request = getattr(RequestFactory(), method)(path, data=json.dumps(body), content_type="application/json")
        began = time.monotonic()
        assert gate(request).status_code == 200
        assert time.monotonic() - began < 2, path


# ------------------------------------------------------------- before the records


@pytest.mark.django_db
def test_an_installation_that_blocked_before_goes_on_until_its_day_a_record_or_an_off(monkeypatch):
    monkeypatch.setattr(gateway_approval, "_was_here_before", lambda: False)
    assert _look().why == "no_record"
    monkeypatch.undo()
    monkeypatch.setattr(gateway, "watches_by_setting", lambda: False)
    GatewayModeChange(mode="", why="before").save()
    standing = _read()
    assert standing and (standing.why, standing.blocks) == ("by_a_setting", None)
    monkeypatch.setenv(gateway_approval.REQUIRED_FROM_ENV, (timezone.now() + timedelta(days=2)).date().isoformat())
    assert _read()
    monkeypatch.setenv(gateway_approval.REQUIRED_FROM_ENV, timezone.now().date().isoformat())
    assert _read().why == "no_record"
    monkeypatch.setenv(gateway_approval.REQUIRED_FROM_ENV, "soon")
    assert _read().why == "no_record"
    monkeypatch.delenv(gateway_approval.REQUIRED_FROM_ENV)
    _off()
    assert _read().why == "turned_off"


@pytest.mark.django_db
def test_every_change_is_written_once_with_who_made_it(trusted):
    _look()
    assert gateway.say_how_it_stands() and not gateway.say_how_it_stands()
    row = _put(_document(), "dana", "eli", ago=timedelta(minutes=2))
    _look()
    assert gateway.say_how_it_stands() and not gateway.say_how_it_stands()
    trusted.write_text(json.dumps(_approvers(eli={"status": "revoked"})))
    _look()
    assert gateway.say_how_it_stands() and not gateway.say_how_it_stands()
    rows = GatewayModeChange.objects.order_by("id")
    assert [(one.mode, one.why, one.signed_by, one.record_digest) for one in rows] == [
        ("SHADOW", "no_record", [], ""), ("ENFORCING", "in_force", ["dana", "eli"], row.digest),
        ("SHADOW", "one_signature", [], "")]


# ------------------------------------------------------------------- the routes


def _watched_for(days):
    for n in range(days):
        at = timezone.now() - timedelta(days=n)
        GatewayWatched(since=at, until=at, rules_digest=RULES, judged=100,
                       matched={"sql_injection": {"deployment-list": 3, "claim-list": 1}}).save()


@pytest.mark.django_db
def test_a_record_is_drawn_up_only_for_rules_that_were_watched_and_turns_nothing_on(trusted):
    client = _client()
    assert client.post(URL + "records/", {"blocks": ["sql_injection"]}, format="json").json()["code"] == "not_watched_long_enough"
    _watched_for(14)
    for body in ({"blocks": []}, {"blocks": ["everything"]}, {"blocks": ["xss"], "days": 91}, {"blocks": ["xss"], "by": "me"}):
        assert client.post(URL + "records/", body, format="json").status_code == 400, body
    made = client.post(URL + "records/", {"blocks": ["sql_injection"], "days": 30}, format="json")
    assert (made.status_code, made.json()["blocking"]) == (201, False)
    seen = made.json()["document"]["watched"]
    assert (seen["days"], seen["types"]["sql_injection"]) == (14, {"requests": 56, "cases": 2})
    assert _read().why == "no_record"

    signing = f"{URL}records/{made.json()['uuid']}/signatures/"
    drafts = made.json()["drafts"]
    assert set(drafts) == set(KEYS)
    for name, blocking in (("dana", False), ("eli", True)):
        draft = drafts[name]
        statement = signed.build_statement(
            decision="approve", approver_key=key_id_for(raw_public_key(KEYS[name])), issued_at=timezone.now(),
            **{**draft, "expires_at": signed._instant(draft["expires_at"], "expires_at")})
        answer = client.post(signing, {"envelope": signed.sign_statement(statement, KEYS[name])}, format="json")
        assert (answer.status_code, answer.json()["by_the_record"]["blocking"]) == (201, blocking), answer.content
    read = _client("analyst").get(URL).json()
    assert (read["blocks"], read["approved_by"], read["types"]) == (True, ["dana", "eli"], ["sql_injection"])
    assert (read["last_change"]["signed_by"], read["last_change"]["mode"]) == (["dana", "eli"], "ENFORCING")
    assert [one["counts"] for one in read["records"][0]["signatures"]] == [True, True]


@pytest.mark.django_db
def test_a_signature_nobody_enrolled_made_is_not_recorded(trusted):
    row = _put(_document())
    stranger = Ed25519PrivateKey.from_private_bytes(b"\x09" * 32)
    statement = signed.build_statement(
        decision="approve", approver_key=key_id_for(raw_public_key(stranger)), issued_at=timezone.now(),
        **{**gr.draft(row.document, "dana"), "expires_at": signed._instant(row.document["ends_at"], "ends_at")})
    answer = _client().post(
        f"{URL}records/{row.uuid}/signatures/", {"envelope": signed.sign_statement(statement, stranger)}, format="json")
    assert (answer.status_code, answer.json()["code"]) == (409, "unknown_key")


@pytest.mark.django_db
def test_a_viewer_reads_none_of_it_and_an_analyst_draws_up_nothing(trusted):
    viewer, analyst = _client("viewer"), _client("analyst")
    assert (viewer.get(URL).status_code, viewer.post(URL + "watch/").status_code) == (403, 403)
    assert analyst.post(URL + "records/", {"blocks": ["xss"]}, format="json").status_code == 403


@pytest.mark.django_db
def test_what_is_seen_is_counted_by_type_and_route_and_written_down(monkeypatch):
    for route in ("deployment-list", "deployment-list", "claim-list"):
        gateway_approval.seen({"rules_digest": RULES, "matched": ["sql_injection", "not_a_type"], "reason": "ok"}, route)
    gateway_approval.seen({"rules_digest": RULES, "matched": [], "reason": "rate_limit"}, "claim-list")
    gateway_approval.seen({"matched": ["xss"]}, "claim-list")
    gateway_approval.write_seen()
    read = gateway_api.watched(RULES)
    assert (read["judged"], read["types"]["sql_injection"]) == (4, {"requests": 3, "cases": 2})
    assert read["types"][gr.REQUEST_RATE] == {"requests": 1, "cases": 1}
    assert gateway_api.watched(None)["reads"] == "not known"


@pytest.mark.django_db(transaction=True)
def test_the_keeper_of_a_process_puts_what_is_on_record_in_force_and_writes_it_down(trusted, monkeypatch):
    _put(_document(), "dana", "eli", ago=timedelta(minutes=2))

    class Ended(BaseException):
        pass

    class Wake:
        def clear(self):
            pass

        def wait(self, _seconds):
            raise Ended

    monkeypatch.setattr(gateway.connections, "close_all", lambda: None)
    with pytest.raises(Ended):
        gateway._keep(Wake())
    assert gateway.standing(True).why == "in_force"
    assert GatewayModeChange.objects.get().signed_by == ["dana", "eli"]


def test_the_migration_marks_only_an_installation_that_has_an_account():
    from importlib import import_module
    from types import SimpleNamespace

    mark = import_module("safety.migrations.0004_who_signed_for_the_gateways_mode").mark_an_installation_that_was_here_before
    for accounts in (True, False):
        made = []
        rows = {
            "CustomUser": SimpleNamespace(using=lambda alias, accounts=accounts: SimpleNamespace(exists=lambda: accounts)),
            "GatewayModeChange": SimpleNamespace(using=lambda alias, made=made: SimpleNamespace(create=lambda **row: made.append(row))),
        }
        apps = SimpleNamespace(get_model=lambda _app, name, rows=rows: SimpleNamespace(objects=rows[name]))
        mark(apps, SimpleNamespace(connection=SimpleNamespace(alias="default")))
        assert made == ([{"mode": "", "why": "before"}] if accounts else [])
