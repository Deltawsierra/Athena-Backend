#!/usr/bin/env python3
"""Read the sign-in log you exported from your own sign-in service, and sign what it says.

    python collect_sign_ins.py new-key KEY.pem
    python collect_sign_ins.py read LOG --format okta --issuer https://you.okta.com \\
        --deployment UUID --session-hours 8 --key KEY.pem --out RECORDS.jsonl
    python collect_sign_ins.py send RECORDS.jsonl --to https://the-service.example.com

Each finished sign-in of the log becomes one ``mythos.authentication/v1`` document, signed with
this collector's own key as ``customer-signin-collector``: the record
``POST /api/assurance/deployments/<uuid>/authentications/`` takes.

**What it asks for, and what it never asks for.** It holds no password and no token of your
sign-in service, and never contacts it: you export the log, and it reads that file. ``read``
opens no connection at all. ``send`` talks to the one address you give it, over https, follows
no redirect, and takes the credential of that route from the environment
(:data:`TOKEN_VARIABLE`); it is never printed or written.

**What it says.** Both commands print one JSON object with the counts. An entry it could not
read is named by its place in the file and why, never by what it holds; an entry that is no
finished sign-in is counted under its reason. Nothing is dropped without being counted. It ends
with 0 when everything was read or sent, 3 when something was not, 2 when nothing could be done.

**What it cannot know**, and so does not claim (:data:`NOT_KNOWN`): a log holds no end of a
session, so ``--session-hours`` is your word for how long your service keeps one; and that the
file is what your service wrote is your word too. The key vouches that this collector read it.

It needs Python, ``mythos_core`` for the one signature format, and ``cryptography``.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mythos_core import outcome as oc

ENGINE, VERSION = "customer-signin-collector", "1.0"
WORKFLOW, SCHEMA = "authentication", "mythos.authentication/v1"
EVENT_SCHEMA = "mythos.sign-in-log-entry/v1"
TOKEN_VARIABLE, TOKEN_HEADER = "SIGN_IN_COLLECTOR_TOKEN", "X-Authentication-Evidence-Token"

MAX_LOG_BYTES = 64 * 1024 * 1024
MAX_SESSION_HOURS = 24
#: The most entries that could not be read which are named one by one. The rest are counted.
MAX_NAMED = 200
DONE, NOTHING, IN_PART = 0, 2, 3

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
#: An issuer as a key may be bound to it: an https address, with no fragment and no blank.
_ISSUER = re.compile(r"https://[^\s#\x00-\x1f\x7f]{1,150}")

NOT_KNOWN = (
    "when each session ended: the log does not say it, and the length given is your word",
    "whether the log is whole: an entry that was never exported is not missed here",
    "whether the file is as your sign-in service wrote it",
)
NOT_FINISHED = "not a finished sign-in"
FAILED = "a sign-in that failed"


class Unreadable(ValueError):
    """One entry that cannot be read, and why. Never quotes the entry."""


class Refused(SystemExit):
    """Nothing can be done, and why."""

    def __init__(self, why: str) -> None:
        print(json.dumps({"done": False, "because": why}), file=sys.stderr)
        super().__init__(NOTHING)


# ----------------------------------------------------------------- the three kinds of log


def _text(entry: dict, *path: str) -> str:
    value: object = entry
    for name in path:
        value = value.get(name) if isinstance(value, dict) else None
    if not isinstance(value, str) or not value or value != value.strip() or len(value) > 120 or not value.isprintable():
        raise Unreadable(f"it has no usable {'.'.join(path)}")
    return value


def _when(value: str) -> datetime:
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        raise Unreadable("its time cannot be read") from None
    if moment.tzinfo is None:
        raise Unreadable("its time names no time zone")
    return moment.astimezone(UTC)


def _okta(entry: dict) -> tuple[str, str, datetime] | str:
    """An event of Okta's System Log. ``user.session.start`` is not counted as a sign-in: Okta
    says of it that it does not prove a usable session was created
    (https://developer.okta.com/docs/reference/api/event-types/)."""
    if _text(entry, "eventType") != "user.authentication.sso":
        return NOT_FINISHED
    if _text(entry, "outcome", "result") != "SUCCESS":
        return FAILED
    return _text(entry, "uuid"), _text(entry, "actor", "id"), _when(_text(entry, "published"))


def _entra(entry: dict) -> tuple[str, str, datetime] | str:
    """A ``signIn`` of Microsoft Graph, as the sign-in log is exported
    (https://learn.microsoft.com/en-us/graph/api/resources/signin). Its ``userId`` is the
    person's object id, which is not the ``sub`` of an ID token."""
    code = entry["status"].get("errorCode") if isinstance(entry.get("status"), dict) else None
    if type(code) is not int:
        raise Unreadable("it does not say whether the sign-in succeeded")
    if code != 0:
        return FAILED
    return _text(entry, "id"), _text(entry, "userId"), _when(_text(entry, "createdDateTime"))


def _keycloak(entry: dict) -> tuple[str, str, datetime] | str:
    """An ``EventRepresentation`` of Keycloak
    (https://www.keycloak.org/docs-api/latest/rest-api/index.html)."""
    kind = _text(entry, "type")
    if kind == "LOGIN_ERROR" or (kind == "LOGIN" and entry.get("error")):
        return FAILED
    if kind != "LOGIN":
        return NOT_FINISHED
    millis = entry.get("time")
    if type(millis) is not int or not 0 < millis < 10**14:
        raise Unreadable("its time cannot be read")
    # Not every release gives an event an id of its own: then its session and its moment name it.
    event = _text(entry, "id") if entry.get("id") is not None else f"{_text(entry, 'sessionId')}@{millis}"
    return event, _text(entry, "userId"), datetime.fromtimestamp(millis // 1000, UTC) + timedelta(milliseconds=millis % 1000)


FORMATS = {"okta": _okta, "entra": _entra, "keycloak": _keycloak}


def entries(raw: bytes) -> list[tuple[str, object]]:
    """Each entry of a log with its place: a JSON list, a list under ``value``, or one JSON
    object on each line. A line that is no JSON is an entry nobody can read."""
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Refused("the log is not UTF-8 text") from None
    try:
        whole = json.loads(text)
    except (ValueError, RecursionError):
        whole = None
    if isinstance(whole, dict) and isinstance(whole.get("value"), list):
        whole = whole["value"]
    if isinstance(whole, list):
        return [(f"entry {n}", one) for n, one in enumerate(whole, 1)]
    out: list[tuple[str, object]] = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.strip():
            try:
                out.append((f"line {n}", json.loads(line)))
            except (ValueError, RecursionError):
                out.append((f"line {n}", None))
    return out


# ------------------------------------------------------------------------------ signing


def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def signed(event: str, person: str, at: datetime, *, issuer: str, deployment: str, session: timedelta, key, run: str,
           now: datetime) -> dict:
    """One sign-in as the route takes it. The digest that names it is made from the log's own id
    of the entry, so the same entry read twice is one record there."""
    subject = f"oidc:{issuer}#{person}"
    document = {
        "schema": SCHEMA, "deployment": deployment, "person": subject, "principal": subject,
        "identity_provider": {"issuer": issuer, "protocol": "oidc"},
        "assertion_digest": oc.evidence_digest_of({"schema": EVENT_SCHEMA, "issuer": issuer, "entry": event}),
        "authenticated_at": _stamp(at), "expires_at": _stamp(at + session), "witness": "customer", "observed_at": _stamp(now),
    }
    outcome = oc.build_outcome(
        deployment=deployment, workflow=WORKFLOW, status=oc.HELD, engine=ENGINE, engine_version=VERSION, run_id=run,
        evidence_digest=oc.evidence_digest_of(document), observed_at=now)
    return {"envelope": oc.sign_outcome(outcome, key), "evidence": document}


def _key(path: Path) -> Ed25519PrivateKey:
    try:
        if os.name == "posix" and path.stat().st_mode & 0o077:
            raise Refused("others on this machine can read the key: allow only yourself (chmod 600)")
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError):
        raise Refused("the key cannot be read") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise Refused("the key is not an Ed25519 key")
    return key


def _new_file(path: Path, what: str) -> int:
    try:
        return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError:
        raise Refused(f"{what} cannot be made there: it exists already, or the folder does not take it") from None


def new_key(path: Path) -> dict:
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    with os.fdopen(_new_file(path, "the key"), "wb") as out:
        out.write(pem)
    public = oc.raw_public_key(key)
    return {
        "done": True, "key_id": oc.key_id_for(public),
        "for_the_keyring": {"engine": ENGINE, "public_key": base64.b64encode(public).decode(), "issuers": ["<your issuer>"]}}


def read(raw: bytes, form: str, *, issuer: str, deployment: str, session: timedelta, key, now: datetime) -> tuple[list, dict]:
    """The records of the log ``raw``, and what is said of every entry that is none."""
    records, left_out, unread, seen = [], {}, [], set()
    found = entries(raw)
    run = f"log-{now.strftime('%Y%m%dT%H%M%SZ')}"
    for place, entry in found:
        try:
            if not isinstance(entry, dict):
                raise Unreadable("it is not a JSON object")
            what = FORMATS[form](entry)
            if not isinstance(what, str) and what[2] > now:
                raise Unreadable("its time has not come yet")
        except Unreadable as why:
            unread.append({"place": place, "why": str(why)})
            continue
        if isinstance(what, str) or what[0] in seen:
            reason = what if isinstance(what, str) else "the same entry again"
            left_out[reason] = left_out.get(reason, 0) + 1
            continue
        seen.add(what[0])
        records.append(signed(*what, issuer=issuer, deployment=deployment, session=session, key=key, run=run, now=now))
    return records, {
        "done": True, "entries": len(found), "signed": len(records), "left_out": left_out,
        "could_not_read": len(unread), "could_not_read_where": unread[:MAX_NAMED], "not_known": list(NOT_KNOWN)}


# ------------------------------------------------------------------------------ sending


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would hand the credential to an address nobody gave."""

    def redirect_request(self, *_args, **_kwargs):
        return None


def _post(url: str, record: dict, token: str) -> tuple[int, str]:
    request = urllib.request.Request(
        url, data=json.dumps(record).encode(), method="POST",
        headers={"Content-Type": "application/json", TOKEN_HEADER: token})
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=30) as answer:
            return answer.status, ""
    except urllib.error.HTTPError as refused:
        try:
            said = json.loads(refused.read(65536))["refused"][0]["reason"]
        except (ValueError, KeyError, IndexError, TypeError, OSError):
            said = ""
        return refused.code, said if isinstance(said, str) else ""
    except OSError:
        return 0, ""


def send(lines: list[str], to: str, token: str, post=_post) -> dict:
    """Send each record to the address ``to``, and say what became of each."""
    sent, there, refused = 0, 0, []
    for n, line in enumerate(lines, 1):
        try:
            record = json.loads(line)
            deployment = record["evidence"]["deployment"]
            if _UUID.fullmatch(deployment) is None:
                raise ValueError
        except (ValueError, KeyError, TypeError):
            refused.append({"place": f"line {n}", "why": "it is no record this collector wrote"})
            continue
        code, said = post(f"{to.rstrip('/')}/api/assurance/deployments/{deployment}/authentications/", record, token)
        if code == 201:
            sent += 1
        elif code == 400 and "already recorded" in said:
            there += 1
        else:
            refused.append({"place": f"line {n}", "why": f"answered {code}" if code else "no answer: it may or may not be recorded"})
    return {"done": True, "records": len(lines), "sent": sent, "there_already": there, "not_sent": len(refused),
            "not_sent_where": refused[:MAX_NAMED]}


# ------------------------------------------------------------------------- the commands


def _arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Sign what the sign-in log you exported says.")
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("new-key", help="make this collector's own key, and print the line for the keyring")
    make.add_argument("key", type=Path)
    log = commands.add_parser("read", help="read a log and write signed records; opens no connection")
    log.add_argument("log", type=Path)
    log.add_argument("--format", choices=sorted(FORMATS), required=True)
    log.add_argument("--issuer", required=True, help="the issuer your sign-in service names itself by")
    log.add_argument("--deployment", required=True, help="the uuid of the system the records are about")
    log.add_argument("--session-hours", type=float, required=True, help="how long your service keeps a session")
    log.add_argument("--key", type=Path, required=True)
    log.add_argument("--out", type=Path, required=True)
    out = commands.add_parser("send", help="send signed records to one address")
    out.add_argument("records", type=Path)
    out.add_argument("--to", required=True)
    return parser.parse_args(argv)


def _bytes(path: Path) -> bytes:
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_LOG_BYTES + 1)
    except OSError:
        raise Refused("the file cannot be read") from None
    if len(raw) > MAX_LOG_BYTES:
        raise Refused(f"the file is larger than {MAX_LOG_BYTES} bytes: export a shorter time")
    return raw


def main(argv: list[str] | None = None) -> int:
    asked = _arguments(argv)
    if asked.command == "new-key":
        said = new_key(asked.key)
    elif asked.command == "read":
        if _UUID.fullmatch(asked.deployment) is None or _ISSUER.fullmatch(asked.issuer) is None:
            raise Refused("the deployment is a uuid, and the issuer an https address with no # and no blank")
        if not 0 < asked.session_hours <= MAX_SESSION_HOURS:
            raise Refused(f"a session is longer than 0 and at most {MAX_SESSION_HOURS} hours")
        records, said = read(
            _bytes(asked.log), asked.format, issuer=asked.issuer, deployment=asked.deployment,
            session=timedelta(hours=asked.session_hours), key=_key(asked.key), now=datetime.now(UTC))
        with os.fdopen(_new_file(asked.out, "the file of records"), "w", encoding="utf-8") as out:
            out.writelines(json.dumps(one) + "\n" for one in records)
    else:
        address, token = urllib.parse.urlsplit(asked.to), os.environ.get(TOKEN_VARIABLE, "")
        if address.scheme != "https" or not address.hostname or address.query or address.fragment or address.username:
            raise Refused("the address is https, and holds no name, no query and no fragment")
        if not token:
            raise Refused(f"the credential of the route is read from {TOKEN_VARIABLE}, which is not set")
        said = send([line for line in _bytes(asked.records).decode("utf-8", "replace").splitlines() if line.strip()], asked.to, token)
    print(json.dumps(said, indent=1))
    return IN_PART if said.get("could_not_read") or said.get("not_sent") else DONE


if __name__ == "__main__":
    sys.exit(main())
