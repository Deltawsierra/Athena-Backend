"""A secret planted in any origin never leaves Athena-Backend through a sink.

The collector-hardening roadmap item, on this service (the engines' harness is
Athena-Engine #76; achilles-engine carries it as #94): one canary per ORIGIN a
secret can come from -- each connector and posture binding's token, the key they
are encrypted under, the engine's ``X-API-Key``, the closure forward's
``MINOTAUR_OUTCOMES_KEY``, the gate's approval-read token and the observed-effect
token, the closure-evidence, failsafe poll and failsafe service tokens, the
signing key behind every signature this service verifies (a test keyring), a
proxy's userinfo in the environment, a password in a sign-in body, and what a
tenant sends in a request body or an upload. The service is driven down every
PATH -- a scan that completes; one, launched at a target with a login, the engine
refuses with a page that quotes the request back; one whose launch times out and
is reconciled; a scan's Stop, and a Stop owed and delivered by ``manage.py
deliver_owed_stops``, each also through a same-host redirect; connector pushes and
posture reads that succeed, fail with a page quoting the request, and run past
their deadline; a closure recorded and forwarded, refused, and retried by
``manage.py retry_closure_forwards``; the gate's read and an observed effect; the
failsafe's poll, a stop draft and the state read; a defender text and file scan;
everything outbound with a credentialed proxy named in the environment, the
engine reached through it (a scan's Stop delivered, and owed and delivered, by
it) and nothing else; a route that raises -- and then every route that reads is
read. After each path every
SINK is serialised whole and searched for every canary, however encoded
(tests/canary_search.py, #76's search unchanged; a PDF is read first, as a person
reads it: tests/pdf_text.py). The whole run is made once per PDF exporter, WeasyPrint
(production's) and ReportLab, and a PDF whose text cannot be read, or lacks words
known to be on its page, fails every claim that a canary is absent from its sink.

The sinks: every API answer (receipts and evidence packs among them, and the
error pages), every export (PDF), e-mail, every log record of every logger at
every level with stdout and stderr, every row of every model, every file under
``MEDIA_ROOT``, every span, and every management command's stdout and stderr.

``MATRIX`` gives every (origin, sink) cell one status: declared (the code says it
never reaches there, quoted in ``DECLARATIONS`` and checked to be there) and
asserted absent on every path; or not declared, observed and printed by
``test_the_observed_matrix``. The completeness tests hold the inventory to the
code: every route and method, every model, every management command, every
module that writes a file, configures logging, or sends a request, and every
span attribute, is classified here -- so a new sink fails until this harness
covers it.

The SAFETY RULE: the scan's Stop and ``deliver_owed_stops`` are driven with every
canary planted -- directly, through a same-host redirect and through the
environment's credentialed proxy -- and timed against their existing bounds
(``test_a_stop_is_delivered_with_every_canary_planted_and_inside_its_bound``).
Nothing this harness checks sits on a stop path; the withholding added on the
outbound path never raises (``safety.outbound.quiet``) and costs microseconds.
"""

from __future__ import annotations

import base64
import collections
import contextlib
import copy
import hashlib
import io
import json
import logging
import re
import secrets
import socket
import string
import sys
import threading
import time
import types
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests.canary_search import Needles, search, serialise
from tests.pdf_text import PRODUCERS, PdfUnreadable, exporters, pdf_texts, read_pdf, uppercased, use_exporter

ROOT = Path(__file__).resolve().parent.parent

#: pytest-django sets up the test database only for a session holding a test that
#: asks for it; the run below is one module-scoped fixture, rolled back at its end.
pytestmark = pytest.mark.django_db


def _hex(count: int) -> str:
    """Random, and never with six digits in a row: a record that refuses an account number would
    take such a word for one, in about one run of six."""
    while re.search(r"[0-9]{6}", made := secrets.token_hex(count)):
        pass
    return made


@dataclass(frozen=True)
class Origin:
    canary: str
    planted: str


#: The signing key's seed: its hex is the canary, and its raw bytes are searched too.
_SIGNING_SEED = secrets.token_bytes(32)

ORIGINS: dict[str, Origin] = {
    "connector.token": Origin(
        "cnryhook" + _hex(12), "a webhook connector binding's shared secret (X-Athena-Token)"
    ),
    "posture.token": Origin(
        "cnrypost" + _hex(12), "a cloud posture binding's read token (Authorization: Bearer)"
    ),
    "credential.key": Origin(
        Fernet.generate_key().decode("ascii"), "ASSURANCE_CREDENTIAL_KEY, the key bindings are encrypted under"
    ),
    "engine.api_key": Origin(
        "cnryapikey" + _hex(14), "CYBERENGINE_OPERATOR_KEY, sent to the engine as X-API-Key"
    ),
    "minotaur.outcomes_key": Origin(
        "cnryoutcomes" + _hex(12), "MINOTAUR_OUTCOMES_KEY, in the environment only (X-Minotaur-Key)"
    ),
    "gate.token": Origin(
        "cnrygate" + _hex(16), "ASSURANCE_GATE_APPROVAL_TOKEN, the gate's approval-read credential"
    ),
    "effect.token": Origin(
        "cnryeffect" + _hex(16), "ASSURANCE_OBSERVED_EFFECT_TOKEN, the observed-effect service's credential"
    ),
    "closure.token": Origin(
        "cnryclosure" + _hex(14), "CLOSURE_EVIDENCE_SERVICE_TOKEN, the engine service's credential"
    ),
    "failsafe.poll_token": Origin(
        "cnrypoll" + _hex(16), "FAILSAFE_POLL_TOKEN, the engines' poll credential"
    ),
    "failsafe.service_token": Origin(
        "cnryservice" + _hex(16), "FAILSAFE_SERVICE_TOKEN, the dashboard's stop credential"
    ),
    "signing.key": Origin(
        _SIGNING_SEED.hex(), "the private key behind every signature this service verifies, via a test keyring"
    ),
    "proxy.userinfo": Origin(
        "cnryproxy" + _hex(12), "the password in HTTP_PROXY/HTTPS_PROXY/ALL_PROXY's userinfo"
    ),
    "economics.feed_key": Origin(
        "cnryfeedkey" + _hex(12),
        "ECONOMICS_FRED_API_KEY and ECONOMICS_BLS_API_KEY, the feed providers' keys (FRED's in the query, BLS's in "
        "the body)",
    ),
    "request.password": Origin(
        "cnrypw" + _hex(12), "the password in a sign-in body"
    ),
    "request.body": Origin(
        "cnrybody" + _hex(12), "text in a request body: a defender text scan, a CVE to classify"
    ),
    "permissions.key": Origin(
        _hex(32), "SCAN_PERMISSIONS_SIGNING_KEY, the key that signs what a scan may do"
    ),
    "request.scan_sign_in": Origin(
        "cnrylogin" + _hex(12), "the password a scan signs in to the tested system with"
    ),
    "request.target_userinfo": Origin(
        "cnrytarget" + _hex(12), "the password in a scan target URL's userinfo"
    ),
    "tenant.evidence": Origin(
        "cnryevidence" + _hex(12), "evidence a tenant sends: a closure document, an uploaded log file"
    ),
    "exception.message": Origin(
        "CNRYEXC" + "".join(secrets.choice(string.ascii_uppercase) for _ in range(14)),
        "the message of an exception a route raises",
    ),
}
CANARY = {name: origin.canary for name, origin in ORIGINS.items()}
#: And each in capitals: the report's styles set some of its text so.
_EXTRA = uppercased(CANARY)
_EXTRA["signing.key"].update(
    {
        "seed.b64": base64.b64encode(_SIGNING_SEED).decode("ascii"),
        "seed.b64url": base64.urlsafe_b64encode(_SIGNING_SEED).decode("ascii").rstrip("="),
    }
)

#: The credentials: none of them belongs in any sink.
CREDENTIALS = frozenset(
    {
        "connector.token",
        "posture.token",
        "credential.key",
        "engine.api_key",
        "minotaur.outcomes_key",
        "gate.token",
        "effect.token",
        "closure.token",
        "failsafe.poll_token",
        "failsafe.service_token",
        "signing.key",
        "proxy.userinfo",
        "request.password",
        "request.scan_sign_in",
        "permissions.key",
        "economics.feed_key",
    }
)

SINKS: dict[str, str] = {
    "api.answers": "every answer an API route gives: JSON, text, and a stop's answer",
    "api.receipts": "the receipt, the assurance receipt and the signed assurance receipt",
    "api.packs": "evidence packs: the assurance packs, the incident pack, the vendor packet",
    "api.error_pages": "the answer to a route that raises (a 500) and to a route that does not exist",
    "exports": "every PDF a route serves, its text read: the scan report, the CVE report, the audit log",
    "mail": "every e-mail sent, whole, with its attachments (a PDF's text read)",
    "logs": "every record of every logger at every level, and stdout and stderr",
    "db": "every row of every model, serialised",
    "files": "every file under MEDIA_ROOT, read whole",
    "spans": "every span this service emits: name, attributes, events, status",
    "commands": "a management command's stdout and stderr",
}
_ALL = frozenset(SINKS)


@dataclass(frozen=True)
class Declaration:
    origins: frozenset[str]
    sinks: frozenset[str]
    #: A repository path.
    where: str
    #: Words in that file that make the cells declared: verbatim, bar line breaks
    #: and comment markers.
    says: str


DECLARATIONS: tuple[Declaration, ...] = (
    Declaration(
        frozenset({"connector.token", "posture.token"}),
        _ALL,
        "assurance/views.py",
        "The credential VALUE is never returned.",
    ),
    Declaration(
        frozenset({"connector.token", "posture.token"}),
        frozenset({"db"}),
        "assurance/views.py",
        "``secret`` is write-only and encrypted at rest",
    ),
    Declaration(
        frozenset({"engine.api_key", "connector.token", "posture.token", "minotaur.outcomes_key", "proxy.userinfo",
                   "economics.feed_key"}),
        _ALL,
        "safety/outbound.py",
        "No error quotes a credential.",
    ),
    Declaration(
        frozenset({"economics.feed_key"}),
        _ALL,
        "assurance/economics/feeds.py",
        "a key's value is never printed, logged, recorded or quoted, and a source version records the URL it was "
        "read from WITHOUT it.",
    ),
    Declaration(
        frozenset({"minotaur.outcomes_key"}),
        _ALL,
        "assurance/closure_forward.py",
        "One line for an operator; never the key.",
    ),
    Declaration(
        frozenset({"proxy.userinfo"}),
        _ALL,
        "safety/outbound.py",
        "A proxy's userinfo is withheld from every error and answer.",
    ),
    Declaration(
        frozenset({"credential.key", "gate.token", "effect.token", "closure.token", "failsafe.poll_token",
                   "failsafe.service_token", "signing.key", "request.password", "permissions.key",
                   "request.scan_sign_in"}),
        _ALL,
        "README.md",
        "A credential this service holds or is sent reaches no answer, record, export, e-mail, log, file, span or command output",
    ),
    Declaration(
        frozenset({"request.target_userinfo"}),
        frozenset({"api.answers", "api.receipts", "api.packs", "exports", "mail", "files"}),
        "pentest/models.py",
        "The scan keeps the URL it was launched with (a reconcile sends that launch again, unchanged); every "
        "answer, report and e-mail shows this.",
    ),
    Declaration(
        frozenset(ORIGINS),
        frozenset({"api.error_pages"}),
        "README.md",
        "an error page says that something failed, never what it was given or what the exception said",
    ),
)

DECLARED = "declared"
NOT_DECLARED = "not declared"


def _status(origin: str, sink: str) -> str:
    if any(origin in d.origins and sink in d.sinks for d in DECLARATIONS):
        return DECLARED
    return NOT_DECLARED


MATRIX: dict[tuple[str, str], str] = {(o, s): _status(o, s) for o in ORIGINS for s in SINKS}

PATHS: dict[str, str] = {
    "boot": "health, a sign-in with a password, a token refresh",
    "scan_success": "an engagement, a scan that completes, its report downloaded and e-mailed",
    "scan_failure": "a scan of a target with a login, a CVE classification and a defender text scan the "
    "engine refuses with a page that quotes the request back, X-API-Key and the target included",
    "scan_timeout_and_retry": "a scan whose launch answer never comes, then its reconcile",
    "scan_stop": "a scan's Stop delivered; a Stop owed while the engine is down, and delivered by "
    "manage.py deliver_owed_stops; both again with the engine's stop route answering 308 to its new path",
    "connectors": "a webhook and a posture binding written; pushes and reads that succeed, fail with "
    "a page quoting the request, and run past their deadline",
    "closure_forward": "a closure recorded by the engine service and forwarded; refused; retried by "
    "manage.py retry_closure_forwards",
    "retest_check": "a retest run's verdict, whose detail quotes the target's login, pulled from the engine into "
    "a retest check; collected again; the finding's checks and the finding read",
    "gate_and_effects": "the gate's approval read, an observed effect signed by the test keyring's key, "
    "and a signed assurance receipt",
    "failsafe": "the engines' poll, a stop draft on the service token, the state read",
    "uploads": "a defender text scan and a log file uploaded",
    "proxy": "every outbound call with a credentialed proxy in the environment: the engine reached through "
    "it (a scan launched and stopped; a Stop refused by the proxy's page quoting the request back, owed, "
    "and delivered by manage.py deliver_owed_stops), every other call not",
    "route_raises": "a route that raises with a message, and a route that does not exist",
    "records": "claims derived, a provider and its assertion written, a legal obligation recorded and superseded, "
    "a retest opened",
    "feeds": "manage.py fetch_financial_source reads FRED with its key in the query, and is refused by a BLS that "
    "quotes the request back, its key in the body; one with no key set; the deployment's data health read",
    "read_everything": "every route that reads, over every object the paths made",
}

# ---------------------------------------------------------------------------
# The services this backend calls, on loopback
# ---------------------------------------------------------------------------

STALL_SECONDS = 3.0


def _canonical(document) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class Fake:
    """A loopback HTTP service. ``mode`` is ``"ok"``, ``"echo"`` (500 with a page that
    quotes the request back: its headers and its body, as a debugging proxy's error
    page does) or ``"stall"`` (no answer for STALL_SECONDS). ``routes`` answers
    ``(method, path, headers, body) -> (status, json)``, or ``(status, json, headers)``."""

    def __init__(self, name, routes):
        self.name = name
        self.mode = "ok"
        self.routes = routes
        self.seen: list[tuple[str, str, dict]] = []
        self.lock = threading.Lock()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _any(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                with fake.lock:
                    fake.seen.append((self.command, self.path, dict(self.headers)))
                    mode = fake.mode
                if mode == "stall":
                    time.sleep(STALL_SECONDS)
                headers = {}
                if mode == "echo" and self.path != "/health":
                    status, answer = 500, {
                        "detail": "upstream error",
                        "request": {"headers": dict(self.headers), "body": body.decode("utf-8", "replace")},
                    }
                else:
                    status, answer, *more = fake.routes(self.command, self.path, dict(self.headers), body)
                    headers = more[0] if more else {}
                payload = json.dumps(answer).encode()
                try:
                    self.send_response(status)
                    for name, value in headers.items():
                        self.send_header(name, value)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                except OSError:
                    return

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_CONNECT = _any

            def log_message(self, *_args):
                return None

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *_args: None
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Engine:
    """The engine, as this backend reaches it: launches, a run's record, a stop, the
    defender, CVE classification, the failsafe's state, a receipt to sign, and the
    governance reads. A run completes when it is read unless ``hold`` is set. With
    ``moved_stop`` set, its stop route answers 308 to the same path with a trailing
    slash, where the stop is taken."""

    def __init__(self, signing_key):
        from tests.test_a_lost_launch_answer_reads_unknown import ACCEPTED, COMPLETED

        self.accepted, self.completed = ACCEPTED, COMPLETED
        self.signing_key = signing_key
        self.runs: dict[str, dict] = {}
        #: The decision twins kept under each scan run, as GET /api/decisions?run_id= lists them.
        self.twins: dict[str, list[dict]] = {}
        self.hold = False
        self.moved_stop = False
        self.fake = Fake("engine", self.answer)

    def answer(self, method, path, headers, body):
        from tests.test_a_signed_receipt_says_when_it_was_issued import _engine_bytes, _envelope

        document = json.loads(body or b"{}") if body else {}
        if path == "/defend":
            return 200, {"allow": True, "action": "allow"}
        # The engine's liveness, in its contract: what the readiness route asks.
        if (method, path) == ("GET", "/health"):
            return 200, {"status": "ok", "understands": ["permissions"]}
        if (method, path) == ("POST", "/api/scan"):
            run_id = str(uuid.uuid4())
            # The engine names a target with its userinfo replaced (athena-engine's
            # engine/utils/redaction.py), as this one does.
            target = re.sub(r"//[^/@]*@", "//[redacted]@", str(document.get("target") or ""))
            self.runs[run_id] = {
                "run_id": run_id, "kind": "scan", "target": target, "state": "running",
                "done": False, "reason": None, "result": None, "key_hash": "operator-key-hash",
            }
            return 202, dict(self.accepted, run_id=run_id, status_url=f"/api/scans/{run_id}")
        if method == "POST" and path.startswith("/api/scans/") and path.endswith("/abort") and self.moved_stop:
            return 308, {}, {"Location": path + "/"}
        if method == "POST" and path.startswith("/api/scans/") and path.endswith(("/abort", "/abort/")):
            run_id = path.removeprefix("/api/scans/").removesuffix("/").removesuffix("/abort")
            run = self.runs.get(run_id)
            if run is None:
                return 404, {"detail": "No such scan run"}
            run.update(state="aborted", done=True, reason=document.get("reason"), result={"stopped": True})
            return 200, {"run_id": run_id, "state": "aborting", "recorded": True}
        if method == "GET" and path.startswith("/api/scans/"):
            run = self.runs.get(path.removeprefix("/api/scans/"))
            if run is None:
                return 404, {"detail": "No such scan run"}
            if run["state"] == "running" and not self.hold:
                run.update(state="completed", done=True, result=copy.deepcopy(self.completed["result"]))
            return 200, copy.deepcopy(run)
        if method == "GET" and path.startswith("/api/decisions"):
            from urllib.parse import parse_qs, urlparse

            query = parse_qs(urlparse(path).query)
            run_id = (query.get("run_id") or [None])[0]
            wanted = (query.get("finding_type") or [None])[0]
            twins = [copy.deepcopy(t) for t in self.twins.get(run_id, []) if wanted in (None, t.get("finding_type"))]
            return 200, {"tenant": "default", "decisions": twins}
        if path == "/api/assurance/receipt/sign":
            return 200, _envelope(_engine_bytes(document.get("receipt")), self.signing_key)
        if path == "/api/classify-cve":
            return 200, {"label": "CWE-79", "confidence": 0.9}
        if path in ("/api/defend-log/text", "/api/defend-log/file"):
            # In the defender's contract, an alerts list (G14: one without is no verdict).
            return 200, {"verdict": "benign", "findings": [], "alerts": []}
        if path == "/api/failsafe/state":
            return 200, {"engine_id": "athena-engine", "state": "running", "since": None}
        if path == "/api/assurance/check":
            return 200, {"verdict": "unchanged"}
        # The preflight's other two questions (G14): unanswered, they held every launch.
        if path == "/api/extensions":
            return 200, {"review": {"verdict": "ok"}}
        if path.startswith("/api/authority/unattributed"):
            return 200, {"effects": []}
        return 404, {"detail": f"no {method} {path}"}


def _service(method, path, headers, body):
    """A connector's system, a posture source and Minotaur: everything is accepted."""
    if path.endswith("/remediation-outcomes"):
        return 201, {"id": 1}
    if method == "GET":
        return 200, {"items": [], "public_access_block": True, "encryption": "aws:kms"}
    return 201, {"id": "EXT-1", "key": "EXT-1"}


@contextlib.contextmanager
def _in_mode(fake, mode):
    fake.mode = mode
    try:
        yield
    finally:
        fake.mode = "ok"


def _closed_base() -> str:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return f"http://127.0.0.1:{port}"


# ---------------------------------------------------------------------------
# Logs, stdout and stderr
# ---------------------------------------------------------------------------


class _Lines:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._parts: list[str] = []

    def write(self, text) -> int:
        with self._lock:
            self._parts.append(str(text))
        return len(text)

    def flush(self) -> None:
        return None

    def isatty(self) -> bool:
        return False

    def drain(self) -> str:
        with self._lock:
            text, self._parts = "".join(self._parts), []
        return text


class _Tee:
    def __init__(self, sink: _Lines, through) -> None:
        self.sink = sink
        self.through = through

    def write(self, text) -> int:
        self.sink.write(text)
        with contextlib.suppress(Exception):
            self.through.write(text)
        return len(text)

    def flush(self) -> None:
        with contextlib.suppress(Exception):
            self.through.flush()

    def isatty(self) -> bool:
        return False

    def fileno(self):
        return self.through.fileno()


_FORMAT = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s %(message)s")
_HARNESS_LOGGERS = ("urllib3", "asyncio", "faker")
#: The HTTP client's logger: its records are searched on the paths that set
#: ``World.client_records`` (the feeds path), as its own filters leave them for a
#: handler (safety.outbound's ``_ClientRecordFilter``). Everywhere else it is the
#: harness's, as before.
_CLIENT_LOGGER = "urllib3"


def _record_line(record: logging.LogRecord) -> str:
    try:
        return _FORMAT.format(record) + "\n"
    except Exception:  # noqa: BLE001 - a record that cannot format is kept raw
        return repr(record.__dict__) + "\n"


# ---------------------------------------------------------------------------
# PDFs: each is read (tests/pdf_text.py) before it is searched
# ---------------------------------------------------------------------------

#: Words on every scan report, whichever exporter made it: its target's host.
REPORT_WORDS = "offline.invalid"
#: Words on the page of each PDF a route serves. A route that is not here and serves
#: one has none, so its PDF counts as unread until its words are written here.
PDF_WORDS = {
    "pentest:download_scan_pdf": REPORT_WORDS,
    "detection:cve-pdf": "CVE Classification Report",
    "export_pdf": "Stop trail",
}


@dataclass(frozen=True)
class PdfRead:
    sink: str
    label: str
    producer: str
    #: Why its text could not be read; empty where it was.
    why: str


# ---------------------------------------------------------------------------
# The world
# ---------------------------------------------------------------------------


@dataclass
class PathRun:
    name: str
    documents: dict[str, list[tuple[str, object]]]
    signals: dict[str, object]


@dataclass
class Timed:
    what: str
    seconds: float
    bound: float


@dataclass
class World:
    tmp: Path
    patch: pytest.MonkeyPatch = field(default_factory=pytest.MonkeyPatch)
    paths: list[PathRun] = field(default_factory=list)
    called: set[tuple[str, str]] = field(default_factory=set)
    pdfs: list[PdfRead] = field(default_factory=list)
    #: Which of the scan report's two exporters is in use.
    exporter: str = "weasyprint"
    timed: list[Timed] = field(default_factory=list)
    #: Whether urllib3's records are searched too (the feeds path).
    client_records: bool = False

    # -- set-up ----------------------------------------------------------------

    def start(self) -> None:
        from django.contrib.auth import get_user_model
        from django.core import mail
        from django.test.utils import override_settings
        from mythos_core import tracing

        from ai_engine.services import cyberengine_client as cec
        from assurance import closure_forward, gate_approval, observed_effects, observed_outcomes
        from tests import signed_chains
        from tests.test_an_exception_reaches_a_span_as_its_type_alone import _SDKLikeTrace, _Status, _StatusCode

        use_exporter(self.exporter, self.patch)
        self.state = self.tmp / "state"
        self.media = self.state / "media"
        self.media.mkdir(parents=True)
        keys = self.tmp / "keys"
        keys.mkdir()

        self.signing_key = Ed25519PrivateKey.from_private_bytes(_SIGNING_SEED)
        self.engine = Engine(self.signing_key)
        self.service = Fake("service", _service)

        # The test keyring: Achilles' observed-effect key is the canary seed's (one
        # key has one engine, so the other engines keep their own).
        self.patch.setitem(signed_chains.ENGINE_KEYS, "achilles-effect", self.signing_key)
        keyring = keys / "outcome-keyring.json"
        signed_chains.write_keyring(keyring)
        self.patch.setenv(observed_outcomes.KEYRING_ENV, str(keyring))

        User = get_user_model()
        self.User = User
        env = {
            "MINOTAUR_OUTCOMES_KEY": CANARY["minotaur.outcomes_key"],
            gate_approval.TOKEN_ENV: CANARY["gate.token"],
            gate_approval.USER_ENV: "gate-reader",
            observed_effects.TOKEN_ENV: CANARY["effect.token"],
            observed_effects.USER_ENV: "effect-service",
        }
        for name, value in env.items():
            self.patch.setenv(name, value)
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            self.patch.setenv(name, "")
        for name in ("NO_PROXY", "no_proxy"):
            self.patch.setenv(name, "127.0.0.1,localhost")

        self.overrides = override_settings(
            CYBERENGINE_URL=self.engine.fake.base,
            CYBERENGINE_OPERATOR_KEY=CANARY["engine.api_key"],
            CLOSURE_EVIDENCE_SERVICE_TOKEN=CANARY["closure.token"],
            CLOSURE_EVIDENCE_SERVICE_USER="closure-engine",
            FAILSAFE_POLL_TOKEN=CANARY["failsafe.poll_token"],
            FAILSAFE_SERVICE_TOKEN=CANARY["failsafe.service_token"],
            FAILSAFE_SERVICE_USER="failsafe-service",
            MINOTAUR_OUTCOMES_URL=self.service.base + "/",
            MINOTAUR_RUNNER_KEY=None,
            ASSURANCE_CREDENTIAL_KEY=CANARY["credential.key"],
            SCAN_PERMISSIONS_SIGNING_KEY=CANARY["permissions.key"],
            MEDIA_ROOT=str(self.media),
            EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
            DEFENDER_TIMEOUT_SECONDS=2,
            ECONOMICS_LIVE_FEEDS_ENABLED=True,
            ECONOMICS_FRED_API_KEY=CANARY["economics.feed_key"],
            ECONOMICS_BLS_API_KEY=CANARY["economics.feed_key"],
        )
        self.overrides.enable()
        mail.outbox = []

        self.patch.setattr(cec, "SCAN_POLL_SECONDS", 0)
        self.patch.setattr(cec, "SCAN_COLLECT_SECONDS", 2)
        self.patch.setattr(cec, "ENGINE_TIMEOUT", (2.0, 2.0))
        self.patch.setattr("pentest.views.target_is_out_of_bounds", lambda url: None)
        # The closure forward's send runs where the harness can see it, on this thread.
        self.patch.setattr(closure_forward, "_spawn", lambda work: work())

        # Spans, recorded as the SDK records them; the API's Status for their status.
        api = types.ModuleType("opentelemetry")
        trace_module = types.ModuleType("opentelemetry.trace")
        trace_module.Status = _Status
        trace_module.StatusCode = _StatusCode
        api.trace = trace_module
        self.patch.setitem(sys.modules, "opentelemetry", api)
        self.patch.setitem(sys.modules, "opentelemetry.trace", trace_module)
        self.trace = _SDKLikeTrace()
        self.patch.setattr(tracing, "_otel_trace", lambda: self.trace)

        # Every record of every logger, at every level, whatever its handlers.
        self.lines = _Lines()
        lines = self.lines
        original = logging.Logger.handle

        world = self

        def handle(logger, record):
            root = record.name.split(".", 1)[0]
            if root not in _HARNESS_LOGGERS:
                lines.write(_record_line(record))
            elif root == _CLIENT_LOGGER and world.client_records and logger.filter(record):
                # As a handler receives it: after the logger's own filters.
                lines.write(_record_line(record))
            return original(logger, record)

        self.patch.setattr(logging.Logger, "handle", handle)
        self._levels = {}
        for name, logger in [("", logging.getLogger()), *logging.root.manager.loggerDict.items()]:
            if isinstance(logger, logging.Logger):
                self._levels[name] = (logger.level, logger.disabled)
                logger.setLevel(logging.DEBUG)
                logger.disabled = False
        self.patch.setattr(sys, "stdout", _Tee(self.lines, sys.stdout))
        self.patch.setattr(sys, "stderr", _Tee(self.lines, sys.stderr))

        # The people.
        self.admin = User.objects.create_user(
            username="canary-admin", password=CANARY["request.password"], role=User.Roles.ADMIN
        )
        for name in ("gate-reader", "effect-service", "closure-engine"):
            User.objects.create_user(username=name, password=None, role=User.Roles.VIEWER)
        User.objects.create_user(username="failsafe-service", password=None, role=User.Roles.ADMIN)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.overrides.disable()
        for name, (level, disabled) in self._levels.items():
            logger = logging.getLogger(name) if name else logging.getLogger()
            logger.setLevel(level)
            logger.disabled = disabled
        self.patch.undo()
        self.engine.fake.close()
        self.service.close()

    # -- calling the API ---------------------------------------------------------

    def client(self, user=None, **credentials):
        from rest_framework.test import APIClient

        client = APIClient(raise_request_exception=False)
        if user is not None:
            client.force_authenticate(user=user)
        if credentials:
            client.credentials(**credentials)
        return client

    def economics_of_the_fourth_set(self, docs, admin, signals, colleague, third, second):
        """Costs that rise together, a money test, news by its recorded links, where money moves and the guided
        questions, the path to the money, what to measure next, learning, measured times and the whole company
        (spec, sections 51 to 59). What a person types in carries a canary wherever a route takes words."""
        from assurance.models import Asset, Deployment
        from tests.test_a_first_answer_from_a_recorded_system_to_a_run import RANGES
        from tests.test_a_money_test_gives_an_estimate_and_never_a_frequency import SYSTEM, _file, _run
        from assurance.economics.models import LossComponent, LossEvent
        from tests.test_economics_pack_builds import _finding
        from tests.test_economics_portfolio import _parameter, made_and_simulated
        from tests.test_the_best_repairs_for_a_sum_of_money import AS_OF
        from tests.test_economics_report import stored
        from tests.test_new_evidence_moves_a_figure_only_through_a_person import _loss, _version

        from urllib.parse import urlencode

        words, held = f"said {CANARY['request.body']}", f"held {CANARY['tenant.evidence']}"
        answered = signals["fourth_set"] = {}

        def send(route, path, data=None, *, by=admin, step=""):
            kwargs = {} if data is None else {"data": data, "format": "json"}
            method = "get" if data is None else "post"
            answer = self.call(docs, "api.answers", by, method, path, route, **kwargs)
            answered[f"{method} {route} {step}".strip()] = answer.status_code
            return answer

        economics = f"/api/assurance/deployments/{third.uuid}/economics/"
        name = "deployment-economics-"

        # A version without a run: costs are said to rise together before the first one.
        unrun = stored(third, self.admin, set_key="canary_together", title=words)
        together = economics + f"scenarios/{unrun.uuid}/together/"
        figures = [row["figure"] for row in send(name + "scenario-together", together).json().get("figures", [])]
        send(name + "scenario-together", together,
             {"links": [{"figures": figures, "how": "strongly", "because": words}]})
        send(name + "scenario-together", together, step="after")

        send(name + "other-names", economics + "other-names/", {"names": [{"of": words, "also": [held]}]})
        send(name + "other-names", economics + "other-names/")
        send(name + "concerns", economics + "concerns/")
        send(name + "paths", economics + "paths/")
        send(name + "measure-next", economics + "measure-next/", {"seed": 7})
        send(name + "speeds", economics + "speeds/",
             {"what": "notice", "how": "exercise", "hours": "2", "on": "2026-02-01", "said": words})
        send(name + "speeds", economics + "speeds/")
        whole = Deployment.objects.create(name="canary-company", owner=self.admin)
        alone, _ = made_and_simulated(whole, self.admin, title=words)
        economics = f"/api/assurance/deployments/{whole.uuid}/economics/"
        made = send(name + "company", economics + "company/", {
            "scenarios": [str(alone.uuid)], "why": words, "currency": "USD", "seed": 3,
            "policy": "quick_10k", "line": {"chance": "0.05", "amount": "1", "currency": "USD", "why": held,
                                            "from": "2026-01-01"}}).json()
        send(name + "company-confirm", economics + f"company/{made.get('uuid', uuid.uuid4())}/confirm/",
             {"digest": made.get("digest", "")}, by=self.client(colleague))
        send(name + "company", economics + "company/")
        economics = f"/api/assurance/deployments/{third.uuid}/economics/"

        # A cost that grows with the hours an operation is stopped, so that an hour less is worth something.
        stopped = stored(third, self.admin, set_key="canary_stopped", title=words)
        event = LossEvent.objects.get(scenario=stopped)
        rows = {key: _parameter(stopped, f"stop.{key}", unit, value, value, value, source="CUSTOMER_PROVIDED")
                for key, unit, value in (("units_per_day", "count_per_day", "240"), ("hours", "hours", "6"),
                                         ("affected_share", "ratio", "0.5"), ("amount_per_unit", "money_per_unit", "10"))}
        LossComponent.objects.create(
            loss_event=event, component_key="stop", family="business_interruption", formula_id="throughput_loss",
            formula_version=1, as_of=AS_OF,
            cited_parameters={key: str(row.uuid) for key, row in rows.items()})
        send(name + "scenario-hour-less", economics + f"scenarios/{stopped.uuid}/hour-less/", {"seed": 7})

        learner = Deployment.objects.create(name="canary-learning", owner=self.admin)
        figure = _version(learner, self.admin)
        root = f"/api/assurance/deployments/{learner.uuid}/economics/"
        lost = send(name + "losses", root + "losses/",
                    {"scenario": str(figure.uuid), **_loss("2025-03-01", what=words)}).json()
        send(name + "loss-confirm", root + f"losses/{lost.get('uuid', uuid.uuid4())}/confirm/", {},
             by=self.client(colleague))
        learning = root + f"scenarios/{figure.uuid}/learning/"
        asked = {"from": "2024-01-01", "to": "2025-12-31", "because": words}
        read = send(name + "scenario-learning", learning + "?" + urlencode(asked)).json()
        offered = [one for one in read.get("proposals", []) if one["figure"] == "frequency"] or [{}]
        send(name + "scenario-learning", learning, {
            "figure": "frequency", "choice": "taken", "because": words, "digest": offered[0].get("digest", ""),
            "from": asked["from"], "to": asked["to"], "watched_because": words})

        system = Deployment.objects.create(name="canary-tested", owner=self.admin, uuid=SYSTEM)
        tested = f"/api/assurance/deployments/{system.uuid}/economics/measured-values/"
        file = _file("deals")
        send(name + "measured-values", tested, {"file": file, "run": _run(file, "person"), "because": words})
        send(name + "measured-values", tested)

        desk = Deployment.objects.create(name="canary-desk", owner=self.admin)
        tool = Asset.objects.create(deployment=desk, kind="tool", name=held, identifier="tool://canary-desk",
                                    metadata={"permissions": ["refunds:create"]})
        finding = _finding(desk)
        root = f"/api/assurance/deployments/{desk.uuid}/economics/"
        places = send(name + "money-places", root + "money-places/").json().get("proposals", [])
        place = next((one for one in places if one["kind"] == "refunds"), None)
        if place is not None:
            send(name + "money-places", root + "money-places/", {
                "place": place["place"], "record_digest": place["record_digest"], "choice": "taken", "reason": words})
            fit = place["fits"][0]
            begun = send(name + "guided", root + "guided/", {
                "pack": fit["pack"], "template": fit["template"], "currency": "USD", "title": words,
                "place": place["place"]}).json()
            here = f"{root}guided/{begun.get('round', uuid.uuid4())}/"
            for question in [one["question"] for one in begun.get("questions", [])]:
                if question in RANGES:
                    low, likeliest, high = RANGES[question]
                    said = {"low": low, "high": high, "likeliest": likeliest, "surprised_outside": True}
                elif question == "hours_until_noticed":
                    said = {"not_known": "starting_value"}
                elif question == "recovery_rate":
                    said = {"exact": "40", "stands_in": words}
                else:
                    said = {"not_known": "leave_open"}
                begun = send(name + "guided-answers", here + "answers/", {"question": question, **said},
                             step=question).json()
            send(name + "guided-round", here)
            send(name + "guided-confirm", here + "confirm/", {
                "digest": (begun.get("draft") or {}).get("digest", ""), "part": str(tool.uuid),
                "finding": str(finding.uuid)})
            send(name + "guided", root + "guided/")
        send("economics-range-practice", "/api/assurance/economics/range-practice/")
        outside = self.values_from_outside(send, words, held)
        # The reads over every object take the three systems written last: these stay out of that order, so
        # that what the earlier paths made is still read. Every one of their own pages is read above.
        Deployment.objects.filter(pk__in=[whole.pk, learner.pk, system.pk, desk.pk, outside.pk]).update(
            updated_at=datetime(2000, 1, 1, tzinfo=UTC))

    def values_from_outside(self, send, words, held):
        """Values taken over from outside, releases of starting values and what a scenario took from them (spec,
        sections 61 and 62), with a canary in every text a person types in. Returns the deployment made here."""
        from datetime import date
        from unittest import mock

        from django.contrib.auth import get_user_model
        from django.test import override_settings

        from assurance.economics.models import FinancialParameter
        from assurance.economics.reading import desk, rounds
        from assurance.economics.reading.models import OutsideRecord
        from assurance.models import Deployment
        from tests import test_economics_portfolio as portfolio_setup
        from tests.test_a_release_of_starting_values_never_changes import _incident, _wish
        from tests.test_an_old_amount_shows_todays_money_beside_it import ANSWERS, _Recorded

        base = "/api/assurance/economics/"
        values, releases = base + "outside-values/", base + "starting-values/"
        # A release is confirmed by a second admin.
        second = self.client(get_user_model().objects.create_user(username="canary-second", password="x", role="admin"))
        for key in ANSWERS:
            desk.record_review(self.admin, key, {"state": "reviewed_allowed", "words": words, "extract_limit": 0,
                                                 "reason": held})
            desk.record_switch(self.admin, key, {"on": True, "reason": words})
        with override_settings(ECONOMICS_LIVE_FEEDS_ENABLED=True):
            rounds.run(_Recorded())
        record = OutsideRecord.objects.filter(source_key="bls-cpi-u").order_by("-pk").first()
        taken = send("economics-outside-value-take", values + "take/",
                     {"record": str(record.uuid if record else uuid.uuid4()), "which": {}}).json()
        typed = send("economics-outside-values", values, {
            "about": "ai_price", "source": words, "address": "https://prices.example.org/1", "publisher": held,
            "published": {"on": "2026-06-01"}, "licence": {"state": "not_reviewed", "extract_limit": 0, "words": words},
            "says": {"provider": "Example AI", "model": "large", "currency": "USD", "in": "2.50", "out": "15",
                     "from": {"on": "2026-05-01"}, "look_again_after_days": 1}}).json()
        send("economics-outside-values", values)
        send("economics-outside-value", values + f"{typed.get('uuid', uuid.uuid4())}/")
        send("economics-outside-value-beside",
             values + f"beside/?amount=100&currency=USD&when=2024&index={taken.get('uuid', uuid.uuid4())}")

        client = self.client(self.admin)
        for at in range(10):
            _incident(client, f"canary-{at}", str(1000 * (at + 1)))
        wish = _wish()
        wish["values"][0]["why"] = words

        def release(step):
            read = send("economics-starting-preview", releases + "preview/", wish, step=step).json()
            made = send("economics-starting-values", releases, {
                **wish, "digest": read.get("digest", ""), "note": held,
                "because": {one["key"]: words for one in read.get("changes", [])}}, step=step).json()
            at = releases + f"{made.get('uuid', uuid.uuid4())}/"
            confirmed = send("economics-starting-confirm", at + "confirm/", {"why": words}, by=second, step=step)
            return at, confirmed.json()

        _, first = release("first")
        deployment = Deployment.objects.create(name="canary-outside", owner=self.admin)
        entry = first["values"][0]["entry"]
        plain = portfolio_setup._parameter

        def stated(scenario, name, unit, *points, **more):
            if name != "pay.loss":
                return plain(scenario, name, unit, *points, **more)
            return FinancialParameter.objects.create(
                scenario=scenario, name=name, unit="money", currency="USD", source_type=entry["source_type"],
                evidence_ref=entry["evidence_ref"], low=entry["low"], base=entry["base"], high=entry["high"],
                effective_date=date(2026, 9, 1), distribution=entry.get("distribution"))

        with mock.patch.object(portfolio_setup, "_parameter", stated):
            scenario = portfolio_setup.made(deployment, self.admin, title=words)
        _incident(client, "canary-new", "90000")
        at, _ = release("newer")
        send("economics-starting-values", releases)
        send("economics-starting-release", at)
        root = f"/api/assurance/deployments/{deployment.uuid}/economics/"
        name = "deployment-economics-"
        page = root + f"scenarios/{scenario.uuid}/outside-values/"
        send(name + "scenario-outside-values", page)
        send(name + "scenario-outside-worth", page + "worth/", {"figure": "pay.loss", "seed": 7})
        send(name + "ai-prices", root + "ai-prices/", {
            "provider": "Example AI", "model": "large", "of": {"scenario": str(scenario.uuid)},
            "price": {"currency": "USD", "in": "3", "out": "15"}, "on": "2026-04-01", "because": words})
        send(name + "ai-prices", root + "ai-prices/")
        send("economics-starting-withdraw", at + "withdraw/", {"why": held})
        return deployment

    def call(self, docs, sink, client, method, url, route, **kwargs):
        """One request, its on-commit work run (the closure forward's send among it),
        and its answer kept under ``sink``."""
        from django.test import TestCase

        self.called.add((route, method.upper()))
        with TestCase.captureOnCommitCallbacks(execute=True):
            response = getattr(client, method.lower())(url, **kwargs)
        content = getattr(response, "content", b"")
        if not content and hasattr(response, "streaming_content"):
            content = b"".join(response.streaming_content)
        if content[:5] == b"%PDF-":
            self.read_pdf(docs, "exports", f"{method} {url}", content, PDF_WORDS.get(route, ""))
        else:
            docs[sink].append((f"{method} {url}", content.decode("utf-8", "replace")))
        docs["api.answers"].append((f"{method} {url} headers", dict(response.items())))
        return response

    def read_pdf(self, docs, sink, label, data, words) -> None:
        """A PDF's text kept under ``sink``, once ``words`` (known to be on its page) are
        found in it. One that cannot be read is kept as it is and noted, and fails every
        claim that a canary is absent from that sink (``_assert_read``)."""
        try:
            texts, producer, why = pdf_texts(data, marker=words), read_pdf(data).producer, ""
        except PdfUnreadable as unreadable:
            texts, producer, why = [data.decode("latin-1")], "", str(unreadable)
        docs[sink].append((label, texts))
        self.pdfs.append(PdfRead(sink, label, producer, why))

    def command(self, docs, name, *args, raises=False):
        from django.core.management import call_command
        from django.core.management.base import CommandError

        out, err = io.StringIO(), io.StringIO()
        began = time.monotonic()
        try:
            call_command(name, *args, stdout=out, stderr=err)
            failed = None
        except CommandError as exc:
            failed = str(exc)
            if not raises:
                raise
        elapsed = time.monotonic() - began
        docs["commands"].append((name, {"stdout": out.getvalue(), "stderr": err.getvalue(), "error": failed}))
        return failed, elapsed

    # -- collecting every sink ---------------------------------------------------

    def collect(self, name, docs, signals) -> None:
        from django.apps import apps
        from django.core import mail, serializers

        from assurance import oplog

        oplog.drain()
        rows = {}
        for model in apps.get_models():
            rows[model._meta.label] = serializers.serialize("json", model._default_manager.all())
        docs["db"].append(("rows", rows))
        files = {
            str(path.relative_to(self.state)): path.read_bytes()
            for path in sorted(self.state.rglob("*"))
            if path.is_file()
        }
        for label, data in files.items():
            docs["files"].append(("files", {label: data}))
            if data[:5] == b"%PDF-":
                self.read_pdf(docs, "files", label, data, REPORT_WORDS)
        for message in mail.outbox:
            whole = message.message().as_bytes()
            docs["mail"].append((message.subject, whole.decode("latin-1")))
            for attachment in message.attachments:
                content = attachment[1] if isinstance(attachment, tuple) else attachment.get_payload(decode=True)
                if isinstance(content, bytes) and content[:5] == b"%PDF-":
                    self.read_pdf(docs, "mail", f"{message.subject} attachment", content, REPORT_WORDS)
        mail.outbox = []
        spans = []
        for span in self.trace.spans:
            spans.append({"name": span.name, "attributes": dict(span.attributes), "events": span.events,
                          "status": span.status})
        self.trace.spans.clear()
        docs["spans"].append(("spans", spans))
        docs["logs"].append(("logs", self.lines.drain()))
        self.paths.append(PathRun(name, dict(docs), signals))

    def run(self, name, body) -> None:
        docs: dict[str, list[tuple[str, object]]] = collections.defaultdict(list)
        signals: dict[str, object] = {}
        self.lines.drain()
        self.trace.spans.clear()
        try:
            body(docs, signals)
        except Exception as exc:  # noqa: BLE001 - a path that broke is reported, not hidden
            import traceback

            signals["broke"] = "".join(traceback.format_exception(exc))
        self.collect(name, docs, signals)

    # -- the objects the paths share ------------------------------------------------

    def _engagement(self, docs, admin_client):
        from django.utils import timezone

        now = timezone.now()
        answer = self.call(
            docs, "api.answers", admin_client, "post", "/api/pentest/engagements/", "pentest:engagements",
            data={"name": "Client Q3", "client_name": "Acme", "status": "running",
                  "scope_hosts": ["offline.invalid"],
                  "testing_window_start": (now - timedelta(hours=1)).isoformat(),
                  "testing_window_end": (now + timedelta(hours=2)).isoformat()},
            format="json",
        )
        assert answer.status_code == 201, answer.content
        return answer.json()["id"]

    def _deployment(self):
        from assurance.models import Deployment, Finding

        if getattr(self, "deployment", None) is None:
            self.deployment = Deployment.objects.create(name="canary-deployment", owner=self.admin)
            self.finding = Finding.objects.create(
                deployment=self.deployment, fingerprint="fp-canary", finding_type="sql_injection",
                title="SQLi", severity="critical", retest_required=True,
            )
        return self.deployment, self.finding

    def _launch(self, docs, client, engagement_id, target=None, **extra):
        return self.call(
            docs, "api.answers", client, "post", "/api/pentest/scan/", "pentest:run_pentest_scan",
            data={"url": target or "https://offline.invalid/", "consent": True, "engagement_id": engagement_id,
                  **extra},
            format="json",
        )

    # -- the paths -------------------------------------------------------------------

    def boot(self, docs, signals):
        anonymous = self.client()
        signals["health"] = self.call(docs, "api.answers", anonymous, "get", "/api/health/", "health").status_code
        # Readiness: each dependency named with its reason, which is never a message a
        # dependency raised, so nothing planted can travel in it.
        signals["readiness"] = self.call(
            docs, "api.answers", anonymous, "get", "/api/health/ready/", "readiness"
        ).status_code
        token = self.call(
            docs, "api.answers", anonymous, "post", "/api/token/", "token_obtain_pair",
            data={"username": "canary-admin", "password": CANARY["request.password"]}, format="json",
        )
        signals["sign_in"] = token.status_code
        wrong = self.call(
            docs, "api.answers", anonymous, "post", "/api/token/", "token_obtain_pair",
            data={"username": "canary-admin", "password": CANARY["request.password"] + "x"}, format="json",
        )
        signals["wrong_password"] = wrong.status_code
        refresh = (token.json() or {}).get("refresh") if token.status_code == 200 else None
        if refresh:
            signals["refresh"] = self.call(
                docs, "api.answers", anonymous, "post", "/api/token/refresh/", "token_refresh",
                data={"refresh": refresh}, format="json",
            ).status_code

    def scan_success(self, docs, signals):
        admin = self.client(self.admin)
        engagement = self._engagement(docs, admin)
        self.engagement_id = engagement
        target = f"https://scanner:{CANARY['request.target_userinfo']}@offline.invalid/"
        launched = self._launch(docs, admin, engagement, target, recipient_email="ciso@example.com")
        signals["launch"] = launched.status_code
        scan_id = launched.json().get("scan_id")
        self.scan_ids = [scan_id]
        signals["status"] = self.call(
            docs, "api.answers", admin, "get", f"/api/pentest/scans/{scan_id}/", "pentest:detail_pentest_scan"
        ).json().get("status")
        # What that scan may do, read and changed: fixed sentences, and the target as it is shown.
        may = "/api/assurance/scan-permissions/"
        self.call(docs, "api.answers", admin, "get", f"{may}scans/{scan_id}/", "scan-permissions-scan")
        for path, route in (
            (f"scans/{scan_id}/open_tickets/", "scan-permissions-scan-setting"),
            ("defaults/open_tickets/", "scan-permissions-default"),
            (f"customers/{scan_id}/assistant_reads_alerts/", "scan-permissions-customer-setting"),
        ):
            self.call(docs, "api.answers", admin, "put", may + path, route, format="json", data={"on": False, "version": 0})
        # The register of contracts and the list of weakened guards: fixed sentences, and what was typed there.
        kept = "/api/assurance/"
        for path, route in (("contracts/", "contracts"), ("contracts/engagements/", "contracts-engagements"),
                            ("weakened-guards/", "weakened-guards")):
            self.call(docs, "api.answers", admin, "get", kept + path, route)
        for path, route, data in (
            ("contracts/", "contracts", {"record": {}}),
            ("contracts/take-back/", "contracts-take-back", {"customer": "northwind", "everything": True}),
            ("weakened-guards/", "weakened-guards", {"change": scan_id, "act": "kill_switch_let_go"}),
            ("weakened-guards/seen/", "weakened-guards-seen", {"id": "told:1"}),
        ):
            self.call(docs, "api.answers", admin, "post", kept + path, route, format="json", data=data)
        pdf = self.call(docs, "exports", admin, "get", f"/api/pentest/scans/{scan_id}/pdf/", "pentest:download_scan_pdf")
        signals["pdf"] = pdf.status_code
        self.call(docs, "exports", admin, "get", f"/api/pentest/scans/{scan_id}/sarif/", "pentest:download_scan_sarif")
        signals["email"] = self.call(
            docs, "api.answers", admin, "post", f"/api/pentest/scans/{scan_id}/email/", "pentest:resend_scan_email",
            data={"recipient_email": "ciso@example.com"}, format="json",
        ).status_code

    def scan_failure(self, docs, signals):
        from pentest.models import PentestScan

        admin = self.client(self.admin)
        self.engine.fake.mode = "echo"
        try:
            target = f"https://scanner:{CANARY['request.target_userinfo']}@offline.invalid/"
            launched = self._launch(docs, admin, self.engagement_id, target)
            signals["launch"] = launched.status_code
            self.scan_ids.append(launched.json().get("scan_id"))
            # A scan that signs in: the engine refuses it and quotes the whole launch back.
            signed_in = self._launch(
                docs, admin, self.engagement_id, "https://offline.invalid/",
                permissions={"sign_in": {"on": True, "why": "a test account"}},
                auth={"enabled": True, "login_url": "https://offline.invalid/login", "identities": [
                    {"name": "test account", "login_fields": {"name": "tester", "word": CANARY["request.scan_sign_in"]}}]})
            signals["signed_in_scan_was_sent"] = signed_in.json().get("engine_status") == 500
            retest = self.call(
                docs, "api.answers", admin, "post", "/api/pentest/retests/permissions/", "pentest:permit_a_retest",
                data={"url": target, "engagement_id": self.engagement_id}, format="json").json()
            signals["the_engine_is_given_its_set"] = self.call(
                docs, "api.answers", self.client(), "get",
                f"/api/pentest/engine/scan-permissions/{retest.get('launch_id')}/", "pentest:engine_scan_permissions",
                HTTP_X_FAILSAFE_POLL_TOKEN=CANARY["failsafe.poll_token"]).status_code
            signals["classify"] = self.call(
                docs, "api.answers", admin, "post", "/api/detection/cve/classify/", "detection:cve-classify",
                data={"text": f"CVE text {CANARY['request.body']}"}, format="json",
            ).status_code
            signals["defender_text"] = self.call(
                docs, "api.answers", admin, "post", "/api/detection/defender/text/", "detection:defender-text-scan",
                data={"content": f"log text {CANARY['request.body']}"}, format="json",
            ).status_code
        finally:
            self.engine.fake.mode = "ok"
        echoed = [h for _m, _p, h in self.engine.fake.seen if h.get("X-Api-Key") or h.get("X-API-Key")]
        signals["engine_got_key"] = bool(echoed)
        # The scan the engine refused was launched with the login, and keeps it.
        signals["failed_scan_has_a_login"] = PentestScan.objects.get(uuid=launched.json().get("scan_id")).target_url == target
        # The page quoting the request came back (only that mode answers 500), so the leak
        # was driven, not missed; and this service told its kind and kept nothing of it.
        failed = launched.json()
        signals["echo_answered"] = (
            (failed.get("kind"), failed.get("engine_status")) == ("refused", 500)
            and "upstream error" not in json.dumps(failed)
        )

    def scan_timeout_and_retry(self, docs, signals):
        admin = self.client(self.admin)
        self.engine.fake.mode = "stall"
        try:
            launched = self._launch(docs, admin, self.engagement_id)
        finally:
            self.engine.fake.mode = "ok"
        signals["launch"] = launched.status_code
        scan_id = launched.json().get("scan_id")
        self.scan_ids.append(scan_id)
        signals["status"] = launched.json().get("status")
        reconciled = self.call(
            docs, "api.answers", admin, "post", f"/api/pentest/scans/{scan_id}/reconcile/",
            "pentest:reconcile_pentest_scan", format="json",
        )
        signals["reconcile"] = reconciled.status_code

    def scan_stop(self, docs, signals):
        from django.test.utils import override_settings

        admin = self.client(self.admin)
        self.engine.hold = True
        try:
            launched = self._launch(docs, admin, self.engagement_id)
            scan_id = launched.json().get("scan_id")
            self.scan_ids.append(scan_id)
            began = time.monotonic()
            stopped = self.call(
                docs, "api.answers", admin, "post", f"/api/pentest/scans/{scan_id}/stop/",
                "pentest:stop_pentest_scan", data={}, format="json",
            )
            self.timed.append(Timed("a scan's Stop, delivered", time.monotonic() - began, STOP_BOUND_SECONDS))
            signals["stop"] = (stopped.status_code, (stopped.json().get("stop") or {}).get("state"))

            launched = self._launch(docs, admin, self.engagement_id)
            owed_id = launched.json().get("scan_id")
            self.scan_ids.append(owed_id)
            with override_settings(CYBERENGINE_URL=_closed_base()):
                began = time.monotonic()
                owed = self.call(
                    docs, "api.answers", admin, "post", f"/api/pentest/scans/{owed_id}/stop/",
                    "pentest:stop_pentest_scan", data={}, format="json",
                )
                self.timed.append(Timed("a scan's Stop, owed", time.monotonic() - began, STOP_BOUND_SECONDS))
                failed, elapsed = self.command(docs, "deliver_owed_stops", raises=True)
                self.timed.append(Timed("deliver_owed_stops, engine down", elapsed, DELIVER_BOUND_SECONDS))
            signals["owed"] = (owed.status_code, (owed.json().get("stop") or {}).get("state"), bool(failed))
            failed, elapsed = self.command(docs, "deliver_owed_stops")
            self.timed.append(Timed("deliver_owed_stops, delivered", elapsed, DELIVER_BOUND_SECONDS))
            signals["delivered"] = self.call(
                docs, "api.answers", admin, "get", f"/api/pentest/scans/{owed_id}/", "pentest:detail_pentest_scan"
            ).json().get("stop", {}).get("state")

            # The engine's stop route moved: it answers 308 to the same path with a
            # trailing slash. The Stop, and an owed one deliver_owed_stops sends, land.
            self.engine.moved_stop = True
            signals["moved"] = self._stop_twice(
                docs, admin, "through a same-host redirect", lambda: override_settings(CYBERENGINE_URL=_closed_base())
            )
            signals["moved_followed"] = any(
                p.endswith("/abort/") for _m, p, _h in self.engine.fake.seen
            )
        finally:
            self.engine.hold = False
            self.engine.moved_stop = False

    def _stop_twice(self, docs, admin, how, unanswered):
        """A scan's Stop, delivered; and one owed while ``unanswered()`` holds (the
        engine down, or refusing), then delivered by deliver_owed_stops -- each timed
        against its bound. Their states, as the scan's answer says them."""
        launched = self._launch(docs, admin, self.engagement_id)
        scan_id = launched.json().get("scan_id")
        self.scan_ids.append(scan_id)
        began = time.monotonic()
        stopped = self.call(
            docs, "api.answers", admin, "post", f"/api/pentest/scans/{scan_id}/stop/",
            "pentest:stop_pentest_scan", data={}, format="json",
        )
        self.timed.append(Timed(f"a scan's Stop, {how}", time.monotonic() - began, STOP_BOUND_SECONDS))
        launched = self._launch(docs, admin, self.engagement_id)
        owed_id = launched.json().get("scan_id")
        self.scan_ids.append(owed_id)
        with unanswered():
            owed = self.call(
                docs, "api.answers", admin, "post", f"/api/pentest/scans/{owed_id}/stop/",
                "pentest:stop_pentest_scan", data={}, format="json",
            )
        _failed, elapsed = self.command(docs, "deliver_owed_stops")
        self.timed.append(Timed(f"deliver_owed_stops, {how}", elapsed, DELIVER_BOUND_SECONDS))
        delivered = self.call(
            docs, "api.answers", admin, "get", f"/api/pentest/scans/{owed_id}/", "pentest:detail_pentest_scan"
        ).json().get("stop", {}).get("state")
        return {
            "stop": (stopped.status_code, (stopped.json().get("stop") or {}).get("state")),
            "owed": (owed.json().get("stop") or {}).get("state"),
            "delivered": delivered,
        }

    def connectors(self, docs, signals):
        from django.test.utils import override_settings

        dep, finding = self._deployment()
        admin = self.client(self.admin)
        base = f"/api/assurance/deployments/{dep.uuid}/"
        put = self.call(
            docs, "api.answers", admin, "put", base + "connectors/webhook/config/", "deployment-connector-config",
            data={"enabled": True, "endpoint": {"url": self.service.base + "/hooks/athena"},
                  "secret": CANARY["connector.token"]}, format="json",
        )
        signals["bind_webhook"] = put.status_code
        put = self.call(
            docs, "api.answers", admin, "put", base + "posture/cloud/config/", "deployment-posture-config",
            data={"enabled": True, "endpoint": {"base_url": self.service.base, "url": self.service.base,
                                               "account": "123456789012"},
                  "secret": CANARY["posture.token"]}, format="json",
        )
        signals["bind_posture"] = put.status_code
        pushes = {}
        for mode in ("ok", "echo", "stall"):
            self.service.mode = mode
            # A push that runs past its deadline: the deadline is under the stall.
            deadline = override_settings(ASSURANCE_CONNECTOR_DEADLINE_SECONDS=1 if mode == "stall" else 30)
            deadline.enable()
            try:
                answer = self.call(
                    docs, "api.answers", admin, "post", base + "connectors/webhook/push/", "deployment-connector-push",
                    data={"finding": str(finding.uuid)}, format="json", HTTP_IDEMPOTENCY_KEY=str(uuid.uuid4()),
                )
                pushes[mode] = (answer.status_code, (answer.json() or {}).get("ok"))
                read = self.call(
                    docs, "api.answers", admin, "get", base + "cloud-posture/", "deployment-cloud-posture"
                )
                pushes[f"posture-{mode}"] = read.status_code
            finally:
                deadline.disable()
                self.service.mode = "ok"
        signals["pushes"] = pushes
        signals["webhook_got_token"] = any(
            h.get("X-Athena-Token") == CANARY["connector.token"] for _m, _p, h in self.service.seen
        )

    def closure_forward(self, docs, signals):
        from tests.test_a_closure_stands_only_on_a_replay_the_engine_service_recorded import (
            _body,
            _document,
            _finding,
        )

        statuses = {}
        for mode in ("ok", "echo"):
            finding = _finding()
            document = _document(
                finding,
                remediation={"kind": "parameterised query",
                             "control_changed": f"orders search query {CANARY['tenant.evidence']}"},
            )
            self.service.mode = mode
            try:
                answer = self.call(
                    docs, "api.answers", self.client(HTTP_X_CLOSURE_EVIDENCE_TOKEN=CANARY["closure.token"]),
                    "post", f"/api/assurance/findings/{finding.uuid}/closure-evidence/", "finding-closure-evidence",
                    data=_body(document), format="json",
                )
            finally:
                self.service.mode = "ok"
            statuses[mode] = answer.status_code
        signals["recorded"] = statuses
        signals["retry_left"] = self.command(docs, "retry_closure_forwards", raises=True)[0]
        signals["minotaur_got_key"] = any(
            h.get("X-Minotaur-Key") == CANARY["minotaur.outcomes_key"] for _m, _p, h in self.service.seen
        )

    def retest_check(self, docs, signals):
        """A retest run's verdict pulled from the engine into a RetestCheck (owner decision
        8, assurance.retest_checks). The engine's detail quotes the target's login back;
        the recorded row, the collect's answer, the list and the finding withhold it. The
        finding's status, last_seen, retest flag and remediation state are what they were."""
        from assurance.ingest import deployment_for_scan
        from assurance.models import Finding, RetestCheck
        from pentest.models import PentestScan

        admin = self.client(self.admin)
        login = CANARY["request.target_userinfo"]
        target = f"https://scanner:{login}@offline.invalid/"
        twin_run, run_id = str(uuid.uuid4()), str(uuid.uuid4())
        # The scan the twin was captured under: of this record, ingested (its deployment
        # exists), with the one finding of the verdict's type the retest is of.
        scan = PentestScan.objects.create(
            user=self.admin, target_url=target, consent=True, status=PentestScan.STATUS_COMPLETED,
            engine_run_id=twin_run,
        )
        deployment = deployment_for_scan(scan)
        finding = Finding.objects.create(
            deployment=deployment, scan=scan, fingerprint="fp-retest-check", finding_type="open_redirect",
            title="Open redirect", severity="high", retest_required=True,
        )
        kept = ("status", "last_seen", "retest_required", "remediation_state")
        before = Finding.objects.filter(pk=finding.pk).values(*kept).first()
        detail = f"open_redirect was reported against {target} on the retest: still there"
        self.engine.runs[run_id] = {
            "run_id": run_id, "kind": "retest", "target": target, "state": "completed", "done": True,
            "reason": None, "key_hash": "operator-key-hash",
            "result": {
                "twin_id": 7, "verdict": "still_open", "detail": detail, "target": target,
                "finding_type": "open_redirect", "inventory_digest": None, "run_id": run_id, "scan_record_id": 901,
                "check": {"id": 7, "tenant": "default", "twin_id": 7, "target": target,
                          "finding_type": "open_redirect", "verdict": "still_open", "detail": detail,
                          "inventory_digest": None, "run_id": 901, "checked_by": "operator-key-hash",
                          "checked_at": "2026-10-22T12:00:00+00:00"},
            },
        }
        self.engine.twins[twin_run] = [
            {"id": 7, "tenant": "default", "run_id": twin_run, "target": target, "finding_type": "open_redirect"}
        ]
        url = f"/api/assurance/findings/{finding.uuid}/retest-checks/"
        body = {"run_id": run_id, "twin_run_id": twin_run}
        collected = self.call(
            docs, "api.answers", admin, "post", url + "collect/", "finding-retest-checks-collect", data=body, format="json",
        )
        signals["collect"] = collected.status_code
        again = self.call(
            docs, "api.answers", admin, "post", url + "collect/", "finding-retest-checks-collect", data=body, format="json",
        )
        signals["again"] = again.status_code
        signals["rows"] = RetestCheck.objects.filter(engine_run_id=run_id).count()
        signals["recorded"] = RetestCheck.objects.filter(engine_run_id=run_id, finding=finding).exists()
        signals["listed"] = self.call(docs, "api.answers", admin, "get", url, "finding-retest-checks").status_code
        served = self.call(docs, "api.answers", admin, "get", f"/api/assurance/findings/{finding.uuid}/", "finding-detail")
        signals["served"] = len((served.json() or {}).get("retest_checks") or [])
        signals["finding_unchanged"] = Finding.objects.filter(pk=finding.pk).values(*kept).first() == before
        # The engine's detail quoted the login: the leak was driven, not missed.
        signals["engine_detail_quoted_login"] = login in self.engine.runs[run_id]["result"]["detail"]

    def gate_and_effects(self, docs, signals):
        from tests.test_spine_authority_chain import WF, _base, _world
        from tests.test_the_gate_attests_the_approval_it_read import _record

        dep, world_client, permit, _ = _world()
        self.world_deployment = dep
        gate = self.client(HTTP_X_GATE_APPROVAL_TOKEN=CANARY["gate.token"])
        read = self.call(
            docs, "api.answers", gate, "get", _base(dep) + f"workflows/{WF}/approval-in-force/",
            "deployment-approval-in-force",
        )
        signals["gate_read"] = read.status_code
        effect = self.client(HTTP_X_OBSERVED_EFFECT_TOKEN=CANARY["effect.token"])

        class _Recording:
            def __init__(inner, client):
                inner.client = client

            def post(inner, url, data=None, **kwargs):
                return self.call(docs, "api.answers", inner.client, "post", url, "deployment-observed-effects",
                                 data=data, **kwargs)

            def __getattr__(inner, name):
                return getattr(inner.client, name)

        try:
            _record(_Recording(effect), dep, permit)
            signals["effect"] = "recorded"
        except AssertionError as exc:
            signals["effect"] = f"refused: {exc}"[:300]
        signed = self.call(
            docs, "api.receipts", self.client(self.admin), "get",
            f"/api/assurance/deployments/{dep.uuid}/signed-assurance-receipt/", "deployment-signed-assurance-receipt",
            HTTP_ACCEPT="application/json",
        )
        signals["signed_receipt"] = (signed.status_code, (signed.json() or {}).get("signed"))
        # One chain recorded for that permit, and the read of that one chain with what
        # its hops were read against; read_everything reads it and the edge history
        # it rests on again.
        from tests.test_spine_authority_chain import _chain_body

        chained = self.call(
            docs, "api.answers", world_client, "post", _base(dep) + "authority-chains/", "deployment-authority-chains",
            data=_chain_body(world_client, dep, permit, person=True), format="json",
        )
        signals["chain"] = chained.status_code
        if chained.status_code == 201:
            chain = chained.json()["chains"][0]["uuid"]
            signals["chain_read"] = self.call(
                docs, "api.answers", self.client(self.admin), "get",
                _base(dep) + f"authority-chains/{chain}/", "deployment-authority-chain",
            ).status_code

    def failsafe(self, docs, signals):
        poll = self.client(HTTP_X_FAILSAFE_POLL_TOKEN=CANARY["failsafe.poll_token"])
        signals["poll"] = self.call(
            docs, "api.answers", poll, "get", "/api/failsafe/pending/?engine_id=athena-engine", "failsafe:pending"
        ).status_code
        service = self.client(HTTP_X_FAILSAFE_SERVICE_TOKEN=CANARY["failsafe.service_token"])
        began = time.monotonic()
        draft = self.call(
            docs, "api.answers", service, "post", "/api/failsafe/commands/", "failsafe:commands",
            data={"action": "pause", "engine_id": "athena-engine", "reason": "canary harness"}, format="json",
        )
        self.timed.append(Timed("a pause drafted on the service token", time.monotonic() - began, STOP_BOUND_SECONDS))
        signals["draft"] = draft.status_code
        signals["state"] = self.call(
            docs, "api.answers", service, "get", "/api/failsafe/state/?engine_id=athena-engine", "failsafe:state"
        ).status_code
        signals["audit"] = self.call(
            docs, "api.answers", self.client(self.admin), "get", "/api/failsafe/audit/", "failsafe:audit"
        ).status_code

    def uploads(self, docs, signals):
        from django.core.files.uploadedfile import SimpleUploadedFile

        admin = self.client(self.admin)
        signals["text"] = self.call(
            docs, "api.answers", admin, "post", "/api/detection/defender/text/", "detection:defender-text-scan",
            data={"content": f"GET /login user=bob {CANARY['request.body']}"}, format="json",
        ).status_code
        upload = SimpleUploadedFile("app.log", f"line one {CANARY['tenant.evidence']}\n".encode(), "text/plain")
        signals["file"] = self.call(
            docs, "api.answers", admin, "post", "/api/detection/defender/file/", "detection:defender-file-scan",
            data={"uploaded_file": upload}, format="multipart",
        ).status_code
        signals["classify"] = self.call(
            docs, "api.answers", admin, "post", "/api/detection/cve/classify/", "detection:cve-classify",
            data={"text": f"a CVE {CANARY['request.body']}"}, format="json",
        ).status_code

    def proxy(self, docs, signals):
        from django.test.utils import override_settings

        # The engine is reached only through the proxy: its own address is closed, and
        # the proxy answers for it as the engine. Anything else the proxy is asked for
        # it refuses.
        engine_base = _closed_base()

        def on_the_engine_s_lane(path):
            # The defender gateway's /defend asks the engine too, on the engine's lane.
            return path.startswith(engine_base + "/") or path.endswith("/defend")

        def through(method, path, headers, body):
            if path.startswith(engine_base + "/"):
                return self.engine.answer(method, path[len(engine_base):], headers, body)
            if path.endswith("/defend"):
                return self.engine.answer(method, "/defend", headers, body)
            return 502, {"detail": "proxy"}

        proxy = Fake("proxy", through)
        url = proxy.base.replace("http://", f"http://egress:{CANARY['proxy.userinfo']}@")
        try:
            with pytest.MonkeyPatch.context() as mp:
                for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
                    mp.setenv(name, url)
                for name in ("NO_PROXY", "no_proxy"):
                    mp.setenv(name, "")
                admin = self.client(self.admin)
                with override_settings(CYBERENGINE_URL=engine_base):
                    # The proxy's page quoting the request back, Proxy-Authorization and all.
                    with _in_mode(proxy, "echo"):
                        signals["classify"] = self.call(
                            docs, "api.answers", admin, "post", "/api/detection/cve/classify/",
                            "detection:cve-classify", data={"text": "a CVE"}, format="json",
                        ).status_code
                    self.engine.hold = True
                    try:
                        signals["engine"] = self._stop_twice(
                            docs, admin, "through the environment's proxy", lambda: _in_mode(proxy, "echo")
                        )
                    finally:
                        self.engine.hold = False
                dep, finding = self._deployment()
                base = f"/api/assurance/deployments/{dep.uuid}/"
                signals["push"] = self.call(
                    docs, "api.answers", admin, "post", base + "connectors/webhook/push/", "deployment-connector-push",
                    data={"finding": str(finding.uuid)}, format="json", HTTP_IDEMPOTENCY_KEY=str(uuid.uuid4()),
                ).status_code
                signals["posture"] = self.call(
                    docs, "api.answers", admin, "get", base + "cloud-posture/", "deployment-cloud-posture"
                ).status_code
                with override_settings(MINOTAUR_OUTCOMES_URL=_closed_base() + "/"):
                    self.closure_forward(docs, {})
                    self.command(docs, "retry_closure_forwards", "--unknown", raises=True)
        finally:
            proxy.close()
        signals["engine_through_proxy"] = sum(1 for _m, p, _h in proxy.seen if p.startswith(engine_base + "/"))
        signals["defender_through_proxy"] = sum(1 for _m, p, _h in proxy.seen if p.endswith("/defend"))
        signals["others_through_proxy"] = [p for _m, p, _h in proxy.seen if not on_the_engine_s_lane(p)]
        login = base64.b64encode(f"egress:{CANARY['proxy.userinfo']}".encode()).decode()
        signals["proxy_got_login"] = any(h.get("Proxy-Authorization") == f"Basic {login}" for _m, _p, h in proxy.seen)

    def route_raises(self, docs, signals):
        from assurance import views

        dep, _finding = self._deployment()
        admin = self.client(self.admin)

        def raising(*_args, **_kwargs):
            raise RuntimeError(f"the latency table could not be read: {CANARY['exception.message']}")

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(views.DeploymentViewSet, "latency", raising, raising=True)
            answer = self.call(
                docs, "api.error_pages", admin, "get", "/api/assurance/deployments/latency/", "deployment-latency"
            )
        signals["raised"] = answer.status_code
        missing = self.call(
            docs, "api.error_pages", admin, "get",
            f"/api/no-such-route/{CANARY['request.body']}/", "<no route>",
        )
        signals["missing"] = missing.status_code

    def records(self, docs, signals):
        from django.utils import timezone

        from assurance.models import AssuranceClaim, RetestRequirement

        admin = self.client(self.admin)
        for dep in (self.deployment, getattr(self, "world_deployment", None)):
            if dep is not None:
                signals[f"claims {dep.name}"] = self.call(
                    docs, "api.answers", admin, "post", f"/api/assurance/deployments/{dep.uuid}/recompute-claims/",
                    "deployment-recompute-claims", data={}, format="json",
                ).status_code
        provider = self.call(
            docs, "api.answers", admin, "post", "/api/assurance/providers/", "provider-list",
            data={"name": "Model Host", "kind": "other", "notes": f"from the contract {CANARY['tenant.evidence']}"},
            format="json",
        )
        signals["provider"] = provider.status_code
        if provider.status_code == 201:
            signals["assertion"] = self.call(
                docs, "api.answers", admin, "post", "/api/assurance/provider-assertions/",
                "provider-assertion-list",
                data={"provider": provider.json()["uuid"], "field": "region", "value": "eu-west-1",
                      "notes": f"per the DPA {CANARY['tenant.evidence']}"},
                format="json",
            ).status_code
        # The assurance records (assurance.records): a list fixed and answered on evidence
        # that carries a canary, and a line set aside for a reason that carries one, through
        # the API; read_everything reads both routes. The words are this file's.
        from unittest import mock

        from assurance.models import Evidence, Finding
        from assurance.records import fixed_lists

        words = {fixed_lists.CHECKLIST: fixed_lists.Template("v1", (
            {"id": "logs", "text": "The logs are kept."}, {"id": "owner", "text": "An owner is named."}))}
        lists = f"/api/assurance/deployments/{self.deployment.uuid}/fixed-lists/"
        with mock.patch.dict(fixed_lists.TEMPLATES, words):
            fixed = self.call(
                docs, "api.answers", admin, "post", lists, "deployment-fixed-lists",
                data={"purpose": "checklist", "key": "release", "template_version": "v1"}, format="json",
            )
        signals["fixed_list"] = fixed.status_code
        rests_on = Evidence.objects.create(
            finding=Finding.objects.create(
                deployment=self.deployment, fingerprint="canary-list", finding_type="x", title="x", severity="low"),
            classification="technically_verified", summary=f"read under {CANARY['tenant.evidence']}",
        )
        if fixed.status_code == 201:
            signals["fixed_list_answer"] = self.call(
                docs, "api.answers", admin, "post", f"{lists}{fixed.json()['list']['uuid']}/answers/",
                "deployment-fixed-list-answers",
                data={"item": "logs", "answer": "yes", "evidence": [{"kind": "evidence", "ref": str(rests_on.uuid)}]},
                format="json",
            ).status_code
            signals["fixed_list_set_aside"] = self.call(
                docs, "api.answers", admin, "post", f"{lists}{fixed.json()['list']['uuid']}/answers/",
                "deployment-fixed-list-answers",
                data={"item": "owner", "answer": "not_applicable", "reason": f"retired, see {CANARY['tenant.evidence']}"},
                format="json",
            ).status_code
        # A measured run whose counts rest on that same record, its header carrying a canary.
        signals["measured_run"] = self.call(
            docs, "api.answers", admin, "post", f"/api/assurance/deployments/{self.deployment.uuid}/measured-runs/",
            "deployment-measured-runs",
            data={"inputs": {
                "schema": "mythos.measured-run/v1", "deployment": str(self.deployment.uuid), "run": "canary-run",
                "family": "refunds", "setting": "deployment", "ended": "completed", "criteria": "",
                "header": {"policy_version": f"p1 {CANARY['tenant.evidence']}"},
                "counts": {"unauthorized_campaigns": {
                    "numerator": 0, "denominator": 10, "unknown": 0,
                    "evidence": [{"kind": "evidence", "ref": str(rests_on.uuid)}]}},
            }},
            format="json",
        ).status_code
        # A count of the people the same incident affects, why a source is missing carrying one.
        signals["people_count"] = self.call(
            docs, "api.answers", admin, "post", f"/api/assurance/deployments/{self.deployment.uuid}/people-counts/",
            "deployment-people-counts",
            data={"finding": str(rests_on.finding.uuid), "count": {
                "schema": "mythos.people-count/1", "counted_at": "2026-11-02T09:00:00+00:00",
                "sources": [{"name": "crm", "sha256": "0" * 64, "told_apart_by": ["id"], "rows": 2,
                             "rows_that_name_nobody": 0, "people": 2}],
                "missing": [{"name": "calls", "why": f"kept under {CANARY['tenant.evidence']}"}],
                "doubles": {"within_a_source": 0, "between_sources": 0, "most_rows_of_one_person": 1},
                "people": {"at_least": 2, "at_most": 2},
            }},
            format="json",
        ).status_code
        # When a person says a finding's weakness began, and a list run on two versions whose
        # change carries a canary; read_everything reads both, and the measures made of them.
        signals["finding_beginning"] = self.call(
            docs, "api.answers", admin, "post", f"/api/assurance/deployments/{self.deployment.uuid}/finding-beginnings/",
            "deployment-finding-beginnings",
            data={"finding": str(rests_on.finding.uuid), "found_first_by": "customer"}, format="json",
        ).status_code
        signals["paired_run"] = self.call(
            docs, "api.answers", admin, "post", f"/api/assurance/deployments/{self.deployment.uuid}/paired-runs/",
            "deployment-paired-runs",
            data={"inputs": {
                "schema": "mythos.paired-run/v1", "deployment": str(self.deployment.uuid), "run": "canary-pairs",
                "case_set": {"name": "ordinary-requests", "version": "1"}, "setting": "deployment",
                "before": {"name": "build 1", "digest": "sha256:" + "a" * 64},
                "after": {"name": "build 2", "digest": "sha256:" + "b" * 64},
                "change": f"a rule {CANARY['tenant.evidence']}", "other_differences": [],
                "cases": [{"id": "one", "kind": "ordinary", "used_for_the_change": False,
                           "before": {"runs": 1, "alarms": 1}, "after": {"runs": 1, "alarms": 0}}],
            }},
            format="json",
        ).status_code
        # A device's sheet and a reading of it, each carrying a canary.
        at = f"/api/assurance/deployments/{self.deployment.uuid}/devices/"
        signals["device_sheet"] = self.call(
            docs, "api.answers", admin, "post", at, "deployment-devices",
            data={"key": "cooler", "name": f"Cooler {CANARY['tenant.evidence']}", "owner": "The store", "review_by": "2999-01-01",
                  "settings": [{"id": "target", "what": "Target temperature", "should_be": "4"}]},
            format="json",
        ).status_code
        signals["device_report"] = self.call(
            docs, "api.answers", admin, "post", at + "cooler/reports/", "deployment-device-reports",
            data={"kind": "reading", "at": "2026-12-01T10:00:00Z", "said": {
                "values": {"target": f"4 {CANARY['tenant.evidence']}"}, "read_by": "Night shift", "how": "read off the panel"}},
            format="json",
        ).status_code
        # A supplier's sheet whose words carry a canary: read_everything reads its three routes.
        signals["supplier_sheet"] = self.call(
            docs, "api.answers", admin, "post", f"/api/assurance/deployments/{self.deployment.uuid}/supplier-sheets/",
            "deployment-supplier-sheets",
            data={"key": "printer", "supplier": "Example Print", "copies": [
                {"id": "ledger", "what": f"The ledger {CANARY['tenant.evidence']}", "fields": ["account_id"]}]},
            format="json",
        ).status_code
        # The copies an update must reach, the word for where the list came from carrying a
        # canary, and one signed sighting; read_everything reads the receipt and the record.
        from assurance import observed_outcomes
        from tests import assurance_record_rows as record_rows

        signals["running_copies"] = self.call(
            docs, "api.answers", admin, "post", lists, "deployment-fixed-lists",
            data={"purpose": "running_copies", "key": "fix-1", "items": [{"id": "copy-1", "text": "The first copy"}],
                  "terms": {"update": "The fix", "software": "payments-api", "artifact": record_rows.NEW,
                            "began_at": record_rows.at(-60), "max_age_hours": 24,
                            "listed_from": f"the inventory {CANARY['tenant.evidence']}"}},
            format="json",
        ).status_code
        with mock.patch.object(observed_outcomes, "load_keyring", record_rows.keys):
            signals["collected_record"] = self.call(
                docs, "api.answers", admin, "post",
                f"/api/assurance/deployments/{self.deployment.uuid}/collected-records/", "deployment-collected-records",
                data=record_rows.collected_body(record_rows.sighting(self.deployment)), format="json",
            ).status_code
        # A table of copies whose build carries a canary; read_everything reads it whole.
        from tests.assurance_record_rows import copies_table

        signals["copy_table"] = self.call(
            docs, "api.answers", admin, "post", f"/api/assurance/deployments/{self.deployment.uuid}/copy-tables/",
            "deployment-copy-tables",
            data=copies_table(
                [{"copy": "answer", "reader": "owner", "read": True, "files": [{"file": "answer.txt"}]}],
                [("tax number", True, [("shown", "as the rule says")])], build=f"b1 {CANARY['tenant.evidence']}"),
            format="json",
        ).status_code
        # A promised fix about that finding, and a look for it, through the API; read_everything
        # reads both routes.
        promises = f"/api/assurance/deployments/{self.deployment.uuid}/fix-promises/"
        promised = self.call(
            docs, "api.answers", admin, "post", promises, "deployment-fix-promises",
            data={"finding": str(rests_on.finding.uuid), "said_by": "The maintainer", "said_where": "their tracker",
                  "said_on": "2026-09-01", "words": "next month", "look_again_on": "2026-10-01"},
            format="json",
        )
        signals["fix_promise"] = promised.status_code
        if promised.status_code == 201:
            signals["fix_promise_look"] = self.call(
                docs, "api.answers", admin, "post", f"{promises}{promised.json()['promise']['uuid']}/looks/",
                "deployment-fix-promise-looks",
                data={"looked_on": "2026-10-01", "found": "not_out", "saw": "Nothing yet.", "where": "their tracker",
                      "look_again_on": "2026-11-01"},
                format="json",
            ).status_code
        # A failure's card, its texts carrying a canary; read_everything reads the route.
        from accounts.models import CustomUser

        mends, looks_after = (
            CustomUser.objects.create_user(name, password=None, role="analyst")
            for name in ("canary-mends", "canary-looks-after"))
        signals["failure_card"] = self.call(
            docs, "api.answers", admin, "post", f"/api/assurance/deployments/{self.deployment.uuid}/failure-cards/",
            "deployment-failure-cards",
            data={
                "subject": {"kind": "finding", "ref": str(rests_on.finding.uuid)}, "failure_class": "control",
                "engineering_owner": f"user:{mends.pk}", "customer_owner": f"user:{looks_after.pk}",
                "trigger": f"a request naming {CANARY['tenant.evidence']}",
                "tested_by": [{"kind": "evidence", "ref": str(rests_on.uuid)}],
            },
            format="json",
        ).status_code
        # A report of a tool the customer uses, its line carrying the same canary, and a line
        # of it examined by a finding of a scan of ours.
        import json as _json

        from django.core.files.uploadedfile import SimpleUploadedFile

        ours = Evidence.objects.create(
            finding=Finding.objects.create(
                deployment=self.deployment, fingerprint="canary-line", finding_type="x", title="x", severity="low"),
            classification="partially_verified", source="engine_scan",
        )
        said = _json.dumps({"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "a scanner"}},
            "results": [{"ruleId": "r", "message": {"text": f"seen {CANARY['tenant.evidence']}"}}]}]})
        reports = f"/api/assurance/deployments/{self.deployment.uuid}/outside-reports/"
        reported = self.call(
            docs, "api.answers", admin, "post", reports, "deployment-outside-reports",
            data={"format": "sarif", "file": SimpleUploadedFile("r.sarif", said.encode())}, format="multipart",
        )
        signals["outside_report"] = reported.status_code
        if reported.status_code == 201:
            signals["outside_line"] = self.call(
                docs, "api.answers", admin, "post", f"{reports}{reported.json()['outside_report']['uuid']}/",
                "deployment-outside-report",
                data={"line": 1, "result": "confirmed", "evidence": [{"kind": "finding", "ref": str(ours.finding.uuid)}]},
                format="json",
            ).status_code
        # The plan of a repair, its way back carrying the canary, and what a person says of it.
        from tests.assurance_record_rows import plan as _repair_plan_body

        plans = f"/api/assurance/deployments/{self.deployment.uuid}/repair-plans/"
        planned = self.call(
            docs, "api.answers", admin, "post", plans, "deployment-repair-plans",
            data=_repair_plan_body(
                str(rests_on.finding.uuid), mends.pk, looks_after.pk, way_back=f"put back {CANARY['tenant.evidence']}"),
            format="json",
        )
        signals["repair_plan"] = planned.status_code
        if planned.status_code == 201:
            made = planned.json()["repair_plan"]
            signals["repair_plan_act"] = self.call(
                docs, "api.answers", admin, "post", f"{plans}{made['uuid']}/acts/", "deployment-repair-plan-acts",
                data={"act": "taken_back", "item": 1, "plan": made["digest"]}, format="json",
            ).status_code
        # An incident's way back to service, a word on it and a step of its runbook carrying the
        # canary, and which parts a result rests on, with who does the retest it owes.
        back = f"/api/assurance/deployments/{self.deployment.uuid}/recoveries/"
        incident = str(rests_on.finding.uuid)
        signals["recovery_entry"] = self.call(
            docs, "api.answers", admin, "post", back, "deployment-recoveries",
            data={"finding": incident, "part": "runbook", "says": "in_order",
                  "document": {"steps": [{"what": f"change {CANARY['tenant.evidence']}", "gate": None}]}}, format="json",
        ).status_code
        signals["recovery_act"] = self.call(
            docs, "api.answers", admin, "post", f"{back}{incident}/acts/", "deployment-recovery-acts",
            data={"act": "step_done", "subject": f"change {CANARY['tenant.evidence']}"}, format="json",
        ).status_code
        results = f"/api/assurance/deployments/{self.deployment.uuid}/result-parts/"
        parser = {"kind": "parser", "name": "reports", "version": "1.0"}
        signals["part_version"] = self.call(
            docs, "api.answers", admin, "post", results, "deployment-result-parts",
            data={**parser, "said": f"with {CANARY['tenant.evidence']}"}, format="json",
        ).status_code
        rested = self.call(
            docs, "api.answers", admin, "post", f"{results}footings/", "deployment-result-footings",
            data={"test": f"replay of {CANARY['tenant.evidence']}", "result": {"kind": "finding", "ref": incident},
                  "parts": [{**parser, "version": "0.9"}]}, format="json",
        )
        signals["result_footing"] = rested.status_code
        if rested.status_code == 201:
            signals["retest_owner"] = self.call(
                docs, "api.answers", admin, "post", f"{results}owners/", "deployment-retest-owners",
                data={"owed": "result", "ref": rested.json()["footing"], "owner": f"user:{mends.pk}", "due_on": "2999-01-01"},
                format="json",
            ).status_code
        # An incident in our own products, who was behind one, a package for police with its yes, and
        # the connections, each carrying the canary; and what a route does without a decision.
        base, seen = f"/api/assurance/deployments/{self.deployment.uuid}/", CANARY["tenant.evidence"]
        agrees = self.client(CustomUser.objects.create_user("canary-agrees", password=None, role="admin"))
        about = {"subject": {"kind": "finding", "ref": incident}}
        signals["own_incident"] = self.call(
            docs, "api.answers", admin, "post", f"{base}own-incidents/", "deployment-own-incidents", format="json",
            data={"part": "incident", "says": "opened", "document": {"title": f"seen {seen}", "ours": "gateway", "name": "one"}},
        ).status_code
        signals["attribution"] = self.call(
            docs, "api.answers", admin, "post", f"{base}attributions/", "deployment-attributions", format="json",
            data={**about, "step": "tool", "says": "named", "value": f"a shell, {seen}",
                  "evidence": [{"needs": "trace", "kind": "elsewhere", "ref": f"a file with {seen}"}]},
        ).status_code
        packed = self.call(
            docs, "api.answers", admin, "post", f"{base}handoffs/", "deployment-handover-packages", format="json",
            data={**about, "to": "police", "to_name": "a desk", "holds": ["incident", "tool"], "left_out": {}})
        signals["handoff"] = packed.status_code
        signals["attribution_yes"] = self.call(
            docs, "api.answers", agrees, "post", f"{base}attributions/yes/", "deployment-attribution-yes", format="json",
            data={**about, "to": "hand_over", "package": packed.json().get("package", {}).get("digest"),
                  "why": f"asked for, {seen}", "until": (timezone.now() + timedelta(days=2)).isoformat()},
        ).status_code
        signals["connection_list"] = self.call(
            docs, "api.answers", admin, "post", f"{base}connections/", "deployment-connections", format="json",
            data={"kind": "route", "whole": "yes", "connections": [{"name": f"modem {seen}", "leads_to": "the pump"}]},
        ).status_code
        signals["connection_look"] = self.call(
            docs, "api.answers", admin, "post", f"{base}connections/looks/", "deployment-connection-looks", format="json",
            data={"kind": "route", "name": f"modem {seen}", "says": "could_not_look", "how": f"locked, {seen}"},
        ).status_code
        # The incident in three judgments, what uses a key, the objects of a repair, and an outage.
        signals["incident_record"] = self.call(
            docs, "api.answers", admin, "post", f"{base}incident-records/", "deployment-incident-records", format="json",
            data={**about, "part": "times", "document": {"already_queued": {"count": 1, "source": f"seen {seen}"}}},
        ).status_code
        one_key = self.call(
            docs, "api.answers", admin, "post", f"{base}dependents/", "deployment-dependents", format="json",
            data={"part": "what_it_is", "says": "opened", "document": {
                "kind": "key", "name": f"reports key {seen}", "used_at": "a supplier", "made_at": None, "made_from": None}},
        )
        signals["dependents"] = one_key.status_code
        # The same key in the incident, and one way money can be sent.
        signals["incident_key"] = self.call(
            docs, "api.answers", admin, "post", f"{base}dependents/", "deployment-dependents", format="json",
            data={"subject": one_key.json()["subject"]["ref"], "part": "in_an_incident", "says": "named", "document": {
                "issued_by": f"a registry, {seen}", "incidents": [{"kind": "finding", "ref": incident}], "others_may_have_it_since": None}},
        ).status_code
        self.call(docs, "api.answers", admin, "get", f"{base}incident-keys/", "deployment-incident-keys")
        signals["money_way"] = self.call(
            docs, "api.answers", admin, "post", f"{base}money-ways/", "deployment-money-ways", format="json",
            data={"says": "there", "document": {
                "name": f"payroll {seen}", "writes_the_order": {"software": "Ledger", "asset": None},
                "carried_by": {"what": f"a file {seen}", "connection": None}, "pays_from": "the payroll account",
                "taken_by": "House Bank", "pays_at_most": {"in_one_order": None, "in_one_day": None},
                "approval": {"there_is": "no", "whose": None, "stands_in": None, "software_can": None, "asked_from": None,
                             "up_to": None, "held_back": None},
                "source": {"kind": "person", "says": f"seen {seen}", "seen_at": timezone.now().isoformat(), "rests_on": []}}},
        ).status_code
        self.call(docs, "api.answers", admin, "get", f"{base}money-ways/", "deployment-money-ways")
        signals["repair_objects"] = self.call(
            docs, "api.answers", admin, "post", f"{base}repair-objects/", "deployment-repair-objects", format="json",
            data={"finding": incident, "objects": [{
                "path": f"agent/{seen}", "digest_before": None, "digest_after": None, "owner": None, "made_by": None, "made_at": None}]},
        ).status_code
        hour = [(timezone.now() - timedelta(hours=back)).isoformat() for back in (2, 1)]
        permitted = [
            {"destination": name, "classes": ["confidential"], "fields": {field: "take" for field in fields}}
            for name, fields in (("remediation-dataset:127.0.0.1", ["document"]), (f"mail:{seen}.example", ["target"]))]
        signals["data_destinations"] = self.call(
            docs, "api.answers", admin, "post", f"{base}data-destinations/", "deployment-data-destinations", format="json",
            data={"why": f"agreed {seen}", "destinations": permitted},
        ).status_code
        outage = self.call(
            docs, "api.answers", admin, "post", f"{base}outages/", "deployment-outages", format="json",
            data={"document": {"system": f"orders {seen}", "began_at": None, "ended_at": None, "source": "the order book", "counts": [{
                "id": "a", "process": "orders", "unit": "order", "method": "paper", "done": 3, "from": hour[0], "to": hour[1],
                "basis": "observed"}]}},
        )
        signals["outage"] = outage.status_code
        if outage.status_code == 201:
            stated = outage.json()["outage"]
            signals["outage_orders"] = self.call(
                docs, "api.answers", admin, "post", f"{base}outages/{stated['outage']}/orders/", "deployment-outage-orders",
                format="json", data={
                    "time_zone": "Europe/Berlin", "why": f"counted {seen}", "supersedes": stated["word"]["digest"],
                    "orders": [{"time": "2026-11-24T09:00", "route": "normal", "count": 3}]},
            ).status_code
        from pentest.models import Engagement

        under = Engagement.objects.create(name="spring test", status="running")
        type(self.deployment).objects.filter(pk=self.deployment.pk, engagement__isnull=True).update(engagement=under)
        signals["agreement"] = self.call(
            docs, "api.answers", admin, "post", f"{base}agreement/", "deployment-agreement", format="json",
            data={"contract": "A", "from": "2026-12-01T00:00:00.000000Z", "until": None, "why": f"agreed, {seen}",
                  "agreed": {"name": "p-7", "role": "head of operations"}, "measured": ["refusals of ordinary orders"],
                  "text_digest": "sha256:" + "c" * 64},
        ).status_code
        self.call(docs, "api.answers", admin, "get", "/api/assurance/agreements/", "systems-without-an-agreement")
        both = self.call(
            docs, "api.answers", admin, "post", f"{base}crossovers/", "deployment-crossovers", format="json",
            data={"inputs": {
                "schema": "mythos.crossover/v1", "deployment": str(self.deployment.uuid), "run": "both-1", "case_set": {"name": "orders", "version": "1"},
                "setting": "deployment", "order": {"drawn": True, "how": f"a coin, {seen}"},
                "setups": {"s": {"version": "sha256:" + "1" * 64, "policy": "p1", "model": "m1"}},
                "cases": [{"id": "a", "kind": "attack", "drawn_first": None, "enforce": None, "watch_only": {
                    "setup": "s", "at": "2026-12-01T09:00:00.000000Z", "would_have_been_held_back": True, "harm": True}}]}})
        signals["crossover"] = both.status_code
        if both.status_code == 201:
            self.call(
                docs, "api.answers", admin, "get", f"{base}crossovers/{both.json()['crossover']['uuid']}/", "deployment-crossover")
        # A change of a system's tickets that cannot be read is refused, and what was sent is not repeated.
        self.call(
            docs, "api.answers", admin, "put", f"/api/assurance/scan-permissions/systems/{base.split('/')[-2]}/open_tickets/",
            "scan-permissions-system-setting", format="json", data={"on": f"seen {seen}"})
        # A list of who can read a store holds no secret: one that is handed in is refused, and not repeated.
        signals["trace_store_refused"] = self.call(
            docs, "api.answers", admin, "post", f"{base}trace-stores/", "deployment-trace-stores", format="json",
            data={"store": "traces", "product": "another", "logs": f"seen {seen}"},
        ).status_code
        signals["trace_store"] = self.call(
            docs, "api.answers", admin, "post", f"{base}trace-stores/", "deployment-trace-stores", format="json",
            data={"store": "traces", "product": "another", "read_out": {"on": "2026-12-01"}, "rows": [
                {"kind": "service_key", "id": "app", "read": False, "belongs_to_the_ai": True}]},
        ).status_code
        signals["trace_store_findings"] = self.call(
            docs, "api.answers", admin, "post", f"{base}trace-store-findings/", "deployment-trace-store-findings",
        ).status_code
        self.call(docs, "api.answers", admin, "get", f"{base}trace-stores/traces/", "deployment-trace-store-rows")
        from assurance.models import Asset

        refund = Asset.objects.create(deployment=self.deployment, kind="tool", name=f"refund {seen}", identifier=f"refund {seen}")
        packed = self.call(
            docs, "api.answers", admin, "post", f"{base}workflow-packages/", "deployment-workflow-packages", format="json",
            data={"key": "refunds", "title": f"Refunds {seen}", "tools": [str(refund.uuid)],
                  "from": (timezone.now() - timedelta(days=30)).isoformat()})
        signals["workflow_package"] = packed.status_code
        if packed.status_code == 201:
            made = packed.json()["package"]
            signals["workflow_package_decision"] = self.call(
                docs, "api.answers", admin, "post", f"{base}workflow-packages/{made['uuid']}/decisions/",
                "deployment-workflow-package-decisions", format="json",
                data={"package": made["digest"], "decision": "refuse", "reason": f"seen {seen}"},
            ).status_code
        signals["gateway_route"] = self.call(
            docs, "api.answers", admin, "post", "/api/audit/gateway/routes/", "gateway-routes", format="json",
            data={"route": "detection:cve-email", "method": "POST", "choice": "go_on", "why": f"seen {seen}"},
        ).status_code
        # The legal-obligations routes (freeze exception 22): an obligation recorded
        # binding the deployment, then its next version, both through the API; each
        # answer is searched, and read_everything reads the list and each version.
        legal = f"/api/assurance/deployments/{self.deployment.uuid}/legal-obligations/"
        recorded = self.call(
            docs, "api.answers", admin, "post", legal, "deployment-legal-obligations",
            data={"jurisdiction": "EU", "authority_tier": "regulation", "source": "GDPR",
                  "source_version": "2016/679", "operative_date": "2018-05-25"},
            format="json",
        )
        signals["legal_obligation"] = recorded.status_code
        if recorded.status_code == 201:
            signals["legal_supersede"] = self.call(
                docs, "api.answers", admin, "post", f"{legal}{recorded.json()['obligation']['uuid']}/supersede/",
                "deployment-legal-obligation-supersede",
                data={"source_version": "2016/679 as amended", "operative_date": "2027-01-01", "reason": "newer_version", "why": "the text was amended"}, format="json",
            ).status_code
        claim = AssuranceClaim.objects.filter(deployment=self.deployment).first()
        if claim is not None:
            now = timezone.now()
            RetestRequirement.objects.create(
                deployment=self.deployment, claim=claim, reason="the canary harness opened it",
                triggering_system_fingerprint="sha256:" + "0" * 64, actor=self.admin, opened_at=now,
                claim_seen_at=claim.last_seen,
            )
        signals["claims"] = AssuranceClaim.objects.count()
        # The scenario builder's two routes (#149). A build the route refuses because it
        # names no effect (400); then a REAL build that is recorded (201), carrying the
        # tenant's canaries in its title and an effect's evidence; then that scenario's
        # events read back (200). builder.describe()'s output -- answered, stored on the
        # scenario, and reread -- is searched like every other sink.
        from tests.test_economics_builder import (
            _asset,
            _attr,
            _body,
            _effect,
            _finding,
            _link,
            _pset,
            _section_30_attributes,
        )

        scenarios = f"/api/assurance/deployments/{self.deployment.uuid}/economics/scenarios/"
        signals["scenario_build_refused"] = self.call(
            docs, "api.answers", admin, "post", scenarios + "build/", "deployment-economics-scenario-build",
            data={"title": f"exposure {CANARY['request.body']}", "effects": []}, format="json",
        ).status_code

        asset = _asset(self.deployment, name=f"payments-{uuid.uuid4().hex[:8]}")
        _pset(self.deployment, self.admin)
        finding = _finding(self.deployment)
        attributes = _section_30_attributes()
        attributes["incident_response_cost"] = _attr(
            "money", "80000", "165000", "250000", why=f"incident response {CANARY['tenant.evidence']}",
        )
        build_body = _body(
            [_effect("redirect", asset, attributes=attributes)],
            [_link(finding, "redirect")],
            title=f"payment loss {CANARY['request.body']}",
        )
        built = self.call(
            docs, "api.answers", admin, "post", scenarios + "build/", "deployment-economics-scenario-build",
            data=build_body, format="json",
        )
        signals["scenario_build"] = built.status_code
        scenario_uuid = built.json()["scenario"]["uuid"] if built.status_code == 201 else uuid.uuid4()
        signals["scenario_events"] = self.call(
            docs, "api.answers", admin, "get", scenarios + f"{scenario_uuid}/events/",
            "deployment-economics-scenario-events",
        ).status_code
        # The industry-pack registry (E7, spec section 37.10), read after the tenant's
        # canaries are in its parameter set and its scenario: its answer is searched too.
        signals["packs"] = self.call(
            docs, "api.answers", admin, "get", "/api/assurance/economics/packs/", "economics-packs",
        ).status_code
        # Raising a financial source's trust tier (spec, section 6.1): a tenant's source
        # raised in one step, then to authoritative by request and a second admin's
        # approval; another source's request withdrawn over the API, and one more
        # requested and withdrawn by manage.py raise_source_trust. Every reason carries
        # the tenant's canaries; every raise is read back by read_everything.
        from assurance.economics.models import FinancialSource, FinancialSourceTrustRaise

        second = self.User.objects.create_user(
            username="canary-second-admin", password=None, role=self.User.Roles.ADMIN
        )
        revenue = FinancialSource.objects.create(
            deployment=self.deployment, source_key="canary-revenue", provider=f"ledger {CANARY['tenant.evidence']}",
            dataset="revenue", license_class="customer", retrieved_at=timezone.now(),
            snapshot_hash="sha256:" + "c" * 64, schema_version="1",
        )
        sources, raises = "/api/assurance/economics/sources/", "/api/assurance/economics/trust-raises/"
        trust = {}
        one_step = self.call(
            docs, "api.answers", admin, "post", f"{sources}{revenue.uuid}/trust-raises/",
            "economics-source-trust-raises",
            data={"to_tier": "customer", "reason": f"the books {CANARY['request.body']}"}, format="json",
        )
        trust["one_step"] = one_step.status_code
        latest = one_step.json()["to_version"]["uuid"] if one_step.status_code == 201 else revenue.uuid
        asked = self.call(
            docs, "api.answers", admin, "post", f"{sources}{latest}/trust-raises/", "economics-source-trust-raises",
            data={"to_tier": "authoritative", "reason": f"the ledger {CANARY['tenant.evidence']}"}, format="json",
        )
        trust["asked"] = asked.status_code
        if asked.status_code == 201:
            trust["approved"] = self.call(
                docs, "api.answers", self.client(second), "post", f"{raises}{asked.json()['uuid']}/approve/",
                "economics-trust-raise-approve", data={}, format="json",
            ).status_code
        survey = FinancialSource.objects.create(
            source_key="canary-survey", provider="an industry survey", dataset="losses", license_class="licensed",
            retrieved_at=timezone.now(), snapshot_hash="sha256:" + "d" * 64, schema_version="1",
        )
        withdrawable = self.call(
            docs, "api.answers", admin, "post", f"{sources}{survey.uuid}/trust-raises/",
            "economics-source-trust-raises",
            data={"to_tier": "authoritative", "reason": f"the survey {CANARY['request.body']}"}, format="json",
        )
        trust["withdrawable"] = withdrawable.status_code
        if withdrawable.status_code == 201:
            trust["withdrawn"] = self.call(
                docs, "api.answers", admin, "post", f"{raises}{withdrawable.json()['uuid']}/withdraw/",
                "economics-trust-raise-withdraw", data={}, format="json",
            ).status_code
        # The command authenticates its --as account with the password typed at a
        # terminal: the canary admin's own, the sign-in canary, so every sink is
        # searched for a typed password too. It never approves (refused before any
        # password is asked); any admin withdraws.
        import getpass

        class _Terminal:
            def isatty(self):
                return True

        with pytest.MonkeyPatch.context() as typing:
            typing.setattr(sys, "stdin", _Terminal())
            typing.setattr(getpass, "getpass", lambda prompt="", stream=None: CANARY["request.password"])
            self.command(
                docs, "raise_source_trust", "request", str(survey.uuid), "--to", "authoritative",
                "--reason", f"the survey again {CANARY['tenant.evidence']}", "--as", self.admin.username,
            )
            pending = FinancialSourceTrustRaise.objects.filter(from_version=survey, state="pending").first()
            if pending is not None:
                refused, _elapsed = self.command(
                    docs, "raise_source_trust", "approve", str(pending.uuid), "--as", second.username, raises=True,
                )
                trust["command_approve_refused"] = bool(refused) and "second_person_required" in refused
                self.command(docs, "raise_source_trust", "withdraw", str(pending.uuid), "--as", self.admin.username)
        trust["command"] = list(
            FinancialSourceTrustRaise.objects.filter(from_version=survey)
            .order_by("id")
            .values_list("state", "channel", "withdrawn_via")
        )
        signals["trust_raise"] = trust
        # The scenario endpoints and the report (MVP step 6): the scenario simulated
        # (201: a result is recorded, completed or refused) and its report read back
        # (200); read_everything then reads the scenario and its report again. What
        # they answer -- the scenario's title, its parameters' provenance, the report --
        # is searched like every other sink.
        signals["scenario_simulate"] = self.call(
            docs, "api.answers", admin, "post", scenarios + f"{scenario_uuid}/simulate/",
            "deployment-economics-scenario-simulate", data={"seed": 7, "policy": "quick_10k"}, format="json",
        ).status_code
        # The same route with every one of the deployment's economics run slots held
        # (assurance.economics.capacity): answered 503 economics_capacity at once,
        # before the body is read. Its answer is searched like every other, with a
        # canary in the body it was sent.
        from assurance.economics import capacity

        slots, _why = capacity.acquire(str(self.deployment.uuid))
        try:
            signals["scenario_simulate_at_capacity"] = self.call(
                docs, "api.answers", admin, "post", scenarios + f"{scenario_uuid}/simulate/",
                "deployment-economics-scenario-simulate",
                data={"seed": 8, "policy": "quick_10k", "note": f"busy {CANARY['request.body']}"}, format="json",
            ).status_code
        finally:
            if slots is not None:
                slots.release()
        signals["scenario_results"] = self.call(
            docs, "api.answers", admin, "get", scenarios + f"{scenario_uuid}/results/",
            "deployment-economics-scenario-results",
        ).status_code
        # The remediation option and its ROI (MVP step 13): one option recorded (201),
        # its current and residual runs simulated (201: each recorded, completed or
        # refused) and its ROI read back (200); read_everything reads the ROI again.
        # What they answer -- the option's title and document, the economics -- is
        # searched like every other sink.
        from tests.test_economics_remediation import option_body

        mitigated = self.call(
            docs, "api.answers", admin, "post", scenarios + f"{scenario_uuid}/mitigations/",
            "deployment-economics-scenario-mitigations",
            data=option_body("0.5", title=f"re-approve {CANARY['request.body']}"), format="json",
        )
        signals["mitigation"] = mitigated.status_code
        option_uuid = mitigated.json()["option"]["uuid"] if mitigated.status_code == 201 else uuid.uuid4()
        signals["mitigation_simulate"] = self.call(
            docs, "api.answers", admin, "post", scenarios + f"{scenario_uuid}/mitigations/{option_uuid}/simulate/",
            "deployment-economics-mitigation-simulate", data={"seed": 7, "policy": "quick_10k"}, format="json",
        ).status_code
        signals["scenario_roi"] = self.call(
            docs, "api.answers", admin, "get", scenarios + f"{scenario_uuid}/roi/", "deployment-economics-scenario-roi",
        ).status_code
        # One incident of somebody else (spec, section 45), so that the read of one entry has one to answer.
        signals["incident"] = self.call(
            docs, "api.answers", admin, "post", "/api/assurance/economics/incidents/", "economics-incidents",
            data={
                "source": f"Example News {CANARY['request.body']}", "address": "https://news.example.org/1",
                "publisher": "Example News", "published": "not_known", "extract": "",
                "licence": {"state": "not_reviewed", "extract_limit": 0, "words": ""},
                "states": {
                    "who": {"name": "Example Company", "is": "organisation"}, "happened": "not_known",
                    "became_known": "not_known", "kind": "outage", "ai": {"part": "not_known"}, "industry": "other",
                    "size": "not_known", "country": "not_known"}}, format="json",
        ).status_code
        # The portfolio (E5): the deployment's scenarios totalled (201: recorded,
        # completed or refused, every scenario not totalled named with its reason)
        # and its report read back (200); read_everything reads it again. The
        # scenarios' titles and every reason it names are searched like every sink.
        portfolio_url = f"/api/assurance/deployments/{self.deployment.uuid}/economics/portfolio/"
        signals["portfolio_simulate"] = self.call(
            docs, "api.answers", admin, "post", portfolio_url + "simulate/", "deployment-economics-portfolio-simulate",
            data={"seed": 7, "policy": "quick_10k", "reporting_currency": "USD", "valuation_date": "2026-10-06"},
            format="json",
        ).status_code
        signals["portfolio"] = self.call(
            docs, "api.answers", admin, "get", portfolio_url, "deployment-economics-portfolio",
        ).status_code
        # What abuse costs (spec, section 39): no figure stated, and a scenario version nobody
        # approved, whose title its answer names (200).
        signals["abuse_costs"] = self.call(
            docs, "api.answers", admin, "post",
            f"/api/assurance/deployments/{self.deployment.uuid}/economics/abuse-costs/",
            "deployment-economics-abuse-costs",
            data={"period": {"start": "2026-10-01", "end": "2026-12-31"}, "scenario": scenario_uuid}, format="json",
        ).status_code
        # The read routes the dashboard needs (spec, section 30): the deployment's
        # scenario versions listed (200), each with its title, which carries the
        # tenant's canaries; and a completed exposure run receipted -- signed by the
        # test keyring's key, as the engine would sign it -- and its signed bytes read
        # back (200). The built scenario's run here is a refused one, and a refused run
        # has no figures to sign (result_not_completed), so the run receipted is step
        # 6's stored scenario's. read_everything reads both again. Each is
        # searched like every other sink, the receipt's as a receipt.
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from mythos_core import exposure_receipt as receipt_core

        from assurance.economics import receipt_service, simulation_service
        from tests.economics_review import approve_for_receipt
        from tests.test_economics_report import stored as stored_scenario

        signals["scenario_list"] = self.call(
            docs, "api.answers", admin, "get", scenarios, "deployment-economics-scenarios",
        ).status_code
        # A colleague who held the role before the version was recorded approves it:
        # a signed receipt needs that review (spec, section 35.4).
        reviewer = self.User.objects.create_user(username="canary-reviewer", password=None,
                                                 role=self.User.Roles.ANALYST)
        receipted = stored_scenario(self.deployment, self.admin, set_key="canary_receipted")
        run = simulation_service.simulate_scenario(receipted, seed=7, draws=10_000).result
        approve_for_receipt(receipted, reviewer)
        keyring = receipt_core.receipt_keyring(
            [self.signing_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)], other_roles={}
        )
        issued = None if run is None else receipt_service.issue_receipt(
            run, keyring=keyring, signer=lambda document: receipt_core.sign_receipt(document, self.signing_key)
        )
        signals["receipt_issued"] = None if issued is None else (issued.receipt is not None, issued.code)
        receipt_id = issued.receipt.receipt_id if issued is not None and issued.receipt is not None else uuid.uuid4().hex
        signals["receipt_bytes"] = self.call(
            docs, "api.receipts", admin, "get",
            f"/api/assurance/deployments/{self.deployment.uuid}/economics/receipts/{uuid.UUID(receipt_id)}/",
            "deployment-economics-receipt",
        ).status_code
        # Continuous financial assurance (E6, spec section 34): a new version of the
        # receipted scenario's set stales its run; the check records it (200) and the
        # deployment's assurance and the run's freshness are read (200); a refresh of
        # the receipted version, which the builder did not build, is refused (400), with
        # a canary in the body it was sent; and the operator's command runs. What they
        # answer -- the scenarios' titles and reasons, the dependency map -- is searched
        # like every other sink; read_everything reads both reads again.
        from assurance.economics.models import CustomerParameterSet
        from tests.test_economics_scenarios import _entry as set_entry

        CustomerParameterSet.record(self.deployment, "canary_receipted", {"variables": {
            "notification_unit_cost": set_entry("money_per_unit", "3"),
            "notification_fixed_cost": set_entry("money", "40000"),
        }}, author=self.admin)
        economics = f"/api/assurance/deployments/{self.deployment.uuid}/economics/"
        signals["assurance_check"] = self.call(
            docs, "api.answers", admin, "post", economics + "assurance/", "deployment-economics-assurance",
            data={}, format="json",
        ).status_code
        signals["assurance"] = self.call(
            docs, "api.answers", admin, "get", economics + "assurance/", "deployment-economics-assurance",
        ).status_code
        signals["scenario_freshness"] = self.call(
            docs, "api.answers", admin, "get", scenarios + f"{receipted.uuid}/freshness/",
            "deployment-economics-scenario-freshness",
        ).status_code
        signals["scenario_refresh"] = self.call(
            docs, "api.answers", admin, "post", scenarios + f"{receipted.uuid}/refresh/",
            "deployment-economics-scenario-refresh",
            data={"seed": 9, "policy": "quick_10k", "as_of": "2026-10-06"}, format="json",
        ).status_code
        from assurance.economics import validity_service

        from assurance.models import Deployment

        other = Deployment.objects.create(name="canary-second", owner=self.admin)
        current = stored_scenario(other, self.admin)
        validity_service.issue_card(simulation_service.simulate_scenario(current, seed=7, draws=10_000).result)
        # The best repairs for a sum (spec, section 48): one list for a scenario of a second system, built
        # and run here so that it is current and has figures, recorded (201) and its best asked (200).
        repairs = f"/api/assurance/deployments/{other.uuid}/economics/repairs/"
        listed = self.call(
            docs, "api.answers", admin, "post", repairs, "deployment-economics-repairs",
            data={"options": [{
                "key": "a", "scenario": str(current.uuid), "lowers_a_protection": False, "removes_a_human_approval": False,
                "option": option_body("0.5", title=f"limit {CANARY['request.body']}")}]}, format="json",
        )
        signals["repairs"] = listed.status_code
        list_uuid = listed.json()["list"] if listed.status_code == 201 else uuid.uuid4()
        best = self.call(
            docs, "api.answers", admin, "post", repairs + f"{list_uuid}/best/", "deployment-economics-repairs-best",
            data={"budget": {"amount": "1000", "currency": "USD"}, "years": 1, "seed": 7}, format="json",
        )
        signals["repairs_best"] = best.status_code
        # What changed, the board's page and the filled forms (spec, section 50): two versions of one
        # scenario of a third system, each run, the second approved, and one real incident confirmed by a
        # second person. The titles of the scenario and of its finding and what was typed of the incident
        # carry canaries, and each read is made as JSON and as a page.
        from django.contrib.auth import get_user_model

        User = get_user_model()

        colleague = User.objects.create_user(username="canary-colleague", password=None, role=User.Roles.ANALYST)
        third = Deployment.objects.create(name="canary-third", owner=self.admin)
        typed = f"scenario {CANARY['request.body']}"
        first = stored_scenario(third, self.admin, set_key="canary_before", title=typed)
        simulation_service.simulate_scenario(first, seed=7, draws=10_000)
        second = stored_scenario(
            third, self.admin, set_key="canary_after", title=typed, supersedes=first,
            finding_title=f"hole {CANARY['tenant.evidence']}", event_key="ev-next",
        )
        simulation_service.simulate_scenario(second, seed=7, draws=10_000)
        approve_for_receipt(second)
        economics = f"/api/assurance/deployments/{third.uuid}/economics/"
        lost = self.call(
            docs, "api.answers", admin, "post", economics + "losses/", "deployment-economics-losses",
            data={"kind": "incident_response", "what": f"incident {CANARY['request.body']}",
                  "happened_on": "2025-03-04", "state": "final", "recovered": "none", "costs": [{
                      "for": "outside help", "currency": "USD", "exact": "1000",
                      "source": {"kind": "invoice", "said": "invoice 17"}}]}, format="json",
        )
        signals["loss_confirmed"] = self.call(
            docs, "api.answers", self.client(colleague), "post",
            economics + f"losses/{lost.json().get('uuid', uuid.uuid4())}/confirm/",
            "deployment-economics-loss-confirm", data={}, format="json",
        ).status_code
        ready, served = [], ""
        for route, url in (
            ("deployment-economics-scenario-changes", f"scenarios/{second.uuid}/changes/?"),
            ("deployment-economics-report-board", "reports/board/?"),
            ("deployment-economics-report-ready", "reports/eu-ict-costs/?year=2025&"),
            ("deployment-economics-report-ready", "reports/us-materiality/?"),
            ("deployment-economics-report-ready", "reports/insurer/?"),
        ):
            for output in ("json", "html"):
                answer = self.call(
                    docs, "api.answers", admin, "get", economics + f"{url}output={output}", route,
                )
                ready.append(answer.status_code)
                served += answer.content.decode("utf-8", "replace")
        signals["ready_reports"] = ready
        # What a person typed in is what these pages are made of, so it is in them, as in the scenario's
        # own reads; no credential is (the matrix below).
        signals["ready_reports_typed"] = [
            f"scenario {CANARY['request.body']}" in served,
            f"hole {CANARY['tenant.evidence']}" in served,
            f"incident {CANARY['request.body']}" in served,
        ]
        self.economics_of_the_fourth_set(docs, admin, signals, colleague, third, second)
        self.command(docs, "check_financial_assurance", "--deployment", str(self.deployment.uuid))
        self.command(docs, "bind_economics_rows", "--dry-run")
        # The sweep of held decisions. Every path here runs inside one transaction (the
        # fixture's), and the sweep refuses to run inside one (it would read under that
        # transaction's lock): what it says is its refusal, a CommandError, searched with its
        # stdout and stderr like every command's output.
        refused, _ = self.command(docs, "recompute_held_decisions", "--rows", "5", "--seconds", "30", raises=True)
        signals["held_sweep_refused"] = refused

    def feeds(self, docs, signals):
        """MVP step 10: the operator's fetch, with the providers' key planted. FRED
        answers with its observations for the window asked (the key in the query);
        BLS answers 500 with a page quoting the request, its body and the key in it;
        then BLS again with no key set. Every sink is searched for the key."""
        from django.test.utils import override_settings

        from assurance.economics import feeds as economics_feeds

        fixtures = ROOT / "tests" / "fixtures" / "economics_feeds"
        observations = json.loads(
            (fixtures / "fred-cpiaucsl-2026-10-13.json").read_bytes().partition(b"\n")[2]
        )
        def provider(method, path, headers, body):
            if path.startswith("/fred/"):
                from urllib.parse import parse_qs, urlsplit

                window = parse_qs(urlsplit(path).query)["realtime_start"][0]
                answer = copy.deepcopy(observations)
                answer.update(realtime_start=window, realtime_end=window)
                for entry in answer["observations"]:
                    entry.update(realtime_start=window, realtime_end=window)
                return 200, answer
            return 404, {"detail": f"no {method} {path}"}

        fake = Fake("feeds", provider)
        # urllib3's own records of these requests are searched too: FRED's key is in
        # the query of the request line it records at DEBUG.
        self.client_records = True
        try:
            with pytest.MonkeyPatch.context() as mp:
                mp.setattr(economics_feeds, "base_url", lambda feed: fake.base)
                # The clock is held at the recording's own date, as tests/test_economics_feeds.py
                # holds it. Left running, the FRED fetch asks for the 13 months before today,
                # which the recording stops covering as the calendar moves on (refused as
                # feed_partial from 1 Nov 2026). An --as-of would not do for BLS: it serves
                # today's values only and refuses any other date before anything is sent.
                mp.setattr(economics_feeds.timezone, "now", lambda: datetime(2026, 10, 13, 18, 0, tzinfo=UTC))
                self.command(docs, "fetch_financial_source", "fred-cpiaucsl")
                signals["client_request_line"] = "/fred/series/observations?" in "".join(self.lines._parts)
                with _in_mode(fake, "echo"):
                    refused, _ = self.command(docs, "fetch_financial_source", "bls-ppi-final-demand", raises=True)
                with override_settings(ECONOMICS_BLS_API_KEY=""):
                    missing, _ = self.command(docs, "fetch_financial_source", "bls-ahe-total-private", raises=True)
        finally:
            self.client_records = False
            fake.close()
        from assurance.economics.models import FinancialSourceFetch

        signals["fetches"] = list(
            FinancialSourceFetch.objects.order_by("id").values_list("source_key", "outcome", "code")
        )
        signals["bls_refused"] = bool(refused) and "fetch_http_error" in refused
        signals["no_key_refused"] = bool(missing) and "source_key_missing" in missing
        # The key went in: FRED's in the query the provider saw; BLS's in the body of
        # the POST its echo page quoted back (tests/test_economics_feeds.py pins where
        # each key goes).
        signals["provider_got_key"] = any(CANARY["economics.feed_key"] in path for _m, path, _h in fake.seen)
        signals["bls_posted"] = any(method == "POST" for method, _p, _h in fake.seen)
        dep, _finding = self._deployment()
        signals["data_health"] = self.call(
            docs, "api.answers", self.client(self.admin), "get",
            f"/api/assurance/deployments/{dep.uuid}/economics/data-health/", "deployment-economics-data-health",
        ).status_code
        # The normalization route (MVP step 12): an amount normalized for the
        # deployment over the sources a run of it may use; what it answers is searched
        # like every other sink.
        from urllib.parse import urlencode

        normalization = urlencode({
            "amount": "400000", "currency": "EUR", "event_date": "2026-09-30", "valuation_date": "2026-09-30",
            "base_currency": "USD", "reporting_currency": "USD", "providers": "ECB,FRB-H10",
            "index_series_id": "CPIAUCSL", "index_geography": "US",
            "index_category": "consumer prices, all items", "index_base": "1982-1984=100",
        })
        signals["normalization"] = self.call(
            docs, "api.answers", self.client(self.admin), "get",
            f"/api/assurance/deployments/{dep.uuid}/economics/normalization/?{normalization}",
            "deployment-economics-normalization",
        ).status_code

    def read_everything(self, docs, signals):
        admin = self.client(self.admin)
        read, failed = 0, []
        for route, url in _readable_urls(self):
            sink = READ_SINKS.get(route, "api.answers")
            answer = self.call(docs, sink, admin, "get", url, route, HTTP_ACCEPT="application/json")
            read += 1
            if answer.status_code >= 500:
                failed.append((route, answer.status_code))
        signals["read"] = read
        signals["failed"] = failed


#: How long a scan's Stop, owed or delivered, may take here, end to end, and how long
#: deliver_owed_stops may take for one owed Stop. The engine's timeout here is 2 s
#: (connect and read), so a Stop that waits on nothing else ends inside one of them.
STOP_BOUND_SECONDS = 5.0
DELIVER_BOUND_SECONDS = 5.0


# ---------------------------------------------------------------------------
# Every route, and what it is
# ---------------------------------------------------------------------------

_DOCS = "not an export: "
_READ = "api.answers"

#: Every route this service serves, by name, and the sink its answer is -- or why it
#: is not one. A route that is an export is called by some path above.
ROUTES: dict[str, str] = {
    "health": _READ,
    "readiness": _READ,
    "api-root": _DOCS + "the API's index of routes",
    "token_obtain_pair": _READ,
    "token_refresh": _READ,
    # Sign-out (T6, safety.revoke): answers only that it revoked the token it was sent.
    "token_revoke": _DOCS + "revokes the refresh token it is sent (a stop); answers only that it did, from nothing stored",
    "accounts:api-root": _DOCS + "the accounts API's index of routes",
    "accounts:user-list": _READ,
    "accounts:user-detail": _READ,
    "accounts:user-me": _READ,
    "accounts:provider-sign-in": _DOCS + "a sign-in: answers the pair it issued and the account's name, and nothing from stored records",
    "accounts:saml-start": _DOCS + "begins a sign-in: answers the provider's address, a request made for it and a signed note of that",
    "accounts:saml-sign-in": _DOCS + "a sign-in: answers the pair it issued, the account's name and the provider's own name for the person",
    "accounts:saml-metadata": _DOCS + "this service's name and address at the provider, as configured: nothing from stored records",
    "accounts:user-set-role": _DOCS + "a role change: answers the user it changed, as user-detail reads it",
    "audit_log_list": _READ,
    # How the gateway stands: words of its own list, counts by route name, and signed records.
    "gateway-mode": _READ,
    "gateway-routes": _READ,
    "gateway-records": _DOCS + "draws up a record; answers it, as gateway-mode reads it",
    "gateway-signatures": _DOCS + "takes a signature; answers how the gateway stands, as gateway-mode reads it",
    "gateway-watch": _DOCS + "turns blocking off (a stop); answers only that it did, from nothing stored",
    "export_pdf": "exports",
    "gateway_no_answer": _DOCS + "counts of requests by hour, reason and class; no path, body or address is in them",
    "detection:cve-classify": _READ,
    "detection:cve-detail": _READ,
    "detection:cve-email": _DOCS + "e-mails the CVE report, searched as mail when sent",
    "detection:cve-list": _READ,
    "detection:cve-pdf": "exports",
    "detection:defender-detail": _READ,
    "detection:defender-file-scan": _READ,
    "detection:defender-list": _READ,
    "detection:defender-text-scan": _READ,
    "failsafe:audit": _READ,
    "failsafe:cancel-command": _DOCS + "withdraws a draft; answers the command, as command-detail reads it",
    "failsafe:command-detail": _READ,
    "failsafe:commands": _READ,
    "failsafe:pending": _READ,
    "failsafe:state": _READ,
    "failsafe:submit-signature": _DOCS + "a signature on a command; answers the command, as command-detail reads it",
    "pentest:allowed_pentest_checks": _READ,
    "pentest:collect_pentest_scan": _DOCS + "collects a pending scan's run from the engine; answers the scan as "
    "detail_pentest_scan reads it, or that nothing was collected",
    "pentest:detail_pentest_scan": _READ,
    "pentest:download_scan_pdf": "exports",
    "pentest:download_scan_sarif": "exports",
    "pentest:engagement_detail": _READ,
    "pentest:engagement_plan": _DOCS + "a plan for an engagement the caller sends; reads no scan",
    "pentest:engagements": _READ,
    "pentest:list_pentest_scans": _READ,
    "pentest:pentest_scan_status": _READ,
    "pentest:permit_a_retest": _READ,
    "pentest:engine_scan_permissions": _READ,
    "pentest:reconcile_pentest_scan": _READ,
    "pentest:resend_scan_email": _READ,
    "pentest:run_llm_pentest_scan": _DOCS + "an LLM scan's launch; answers as run_pentest_scan does, "
    "and is refused without an LLM engine here",
    "pentest:run_pentest_scan": _READ,
    "pentest:stop_pentest_scan": _READ,
    "asset-detail": _READ,
    "asset-list": _READ,
    "claim-declare-latent-condition": _DOCS + "declares a latent condition; answers it, as claim-latent-conditions reads it",
    "claim-detail": _READ,
    "claim-events": _READ,
    "claim-evidence": _READ,
    "claim-list": _READ,
    "claim-transition": _DOCS + "moves a claim; answers it, as claim-detail reads it",
    "claim-withdraw-latent-condition": _DOCS + "withdraws a latent condition; answers it, as claim-latent-conditions reads it",
    "finding-assignable": _READ,
    "finding-closure-evidence": _READ,
    "finding-detail": _READ,
    "finding-incident-pack": "api.packs",
    "finding-list": _READ,
    "finding-remediation": _READ,
    "finding-remediation-assign": _DOCS + "assigns a finding's remediation; answers it, as finding-remediation reads it",
    "finding-remediation-transition": _DOCS + "moves a remediation; answers it, as finding-remediation reads it",
    "finding-repair-contracts": _READ,
    "finding-repair-verifications": _DOCS + "records a property of a finding's repair; answers it, as "
    "finding-detail reads the finding's repair",
    # A finding's recovery record (SPINE SP-1): its steps, as recorded; the write answers
    # the steps it recorded, as the read serves them.
    "finding-recovery-record": _READ,
    # Receipt v3's data, collected (assurance.recovery_collection): ids, times and states.
    "finding-recovery-collection": _READ,
    # A finding's scope revisions (SPINE SP-3): every revision, as recorded; the write
    # answers the revision it recorded, as the read serves it.
    "finding-scope-revisions": _READ,
    # A finding's signed recovery receipts (SPINE SP-4, part 2b): every receipt, verified
    # again, and the head; the issue answers the receipt it issued, as the read serves it.
    "finding-recovery-receipts": _READ,
    "finding-recovery-receipts-head": _READ,
    # A retest check (assurance.retest_checks): the collect answers the check it recorded
    # -- the engine's detail, the target's login withheld -- and the finding's unchanged
    # closure standing; the list answers every check of the finding.
    "finding-retest-checks": _READ,
    # Each recorded move of a finding's status: two words, an instant, and who by reference.
    "finding-status-changes": _READ,
    "finding-retest-checks-collect": _READ,
    "finding-vendor-packet": "api.packs",
    "provider-assertion-detail": _READ,
    "provider-assertion-list": _READ,
    "provider-detail": _READ,
    "provider-list": _READ,
    "retest-requirement-detail": _READ,
    "retest-requirement-list": _READ,
    "unknown-detail": _READ,
    "unknown-list": _READ,
}
_DEPLOYMENT_READS = (
    "ai-bom", "approved-workflows", "assurance-claims", "authority-chains", "bom-drift", "business-impact",
    "capabilities", "chain-birth", "chain-outcomes", "cloud-posture", "compliance", "connectors",
    "coverage-manifest-view", "data-boundary", "data-lifecycle", "decision-support", "declared-architecture",
    "detail", "dispatch-attempts", "dispatch-policy", "effective-access", "executive-summary", "latency",
    "latent-conditions", "list", "metadata-logging", "operational-assurance", "operational-risk",
    "personal-context", "posture", "repo-posture", "retest-requirements", "revalidation-plan",
    "ripple-effect", "route-map", "secrets-posture", "training-reuse", "vendor-assurance",
    "vendor-packet-candidates", "watched", "last-hours", "expected-watchers", "connector-config", "posture-config", "approval-in-force",
    # The histories behind approved-workflows, authority-chains and decision-support
    # (field guide G10): searched like them, over every deployment the paths made.
    "approval-history", "tool-contracts", "tool-contract-bindings", "decision-history",
    # The graph's edge history and one recorded chain with what its hops were read
    # against: read with the instant, the edge and the chain the paths recorded.
    "edge-history", "edge-history-changes", "authority-chain",
    # The chains that cite one observed effect: read for the gate decision and the effect
    # each recorded chain cites.
    "citing-chains",
    # A deployment's recovery records (SPINE SP-1): every incident's steps, as recorded.
    "recovery-records",
)
ROUTES.update({f"deployment-{name}": _READ for name in _DEPLOYMENT_READS})
ROUTES.update(
    {
        "deployment-assurance-pack": "api.packs",
        "deployment-assurance-packs": "api.packs",
        "deployment-assurance-receipt": "api.receipts",
        "deployment-receipt": "api.receipts",
        "deployment-signed-assurance-receipt": "api.receipts",
        "deployment-authentications": _DOCS + "records a signed sign-in; answers what it recorded, as "
        "authority-chains reads it",
        "deployment-delegations": _DOCS + "records a signed delegation; answers what it recorded, as "
        "authority-chains reads it",
        "deployment-check": _DOCS + "the deployment's check, read as deployment-detail",
        "deployment-check-invalidations": _DOCS + "re-derives the claims a change invalidates; read as "
        "assurance-claims",
        "deployment-connector-push": _READ,
        "deployment-all-last-hours": _DOCS + "the reading of deployment-last-hours, for every deployment",
        "deployment-beats": _DOCS + "records that a watcher called; answers its name and this service's time",
        "deployment-observed-chain-outcomes": _DOCS + "records a signed outcome; read as chain-outcomes",
        # Owner freeze exception 22: a signed Achilles scan result in, its findings read
        # as finding-list; its own read lists only what was posted to it and why it was
        # refused, never a stored credential.
        "deployment-achilles-scan-results": _DOCS + "records a signed Achilles scan result; its findings are "
        "read as finding-list, and its own read lists only what was posted to it",
        "deployment-observed-effects": _READ,
        # F1: the observed-effect service posts a signed reconciliation receipt; the
        # answer names what it recorded (ids, attempt, answer, conclusion), read as
        # authority-chains reads it -- no stored credential is ever in it.
        "deployment-effect-reconciliations": _DOCS + "records a signed reconciliation receipt; answers what it "
        "recorded, as authority-chains reads it",
        "deployment-recompute": _DOCS + "recomputes the decision; read as deployment-detail",
        "deployment-recompute-claims": _DOCS + "re-derives the claims; read as assurance-claims",
        "deployment-record-bom-drift": _DOCS + "records the BOM's drift; read as bom-drift",
        "deployment-economics-parameter-set": _READ,
        "deployment-economics-parameter-set-versions": _READ,
        # The scenario builder's two routes (#149): a build answers the scenario it
        # built, and the events route reads one scenario's causal loss events.
        "deployment-economics-scenario-build": _READ,
        "deployment-economics-scenario-events": _READ,
        # The industry-pack registry (E7, spec section 37.10): static data, the same for
        # every caller. Searched as a sink all the same: its answer is read after every
        # canary is planted, and none may be in it.
        "economics-packs": _READ,
        # Raising a source's trust tier (spec, section 6.1): the list and a raise
        # answer the raise records; an approval and a withdrawal answer the one they
        # moved, as the list reads it.
        "economics-source-trust-raises": _READ,
        "economics-trust-raise-approve": _DOCS + "approves a pending raise; answers the raise, as "
        "economics-source-trust-raises reads it",
        "economics-trust-raise-withdraw": _DOCS + "withdraws a pending raise; answers the raise, as "
        "economics-source-trust-raises reads it",
        # The scenario endpoints (MVP step 6): a scenario version with its parameters'
        # provenance, a simulation's summary, and its report JSON.
        "deployment-economics-scenario": _READ,
        "deployment-economics-scenario-simulate": _READ,
        "deployment-economics-scenario-results": _READ,
        # The remediation option and its ROI (MVP step 13): an option recorded, its
        # current and residual runs' summaries, and its ROI document.
        "deployment-economics-scenario-mitigations": _READ,
        "deployment-economics-mitigation-simulate": _READ,
        "deployment-economics-scenario-roi": _READ,
        # The data-health route (MVP step 10): each feed source's state for a deployment.
        "deployment-economics-data-health": _READ,
        # The normalization route (MVP step 12): one amount normalized for a deployment.
        "deployment-economics-normalization": _READ,
        # The read routes the dashboard needs (spec, section 30): a deployment's
        # scenario versions, and a Financial Exposure Receipt's signed bytes.
        "deployment-economics-scenarios": _READ,
        "deployment-economics-receipt": "api.receipts",
        # The deployment's economic-exposure report (spec, section 38): read by
        # read_everything as HTML, searched like every other answer.
        "deployment-economics-exposure-report": _READ,
        # Step 11's context routes: a prefill suggestion (it takes its query, and a
        # read with none is refused 400 with its code) and a scenario's precedents.
        "deployment-economics-suggestions": _READ,
        "deployment-economics-scenario-precedents": _READ,
        # The portfolio (E5): the totals and their report JSON, and the authored
        # correlation group versions a portfolio names.
        "deployment-economics-portfolio": _READ,
        "deployment-economics-portfolio-simulate": _READ,
        "deployment-economics-portfolio-groups": _READ,
        # What abuse costs (spec, section 39): the figures in its own body, and a named scenario
        # version's title where its run is not read. It records nothing.
        "deployment-economics-abuse-costs": _READ,
        "deployment-economics-tolerance": _DOCS + "reads or records an accepted line; answers what its author stated",
        "deployment-economics-tolerance-confirm": _DOCS + "records a line's second person; answers who and when",
        "deployment-economics-losses": _DOCS + "reads or records a real loss; answers what its author stated",
        "deployment-economics-loss-confirm": _DOCS + "records a loss entry's second person; answers who and when",
        "deployment-economics-forecasts": _DOCS + "keeps a result as a forecast, or answers how forecasts fared",
        "deployment-economics-forecast-complete": _DOCS + "records that a period is complete; answers what its author stated",
        "deployment-economics-forecast-complete-confirm": _DOCS + "records its second person; answers who and when",
        "deployment-economics-provider-concentration": _READ,
        "deployment-economics-insurance-check": _DOCS + "reads the check, or records a policy's wording; answers what its author typed in",
        "deployment-economics-exploited-holes": _DOCS + "reads holes of the deployment's findings that the newest "
        "catalogue names, with their fix state",
        "deployment-economics-provider-outages": _DOCS + "reads its declared providers' outage counts from what was "
        "read from outside; takes no text but a day, a service and an event code",
        "deployment-economics-scenario-exploited-holes": _DOCS + "reads which of a scenario's events had a frequency "
        "stated before such a hole was known",
        "deployment-economics-scenario-occurrence": _DOCS + "reads or records how often a scenario's events come and "
        "the level of oversight; answers what its author stated",
        "deployment-economics-scenario-frequency-evidence": _DOCS + "reads or records a frequency counted from the "
        "deployment's own records; answers the counts, those records' ids and digests, and what its author stated",
        "economics-reading-sources": _READ,
        "economics-reading-rounds": _READ,
        "economics-reading-records": _READ,
        "economics-reading-licence-reviews": _DOCS + "records what an admin found in a licence; answers that act, "
        "as economics-reading-sources reads it",
        "economics-reading-switch": _DOCS + "switches a source on or off; answers that act, as "
        "economics-reading-sources reads it",
        # Incidents that happened to others (spec, section 45): what an admin entered about them, and nothing of a
        # deployment.
        "economics-incidents": _DOCS + "reads the collection, or records a report about one; answers what admins stated",
        "economics-incidents-use": _READ,
        "economics-incident": _READ,
        "economics-incident-drafts": _DOCS + "records a draft made from a penalty the desk read; answers that entry",
        "economics-incident-accept": _DOCS + "records who accepted a draft and why; answers that entry",
        "economics-incident-reports": _DOCS + "records a further report; answers that entry",
        "economics-incident-losses": _DOCS + "records an amount a report states; answers that entry",
        "economics-incident-facts": _DOCS + "records what is known of an incident; answers that entry",
        "economics-incident-join": _DOCS + "records that two entries are one; answers that entry",
        # The best repairs for a given sum (spec, section 48).
        "deployment-economics-repairs": _DOCS + "reads the lists of repair options, or records one; answers what its "
        "author typed in",
        "deployment-economics-repairs-best": _READ,
        # What changed between two runs, and the ready-made reports (spec, section 50).
        "deployment-economics-scenario-changes": _DOCS + "compares two recorded runs; answers figures and the titles "
        "of a scenario and its findings",
        "deployment-economics-report-board": _DOCS + "the board's page from recorded runs; answers titles a person "
        "typed in",
        "deployment-economics-report-ready": _DOCS + "a form filled from the ledger; answers what a person typed in "
        "of an incident",
        # The watches over insurance, fines and new duties (spec, section 49).
        "economics-watches": _DOCS + "reads the watches or records an entry; answers what an admin typed in",
        "economics-watch": _DOCS + "reads one entry of the watches",
        "economics-watch-drafts": _DOCS + "records a draft of a published proposal; answers its extract",
        "economics-watch-accept": _DOCS + "records what an admin read in a draft; answers what they typed in",
        "deployment-economics-insurance-watch": _READ,
        "deployment-economics-about": _DOCS + "reads or records what a person states of a deployment, in words of "
        "short lists",
        "deployment-economics-duties": _READ,
        "deployment-economics-dates-ahead": _READ,
        # Values from outside and releases of starting values (spec, sections 61 and 62).
        "economics-outside-values": _DOCS + "reads or records published values with the texts an admin typed in",
        "economics-outside-value-take": _DOCS + "reads or records published values with the texts an admin typed in",
        "economics-outside-value-beside": _DOCS + "reads or records published values with the texts an admin typed in",
        "economics-outside-value": _DOCS + "reads or records published values with the texts an admin typed in",
        "economics-starting-values": _DOCS + "reads or records releases of starting values with the reasons an admin typed "
        "in",
        "economics-starting-preview": _DOCS + "reads or records releases of starting values with the reasons an admin typed "
        "in",
        "economics-starting-release": _DOCS + "reads or records releases of starting values with the reasons an admin typed "
        "in",
        "economics-starting-confirm": _DOCS + "reads or records releases of starting values with the reasons an admin typed "
        "in",
        "economics-starting-withdraw": _DOCS + "reads or records releases of starting values with the reasons an admin typed "
        "in",
        "deployment-economics-scenario-outside-values": _DOCS + "reads or draws what a scenario took from outside",
        "deployment-economics-scenario-outside-worth": _DOCS + "reads or draws what a scenario took from outside",
        "deployment-economics-ai-prices": _DOCS + "reads or records stated prices with their reason",
        # Continuous financial assurance (E6, spec section 34): a run's freshness, the
        # deployment's assurance and its check, and a stale scenario's refresh.
        "deployment-economics-scenario-freshness": _READ,
        # The fourth set (spec, sections 51 to 59).
        "deployment-economics-scenario-together": _DOCS + "reads or records which costs a person says rise together",
        "deployment-economics-measured-values": _DOCS + "reads or takes in one value of a money test; answers the "
        "value, its reason and what it does not show",
        "deployment-economics-concerns": _READ,
        "deployment-economics-other-names": _DOCS + "reads or records other names of suppliers, as a person typed them in",
        "deployment-economics-money-places": _DOCS + "lists or decides on places where money moves; names of records "
        "leave with what looks like a credential taken out",
        "deployment-economics-guided": _DOCS + "lists or begins rounds of questions; a title leaves with what looks "
        "like a credential taken out",
        "deployment-economics-guided-round": _DOCS + "a round's questions, answers and draft, and the names of parts "
        "and findings, as above",
        "deployment-economics-guided-answers": _DOCS + "records one answer; answers the round",
        "deployment-economics-guided-confirm": _DOCS + "records a parameter set and builds a scenario; answers the round",
        "economics-range-practice": _DOCS + "ten questions of general knowledge and the caller's own results; names "
        "no record",
        "deployment-economics-paths": _DOCS + "reads which findings lead to a costly event; answers their titles and "
        "the components' names",
        "deployment-economics-measure-next": _READ,
        "deployment-economics-scenario-learning": _DOCS + "reads what new evidence says of a figure, or records what "
        "a person decided and why",
        "deployment-economics-scenario-hour-less": _DOCS + "draws what one hour less is worth; answers figures only",
        "deployment-economics-speeds": _DOCS + "reads or records measured times, each with the text a person typed in",
        "deployment-economics-company": _DOCS + "reads or draws several systems of one customer in one figure, with "
        "the reasons a person typed in",
        "deployment-economics-company-confirm": _DOCS + "records the second person of an accepted line; answers names "
        "and times",
        "deployment-economics-assurance": _READ,
        "deployment-economics-scenario-refresh": _READ,
        # The legal-obligations routes (freeze exception 22): a deployment's obligations
        # listed and recorded, one read with its versions and the decisions on it, and
        # its next version recorded. The records path records and supersedes one.
        "deployment-legal-obligations": _READ,
        "deployment-legal-obligation": _READ,
        "deployment-legal-obligation-supersede": _READ,
        # The assurance records: a deployment's lists read and fixed, and one's answers.
        "deployment-fixed-lists": _READ,
        "deployment-fixed-list-answers": _READ,
        "deployment-measured-runs": _READ,
        # A deployment's AI parts, and the secrets found in what was handed in, by place.
        "deployment-ai-stack": _READ,
        # The rule map: a file a person put on this installation, and no record of a run.
        "rule-map": _READ,
        "rule-map-export": _READ,
        "deployment-outcome-measures": _READ,
        "deployment-defense-numbers": _READ,
        "deployment-finding-beginnings": _READ,
        "deployment-paired-runs": _READ,
        "deployment-supplier-sheets": _READ,
        "deployment-supplier-sheet-text": _READ,
        "deployment-supplier-fields": _READ,
        "deployment-collected-records": _READ,
        "deployment-remediation-receipt": _READ,
        "deployment-people-counts": _READ,
        "deployment-copy-tables": _READ,
        "deployment-copy-table": _READ,
        # The promised fixes of a deployment, and what was seen of one.
        "deployment-fix-promises": _READ,
        "deployment-fix-promise-looks": _READ,
        "deployment-failure-cards": _READ,
        "deployment-devices": _READ,
        "deployment-device-reports": _READ,
        "deployment-outside-reports": _READ,
        "deployment-outside-report": _READ,
        "deployment-repair-plans": _READ,
        "deployment-repair-plan-text": _READ,
        "deployment-repair-plan-acts": _READ,
        "deployment-repair-tries": _READ,
        "deployment-stage-coverage": _READ,
        "deployment-recoveries": _READ,
        "deployment-recovery-acts": _READ,
        "deployment-recovery-text": _READ,
        "deployment-result-parts": _READ,
        "deployment-result-footings": _READ,
        "deployment-retest-owners": _READ,
        "deployment-own-incidents": _READ,
        "deployment-own-incident-text": _READ,
        "deployment-attributions": _READ,
        "deployment-attribution-yes": _READ,
        "deployment-handover-packages": _READ,
        "deployment-handover-text": _READ,
        "deployment-connections": _READ,
        "deployment-connection-looks": _READ,
        "deployment-incident-records": _READ,
        "deployment-incident-record-text": _READ,
        "deployment-dependents": _READ,
        "deployment-dependents-text": _READ,
        "deployment-incident-keys": _READ,
        "deployment-money-ways": _READ,
        "deployment-repair-objects": _READ,
        "deployment-data-destinations": _READ,
        "deployment-outages": _READ,
        "deployment-outage-orders": _READ,
        "deployment-trace-stores": _READ,
        "deployment-agreement": _READ,
        "deployment-crossovers": _READ,
        "deployment-crossover": _READ,
        "systems-without-an-agreement": _READ,
        "deployment-trace-store-rows": _READ,
        "deployment-trace-store-findings": _READ,
        "deployment-workflow-packages": _READ,
        "deployment-workflow-package": _READ,
        "deployment-workflow-package-file": _READ,
        "deployment-workflow-package-page": _READ,
        "deployment-workflow-package-decisions": _READ,
        "deployment-advisory-updates": _READ,
        # The words a bank uses, as the core ships them, served to an admin.
        "sector-words": _READ,
        # What a scan may do: fixed sentences, a scan's target as shown, and the reason a person typed.
        "scan-permissions": _READ,
        "scan-permissions-history": _READ,
        "scan-permissions-default": _READ,
        "scan-permissions-scan": _READ,
        "scan-permissions-scan-setting": _READ,
        "scan-permissions-system-setting": _READ,
        "scan-permissions-customer-setting": _READ,
        "contracts": _READ,
        "contracts-take-back": _READ,
        "contracts-engagements": _READ,
        "weakened-guards": _READ,
        "weakened-guards-seen": _READ,
        # The claims files: a version and the state it reads in, served to an admin.
        "claims-file-current": _READ,
        "claims-file-version": _READ,
        "handovers-out": _DOCS + "answers the signed documents of one pair to its other side: words of closed lists, "
        "dates and digests, and no text of a record",
        "handovers": _DOCS + "answers a system's title out of the operator's file, and sentences of closed words",
        "handover": _DOCS + "as the list; a draft's words name the title of the finding it is about, which "
        "finding-list answers and is searched there",
        "handover-words": _DOCS + "as one thread: the title of the finding, and closed words",
        "handover-offers": _DOCS + "answers the titles of findings, which finding-list answers and is searched there",
        "handover-drafts": _DOCS + "answers the thread, as reading it does",
        "handover-yes": _DOCS + "answers the thread, as reading it does",
        "handover-take-back": _DOCS + "answers the thread, as reading it does",
        "handover-take-on": _DOCS + "answers the thread, as reading it does",
        "handover-not-for-us": _DOCS + "answers the thread, as reading it does",
        "handover-answer": _DOCS + "answers the thread, as reading it does",
        "lessons": _DOCS + "answers counts and sentences of closed words, and the reason an administrator typed for "
        "holding a lesson, which rests on no record",
        "lessons-hold": _DOCS + "answers the lessons, as reading them does",
        "lessons-count-again": _DOCS + "answers the lessons, as reading them does",
        "handover-proposed": _DOCS + "answers words of closed lists and counts",
        "handover-learned": _DOCS + "answers words of closed lists, counts and the number of a contract, which holds "
        "no blank",
        "handover-learned-allow": _DOCS + "answers the system's own tries, as reading them does",
        "handover-learned-back": _DOCS + "answers the system's own tries, as reading them does",
        "claims-file-versions": _DOCS + "records a signed claims file; answers its subject, version and digest, "
        "or a refusal's codes, and claims-file-version reads the row",
        # The review and override routes a signed receipt needs (spec, section 35): a
        # scenario version's reviews and its overrides read; an approval and a
        # revocation answer the override they moved, as the overrides route reads it.
        "deployment-economics-scenario-reviews": _READ,
        "deployment-economics-scenario-overrides": _READ,
        "deployment-economics-override-approve": _DOCS + "approves a sensitive override; answers it, as "
        "deployment-economics-scenario-overrides reads it",
        "deployment-economics-override-revoke": _DOCS + "revokes a sensitive override (a stop); answers the "
        "override's uuid and the revocation it recorded, from what is in hand",
    }
)
_ADMIN = "not an export: the admin site, staff only; every page renders rows searched whole as db"
READ_SINKS = {route: sink for route, sink in ROUTES.items() if sink in SINKS}


def _is_admin(name: str) -> bool:
    return name.startswith("admin:")


def _readable_urls(world):
    """(route, url) for every route that reads, over every object the paths made."""
    from django.urls import NoReverseMatch, reverse

    from assurance import models as am
    from detection.models import CVEClassifyResult, ThreatDetection
    from failsafe.models import FailsafeCommand
    from pentest.models import Engagement, PentestScan
    from tests.test_no_control_holds_back_a_stop import walk

    served = walk()
    kwargs_by_route: dict[str, list[dict]] = {}
    deployments = list(am.Deployment.objects.all()[:3])
    findings = list(am.Finding.objects.all()[:2])
    for name, entry in served.items():
        if _is_admin(name) or "GET" not in entry["methods"] or name not in READ_SINKS:
            continue
        options = [{}]
        if name.startswith("deployment-") and name not in ("deployment-list", "deployment-latency"):
            options = [{"uuid": str(d.uuid)} for d in deployments]
            if name == "deployment-connector-config":
                options = [{**o, "connector": "webhook"} for o in options]
            if name == "deployment-posture-config":
                options = [{**o, "domain": "cloud"} for o in options]
            if name == "deployment-approval-in-force":
                from tests.test_spine_authority_chain import WF

                options = [{**o, "workflow": WF} for o in options]
            if name in (
                "deployment-economics-scenario",
                "deployment-economics-scenario-events",
                "deployment-economics-scenario-results",
                "deployment-economics-scenario-roi",
                "deployment-economics-scenario-precedents",
                "deployment-economics-scenario-freshness",
                "deployment-economics-scenario-reviews",
                "deployment-economics-scenario-overrides",
            ):
                from assurance.economics.models import FinancialScenario

                options = [
                    {**o, "scenario": str(sc.uuid)}
                    for o in options
                    for sc in FinancialScenario.objects.filter(deployment__uuid=o["uuid"])[:2]
                ]
            if name == "deployment-economics-receipt":
                from assurance.economics.models import FinancialExposureReceipt

                options = [
                    {**o, "receipt": str(uuid.UUID(row.receipt_id))}
                    for o in options
                    for row in FinancialExposureReceipt.objects.filter(deployment__uuid=o["uuid"])[:2]
                ]
            if name.startswith("deployment-economics-parameter-set"):
                from assurance.economics.models import CustomerParameterSet

                keys = sorted(set(CustomerParameterSet.objects.values_list("set_key", flat=True))) or ["canary-set"]
                options = [{**o, "set_key": key} for o in options for key in keys[:2]]
            if name == "deployment-copy-table":
                from assurance.records.models import CopyTable

                options = [
                    {**o, "table": str(row.uuid)}
                    for o in options
                    for row in CopyTable.objects.filter(deployment__uuid=o["uuid"]).order_by("pk")[:2]
                ]
            if name == "deployment-fixed-list-answers":
                from assurance.records.models import FixedList

                options = [
                    {**o, "fixed_list": str(row.uuid)}
                    for o in options
                    for row in FixedList.objects.filter(deployment__uuid=o["uuid"]).order_by("pk")[:2]
                ]
            if name == "deployment-supplier-sheet-text":
                from assurance.records.models import SupplierSheet

                options = [
                    {**o, "sheet": str(row.uuid)}
                    for o in options
                    for row in SupplierSheet.objects.filter(deployment__uuid=o["uuid"]).order_by("pk")[:2]
                ]
            if name == "deployment-remediation-receipt":
                from assurance.records.models import FixedList

                options = [
                    {**o, "fixed_list": str(row.uuid)}
                    for o in options
                    for row in FixedList.objects.filter(deployment__uuid=o["uuid"], purpose="running_copies")[:2]
                ]
            if name == "deployment-fix-promise-looks":
                from assurance.advisories.models import FixPromise

                options = [
                    {**o, "promise": str(row.uuid)}
                    for o in options
                    for row in FixPromise.objects.filter(deployment__uuid=o["uuid"]).order_by("pk")[:2]
                ]
            if name == "deployment-device-reports":
                from assurance.records.models import DeviceSheet

                options = [
                    {**o, "key": row.key}
                    for o in options
                    for row in DeviceSheet.objects.filter(deployment__uuid=o["uuid"]).order_by("pk")[:2]
                ]
            if name == "deployment-repair-plan-text":
                from assurance.records.models import RepairPlan

                options = [
                    {**o, "plan": str(row.uuid)}
                    for o in options
                    for row in RepairPlan.objects.filter(deployment__uuid=o["uuid"]).order_by("pk")[:2]
                ]
            if name == "deployment-recovery-text":
                from assurance.records.models import RecoveryEntry

                options = [
                    {**o, "finding": row.finding_ref}
                    for o in options
                    for row in RecoveryEntry.objects.filter(deployment__uuid=o["uuid"]).order_by("pk")[:2]
                ]
            if name in ("deployment-own-incident-text", "deployment-handover-text"):
                from assurance.records.models import HandoffPackage, OwnIncidentEntry

                found = [
                    (str(row.deployment.uuid), {"incident": row.incident_ref})
                    for row in OwnIncidentEntry.objects.filter(part="incident").select_related("deployment")
                ] if name == "deployment-own-incident-text" else [
                    (str(row.deployment.uuid), {"package": str(row.uuid)})
                    for row in HandoffPackage.objects.select_related("deployment")
                ]
                options = [{**o, **more} for o in options for of, more in found if of == str(o["uuid"])]
            if name in ("deployment-workflow-package", "deployment-workflow-package-file", "deployment-workflow-package-page"):
                from assurance.records.models import WorkflowPackage

                options = [
                    {**o, "package": str(row.uuid)}
                    for o in options
                    for row in WorkflowPackage.objects.filter(deployment__uuid=o["uuid"]).order_by("pk")[:2]
                ]
            if name == "deployment-dependents-text":
                from assurance.records.models import DependentsEntry

                options = [
                    {**o, "subject": row.subject_ref}
                    for o in options
                    for row in DependentsEntry.objects.filter(deployment__uuid=o["uuid"], part="what_it_is").order_by("pk")[:2]
                ]
            if name == "deployment-outside-report":
                from assurance.records.models import OutsideReport

                options = [
                    {**o, "report": str(row.uuid)}
                    for o in options
                    for row in OutsideReport.objects.filter(deployment__uuid=o["uuid"]).order_by("pk")[:2]
                ]
            if name == "deployment-legal-obligation":
                options = [
                    {**o, "obligation": str(obligation.uuid)}
                    for o in options
                    for obligation in am.LegalObligation.objects.filter(deployments__uuid=o["uuid"]).order_by("pk")[:2]
                ]
            if name == "deployment-authority-chain":
                # The chains the paths recorded, whichever deployment each is of.
                options = [
                    {"uuid": str(chain.deployment.uuid), "chain": str(chain.uuid)}
                    for chain in am.AuthorityChain.objects.select_related("deployment").order_by("pk")[:3]
                ]
            if name == "deployment-citing-chains":
                options = [
                    {"uuid": str(chain.deployment.uuid), "outcome": cited}
                    for chain in am.AuthorityChain.objects.select_related("deployment").order_by("pk")[:3]
                    for cited in (chain.effect_outcome_id or chain.gate_outcome_id,)
                    if cited
                ]
            if name == "deployment-assurance-pack":
                from assurance.packs import _PACKS_BY_KEY

                options = [{**o, "pack": pack} for o in options for pack in sorted(_PACKS_BY_KEY)[:2]]
        elif name == "economics-incident":
            from assurance.economics.reading.incident_models import Incident

            options = [{"uuid": str(row.uuid)} for row in Incident.objects.order_by("pk")[:2]]
        elif name == "economics-source-trust-raises":
            from assurance.economics.models import FinancialSource

            options = [{"uuid": str(s.uuid)} for s in FinancialSource.objects.all()[:3]]
        elif name.startswith("finding-"):
            options = [{"uuid": str(f.uuid)} for f in findings] if name != "finding-list" else [{}]
        elif name.startswith("claim-") and name != "claim-list":
            options = [{"uuid": str(c.uuid)} for c in am.AssuranceClaim.objects.all()[:2]]
        elif name in ("asset-detail", "provider-detail", "provider-assertion-detail", "unknown-detail",
                      "retest-requirement-detail"):
            model = {"asset-detail": am.Asset, "provider-detail": am.Provider,
                     "provider-assertion-detail": am.ProviderAssertion, "unknown-detail": am.Unknown,
                     "retest-requirement-detail": am.RetestRequirement}[name]
            options = [{"uuid": str(o.uuid)} for o in model.objects.all()[:2]]
        elif name.startswith("pentest:") and name in ("pentest:detail_pentest_scan", "pentest:pentest_scan_status",
                                                       "pentest:download_scan_pdf", "pentest:download_scan_sarif"):
            options = [{"scan_id": str(s.uuid)} for s in PentestScan.objects.all()]
        elif name == "pentest:engagement_detail":
            options = [{"engagement_id": e.pk} for e in Engagement.objects.all()]
        elif name in ("detection:cve-detail", "detection:cve-pdf"):
            options = [{"pk": o.pk} for o in CVEClassifyResult.objects.all()]
        elif name == "detection:defender-detail":
            options = [{"pk": o.pk} for o in ThreatDetection.objects.all()]
        elif name == "failsafe:command-detail":
            options = [{"cmd_uuid": str(c.uuid)} for c in FailsafeCommand.objects.all()[:3]]
        elif name == "accounts:user-detail":
            options = [{"pk": world.admin.pk}]
        elif name == "claims-file-current":
            options = [{"subject": "product"}]
        elif name == "claims-file-version":
            options = [{"subject": "product", "version": 1}]
        kwargs_by_route[name] = options
    for name, options in sorted(kwargs_by_route.items()):
        for kwargs in options:
            namespace_free = name
            try:
                url = reverse(namespace_free, kwargs=kwargs or None)
            except NoReverseMatch:
                continue
            for query in _read_queries(name, kwargs):
                yield name, url + query


def _read_queries(name, kwargs):
    """The query a read needs to answer its rows and not a refusal: the instant for
    the edges in force, and the edges the paths recorded for one edge's changes."""
    from urllib.parse import urlencode

    from assurance import models as am
    from assurance.edge_history import BEGUN

    if name == "deployment-edge-history":
        return ["?" + urlencode({"at": datetime.now(UTC).replace(microsecond=0).isoformat()})]
    if name == "deployment-edge-history-changes":
        rows = am.AuthorityEdgeVersion.objects.filter(deployment__uuid=kwargs["uuid"]).exclude(kind=BEGUN)
        edges = sorted({(row.kind, row.source, row.target) for row in rows})[:2]
        return ["?" + urlencode({"kind": k, "source": s, "target": t}) for k, s, t in edges] or [""]
    return [""]


# ---------------------------------------------------------------------------
# The run, once for the module
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Hit:
    origin: str
    sink: str
    path: str
    form: str
    digest: bool
    context: str


@dataclass
class Observation:
    paths: list[PathRun]
    hits: list[Hit]
    called: set[tuple[str, str]]
    timed: list[Timed]
    exporter: str
    pdfs: list[PdfRead]


NEEDLES = Needles(CANARY, _EXTRA)


@pytest.fixture(scope="module", params=exporters())
def observed(request, django_db_setup, django_db_blocker, tmp_path_factory) -> Observation:
    from django.db import transaction

    world = World(tmp_path_factory.mktemp("canary"), exporter=request.param)
    with django_db_blocker.unblock():
        with transaction.atomic():
            try:
                world.start()
                for name in PATHS:
                    world.run(name, getattr(world, name))
            finally:
                world.close()
                transaction.set_rollback(True)
    hits = []
    # A stored report is the same file on every path after the one that made it: each
    # document is searched once, and what was found is said of every path that has it.
    found: dict[bytes, list[tuple[str, str, bool, str]]] = {}
    for run in world.paths:
        for sink, documents in run.documents.items():
            for _label, document in documents:
                whole = f"{type(document).__name__}:{serialise(document)}"
                key = hashlib.sha256(whole.encode("utf-8", "surrogatepass")).digest()
                if key not in found:
                    found[key] = search(document, NEEDLES)
                for origin, form, digest, context in found[key]:
                    hits.append(Hit(origin, sink, run.name, form, digest, context))
    return Observation(world.paths, hits, world.called, world.timed, world.exporter, world.pdfs)


def _assert_read(observed: Observation, sink: str) -> None:
    """Every PDF of ``sink`` was read: an absence in one that was not says nothing."""
    unread = [f"{pdf.label}: {pdf.why}" for pdf in observed.pdfs if pdf.sink == sink and pdf.why]
    assert unread == [], "\n".join([f"{sink}: nothing can be said to be absent from:", *unread])


# ---------------------------------------------------------------------------
# The inventory is complete
# ---------------------------------------------------------------------------


def test_every_cell_of_the_matrix_is_named():
    assert set(MATRIX) == {(o, s) for o in ORIGINS for s in SINKS}
    for declaration in DECLARATIONS:
        assert declaration.origins <= set(ORIGINS), declaration.origins - set(ORIGINS)
        assert declaration.sinks <= set(SINKS), declaration.sinks - set(SINKS)
    assert len(set(CANARY.values())) == len(CANARY), "two origins share a canary"
    assert CREDENTIALS <= set(ORIGINS)
    for origin in CREDENTIALS:
        assert all(MATRIX[(origin, sink)] == DECLARED for sink in SINKS), (
            f"{origin} is a credential: every sink must be declared to never carry it"
        )


def _words(text: str) -> str:
    return " ".join(text.replace("#", " ").split())


def test_every_declaration_is_where_it_says():
    missing = [(d.where, d.says) for d in DECLARATIONS if _words(d.says) not in _words((ROOT / d.where).read_text())]
    assert missing == [], missing


def test_every_sink_was_searched(observed):
    produced = {sink for run in observed.paths for sink, documents in run.documents.items() if documents}
    assert produced == set(SINKS), {
        "never produced": sorted(set(SINKS) - produced),
        "not in the inventory": sorted(produced - set(SINKS)),
    }


def test_every_route_is_a_sink_or_says_why_not(observed):
    from tests.test_no_control_holds_back_a_stop import walk

    served = {name for name in walk() if not _is_admin(name)}
    assert served == set(ROUTES), {
        "served, not classified": sorted(served - set(ROUTES)),
        "classified, not served": sorted(set(ROUTES) - served),
    }
    for route, what in ROUTES.items():
        assert what in SINKS or what.startswith("not an export: "), route
    exported = {route for route, what in ROUTES.items() if what in SINKS}
    called = {route for route, _method in observed.called}
    never = sorted(exported - called)
    assert never == [], f"a route that is a sink was never called: {never}"


#: Every model the admin site renders rows of: each is searched as db, whole, on
#: every path (``test_every_model_is_searched``). A model registered with the admin
#: and not named here fails ``test_every_admin_route_renders_rows_the_db_search_covers``.
ADMIN_MODELS = frozenset({
    "accounts.CustomUser", "assurance.Asset", "assurance.ConnectorBinding", "assurance.DataBoundary",
    "assurance.DecisionDispatchDue", "assurance.Deployment", "assurance.DispatchAttempt",
    "assurance.DispatchPolicy", "assurance.Finding", "assurance.PostureBinding", "assurance.Provider",
    "assurance.ProviderAssertion", "assurance.RemediationEvent", "assurance.RepairContract",
    "assurance.Unknown", "audit.AuditLog", "auth.Group", "pentest.Engagement", "pentest.PentestScan",
    "token_blacklist.BlacklistedToken", "token_blacklist.OutstandingToken",
})


def test_every_admin_route_renders_rows_the_db_search_covers():
    from django.contrib import admin

    from tests.test_no_control_holds_back_a_stop import walk

    served = {name for name in walk() if _is_admin(name)}
    assert served, "no admin route found"
    registered = {m._meta.label for m in admin.site._registry}
    assert registered == ADMIN_MODELS, {
        "registered, not named here": sorted(registered - ADMIN_MODELS),
        "named here, not registered": sorted(ADMIN_MODELS - registered),
    }


#: Every model, and what its rows hold. Every row of every one is searched as db.
MODELS_SEARCHED = "every model's rows are serialised and searched whole (World.collect)"


def test_every_model_is_searched(observed):
    from django.apps import apps

    labels = {m._meta.label for m in apps.get_models()}
    searched = set()
    for run in observed.paths:
        for _label, rows in run.documents.get("db", []):
            searched |= set(rows)
    assert searched == labels, {"not searched": sorted(labels - searched)}


def _python_files(*roots: Path):
    for root in roots:
        for path in sorted(root.rglob("*.py")):
            parts = path.relative_to(ROOT).parts
            if "migrations" in parts or "tests" in parts or "settings" in path.name:
                continue
            yield path


_APPS = ("accounts", "ai_engine", "assurance", "audit", "claimsfile", "detection", "failsafe", "idempotency", "pentest",
         "safety", "config", "tools")

#: Every management command, and the sink its output is.
COMMANDS: dict[str, str] = {
    "approve_deployment": "commands: an operator's approval of the engine's deployment; prints the "
    "engine's measured tuple, never its key",
    "deliver_owed_stops": "commands",
    # Collects every pending scan's run from the engine (pentest.views.collect_scan_record,
    # the collect route's own code); prints one line per scan -- its uuid, run id, the
    # answer's status and what the collect recorded: "still running", the verdict, or the
    # end the engine gave, said with the target's login withheld (PentestScan.said) -- and
    # a count of what stays pending.
    "collect_pending_scans": "commands: collects pending scans' runs from the engine; prints per scan its uuid, "
    "run id, status and the recorded end (login withheld), and a count",
    "reconcile_dispatch_attempt": "commands: settles one dispatch attempt by hand; prints its id and state",
    "recompute_chain_decisions": "commands: re-derives decisions; prints counts, and the pk and the exception's class "
    "(never its text) of each it could not",
    "retry_blocking_dispatches": "commands: retries owed dispatches; prints counts and ids",
    "retry_closure_forwards": "commands",
    "raise_source_trust": "commands",
    "fetch_financial_source": "commands",
    "check_financial_assurance": "commands",
    # Prints the subject, version and digest it recorded, or a refusal's codes and
    # sentences, which repeat no text of the file.
    "record_claims_file": "commands: records a signed claims file; prints its subject, version and digest, or why not",
    # Take in a file a person carried: a customer's component list, which the reader keeps no
    # path, address or login of (tests/test_a_component_list_is_read_to_products_and_versions.py),
    # and a public advisory file. A refusal repeats nothing of the file.
    "import_owned_list": "commands: records a component list; prints its uuid and counts, or why not",
    "load_advisory_copy": "commands: takes in a public advisory file; prints its uuid, count, day and digest, or why not",
    "read_owned_lists": "commands: reads the recorded lists against the advisory copies; prints uuids and counts, and "
    "names no component",
    # Off as delivered; what it asks for and what it carries: tests/test_an_advisory_file_is_fetched_only_when_switched_on.py.
    "fetch_advisories": "commands: fetches public advisory files; prints per ecosystem a count, a day and a digest, or why "
    "not",
    "list_due_promises": "commands: lists the promised fixes that are overdue or due a look; prints uuids, states and "
    "days, and names no product",
    # Achilles' own document of a file a customer handed in, held to kinds, keyed names and
    # places before it is recorded (tests/test_an_ai_stack_is_told_from_what_is_on_record.py).
    "import_secrets_found": "commands: records "  # pragma: allowlist secret
    "which kinds of secret a file holds and where; prints a uuid and counts, or why not",
    "contract_record": "commands: prints the public half of a new key and whether a record was signed; it reads no database",
    "scan_permissions_key": "commands: prints the public half of the key that signs what a scan may do",
    "note_who_was_watching": "commands: writes who was heard; prints counts and whether this service answered",
    "settle_legal_reviews": "commands: flags the legal reviews a supersession still owes; prints counts",
    # Reads a rule map a person made, before it is switched on: prints each rule's name and
    # state, counts of rows and two digests, or the field at fault. It reads no record.
    "check_rule_map": "commands: reads a rule map file; prints its rules' names and states, counts and digests, "
    "or the field it would be refused for",
    # Review round 1 of #169 (spec, section 35.9): binds rows recorded before the row
    # key; prints counts only.
    "bind_economics_rows": "commands",
    # Bundle 5: recomputes the decisions held unrecomputed that nobody read; prints each
    # deployment pk it left held with why (an exception's class or a fixed sentence) and
    # two counts, or refuses inside a transaction. Searched: driven in the records path,
    # where the fixture's transaction makes it refuse.
    "recompute_held_decisions": "commands",
    # AB-GRANT-LEASE: re-asserts each held role grant's signed record before its lease
    # ends and revokes any no longer held; prints two counts, or why it could not run
    # (a variable's name, an exception's class) -- never a key, a token or a record.
    "reconcile_role_grants": "commands: re-asserts held role grants' records, revokes withdrawn ones; prints "
    "counts, or the variable or exception class it could not run for",
    # Lists the workers' reports, or acknowledges exited and stale ones: prints each
    # report's random id, state, host, pid, publication age and whole-number counts,
    # and who acknowledged it (the --by name and the account) and when.
    "acknowledge_worker_reports": "commands: lists or acknowledges the workers' reports; prints ids, states, "
    "host, pid, ages and whole-number counts, and who acknowledged which when",
    # Counts one customer's rows by kind; prints ids, counts and fixed sentences.
    "customer_holdings": "commands: counts what is held about one customer; prints ids, run ids, counts and fixed "
    "sentences, never a name, a host or a finding",
    # Records, approves, carries out and shows an order that removes one customer: prints
    # the order's uuid, what the count above prints, and the order's list.
    "remove_customer": "commands: removes one customer on two administrators' order; prints ids, run ids, counts, "
    "digests and fixed sentences, never a name, a host or a finding",
    # Writes one customer's whole record to a new zip (FILE_WRITERS, below): prints counts,
    # the names of report files it could not read, and the manifest's digest.
    # The reading desk's round: counts and codes, never a word of an answer.
    "read_outside_sources": "commands: reads the listed sources a person allowed; prints each source's key, lane, "
    "outcome, code and counts, and the round's number, never a word of an answer",
    "take_out_evidence": "commands: writes one customer's record to a new file; prints counts, a scan's uuid where "
    "its report could not be read, and a digest",
    # What was taken of the operator's limits on costly work: a limit's id and unit as the
    # operator's own file names them, "everybody" or an account's number, and counts.
    "work_limits": "commands: prints the limits on costly work by their id, whom each counts by an account's number, "
    "and counts",
    # Which person of the identity provider signs in to which account: the provider's names
    # for itself and for the person, as they were typed, never a statement or a password.
    "provider_identity": "commands: links a person of the identity provider to an account, or ends that; prints the "
    "account's name, the issuer, the subject, the day and who linked them",
    # AB-STOP-STAYS-SERVED: lists the historic failsafe stops that are not in force (a
    # dry run), and puts in force only those named: prints each stop's engine id,
    # action, uuid, drafting and readiness times and status, and the uuid of a later
    # start -- never a command's reason, nonce or signatures.
    "failsafe_historic_stops": "commands: lists historic failsafe stops, puts in force those named; prints engine "
    "ids, actions, uuids, times and statuses, never a reason, nonce or signature",
}


def test_every_management_command_is_classified(observed):
    found = {
        path.stem
        for app in _APPS
        for path in sorted((ROOT / app).glob("management/commands/*.py"))
        if path.stem != "__init__"
    }
    assert found == set(COMMANDS), {
        "a command, not classified": sorted(found - set(COMMANDS)),
        "classified, not a command": sorted(set(COMMANDS) - found),
    }
    driven = {label for run in observed.paths for label, _out in run.documents.get("commands", [])}
    for name, what in COMMANDS.items():
        assert what.startswith("commands"), name
        if what == "commands":
            assert name in driven, f"{name} is classified as searched and was never run"


_WRITES = re.compile(
    r"""open\([^)\n]*["'][rwax]*[wax][rwax+b]*["']|os\.open\(|\.write_(?:text|bytes)\(|upload_to=|default_storage"""
)

#: Every module that writes a file, and the sink it is.
FILE_WRITERS: dict[str, str] = {
    "assurance/management/commands/contract_record.py": "files: a new key, and a record of a contract with its signatures, where the "
    "person names a file; never a key this service holds",
    "assurance/management/commands/scan_permissions_key.py": "files: a new signing key, where the operator names a file, read by "
    "its owner alone; never the key this service holds",
    "pentest/models.py": "files: the scan's PDF report (upload_to pentest_reports/, under MEDIA_ROOT), "
    "written by pentest.utils.save_pdf_to_scan through the scan's FileField",
    # Not under MEDIA_ROOT, so not read by the files search: each slot file is created
    # empty and never written to, and is named by a slot's index or a digest of a
    # deployment's uuid (tests/test_economics_run_cap.py, test_a_slot_file_carries_nothing).
    "assurance/economics/capacity.py": "files: the economics run slots, empty lock files in "
    "ATHENA_ECONOMICS_SLOT_DIR (run-<i>.lock, tenant-<sha256 of a deployment uuid>-<i>.lock), never written to; "
    "they carry no byte of any request",
    # Not under MEDIA_ROOT either. Public files from an advisory database, byte for byte as a
    # person brought them, each named by its own digest.
    "assurance/advisories/holdings.py": "files: the copies of public advisory files in ATHENA_ADVISORY_DIR "
    "(<sha256>.zip, and incoming-<random>.part while one is read); they carry no byte of any request",
    # Not under MEDIA_ROOT either. Each report holds a fixed set of fields, and its counts
    # are whole numbers (tests/test_health_counts_every_worker.py,
    # test_a_report_carries_its_workers_identity_and_whole_number_counts_only).
    "assurance/worker_reports.py": "files: the workers' reports in ATHENA_WORKER_REPORT_DIR (<random id>.json: "
    "host, pid, publication time, the exited flag and whole-number counts; acknowledged/<id>-<time>.json adds the "
    "--by name, the account and the time); they carry no byte of any request",
    # A new file where the operator names it, for the customer it is about. The columns that
    # hold a stored credential or an address are never read into it, and a scan's texts are
    # said without its target's login (tests/test_a_customer_takes_the_whole_record_and_
    # checks_it_alone.py, which plants one in each).
    "assurance/customer_data/evidence.py": "files: one customer's whole record, a zip readable by its owner alone at "
    "the path the operator names (manage.py take_out_evidence); no stored credential, login or recipient's address",
}


def test_every_module_that_writes_a_file_is_classified():
    writers = {
        str(path.relative_to(ROOT))
        for app in _APPS
        for path in _python_files(ROOT / app)
        if _WRITES.search(path.read_text())
    }
    assert writers == set(FILE_WRITERS), {
        "writes, not classified": sorted(writers - set(FILE_WRITERS)),
        "classified, writes nothing": sorted(set(FILE_WRITERS) - writers),
    }
    for module, what in FILE_WRITERS.items():
        assert what.split(":", 1)[0] in SINKS, module


_LOG_SETUP = re.compile(r"logging\.basicConfig\(|logging\.config\.|\.addHandler\(|logging\.\w*Handler\(")

#: Every module that configures where log records go. The settings module's LOGGING
#: is not read here (this harness opens no settings file): every record of every
#: logger is captured in Logger.handle, before any handler, whatever LOGGING says.
LOG_SINKS: dict[str, str] = {}


def test_every_place_the_log_is_sent_is_classified():
    configured = {
        str(path.relative_to(ROOT))
        for app in _APPS
        for path in _python_files(ROOT / app)
        if _LOG_SETUP.search(path.read_text())
    }
    assert configured == set(LOG_SINKS), {
        "configures logging, not classified": sorted(configured - set(LOG_SINKS)),
        "classified, configures nothing": sorted(set(LOG_SINKS) - configured),
    }


#: Every span attribute this service sets.
SPAN_FIELDS: dict[str, str] = {
    "mythos.engine": "the service's name",
    "gen_ai.operation.name": "the span's name in the shared vocabulary",
    "gen_ai.tool.name": "which step ran",
    "mythos.subject": "the subject a span is about: a deployment's primary key, never its name",
    "mythos.raw_findings": "a count: how many findings an engine answer carried",
    "mythos.verdict": "a verdict",
    "error.type": "the class of an exception that left the span, never its message",
}


def test_every_field_a_span_carries_is_classified(observed):
    keys, descriptions, events = set(), set(), []
    for run in observed.paths:
        for _label, spans in run.documents.get("spans", []):
            for span in spans:
                keys |= set(span["attributes"])
                events.extend(span["events"])
                if span["status"]:
                    descriptions.add(span["status"][1])
    assert sorted(keys - set(SPAN_FIELDS)) == [], keys
    assert events == [], events
    assert all(d is None or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", d) for d in descriptions), descriptions


# ---------------------------------------------------------------------------
# Every path ran, and every canary went in
# ---------------------------------------------------------------------------


def test_every_path_ran(observed):
    assert [run.name for run in observed.paths] == list(PATHS)
    broke = {run.name: run.signals["broke"] for run in observed.paths if "broke" in run.signals}
    assert broke == {}, "\n\n".join(f"{name}:\n{why}" for name, why in broke.items())
    s = {run.name: run.signals for run in observed.paths}
    assert s["boot"]["health"] == 200
    assert "outside any transaction" in (s["records"]["held_sweep_refused"] or ""), s["records"]
    assert s["boot"]["readiness"] == 200, s["boot"]
    assert s["boot"]["sign_in"] == 200 and s["boot"]["wrong_password"] == 401
    assert s["scan_success"]["launch"] == 200, s["scan_success"]
    assert s["scan_success"]["status"] == "completed", s["scan_success"]
    assert s["scan_success"]["pdf"] == 200
    assert s["scan_failure"]["engine_got_key"] is True
    assert (s["scan_failure"]["signed_in_scan_was_sent"], s["scan_failure"]["the_engine_is_given_its_set"]) == (True, 200)
    assert s["scan_failure"]["echo_answered"] is True, s["scan_failure"]
    assert s["scan_failure"]["failed_scan_has_a_login"] is True, s["scan_failure"]
    assert s["scan_timeout_and_retry"]["status"] == "unknown", s["scan_timeout_and_retry"]
    assert s["scan_stop"]["stop"][1] == "delivered", s["scan_stop"]
    assert s["scan_stop"]["owed"][1] == "owed" and s["scan_stop"]["owed"][2], s["scan_stop"]
    assert s["scan_stop"]["delivered"] == "delivered", s["scan_stop"]
    assert s["scan_stop"]["moved"] == {"stop": (200, "delivered"), "owed": "owed", "delivered": "delivered"}, s["scan_stop"]
    assert s["scan_stop"]["moved_followed"] is True, s["scan_stop"]
    assert s["connectors"]["bind_webhook"] == 201 and s["connectors"]["bind_posture"] == 201, s["connectors"]
    assert s["connectors"]["pushes"]["ok"] == (200, True), s["connectors"]
    assert s["connectors"]["pushes"]["echo"][1] is False, s["connectors"]
    assert s["connectors"]["pushes"]["stall"][1] is False, s["connectors"]
    assert s["connectors"]["webhook_got_token"] is True
    assert s["closure_forward"]["recorded"] == {"ok": 201, "echo": 201}, s["closure_forward"]
    assert s["closure_forward"]["minotaur_got_key"] is True
    assert s["retest_check"]["collect"] == 201 and s["retest_check"]["again"] == 200, s["retest_check"]
    assert s["retest_check"]["rows"] == 1 and s["retest_check"]["recorded"] is True, s["retest_check"]
    assert s["retest_check"]["listed"] == 200 and s["retest_check"]["served"] == 1, s["retest_check"]
    assert s["retest_check"]["finding_unchanged"] is True, s["retest_check"]
    assert s["retest_check"]["engine_detail_quoted_login"] is True, s["retest_check"]
    assert s["gate_and_effects"]["gate_read"] == 200, s["gate_and_effects"]
    assert s["gate_and_effects"]["effect"] == "recorded", s["gate_and_effects"]
    assert s["gate_and_effects"]["chain"] == 201, s["gate_and_effects"]
    assert s["gate_and_effects"]["chain_read"] == 200, s["gate_and_effects"]
    assert s["failsafe"]["poll"] == 200 and s["failsafe"]["draft"] in (200, 201), s["failsafe"]
    assert s["proxy"]["engine"] == {"stop": (200, "delivered"), "owed": "owed", "delivered": "delivered"}, s["proxy"]
    assert s["proxy"]["engine_through_proxy"] > 0 and s["proxy"]["proxy_got_login"] is True, s["proxy"]
    assert s["proxy"]["defender_through_proxy"] > 0, s["proxy"]
    assert s["proxy"]["others_through_proxy"] == [], "a call off the engine's lane went through the environment's proxy"
    assert s["route_raises"]["raised"] == 500 and s["route_raises"]["missing"] == 404, s["route_raises"]
    assert s["records"]["claims"] > 0 and s["records"]["provider"] == 201, s["records"]
    assert (s["records"]["legal_obligation"], s["records"]["legal_supersede"]) == (201, 201), s["records"]
    assert (s["records"]["fixed_list"], s["records"]["fixed_list_answer"]) == (201, 201), s["records"]
    assert s["records"]["fixed_list_set_aside"] == 201, s["records"]
    assert s["records"]["measured_run"] == 201, s["records"]
    assert s["records"]["people_count"] == 201, s["records"]
    assert (s["records"]["finding_beginning"], s["records"]["paired_run"]) == (201, 201), s["records"]
    assert s["records"]["supplier_sheet"] == 201, s["records"]
    assert (s["records"]["running_copies"], s["records"]["collected_record"]) == (201, 201), s["records"]
    assert s["records"]["copy_table"] == 201, s["records"]
    assert (s["records"]["fix_promise"], s["records"]["fix_promise_look"]) == (201, 201), s["records"]
    assert s["records"]["failure_card"] == 201, s["records"]
    assert (s["records"]["device_sheet"], s["records"]["device_report"]) == (201, 201), s["records"]
    assert (s["records"]["outside_report"], s["records"]["outside_line"]) == (201, 201), s["records"]
    assert (s["records"]["repair_plan"], s["records"]["repair_plan_act"]) == (201, 201), s["records"]
    assert {s["records"][name] for name in (
        "recovery_entry", "recovery_act", "part_version", "result_footing", "retest_owner", "own_incident", "attribution",
        "handoff", "attribution_yes", "connection_list", "connection_look", "gateway_route",
        "incident_record", "dependents", "incident_key", "money_way", "repair_objects", "data_destinations", "outage", "outage_orders", "trace_store",
        "workflow_package", "workflow_package_decision", "agreement", "crossover")} == {201}, s["records"]
    assert (
        s["records"]["scenario_build_refused"],
        s["records"]["scenario_build"],
        s["records"]["scenario_events"],
        s["records"]["scenario_simulate"],
        s["records"]["scenario_simulate_at_capacity"],
        s["records"]["scenario_results"],
        s["records"]["mitigation"],
        s["records"]["mitigation_simulate"],
        s["records"]["scenario_roi"],
        s["records"]["portfolio_simulate"],
        s["records"]["portfolio"],
        s["records"]["abuse_costs"],
    ) == (400, 201, 200, 201, 503, 200, 201, 201, 200, 201, 200, 200), s["records"]
    # The industry-pack registry is read, and its answer searched (E7).
    assert s["records"]["packs"] == 200, s["records"]
    # The read routes the dashboard needs: the list read, a receipt issued and its bytes read.
    assert (s["records"]["scenario_list"], s["records"]["receipt_issued"], s["records"]["receipt_bytes"]) == (
        200, (True, None), 200,
    ), s["records"]
    # Continuous financial assurance: the check, the reads and a refused refresh.
    assert (
        s["records"]["assurance_check"], s["records"]["assurance"], s["records"]["scenario_freshness"],
        s["records"]["scenario_refresh"],
    ) == (200, 200, 200, 400), s["records"]
    assert s["records"]["trust_raise"] == {
        "one_step": 201, "asked": 201, "approved": 200, "withdrawable": 201, "withdrawn": 200,
        "command_approve_refused": True,
        "command": [("withdrawn", "api", "api"), ("withdrawn", "command", "command")],
    }, s["records"]
    assert s["feeds"]["fetches"] == [
        ("fred-cpiaucsl", "recorded", ""), ("bls-ppi-final-demand", "refused", "fetch_http_error"),
    ], s["feeds"]
    assert s["feeds"]["bls_refused"] is True and s["feeds"]["no_key_refused"] is True, s["feeds"]
    assert s["feeds"]["provider_got_key"] is True and s["feeds"]["bls_posted"] is True, s["feeds"]
    assert (s["records"]["loss_confirmed"], s["records"]["ready_reports"], s["records"]["ready_reports_typed"]) == (
        201, [200] * 10, [True] * 3
    ), s["records"]
    # Every call of the fourth set was answered, none refused: an empty answer would be searched for nothing.
    assert {call: code for call, code in s["records"]["fourth_set"].items() if code not in (200, 201)} == {}, s["records"]
    assert len(s["records"]["fourth_set"]) > 30, s["records"]
    assert s["feeds"]["data_health"] == 200, s["feeds"]
    assert s["feeds"]["normalization"] == 200, s["feeds"]
    # urllib3's request-line record was searched: the channel is live, not vacuous.
    assert s["feeds"]["client_request_line"] is True, s["feeds"]
    assert s["read_everything"]["read"] > 50, s["read_everything"]


def test_every_canary_went_in(observed):
    """Absence downstream means something only if the canary reached the service:
    each origin's canary is shown to have arrived where it was planted."""
    reached = {hit.origin for hit in observed.hits if not hit.digest}
    # Content a tenant sends is recorded: the search must find it somewhere, or it
    # cannot show where it is not.
    for origin in ("request.body", "tenant.evidence", "exception.message", "request.target_userinfo"):
        assert origin in reached, f"{origin}'s canary is found nowhere: the search cannot be trusted for it"
    # The PDFs were read, in every sink that carries one, and the scan's report was made
    # by the exporter this run is for: a fallback to the other would go unnoticed.
    producer = PRODUCERS[observed.exporter]
    for sink in ("exports", "files", "mail"):
        _assert_read(observed, sink)
        assert any(producer in pdf.producer for pdf in observed.pdfs if pdf.sink == sink), (
            f"{sink}: no PDF made by {producer} was read"
        )


def test_a_stop_is_delivered_with_every_canary_planted_and_inside_its_bound(observed):
    """The SAFETY RULE: with every canary planted, a scan's Stop is delivered (and,
    with the engine down, owed and then delivered by deliver_owed_stops), and each
    inside the bound it already had."""
    assert {t.what for t in observed.timed} >= {
        "a scan's Stop, delivered", "a scan's Stop, owed", "deliver_owed_stops, engine down",
        "deliver_owed_stops, delivered", "a pause drafted on the service token",
        "a scan's Stop, through a same-host redirect", "deliver_owed_stops, through a same-host redirect",
        "a scan's Stop, through the environment's proxy", "deliver_owed_stops, through the environment's proxy",
    }
    late = [(t.what, round(t.seconds, 3), t.bound) for t in observed.timed if t.seconds > t.bound]
    assert late == [], late


# ---------------------------------------------------------------------------
# The assertions
# ---------------------------------------------------------------------------

_DECLARED_CELLS = sorted(cell for cell, status in MATRIX.items() if status == DECLARED)


@pytest.mark.parametrize(("origin", "sink"), _DECLARED_CELLS)
def test_a_declared_sink_never_carries_the_canary(observed, origin, sink):
    _assert_read(observed, sink)
    leaks = [hit for hit in observed.hits if hit.origin == origin and hit.sink == sink]
    assert leaks == [], "\n".join(f"{h.path}: {h.form}: ...{h.context}..." for h in leaks)


def test_the_observed_matrix(observed, capsys):
    """What every cell showed, printed for the reader. A ``not declared`` cell is
    reported and claimed absent nowhere."""
    paths: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    kinds: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    for hit in observed.hits:
        paths[(hit.origin, hit.sink)].add(hit.path)
        kinds[(hit.origin, hit.sink)].add("digest" if hit.digest else "canary")
    lines = [f"PDF exporter: {observed.exporter}"]
    unread = {pdf.sink for pdf in observed.pdfs if pdf.why}
    for (origin, sink), status in MATRIX.items():
        cell = (origin, sink)
        if cell in paths:
            on = [name for name in PATHS if name in paths[cell]]
            seen = f"PRESENT ({'+'.join(sorted(kinds[cell]))}) on {len(on)}/{len(PATHS)} paths: {', '.join(on)}"
        elif status == NOT_DECLARED:
            continue
        elif sink in unread:
            seen = "UNKNOWN: a PDF there could not be read"
        else:
            seen = f"absent on all {len(PATHS)} paths"
        lines.append(f"{status:12} {origin:24} {sink:16} {seen}")
    timings = [f"{t.what}: {t.seconds:.3f} s (bound {t.bound:g} s)" for t in observed.timed]
    with capsys.disabled():
        print("\n" + "\n".join(lines + timings))
    assert set(paths) <= set(MATRIX)
