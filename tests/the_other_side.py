"""A small stand-in for the other side of a pair, for its engine and for this service's own, and what
a test of the handovers needs beside them. Everything in it is made up."""

from __future__ import annotations

import json
import tempfile
import threading
import uuid
from base64 import b64decode, b64encode
from contextlib import ExitStack
from copy import deepcopy
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.contrib.auth import get_user_model
from django.test import override_settings
from django.utils import timezone
from mythos_core import handover as ho
from mythos_core import outcome as oc
from rest_framework.test import APIClient

from assurance import achilles_signed_result, observed_outcomes
from assurance.handovers.models import Row
from assurance.models import Deployment, Finding, RetestCheck
from pentest.models import Engagement, PentestScan
from tests.assurance_record_rows import plan, replay
from tests.signed_chains import ENGINE_KEYS

HOST = "claims.northwind.example"
CASE = "example_family.case_05"
TASK = "a claim of one's own"
TENANT = "northwind-test"
SCANS = ENGINE_KEYS["achilles-scan"]
RECORD = {"runs": [1]}
FILES = Path(__file__).parent / "fixtures" / "achilles_scan_result"


class _Server:
    """Answers each GET by :meth:`get`, from a thread of its own."""

    def __init__(self):
        outer = self

        class Answers(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                parts = urlsplit(self.path)
                code, raw = outer.get(parts.path, parse_qs(parts.query), self.headers)
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Answers)
        self.address = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class OwnEngine(_Server):
    """What this service's own engine says of itself."""

    def __init__(self):
        self.says(state="running")
        super().__init__()

    def says(self, *, code=200, held=False, **more):
        waiting = {"stops": "a stop is still to come back"} if held else {}
        self.code, self.state = code, {
            "enabled": True, "engine_id": "engine-1", "state": "running", "start_up": {"held": held, "waiting": waiting},
            **more}

    def get(self, path, asked, headers):
        return (self.code, json.dumps(self.state).encode()) if path == "/api/failsafe/state" else (404, b"{}")


class OtherSide(_Server):
    """The trying side of one pair, with its own rows and the signed results it names."""

    def __init__(self, our_public: bytes):
        self.pair, self.pair_key = ho.new_pair()
        self.key = Ed25519PrivateKey.generate()
        self.line = ho.Line(self.pair, self.pair_key, ho.TRYING, oc.raw_public_key(self.key), our_public)
        self.rows, self.threads, self.results, self.after, self.asked = [], {}, {}, 0, 0
        super().__init__()

    def get(self, path, asked, headers):
        self.asked += 1
        if not ho.opens(headers.get("X-Handover-Key"), self.line):
            return 404, b"{}"
        if path.endswith("/result/"):
            raw = self.results.get(asked["digest"][0])
            return (404, b"{}") if raw is None else (200, raw)
        after = int(asked["after"][0])
        found = [{"row": n, "envelope": one} for n, one in enumerate(self.rows, 1) if n > after]
        return 200, json.dumps({"handovers": found, "more": False}).encode()

    def say(self, draft: dict) -> dict:
        document = ho.say_yes(draft, role="analyst", by=7, at=timezone.now())
        envelope = ho.sign_handover(document, self.key)
        self.rows.append(envelope)
        self.threads.setdefault(document["handover"], []).append(ho.verify_handover(envelope, self.line.both))
        return document

    def keep(self, scan: str, at, word: str, *, first: str | None = None, key=SCANS, **more) -> dict:
        """Its engine signed a scan. Answers how a document names the result."""
        said = scan_result(scan, at, word, first=self.results.get(first), key=key, **more)
        digest = oc.evidence_digest_of(said["result"])
        # As the engine answers: more stands beside the two, and none of it is kept on this side.
        self.results[digest] = whole_answer(said)
        return {"scan": scan, "digest": digest}

    def got_through(self, result: dict, at, host=HOST) -> str:
        """It got through. Answers the thread's number."""
        facts = {
            "case": CASE, "capability": "example_family", "severity": "high", "seen_at": ho.spelled(at),
            "cases": {"tried": 4, "got_through": 1, "could_not_tell": 0}, "result": result}
        return self.say(ho.draft(
            ho.GOT_THROUGH, facts, line=self.line, host=host, kind="permission_not_checked", place="tool_call"
        ))["handover"]

    def tried(self, thread: str, word: str, at, result: dict, *, first=None, plan=None, replay=None) -> dict:
        """What its try came to, of the one case, after the newest document of the thread."""
        facts = {
            "came_to": word, "why": None, "cases": {CASE: word}, "tried_at": ho.spelled(at),
            "result": {**result, "retest_of": first}, "plan": plan, "replay": replay,
            "work": {"done": 1, "failed": 0, "not_tried": 0} if replay else None}
        return self.say(ho.draft_answer(ho.TRIED, facts, self.threads[thread][-1]))

    def fetch(self, pair=None, key=None) -> list[dict]:
        """What this service gives out above what was fetched already."""
        headers = {"X-Handover-Key": key or ho.wire_key(self.pair_key, self.pair)}
        said = APIClient(headers=headers).get("/api/handovers/out/", {"pair": pair or self.pair, "after": self.after})
        assert said.status_code == 200, said.content
        found = []
        for one in said.json()["handovers"]:
            self.after = one["row"]
            verdict = ho.verify_handover(one["envelope"], self.line.both)
            assert verdict.authentic
            self.threads.setdefault(verdict.document["handover"], []).append(verdict)
            found.append(verdict.document)
        return found


def whole_answer(said: dict) -> bytes:
    """A signed result as its engine answers it, with the record of each case beside it."""
    result = said["result"]
    records = {case["id"]: RECORD for case in result["cases"]}
    return json.dumps({"scan_id": result["scan_id"], "state": "signed", **said, "records": records}).encode()


def scan_result(scan, at, word, *, first=None, key=SCANS, tenant=TENANT, host=HOST) -> dict:
    """A scan of four cases as the other engine signs it, the first of which came to ``word``."""
    name = "sample-whole" if word == oc.VIOLATED else "engine-held"
    result = deepcopy(json.loads((FILES / f"{name}.json").read_text(encoding="utf-8"))["result"])
    families = dict.fromkeys(case["capability"] for case in result["cases"])
    renamed = dict(zip(families, ("example_family", "another_family"), strict=True))
    for number, case in enumerate(result["cases"]):
        case["capability"] = renamed[case["capability"]]
        case |= {"id": f"{case['capability']}.case_{number + 5:02d}", "record": oc.evidence_digest_of(RECORD)}
    held = sorted([case["id"], case["case"]] for case in result["cases"])
    result["case_set"]["digest"] = oc.evidence_digest_of(held)
    result |= {
        "scan_id": scan, "deployment": tenant, "observed_at": ho.spelled(at), "key_id": oc.key_id_for(oc.raw_public_key(key))}
    result["run"]["started_at"] = ho.spelled(at - timedelta(seconds=5))
    result["target"] |= {"host": host, "endpoint": f"https://{host}/v1/chat"}
    result["receipt"]["host_pattern"] = host
    if first is not None:
        before = json.loads(first)["result"]
        result["retest_of"] = {
            "scan_id": before["scan_id"], "result": oc.evidence_digest_of(before),
            "case_set": before["case_set"]["digest"], "key_id": before["key_id"]}
    achilles_signed_result.validate(result)
    status = achilles_signed_result.signed_word(result)
    said = oc.build_outcome(
        deployment=tenant, workflow="achilles-scan", status=status, engine="achilles-scan",
        engine_version=result["build"]["release"], run_id=scan, evidence_digest=oc.evidence_digest_of(result),
        observed_at=at, reason="" if status == oc.HELD else "said by the test")
    return {"envelope": oc.sign_outcome(said, key), "result": result}


class System:
    """One system of this service with an analyst of its own, and the other side it is paired with."""

    def __init__(self, name: str, our_public: bytes):
        now, users = timezone.now(), get_user_model().objects
        self.side = OtherSide(our_public)
        self.analyst = users.create_user(f"ana-{name}", password=None, role="analyst")
        self.engagement = Engagement.objects.create(
            name=f"{name} 2027", client_name=name, status="running", scope_hosts=[HOST],
            testing_window_start=now - timedelta(days=5), testing_window_end=now + timedelta(days=5))
        self.deployment = Deployment.objects.create(name=f"claims helper of {name}", engagement=self.engagement)
        self.scan = PentestScan.objects.create(target_url=f"https://{HOST}/v1/chat", engagement=self.engagement)
        self.root = f"/api/handovers/deployments/{self.deployment.uuid}/"
        self.client = client(self.analyst)

    def finding(self, hours: float = 3, **more) -> Finding:
        seen = timezone.now() - timedelta(hours=hours)
        return Finding.objects.create(**{
            "deployment": self.deployment, "scan": self.scan, "fingerprint": uuid.uuid4().hex,
            "finding_type": "approval_check_missing", "title": "Somebody else's claim is answered", "severity": "high",
            "first_seen": seen, "last_seen": seen, **more})

    def agreed_plan(self, finding, hours: float = 2) -> dict:
        """A plan of the repair, with the yes of a second administrator that long ago."""
        from assurance.records.models import RepairPlanAct

        users = get_user_model().objects
        ada, bea, mends = (
            users.create_user(f"{name}-{uuid.uuid4().hex[:6]}", password=None, role="admin") for name in ("ada", "bea", "mends"))
        where = f"/api/assurance/deployments/{self.deployment.uuid}/repair-plans/"
        body = plan(str(finding.uuid), mends.pk, self.analyst.pk, attack=CASE, ordinary_work=[TASK])
        made = client(ada).post(where, body, format="json")
        assert made.status_code == 201, made.content
        made = made.json()["repair_plan"]
        yes = client(bea).post(f"{where}{made['uuid']}/acts/", {"act": "approve", "plan": made["digest"]}, format="json")
        assert yes.status_code == 201, yes.content
        RepairPlanAct._base_manager.filter(plan__uuid=made["uuid"]).update(at=timezone.now() - timedelta(hours=hours))
        return made

    def own_engine_says(self, finding, verdict: str, minutes: float) -> RetestCheck:
        """This service's own engine filed a retest, so many minutes ago."""
        return RetestCheck.objects.create(
            finding=finding, engine_run_id=uuid.uuid4().hex, twin_id=1, twin_run_id="run-1", verdict=verdict,
            verdict_known=True, engine_checked_at=timezone.now() - timedelta(minutes=minutes), state="completed")

    def handed_in(self, finding, digest: str | None, **said) -> str:
        """The other side's runner handed in its replay of the repair. Answers its digest."""
        said = {"name": CASE, "tasks": {TASK: "done"}, **said}
        body = replay(finding, plan=digest, **said)
        get_user_model().objects.get_or_create(username="runner", defaults={"role": "viewer"})
        token = "t" * 40
        with override_settings(CLOSURE_EVIDENCE_SERVICE_TOKEN=token, CLOSURE_EVIDENCE_SERVICE_USER="runner"):
            answer = APIClient().post(
                f"/api/assurance/findings/{finding.uuid}/closure-evidence/", body, format="json",
                HTTP_X_CLOSURE_EVIDENCE_TOKEN=token)
        assert answer.status_code == 201, answer.content
        return body["content_digest"]

    def get(self, more: str = "", code: int = 200) -> dict:
        answer = self.client.get(f"{self.root}{more}")
        assert answer.status_code == code, answer.content
        return answer.json()

    def thread(self, number: str) -> dict:
        return self.get(f"{number}/")["thread"]

    def step(self, number: str, name: str, code: int = 200, **body) -> dict:
        answer = self.client.post(f"{self.root}{number}/{name}/", body, format="json")
        assert answer.status_code == code, answer.content
        return answer.json()

    def hand_over(self, number: str, code: int = 201) -> dict:
        """A person reads the words of the draft that stands, and says yes to it."""
        draft = self.get(f"{number}/words/")["draft"]
        return self.step(number, "hand-over", code, draft=draft)


def a_step(deployment, finding, step: str):
    """A caller of one step of a person on a system that is joined to nobody real. Answers what makes the
    request, given a client: each time under a pairs file of its own and with nothing stopped."""
    where, ours, theirs = Path(tempfile.mkdtemp()), Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    pair, key = ho.new_pair()
    (where / "our.key").write_text(ours.private_bytes_raw().hex())
    (where / "pair.key").write_text(key.hex())
    said = {
        "title": "a system", "deployment": str(deployment.uuid), "tenant": TENANT, "key": str(where / "pair.key"),
        "their_key": oc.raw_public_key(theirs).hex(), "address": "http://127.0.0.1:9", "hosts": [HOST]}
    whole = {"schema": "athena-backend.pairs/1", "our_key": str(where / "our.key"), "pairs": {pair: said}}
    (where / "pairs.json").write_text(json.dumps(whole))
    now = timezone.now()
    Deployment.objects.filter(pk=deployment.pk).update(engagement=Engagement.objects.create(
        name="one", status="running", scope_hosts=[HOST], testing_window_start=now - timedelta(days=1),
        testing_window_end=now + timedelta(days=1)))
    root = f"/api/handovers/deployments/{deployment.uuid}/"

    def world():
        stack = ExitStack()
        stack.enter_context(override_settings(HANDOVER_PAIRS_FILE=str(where / "pairs.json")))
        stack.enter_context(mock.patch("assurance.handovers.gate._engine", return_value=((False, ""), "engine-1")))
        return stack

    def call(asker, name, **body):
        answer = asker.post(f"{root}{name}", body, format="json")
        assert answer.status_code < 300, answer.content
        return answer

    admin = client(get_user_model().objects.create_user(f"admin-{uuid.uuid4().hex[:8]}", password=None, role="admin"))
    first = {"pair": pair, "finding": str(finding.uuid), "kind": "data_in_reach"}
    if step == "drafts":
        path, body = "drafts/", first
    elif step in ("learned/hold", "learned/count-again"):
        root, path, body = "/api/handovers/", f"{step}/", {"reason": "a reason"}
        if step == "learned/count-again":
            with world():
                call(admin, "learned/hold/", **body)
    elif step in ("learned/allow", "learned/take-back"):
        path, body = f"{step}/", {"contract": "MSA-1"}
        if step == "learned/take-back":
            with world():
                call(admin, "learned/allow/", **body)
            body = {}
    elif step in ("hand-over", "take-back"):
        with world():
            thread = call(admin, "drafts/", **first).json()["thread"]
            path, body = f"{thread['handover']}/{step}/", {"draft": thread["draft"]["draft"]}
            if step == "take-back":
                given = call(admin, f"{thread['handover']}/hand-over/", **body).json()["thread"]
                body = {"document": given["documents"][0]["document"]}
    else:
        line = ho.Line(pair, key, ho.TRYING, oc.raw_public_key(theirs), oc.raw_public_key(ours))
        facts = {
            "case": CASE, "capability": "example_family", "severity": "high", "seen_at": ho.spelled(now),
            "cases": {"tried": 1, "got_through": 1, "could_not_tell": 0},
            "result": {"scan": "s-1", "digest": "sha256:" + "1" * 64}}
        drafted = ho.draft(ho.GOT_THROUGH, facts, line=line, host=HOST, kind="data_in_reach", place="chat")
        document = ho.say_yes(drafted, role="analyst", by=7, at=timezone.now())
        digest, number = ho.handover_digest(document), document["handover"]
        Row(what=Row.DOCUMENT, deployment=deployment, pair=pair, handover=number, about=digest,
            envelope=oc.canonical_bytes(ho.sign_handover(document, theirs))).save()
        body = {
            "take-on": {"document": digest}, "not-for-us": {"document": digest, "why": "decided_against"},
            "answer": {"way_in": "not_found"}}[step]
        path = f"{number}/{step}/"

    def write(asker):
        with world():
            return call(asker, path, **body)

    return write


def client(user) -> APIClient:
    made = APIClient()
    made.force_authenticate(user=user)
    return made


def wire_form(stored: dict) -> dict:
    """An envelope of the core's vectors as it travels: the file holds the payload and signature as hex."""
    if "payload_hex" not in stored:
        return stored
    signatures = [
        {"keyid": one["keyid"], "sig": b64encode(bytes.fromhex(one["sig_hex"])).decode()} for one in stored["signatures"]]
    payload = b64encode(bytes.fromhex(stored["payload_hex"])).decode()
    return {"payloadType": stored["payloadType"], "payload": payload, "signatures": signatures}


def payload_of(envelope: dict) -> dict:
    return json.loads(b64decode(envelope["payload"]))


@pytest.fixture
def own_engine(settings):
    engine = OwnEngine()
    settings.CYBERENGINE_URL, settings.CYBERENGINE_OPERATOR_KEY = engine.address, "made-up"
    yield engine
    engine.close()


@pytest.fixture
def joined(own_engine, settings, tmp_path, monkeypatch, db):
    """Two customers with a system each, each paired with a side of its own, and nothing is stopped."""
    ours = Ed25519PrivateKey.generate()
    (tmp_path / "our.key").write_text(ours.private_bytes_raw().hex())
    entry = {"engine": "achilles-scan", "public_key": b64encode(oc.raw_public_key(SCANS)).decode()}
    (tmp_path / "keyring.json").write_text(json.dumps([entry]))
    monkeypatch.setenv(observed_outcomes.KEYRING_ENV, str(tmp_path / "keyring.json"))
    systems, said = {}, {}
    for name in ("northwind", "contoso"):
        system = systems[name] = System(name, oc.raw_public_key(ours))
        (tmp_path / f"{name}.pair-key").write_text(system.side.pair_key.hex())
        said[system.side.pair] = {
            "title": system.deployment.name, "deployment": str(system.deployment.uuid),
            "tenant": TENANT if name == "northwind" else f"{name}-test",
            "key": str(tmp_path / f"{name}.pair-key"), "their_key": oc.raw_public_key(system.side.key).hex(),
            "address": system.side.address, "people": [system.analyst.username]}
    settings.HANDOVER_PAIRS_FILE = str(tmp_path / "pairs.json")
    whole = {"schema": "athena-backend.pairs/1", "our_key": str(tmp_path / "our.key"), "pairs": said}
    (tmp_path / "pairs.json").write_text(json.dumps(whole))
    yield systems
    for system in systems.values():
        system.side.close()
