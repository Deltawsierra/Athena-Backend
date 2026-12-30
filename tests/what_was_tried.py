"""Made-up customers with a system each, and the tries they were made to have: signed rows as the wire
leaves them, without a wire. ``clock.days`` is how far the lessons' own clock is ahead."""

from __future__ import annotations

import json
import uuid
from base64 import b64encode
from datetime import timedelta
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.utils import timezone
from mythos_core import handover as ho
from mythos_core import outcome as oc

from assurance import observed_outcomes
from assurance.contracts import register
from assurance.contracts.models import ContractRecord
from assurance.handovers import lessons, ours, pairs, pieces, results
from assurance.handovers.models import KeptResult, Row
from tests.contracts_made_up import KEYS, contract
from tests.the_other_side import CASE, HOST, SCANS, System, scan_result, whole_answer

SPOT = {"kind": "permission_not_checked", "place": "tool_call"}
THROUGH, HELD = oc.VIOLATED, oc.HELD
WORDS = {THROUGH: ho.GOT_THROUGH, HELD: ho.DID_NOT}


class Customers:
    def __init__(self, folder, clock):
        self.folder, self.clock, self.of, self.scans = folder, clock, {}, 0
        self.key = Ed25519PrivateKey.generate()
        (folder / "our.key").write_text(self.key.private_bytes_raw().hex())

    def add(self, *names, tenant=None):
        for name in names:
            system = self.of[name] = System(name, oc.raw_public_key(self.key))
            system.tenant = tenant or f"{name}-test"
            (self.folder / f"{name}.pair-key").write_text(system.side.pair_key.hex())
        self.write()

    def write(self, *without):
        """The operator's file, without the lines of these."""
        said = {
            one.side.pair: {
                "title": one.deployment.name, "deployment": str(one.deployment.uuid), "tenant": one.tenant,
                "key": str(self.folder / f"{name}.pair-key"), "their_key": oc.raw_public_key(one.side.key).hex(),
                "address": one.side.address, "people": [one.analyst.username]}
            for name, one in self.of.items() if name not in without}
        whole = {"schema": "athena-backend.pairs/1", "our_key": str(self.folder / "our.key"), "pairs": said}
        (self.folder / "pairs.json").write_text(json.dumps(whole))

    def trust(self, key=SCANS):
        entry = {"engine": "achilles-scan", "public_key": b64encode(oc.raw_public_key(key)).decode()}
        (self.folder / "keyring.json").write_text(json.dumps([entry]))

    def tries(self, name, *words, source="permission", repair=None):
        """One weak spot, one signed scan and one answer for each word; with ``repair``, a repair of that
        class was in place before the scan."""
        system = self.of[name]
        for word in words:
            self.scans += 1
            at = timezone.now() - timedelta(minutes=30)
            facts = {
                "source": source, "ref": str(uuid.uuid4()), "severity": "high", "seen_at": ho.spelled(at),
                "strength": "seen", "evidence": "sha256:" + "1" * 64}
            newest = self._row(system, ho.draft(ho.WEAK_SPOT, facts, line=system.side.line, host=HOST, **SPOT))
            if repair:
                since = at - timedelta(hours=1)
                newest = self._row(system, ho.draft_answer(ho.CHECKED, {
                    "way_in": "found", "ref": facts["ref"], "repair": "in_place", "repair_class": repair,
                    "repair_at": ho.spelled(since), "plan": "sha256:" + "2" * 64, "contract": None, "case": None,
                    "own_check": "held", "checked_at": ho.spelled(at)}, newest))
            answer = scan_result(f"s-{self.scans}", at, word, tenant=system.tenant)
            digest = oc.evidence_digest_of(answer["result"])
            KeptResult(
                deployment=system.deployment, pair=system.side.pair, digest=digest,
                answer=results.signed_part(whole_answer(answer))).save()
            said = {
                "came_to": WORDS[word], "why": None, "cases": {CASE: WORDS[word]}, "tried_at": ho.spelled(at),
                "result": {"scan": f"s-{self.scans}", "digest": digest, "retest_of": None},
                "plan": None, "replay": None, "work": None}
            self._row(system, ho.draft_answer(ho.TRIED, said, newest), theirs=True)
        self.make(name)

    def make(self, name) -> int:
        system = self.of[name]
        [pair] = pairs.load().open_of(system.deployment.uuid)
        return pieces.make(system.deployment, pair)

    def allow(self, *names):
        for name in names:
            lessons.allow(self.of[name].deployment, f"MSA-{name}", 10**6)
            self.contract(self.of[name].tenant)

    def contract(self, customer, said="patterns_only"):
        """The customer's recorded contract, once."""
        if not ContractRecord.objects.filter(kind=ContractRecord.AGREED, customer=customer).exists():
            register.enter(SimpleNamespace(pk=10**6), contract(hosts=[HOST], customer=customer, learning=said))

    def _row(self, system, draft, theirs=False):
        document = ho.say_yes(draft, role="analyst", by=7, at=timezone.now())
        envelope = ho.sign_handover(document, system.side.key if theirs else self.key)
        verdict = ho.verify_handover(envelope, system.side.line.both)
        its = {
            "deployment": system.deployment, "pair": document["pair"], "handover": document["handover"],
            "about": verdict.digest}
        Row(what=Row.DOCUMENT, envelope=oc.canonical_bytes(envelope), **its).save()
        if not theirs:
            Row(what=ho.FETCHED, **its).save()
        return verdict


@pytest.fixture
def clock(monkeypatch):
    said = SimpleNamespace(days=0)
    monkeypatch.setattr(lessons, "_now", lambda: timezone.now() + timedelta(days=said.days))
    return said


@pytest.fixture
def tried(clock, settings, tmp_path, monkeypatch, db):
    """No customer yet. The plan of a made-up repair is taken to be the one on record: that it is compared
    is held by ``tests/test_a_handover_goes_the_whole_loop.py``."""
    monkeypatch.setenv(observed_outcomes.KEYRING_ENV, str(tmp_path / "keyring.json"))
    monkeypatch.setattr(ours, "plan_differs", lambda *asked: None)
    settings.CONTRACT_KEYS = KEYS
    settings.HANDOVER_PAIRS_FILE = str(tmp_path / "pairs.json")
    made = Customers(tmp_path, clock)
    made.trust()
    yield made
    for system in made.of.values():
        system.side.close()
