"""One writer for each table of :mod:`assurance.records`, for the tests that hold them all
to one rule. A table with no writer here fails
``tests/test_no_stop_waits_on_an_assurance_record.py``."""

from __future__ import annotations

import itertools
import uuid
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mythos_core import outcome as oc

from assurance import observed_outcomes
from assurance.models import Evidence, Finding
from assurance.records import collected, copies
from assurance.records import fixed_lists as fl
from assurance.records import lists, run_inputs, runs
from assurance.records.models import AssuranceRecord, CollectedRecord, FixedList, ListAnswer, MeasuredRun

#: Words for a list, since the code holds none yet. As long as a list may be, so that a
#: row written is as large as one can be.
TEMPLATE = fl.Template(
    version="v1",
    items=tuple({"id": f"item-{n:03d}", "text": f"Item {n} of the list. " + "x" * 400} for n in range(fl.MAX_ITEMS)),
)
_numbers = itertools.count(1)

#: A collector's key, the name it is filed under, and what some copies run.
COLLECTOR = Ed25519PrivateKey.generate()
SIGNER = collected.SIGNERS[0]
NEW, OLD = "sha256:" + "a1" * 32, "sha256:" + "b2" * 32


def keys(**filed) -> observed_outcomes.Keyring:
    """A keyring with the collector's key, and each of ``filed`` under its name."""
    named = {SIGNER: COLLECTOR, **filed}
    raw = {name: oc.raw_public_key(key) for name, key in named.items()}
    return observed_outcomes.Keyring({oc.key_id_for(public): oc.TrustedKey(public, name) for name, public in raw.items()})


def at(minutes: float = 0) -> str:
    """An instant so many minutes from now, spelled as a document spells it."""
    return (datetime.now(UTC) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sighting(deployment, copy="copy-1", artifact=NEW, seen_at=None, **over) -> dict:
    return {
        "schema": copies.SCHEMA, "deployment": str(deployment.uuid), "software": "payments-api", "copy": copy,
        "event": copies.GONE if artifact is None else copies.RUNNING, "artifact": artifact, "seen_at": seen_at or at(),
        **over,
    }


def signed(document, *, key=COLLECTOR, signer=SIGNER, **over) -> dict:
    """``document`` as a collector signs it."""
    return oc.sign_outcome({
        "schema": oc.OUTCOME_SCHEMA, "outcome_id": uuid.uuid4().hex, "deployment": document["deployment"],
        "workflow": collected.WORKFLOW, "status": oc.HELD, "observed_at": document["seen_at"],
        "evidence_digest": oc.evidence_digest_of(document),
        "observer": {"engine": signer, "version": "1.0", "run_id": "sweep-1"}, "reason": "", **over,
    }, key)


def collected_body(document, **over) -> dict:
    return {"kind": collected.RUNNING_COPY, "document": document, "envelope": signed(document, **over)}


def tables() -> set[type]:
    """Every table of the package that Django knows."""
    return set(AssuranceRecord.__subclasses__())


class Rows:
    """Writes rows of each table for one deployment, through the package's own writers."""

    def __init__(self, deployment, by):
        self.deployment, self.by = deployment, by
        finding = Finding.objects.create(
            deployment=deployment, fingerprint="assurance-records", finding_type="x", title="x", severity="low")
        self.evidence = [{"kind": "evidence", "ref": str(
            Evidence.objects.create(finding=finding, classification="technically_verified").uuid)}]
        self.answered = self.fixed_list()

    def fixed_list(self) -> FixedList:
        return lists.fix(
            self.deployment,
            {"purpose": fl.CHECKLIST, "key": f"list-{next(_numbers)}", "template_version": TEMPLATE.version}, by=self.by)

    def list_answer(self) -> ListAnswer:
        item = TEMPLATE.items[next(_numbers) % len(TEMPLATE.items)]["id"]
        return lists.answer(
            self.deployment, self.answered, {"item": item, "answer": "yes", "evidence": self.evidence}, by=self.by)

    def measured_run(self) -> MeasuredRun:
        """A run with as many times in it as one may hold."""
        times = list(range(run_inputs.MAX_TIMES))
        inputs = {
            "schema": run_inputs.SCHEMA, "deployment": str(self.deployment.uuid), "run": f"run-{next(_numbers)}",
            "family": "stop-propagation", "setting": "deployment", "ended": "completed", "criteria": "", "header": {},
            "counts": {"revocation": {
                "times": times, "time_unit": "tick", "clock_witnessed": False, "unknown": 0, "evidence": self.evidence}},
        }
        return runs.record(self.deployment, {"inputs": inputs}, by=self.by)

    def collected_record(self) -> CollectedRecord:
        return collected.record(
            self.deployment, collected_body(sighting(self.deployment, copy=f"copy-{next(_numbers)}")), by=self.by)

    def writer(self, table):
        return {
            FixedList: self.fixed_list, ListAnswer: self.list_answer, MeasuredRun: self.measured_run,
            CollectedRecord: self.collected_record,
        }[table]


def words(monkeypatch) -> None:
    """:data:`TEMPLATE` as the checklist's words, and the collector's key as one this service
    trusts, for one test."""
    monkeypatch.setitem(fl.TEMPLATES, fl.CHECKLIST, TEMPLATE)
    monkeypatch.setattr(observed_outcomes, "load_keyring", keys)
    monkeypatch.setattr(observed_outcomes, "trusted_keyring", keys)
