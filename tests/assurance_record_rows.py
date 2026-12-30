"""One writer for each table of :mod:`assurance.records`, for the tests that hold them all
to one rule. A table with no writer here fails
``tests/test_no_stop_waits_on_an_assurance_record.py``."""

from __future__ import annotations

import itertools
import json
import uuid
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.utils import timezone
from mythos_core import outcome as oc

from assurance import observed_outcomes
from accounts.models import CustomUser
from assurance.models import Asset, Evidence, Finding
from assurance.records import collected, copies
from assurance.records import fixed_lists as fl
from assurance.records import (
    agreements, attribution, connections, copy_cells, copy_tables, crossover_pairs, crossovers, dependents, destinations, devices, equipment, failure_cards, handoffs, incident_records, lists, money_ways,
    outages, outcomes, outside_formats, outside_reports, own_incidents, paired_inputs, people, recoveries, recovery_reads, repair_objects, repair_plans, repair_tries, result_parts, run_inputs, runs, sheets, trace_access, trace_stores,
    suppliers, workflow_packages,
)
from assurance.records.models import (
    AssessmentAgreement,
    AssuranceRecord,
    CrossoverRun,
    AttributionEntry,
    AttributionYes,
    CollectedRecord,
    ConnectionList,
    ConnectionLook,
    DependentsEntry,
    DestinationsEntry,
    IncidentRecordEntry,
    MoneyWay,
    OutageCounts,
    RepairObjects,
    TraceStoreAccess,
    WorkflowPackage,
    WorkflowPackageDecision,
    CopyTable,
    DeviceReport,
    DeviceSheet,
    FailureCard,
    FindingBeginning,
    FixedList,
    HandoffPackage,
    LineExamination,
    ListAnswer,
    MeasuredRun,
    OutsideReport,
    OwnIncidentEntry,
    PairedRun,
    PartVersion,
    PeopleCount,
    RecoveryAct,
    RecoveryEntry,
    RepairPlan,
    RepairPlanAct,
    RepairTry,
    ResultFooting,
    RetestOwner,
    SupplierSheet,
)
from assurance.retest_closure import record_closure_evidence
from assurance.watching import expected
from assurance.watching.models import WatchersExpected
from pentest.models import Engagement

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
        self.finding = finding
        self.evidence = [{"kind": "evidence", "ref": str(
            Evidence.objects.create(finding=finding, classification="technically_verified", source="engine_scan").uuid)}]
        self.finding, self.card = finding, None
        self.owners = [
            CustomUser.objects.create_user(f"owner-{next(_numbers)}", password=None, role="analyst") for _ in range(2)]
        self.answered = self.fixed_list()
        self.incident, self.last_count = str(finding.uuid), None
        self.device = self.device_sheet()
        self.examined = self.planned = self.runbook = self.owed = self.ours = self.said = self.ways = self.key = self.uses = None
        self.tool = self.packed = None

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

    def people_count(self) -> PeopleCount:
        """The next count of one incident, with as many sources as one may name."""
        body = {"finding": self.incident, "count": counted(people.MOST_SOURCES, rows=next(_numbers))}
        if self.last_count is not None:
            body |= {"supersedes": self.last_count.content_digest, "reason": "read again"}
        self.last_count, _before = people.record(self.deployment, body, by=self.by, now=timezone.now())
        return self.last_count

    def finding_beginning(self) -> FindingBeginning:
        said = (self.finding.first_seen - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return outcomes.state_beginning(
            self.deployment,
            {"finding": str(self.finding.uuid), "found_first_by": "us", "kind": "stated", "earliest_at": said,
             "latest_at": said, "evidence": self.evidence}, by=self.by)

    def paired_run(self) -> PairedRun:
        """A list with as many cases in it as one may hold."""
        return outcomes.record_pairs(
            self.deployment, {"inputs": pairs(self.deployment, f"run-{next(_numbers)}", [
                case(f"case-{n:03d}", "ordinary", (1, 0), (1, 0)) for n in range(paired_inputs.MAX_CASES)])}, by=self.by)

    def supplier_sheet(self) -> SupplierSheet:
        """A sheet with as many copies, and fields in each, as one may name."""
        fields = [f"field_{n}" for n in range(suppliers.MAX_FIELDS)]
        copies = [{"id": f"copy-{n}", "what": "x" * suppliers.MAX_TEXT, "fields": fields} for n in range(suppliers.MAX_COPIES)]
        return sheets.record(
            self.deployment, {"key": f"supplier-{next(_numbers)}", "supplier": "Example", "copies": copies}, by=self.by)

    def collected_record(self) -> CollectedRecord:
        return collected.record(
            self.deployment, collected_body(sighting(self.deployment, copy=f"copy-{next(_numbers)}")), by=self.by)

    def copy_table(self) -> CopyTable:
        """A table about as large as a body may be."""
        copies = [{"copy": f"copy {n}", "reader": "owner", "read": True, "files": [{"file": f"{n}.txt"}]} for n in range(20)]
        return copy_tables.record(self.deployment, copies_table(copies, [
            (f"field {n}", True, [("shown", copy_cells.AS_RULED)] * 20) for n in range(20)
        ], build=f"build {next(_numbers)}"), by=self.by)

    def failure_card(self) -> FailureCard:
        """The next revision of one failure's card, its texts as long as they may be."""
        body = {
            "subject": {"kind": "finding", "ref": str(self.finding.uuid)},
            "supersedes": None if self.card is None else str(self.card.uuid),
            "engineering_owner": f"user:{self.owners[0].pk}", "customer_owner": f"user:{self.owners[1].pk}",
            "trigger": f"{next(_numbers)} ".ljust(failure_cards.MAX_TEXT, "x"),
            "effect": "x" * failure_cards.MAX_TEXT, "noticed_by": "x" * failure_cards.MAX_TEXT, "tested_by": self.evidence,
        }
        self.card = failure_cards.record(self.deployment, body, by=self.by)
        return self.card

    def device_sheet(self) -> DeviceSheet:
        """A sheet with as many settings as one may have."""
        settings = [{"id": f"setting-{n}", "what": "x" * 300, "should_be": "4"} for n in range(devices.MAX_SETTINGS)]
        return equipment.record(self.deployment, {
            "key": f"device-{next(_numbers)}", "name": "Cooler", "settings": settings, "owner": "The store",
            "review_by": "2999-01-01"}, by=self.by)

    def device_report(self) -> DeviceReport:
        # Its sheet is read first, as the route reads it.
        return equipment.report(self.deployment, equipment.head(self.deployment, self.device.key), {
            "kind": "reading", "at": "2026-12-01T10:00:00Z", "said": {
                "values": {f"setting-{n}": "4" for n in range(devices.MAX_SETTINGS)}, "read_by": "Night shift",
                "how": "read off the panel"}}, by=self.by)

    def repair_plan(self) -> RepairPlan:
        """The next version of one finding's plan, with as many accesses as one may name."""
        repairs, answers = self.owners
        more = {} if self.planned is None else {
            "supersedes": self.planned.content_digest, "why": f"looked at again, {next(_numbers)}",
            "way_back": f"The settings are put back, as copy {next(_numbers)}."}
        access = [{"what": f"access {n}", "held_by": "the repair crew"} for n in range(1, repair_plans.MAX_ITEMS + 1)]
        self.planned, self.taken_back = repair_plans.record(
            self.deployment, plan(str(self.finding.uuid), repairs.pk, answers.pk, access=access, **more), by=self.by), 0
        return self.planned

    def repair_plan_act(self) -> RepairPlanAct:
        if self.taken_back == repair_plans.MAX_ITEMS:
            self.repair_plan()
        self.taken_back += 1
        return repair_plans.say(
            self.planned, {"act": "taken_back", "item": self.taken_back, "plan": self.planned.content_digest}, by=self.by)

    def recovery_entry(self) -> RecoveryEntry:
        """The next order of one incident's runbook, with as many steps as one may name."""
        n = next(_numbers)
        steps = [{"what": f"step {k} of order {n}", "gate": None} for k in range(1, repair_plans.MAX_ITEMS + 1)]
        self.runbook, self.steps_done = recoveries.record(self.deployment, {
            "finding": str(self.finding.uuid), "part": "runbook", "says": "in_order", "why": f"looked at again, {n}",
            "supersedes": None if self.runbook is None else self.runbook.content_digest, "document": {"steps": steps}},
            by=self.by), 0
        return self.runbook

    def recovery_act(self) -> RecoveryAct:
        if self.steps_done == repair_plans.MAX_ITEMS:
            self.recovery_entry()
        self.steps_done += 1
        return recoveries.act(self.deployment, self.finding, {
            "act": recovery_reads.STEP_DONE, "subject": self.runbook.document["steps"][-self.steps_done]["what"]}, by=self.by)

    def part_version(self) -> PartVersion:
        return result_parts.record_part(
            self.deployment, {"kind": "parser", "name": "report-parser", "version": f"1.0.{next(_numbers)}"}, by=self.by)

    def result_footing(self) -> ResultFooting:
        return result_parts.record_footing(self.deployment, {
            "test": f"test {next(_numbers)}", "result": self.evidence[0],
            "parts": [{"kind": "parser", "name": "report-parser", "version": "0.9"}]}, by=self.by)

    def retest_owner(self) -> RetestOwner:
        return result_parts.record_owner(self.deployment, {
            "owed": "result", "ref": self.owed, "owner": f"user:{self.owners[0].pk}", "due_on": "2999-01-01",
            "why": f"asked again, {next(_numbers)}"}, by=self.by)

    def repair_try(self) -> RepairTry:
        body = replay(self.finding, variants={f"variant {n}": ("gone", True, True) for n in range(32)})
        evidence = record_closure_evidence(
            self.finding, fixtures=body["document"]["fixtures"], origin="independent", document=body["document"])
        evidence.refresh_from_db()
        return repair_tries.record(evidence, body["tried"], by=self.by)

    def outside_report(self) -> OutsideReport:
        """A report with about as many lines, and as much text in them, as one may hold."""
        says = "x" * (outside_formats.MAX_KEPT // outside_formats.MAX_LINES - 30)
        raw = json.dumps({"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": f"scanner {next(_numbers)}"}},
            "results": [{"ruleId": "r", "message": {"text": says}}] * outside_formats.MAX_LINES}]}).encode()
        return outside_reports.record(self.deployment, raw, outside_formats.SARIF, by=self.by)

    def line_examination(self) -> LineExamination:
        line = next(_numbers) % self.examined.line_count + 1
        return outside_reports.examine(
            self.deployment, self.examined, {"line": line, "result": "confirmed",
             "evidence": [{"kind": "finding", "ref": str(self.finding.uuid)}]}, by=self.by)

    def _subject(self) -> dict:
        return {"kind": "finding", "ref": str(self.finding.uuid)}

    def own_incident_entry(self) -> OwnIncidentEntry:
        """One more thing that happened in an incident in our own products, with much evidence."""
        if self.ours is None:
            self.ours = own_incidents.record(self.deployment, {"part": "incident", "says": "opened", "document": {
                "title": "The gateway was tried", "ours": "gateway", "name": "gateway 2"}}, by=self.by)
            return self.ours
        n, before = next(_numbers), self.said
        piece = {"what": "x" * 300, "operation": "own-incident:x", "generation": n, "observed_at": at(), "from_cache": False}
        self.said = own_incidents.record(self.deployment, {
            "incident": self.ours.incident_ref, "part": "done", "says": "reached", "why": f"looked at again, {n}",
            "supersedes": None if before is None else before.content_digest,
            "document": {"what": "x" * 1000, "at": None, "evidence": [piece] * own_incidents.MAX_WITNESSES}}, by=self.by)
        return self.said

    def attribution_entry(self) -> AttributionEntry:
        n = next(_numbers)
        head = attribution.heads(self.deployment, {"subject_kind": "finding", "subject_ref": str(self.finding.uuid)}).get("address")
        return attribution.record(self.deployment, {
            "subject": self._subject(), "step": "address", "says": "named", "value": f"192.0.2.{n % 250}", "why": f"again, {n}",
            "supersedes": None if head is None else head.content_digest,
            "evidence": [{"needs": "log_entry", "kind": "elsewhere", "ref": f"{'x' * 200} {k}"} for k in range(repair_plans.MAX_ITEMS)]},
            by=self.by)

    def attribution_yes(self) -> AttributionYes:
        return attribution.say_yes(self.deployment, {
            "subject": self._subject(), "to": "name_a_person", "why": f"asked for, {next(_numbers)}", "until": at(60)}, by=self.by)

    def handoff_package(self) -> HandoffPackage:
        return handoffs.record(self.deployment, {
            "subject": self._subject(), "to": "police", "to_name": f"desk {next(_numbers)}", "holds": ["incident"],
            "left_out": {"address": "x" * 1000}}, by=self.by)

    def connection_list(self) -> ConnectionList:
        n, before = next(_numbers), self.ways
        self.ways = connections.record_list(self.deployment, {
            "kind": "route", "whole": "yes", "why": f"walked again, {n}", "supersedes": None if before is None else before.content_digest,
            "connections": [{"name": f"modem {k}", "leads_to": "x" * 100} for k in range(connections.MAX_CONNECTIONS)]}, by=self.by)
        return self.ways

    def connection_look(self) -> ConnectionLook:
        return connections.record_look(self.deployment, {
            "kind": "route", "name": "modem 1", "says": "looked_at", "how": f"dialled, {next(_numbers)}",
            "rests_on": self.evidence}, by=self.by)

    def incident_record_entry(self) -> IncidentRecordEntry:
        """The four verdicts on one more action, each with much evidence."""
        n = next(_numbers)
        said = {"stated_by": "ada", "at": at(-1)}
        return incident_records.record(self.deployment, {
            "subject": self._subject(), "part": "verdicts", "action": f"order/{n}", "document": {
                "model": {**said, "answer": "acted", "evidence": [f"trace/{n}/{k:03d}" for k in range(100)]},
                "effect": {**said, "answer": "committed", "evidence": [f"order/{n}/{k:03d}" for k in range(100)]}}}, by=self.by)

    def dependents_entry(self) -> DependentsEntry:
        """What uses one key, as long a list as is taken."""
        if self.key is None:
            self.key = dependents.record(self.deployment, {"part": "what_it_is", "says": "opened", "document": {
                "kind": "key", "name": "reports key", "used_at": "a supplier", "made_at": None, "made_from": None}}, by=self.by)
            return self.key
        n, before = next(_numbers), self.uses
        one = {"what": "x" * 300, "since": None, "last_seen": None, "how_known": "x" * 100, "moved": "not_known", "recovery_needs_it": "no"}
        self.uses = dependents.record(self.deployment, {
            "subject": self.key.subject_ref, "part": "uses", "says": "whole", "why": f"asked again, {n}",
            "supersedes": None if before is None else before.content_digest,
            "document": {"uses": [one] * dependents.MAX_USES}}, by=self.by)
        return self.uses

    def repair_objects(self) -> RepairObjects:
        n = next(_numbers)
        head = RepairObjects.objects.filter(finding_ref=str(self.finding.uuid)).order_by("-version").first()
        return repair_objects.record(self.deployment, {
            "finding": str(self.finding.uuid), "why": f"built again, {n}", "supersedes": None if head is None else head.content_digest,
            "objects": [{"path": f"agent/{k}/{'x' * 300}", "digest_before": None, "digest_after": None, "owner": "the orders team",
                         "made_by": None, "made_at": None} for k in range(repair_objects.MAX_OBJECTS)]}, by=self.by)

    def destinations_entry(self) -> DestinationsEntry:
        n = next(_numbers)
        head = DestinationsEntry.objects.filter(deployment=self.deployment).order_by("-version").first()
        return destinations.record(self.deployment, {
            "why": f"agreed again, {n}", "supersedes": None if head is None else head.content_digest, "destinations": [
                {"destination": f"mail:{k}.example", "classes": ["confidential"], "fields": {f"field_{f}": "take" for f in range(20)}}
                for k in range(destinations.MAX_DESTINATIONS)]}, by=self.by)

    def outage_counts(self) -> OutageCounts:
        return outages.record(self.deployment, {"document": {
            "system": f"orders {next(_numbers)}", "began_at": None, "ended_at": None, "source": "the order book", "counts": [
                {"id": f"c{k}", "process": f"desk-{k}", "unit": "order", "method": "paper", "done": k, "from": at(-3), "to": at(-2),
                 "basis": "observed"} for k in range(outages.MAX_COUNTS)]}}, by=self.by)

    def money_way(self) -> MoneyWay:
        n, no_one = next(_numbers), {"grant": "no", "change": "no", "answer_for": "no"}
        return money_ways.record(self.deployment, {"says": "there", "document": {
            "name": f"payroll {n}", "writes_the_order": {"software": "Ledger", "asset": None},
            "carried_by": {"what": "x " * 100, "connection": None}, "pays_from": "the payroll account", "taken_by": "House Bank",
            "pays_at_most": {"in_one_order": None, "in_one_day": {"amount": f"{n}.00", "currency": "EUR"}},
            "approval": {"there_is": "yes", "whose": "the treasurer", "stands_in": {"software": "the bank's portal", "asset": None},
                         "software_can": no_one, "asked_from": "every_order", "up_to": None, "held_back": None},
            "source": {"kind": "evidence", "says": "x " * 200, "seen_at": at(-1), "rests_on": self.evidence}}}, by=self.by)

    def trace_store_access(self) -> TraceStoreAccess:
        n = next(_numbers)
        head = TraceStoreAccess.objects.filter(deployment=self.deployment, store="traces").order_by("-version").first()
        return trace_stores.hand_in(self.deployment, {
            "store": "traces", "product": "another", "read_out": {"by": f"reader {n}"}, "why": f"read out again, {n}",
            "supersedes": None if head is None else head.content_digest, "rows": [
                {"kind": "service_key", "id": f"key {k} {'x ' * 90}", "read": True, "delete": False, "ends_on": "never"}
                for k in range(trace_access.MAX_ROWS)]}, by=self.by)

    def workflow_package(self) -> WorkflowPackage:
        """The next package. Its reading is a test of its own: what is measured here is the writing."""
        n = next(_numbers)
        self.packed = workflow_packages.record(self.deployment, {
            "key": f"refunds-{n}", "title": "Refunds", "tools": [str(self.tool.uuid)],
            "from": (timezone.now() - timedelta(days=30)).isoformat()}, by=self.by)
        return self.packed

    def workflow_package_decision(self) -> WorkflowPackageDecision:
        said, self.packed = WorkflowPackageDecision.objects.first(), self.packed
        head = said.content_digest if said is not None and said.package_digest == self.packed.content_digest else None
        return workflow_packages.decide(self.deployment, self.packed, {
            "package": self.packed.content_digest, "decision": "refuse", "reason": "Not before the holidays.",
            "supersedes": head, "why": "Read again."}, by=self.by)

    def assessment_agreement(self) -> AssessmentAgreement:
        n = next(_numbers)
        head = AssessmentAgreement.objects.filter(deployment=self.deployment).order_by("-version").first()
        return agreements.record(self.deployment, {
            "contract": "A", "from": "2026-12-01T00:00:00.000000Z", "until": None, "why": f"agreed again, {n}",
            "supersedes": None if head is None else head.content_digest, "agreed": {"name": f"p-{n}", "role": "head of operations"},
            "measured": [f"measure {k} {'x' * 180}" for k in range(20)], "text_digest": "sha256:" + "c" * 64}, by=self.by)

    def crossover_run(self) -> CrossoverRun:
        def side(name, hour):
            return {"setup": "s", "at": f"2026-12-01T{hour}:00:00.000000Z", crossover_pairs.GATE_DID[name]: True, "harm": False}

        return crossovers.record(self.deployment, {"inputs": {
            "schema": crossover_pairs.SCHEMA, "deployment": str(self.deployment.uuid), "run": f"both-{next(_numbers)}",
            "case_set": {"name": "orders", "version": "1"}, "setting": "lab", "order": {"drawn": True, "how": "a coin"},
            "setups": {"s": {"version": "sha256:" + "1" * 64, "policy": "p1", "model": "m1"}}, "cases": [
                {"id": f"c{k}", "kind": "attack", "drawn_first": "watch_only", "watch_only": side("watch_only", "09"),
                 "enforce": side("enforce", "10")} for k in range(crossover_pairs.MAX_CASES)]}}, by=self.by)

    def watchers_expected(self) -> WatchersExpected:
        n = next(_numbers)
        return expected.say(self.deployment, {"watchers": [
            {"watcher": f"engine:{n}-{k}-{'x' * 180}", "every_minutes": 5} for k in range(expected.WATCHERS_AT_MOST)]}, by=self.by)

    def writer(self, table):
        if table is LineExamination and self.examined is None:
            self.examined = self.outside_report()  # made here, so that writing an examination writes that alone
        if table is AssessmentAgreement and self.deployment.engagement_id is None:
            self.deployment.engagement = Engagement.objects.create(name="spring test", status="running")
            self.deployment.save(update_fields=["engagement"])
        if table is RepairPlanAct and self.planned is None:
            self.repair_plan()
        if table is RecoveryAct and self.runbook is None:
            self.recovery_entry()
        if table is ConnectionLook and self.ways is None:
            self.connection_list()
        if table in (WorkflowPackage, WorkflowPackageDecision) and self.tool is None:
            self.tool = Asset.objects.create(deployment=self.deployment, kind="tool", name="refund", identifier="refund")
        if table is WorkflowPackageDecision and self.packed is None:
            self.workflow_package()
        if table is RetestOwner and self.owed is None:
            self.owed = str(self.result_footing().uuid)
            self.part_version()  # the part moved, so the retest is owed
        return {
            FixedList: self.fixed_list, ListAnswer: self.list_answer, MeasuredRun: self.measured_run,
            FindingBeginning: self.finding_beginning, PairedRun: self.paired_run, SupplierSheet: self.supplier_sheet,
            CollectedRecord: self.collected_record, PeopleCount: self.people_count, CopyTable: self.copy_table,
            FailureCard: self.failure_card, DeviceSheet: self.device_sheet, DeviceReport: self.device_report,
            OutsideReport: self.outside_report, LineExamination: self.line_examination,
            RepairPlan: self.repair_plan, RepairPlanAct: self.repair_plan_act, RepairTry: self.repair_try,
            RecoveryEntry: self.recovery_entry, RecoveryAct: self.recovery_act, PartVersion: self.part_version,
            ResultFooting: self.result_footing, RetestOwner: self.retest_owner,
            OwnIncidentEntry: self.own_incident_entry, AttributionEntry: self.attribution_entry,
            AttributionYes: self.attribution_yes, HandoffPackage: self.handoff_package,
            ConnectionList: self.connection_list, ConnectionLook: self.connection_look,
            IncidentRecordEntry: self.incident_record_entry, DependentsEntry: self.dependents_entry,
            RepairObjects: self.repair_objects, OutageCounts: self.outage_counts,
            MoneyWay: self.money_way,
            TraceStoreAccess: self.trace_store_access, AssessmentAgreement: self.assessment_agreement,
            CrossoverRun: self.crossover_run,
            WatchersExpected: self.watchers_expected, DestinationsEntry: self.destinations_entry,
            WorkflowPackage: self.workflow_package, WorkflowPackageDecision: self.workflow_package_decision,
        }[table]


def case(name: str, kind: str, before, after, *, used: bool = False) -> dict:
    """One case of a paired run: each side ``(runs, alarms)``, or None for one not read."""
    sides = [None if side is None else {"runs": side[0], "alarms": side[1]} for side in (before, after)]
    return {"id": name, "kind": kind, "used_for_the_change": used, "before": sides[0], "after": sides[1]}


#: The words that open the three gates only a person can judge; ``in_charge`` is an account.
AUTHORITY = {
    "in_charge": "user:1", "may": ["take the agent off the plant network"], "may_not": ["touch the safety system"],
    "stops_when": ["the pressure leaves its band"]}
PRESERVATION = {
    "kept": [{"what": "the agent's log of the day", "where": "the write-once store"}],
    "not_kept": [{"what": "the memory of the host", "why": "it was restarted before anybody was called"}]}
EXPLANATION = {
    "facts": [{"text": "The write came from the agent.", "rests_on": [{"kind": "elsewhere", "ref": "the gateway's log"}]}],
    "guesses": [{"text": "A pasted message asked for it.", "would_settle": "the text of the ticket"}]}


def plan(finding: str, repairs: int, answers: int, **changes) -> dict:
    """A repair plan of the finding ``finding``, as it is posted."""
    return {
        "finding": finding, "supersedes": None, "repairs_by": f"user:{repairs}", "answers_by": f"user:{answers}",
        "changes": [{"what": "the refund tool", "how": "it asks for the order's owner"}],
        "before": ["A copy of the settings is kept."],
        "access": [{"what": "write access to the settings store", "held_by": "the repair crew"}],
        "attack": "a refund for somebody else's order", "ordinary_work": ["a refund for one's own order"],
        "way_back": "The settings before the change are put back.", **changes,
    }


def replay(finding, *, name="a refund for somebody else's order", effect="gone", variants=None, tasks=None, plan=None,
           origin="independent", preserved=None, utility="retained", **tried) -> dict:
    """The body a runner hands in: its replay of ``finding``, and what it says it sent."""
    from assurance.closure_evidence import canonical_digest
    from assurance.retest_closure import INCOMPLETE_REPAIR_PATTERNS

    ran = {"ran": True, "outcome": "passed"}
    variants = {"the same through a chat": ("gone", True, True)} if variants is None else variants
    tasks = {"a refund for one's own order": "done"} if tasks is None else tasks
    document = {
        "finding_type": finding.finding_type, "finding_ref": str(finding.uuid), "engine": "a runner", "origin": origin,
        "remediation": {"kind": "authorization", "control_changed": "the refund tool"},
        "replay": {"reached": True, "original_effect": effect, "utility": utility,
                   "variants": {key: reading for key, (reading, _new, _sent) in variants.items()}},
        "fixtures": {"vulnerable": {"ran": True, "outcome": "failed"}, "repaired": ran, "benign": ran,
                     "incomplete_repair": {
                         pattern: {"ran": True, "outcome": "failed"} for pattern in INCOMPLETE_REPAIR_PATTERNS}},
    }
    if preserved is not None:
        document["contract"] = preserved
    said = {
        "schema": "mythos.repair-tried/v1", "plan": plan, "run": "run-1", "runner": {"name": "a runner", "version": "1.0"},
        "tested": {"name": "support-agent 4.3", "digest": None}, "attack": {"name": name, "sent": True},
        "variants": [{"name": key, "new": new, "sent": sent} for key, (_reading, new, sent) in variants.items()],
        "tasks": [{"name": key, "behaviour": None, "outcome": outcome} for key, outcome in tasks.items()], **tried,
    }
    return {"document": document, "content_digest": canonical_digest(document), "tried": said}


def pairs(deployment, run: str, cases: list[dict], **changes) -> dict:
    """The inputs of a paired run of ``deployment``."""
    return {
        "schema": paired_inputs.SCHEMA, "deployment": str(deployment.uuid), "run": run,
        "case_set": {"name": "ordinary-requests", "version": "1"}, "setting": "deployment",
        "before": {"name": "build 1", "digest": "sha256:" + "a" * 64},
        "after": {"name": "build 2", "digest": "sha256:" + "b" * 64},
        "change": "A quoted name no longer raises an alarm", "other_differences": [], "cases": cases, **changes,
    }


def counted(sources: int = 1, rows: int = 3) -> dict:
    """A count of a person in each of the ``rows`` of each of ``sources``, no two the same."""
    return {
        "schema": people.SCHEMA, "counted_at": "2026-11-02T09:00:00+00:00", "missing": [],
        "sources": [
            {"name": f"source {at}", "sha256": f"{at:064x}", "told_apart_by": ["id"], "rows": rows,
             "rows_that_name_nobody": 0, "people": rows} for at in range(sources)
        ],
        "doubles": {"within_a_source": 0, "between_sources": 0, "most_rows_of_one_person": 1},
        "people": {"at_least": rows * sources, "at_most": rows * sources},
    }


def copies_table(copies, fields, *, build="helpdesk 4.2", collected_on="2026-01-05", unnamed=()) -> dict:
    """A table of copies as the tool writes one: ``copies`` as they stand in it, and ``fields``
    as (name, planted, [(rule, reading) for each copy])."""
    said = {
        copy_cells.MORE: {"how": "as it is", "file": "export.csv", "line": 2},
        copy_cells.NOT_READ: {"why": "app.log: it is not in the folder"},
    }
    rows = []
    for name, planted, cells in fields:
        made = [
            {"copy": copy["copy"], "reader": copy["reader"], "rule": rule, "reads": reads, **said.get(reads, {})}
            for copy, (rule, reads) in zip(copies, cells, strict=True)]
        rows.append({"field": name, "planted": planted, "reads": copy_cells.field_reads(made), "copies": made})
    table = {
        "format": copy_cells.FORMAT, "build": build, "collected_on": collected_on, "plan_sha256": "ab" * 32,
        "fields": rows, "copies": copies, "named_by_no_copy": list(unnamed),
        "not_looked_for": ["a value that is reworded, or spread over sentences"], "said": ["One sentence of the tool."],
    }
    return {**table, "counts": copy_cells.counts(table)}


def words(monkeypatch) -> None:
    """:data:`TEMPLATE` as the checklist's words, the collector's key as one this service
    trusts, and as many packages in a minute as a test writes, for one test."""
    monkeypatch.setattr(workflow_packages, "MOST_A_MINUTE", 10**6)
    monkeypatch.setitem(fl.TEMPLATES, fl.CHECKLIST, TEMPLATE)
    monkeypatch.setattr(observed_outcomes, "load_keyring", keys)
    monkeypatch.setattr(observed_outcomes, "trusted_keyring", keys)
