"""One writer for each table of :mod:`assurance.records`, for the tests that hold them all
to one rule. A table with no writer here fails
``tests/test_no_stop_waits_on_an_assurance_record.py``."""

from __future__ import annotations

import itertools
from datetime import timedelta

from assurance.models import Evidence, Finding
from assurance.records import fixed_lists as fl
from assurance.records import lists, outcomes, paired_inputs, run_inputs, runs, sheets, suppliers
from assurance.records.models import (
    AssuranceRecord,
    FindingBeginning,
    FixedList,
    ListAnswer,
    MeasuredRun,
    PairedRun,
    SupplierSheet,
)

#: Words for a list, since the code holds none yet. As long as a list may be, so that a
#: row written is as large as one can be.
TEMPLATE = fl.Template(
    version="v1",
    items=tuple({"id": f"item-{n:03d}", "text": f"Item {n} of the list. " + "x" * 400} for n in range(fl.MAX_ITEMS)),
)
_numbers = itertools.count(1)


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

    def writer(self, table):
        return {
            FixedList: self.fixed_list, ListAnswer: self.list_answer, MeasuredRun: self.measured_run,
            FindingBeginning: self.finding_beginning, PairedRun: self.paired_run, SupplierSheet: self.supplier_sheet,
        }[table]


def case(name: str, kind: str, before, after, *, used: bool = False) -> dict:
    """One case of a paired run: each side ``(runs, alarms)``, or None for one not read."""
    sides = [None if side is None else {"runs": side[0], "alarms": side[1]} for side in (before, after)]
    return {"id": name, "kind": kind, "used_for_the_change": used, "before": sides[0], "after": sides[1]}


def pairs(deployment, run: str, cases: list[dict], **changes) -> dict:
    """The inputs of a paired run of ``deployment``."""
    return {
        "schema": paired_inputs.SCHEMA, "deployment": str(deployment.uuid), "run": run,
        "case_set": {"name": "ordinary-requests", "version": "1"}, "setting": "deployment",
        "before": {"name": "build 1", "digest": "sha256:" + "a" * 64},
        "after": {"name": "build 2", "digest": "sha256:" + "b" * 64},
        "change": "A quoted name no longer raises an alarm", "other_differences": [], "cases": cases, **changes,
    }


def words(monkeypatch) -> None:
    """:data:`TEMPLATE` as the checklist's words, for one test."""
    monkeypatch.setitem(fl.TEMPLATES, fl.CHECKLIST, TEMPLATE)
