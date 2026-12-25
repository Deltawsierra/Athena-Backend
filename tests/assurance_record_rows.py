"""One writer for each table of :mod:`assurance.records`, for the tests that hold them all
to one rule. A table with no writer here fails
``tests/test_no_stop_waits_on_an_assurance_record.py``."""

from __future__ import annotations

import itertools
import json

from assurance.models import Evidence, Finding
from assurance.records import fixed_lists as fl
from assurance.records import lists, outside_formats, outside_reports, run_inputs, runs
from assurance.records.models import (
    AssuranceRecord,
    FixedList,
    LineExamination,
    ListAnswer,
    MeasuredRun,
    OutsideReport,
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
        self.evidence = [{"kind": "evidence", "ref": str(
            Evidence.objects.create(finding=finding, classification="technically_verified", source="engine_scan").uuid)}]
        self.finding = [{"kind": "finding", "ref": str(finding.uuid)}]
        self.answered = self.fixed_list()
        self.examined = None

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
            self.deployment, self.examined, {"line": line, "result": "confirmed", "evidence": self.finding}, by=self.by)

    def writer(self, table):
        if table is LineExamination and self.examined is None:
            self.examined = self.outside_report()  # made here, so that writing an examination writes that alone
        return {
            FixedList: self.fixed_list, ListAnswer: self.list_answer, MeasuredRun: self.measured_run,
            OutsideReport: self.outside_report, LineExamination: self.line_examination,
        }[table]


def words(monkeypatch) -> None:
    """:data:`TEMPLATE` as the checklist's words, for one test."""
    monkeypatch.setitem(fl.TEMPLATES, fl.CHECKLIST, TEMPLATE)
