"""One writer for each table of :mod:`assurance.records`, for the tests that hold them all
to one rule. A table with no writer here fails
``tests/test_no_stop_waits_on_an_assurance_record.py``."""

from __future__ import annotations

import itertools

from assurance.models import Evidence, Finding
from assurance.records import fixed_lists as fl
from assurance.records import copy_cells, copy_tables, lists, run_inputs, runs
from assurance.records.models import AssuranceRecord, CopyTable, FixedList, ListAnswer, MeasuredRun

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

    def copy_table(self) -> CopyTable:
        """A table about as large as a body may be."""
        copies = [{"copy": f"copy {n}", "reader": "owner", "read": True, "files": [{"file": f"{n}.txt"}]} for n in range(20)]
        return copy_tables.record(self.deployment, copies_table(copies, [
            (f"field {n}", True, [("shown", copy_cells.AS_RULED)] * 20) for n in range(20)
        ], build=f"build {next(_numbers)}"), by=self.by)

    def writer(self, table):
        return {
            FixedList: self.fixed_list, ListAnswer: self.list_answer, MeasuredRun: self.measured_run,
            CopyTable: self.copy_table,
        }[table]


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
    """:data:`TEMPLATE` as the checklist's words, for one test."""
    monkeypatch.setitem(fl.TEMPLATES, fl.CHECKLIST, TEMPLATE)
