"""One writer for each table of :mod:`assurance.records`, for the tests that hold them all
to one rule. A table with no writer here fails
``tests/test_no_stop_waits_on_an_assurance_record.py``."""

from __future__ import annotations

import itertools

from assurance.models import Evidence, Finding
from assurance.records import fixed_lists as fl
from assurance.records import devices, equipment, lists, run_inputs, runs, sheets, suppliers
from assurance.records.models import (
    AssuranceRecord, DeviceReport, DeviceSheet, FixedList, ListAnswer, MeasuredRun, SupplierSheet)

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
        self.device = self.device_sheet()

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

    def supplier_sheet(self) -> SupplierSheet:
        """A sheet with as many copies, and fields in each, as one may name."""
        fields = [f"field_{n}" for n in range(suppliers.MAX_FIELDS)]
        copies = [{"id": f"copy-{n}", "what": "x" * suppliers.MAX_TEXT, "fields": fields} for n in range(suppliers.MAX_COPIES)]
        return sheets.record(
            self.deployment, {"key": f"supplier-{next(_numbers)}", "supplier": "Example", "copies": copies}, by=self.by)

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

    def writer(self, table):
        return {FixedList: self.fixed_list, ListAnswer: self.list_answer, MeasuredRun: self.measured_run,
                SupplierSheet: self.supplier_sheet, DeviceSheet: self.device_sheet,
                DeviceReport: self.device_report}[table]


def words(monkeypatch) -> None:
    """:data:`TEMPLATE` as the checklist's words, for one test."""
    monkeypatch.setitem(fl.TEMPLATES, fl.CHECKLIST, TEMPLATE)
