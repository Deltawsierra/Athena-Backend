"""One writer for each table of :mod:`assurance.records`, for the tests that hold them all
to one rule. A table with no writer here fails
``tests/test_no_stop_waits_on_an_assurance_record.py``."""

from __future__ import annotations

import itertools

from django.utils import timezone

from assurance.models import Evidence, Finding
from assurance.records import fixed_lists as fl
from assurance.records import lists, people, run_inputs, runs
from assurance.records.models import AssuranceRecord, FixedList, ListAnswer, MeasuredRun, PeopleCount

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
        self.incident, self.last_count = str(finding.uuid), None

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

    def writer(self, table):
        return {
            FixedList: self.fixed_list, ListAnswer: self.list_answer, MeasuredRun: self.measured_run,
            PeopleCount: self.people_count,
        }[table]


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


def words(monkeypatch) -> None:
    """:data:`TEMPLATE` as the checklist's words, for one test."""
    monkeypatch.setitem(fl.TEMPLATES, fl.CHECKLIST, TEMPLATE)
