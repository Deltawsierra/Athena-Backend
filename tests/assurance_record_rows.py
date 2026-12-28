"""One writer for each table of :mod:`assurance.records`, for the tests that hold them all
to one rule. A table with no writer here fails
``tests/test_no_stop_waits_on_an_assurance_record.py``."""

from __future__ import annotations

import itertools

from accounts.models import CustomUser
from assurance.models import Evidence, Finding
from assurance.records import fixed_lists as fl
from assurance.records import failure_cards, lists, run_inputs, runs
from assurance.records.models import AssuranceRecord, FailureCard, FixedList, ListAnswer, MeasuredRun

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
        self.finding, self.card = finding, None
        self.owners = [
            CustomUser.objects.create_user(f"owner-{next(_numbers)}", password=None, role="analyst") for _ in range(2)]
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

    def writer(self, table):
        return {
            FixedList: self.fixed_list, ListAnswer: self.list_answer, MeasuredRun: self.measured_run,
            FailureCard: self.failure_card,
        }[table]


def words(monkeypatch) -> None:
    """:data:`TEMPLATE` as the checklist's words, for one test."""
    monkeypatch.setitem(fl.TEMPLATES, fl.CHECKLIST, TEMPLATE)
