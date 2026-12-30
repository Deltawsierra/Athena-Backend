"""Whom Athena may learn from, by the box ``learning`` of the recorded contracts.

**What is learned, and where it serves.** Two things, each asked here before anything counts:

- *The engine's counts and places* (how often a kind of finding worked, and where one was confirmed). The engine keeps
  them for the one customer name this service's key has there (``SCAN_PERMISSIONS_CUSTOMER``), so what one customer's
  scan shows moves the order, the severity and the rate of **every** customer tested from here.
  :func:`of_a_scan` answers for one launch; the answer goes to the engine in the launch's signed set.
- *The lessons of handovers* (:mod:`assurance.handovers.lessons`), counted across customers. :func:`teaching` names
  the customers whose tries may count.

**The rule.** Only a contract in force that holds the box lets a customer's results teach others, and only once
:data:`LEAST_CUSTOMERS` hold it. Where no contract at all is recorded here nothing is known of any customer, and the
engine goes on as before; the page says so. A table that cannot be read raises, and whoever asks reads that as no.

It takes nothing away that was learned before (:data:`LEARNED_BEFORE`), writes nothing, and no stop asks here.
"""

from __future__ import annotations

from datetime import datetime

from . import standing, words
from .models import ContractRecord
from .standing import Answer

BOX = "learning"
#: The core's number for lessons across customers (``mythos_core.handover.LEAST_CUSTOMERS``), held equal by a test.
LEAST_CUSTOMERS = 3
NO_CONTRACT = "No contract recorded"
LEARNED_BEFORE = (
    "Nothing new is learned from this customer. What was learned before stays until an operator ends it at the engine, "
    "at once and for everybody it serves: POST /api/memory/learning/freeze."
)


def teaching(*, at: datetime | None = None, recorded_before: datetime | None = None) -> frozenset[str]:
    """The customers, in lower case, whose contract in force holds the box: now, or ``at`` a moment by what was
    ``recorded_before`` it."""
    return frozenset(
        one.row.customer.casefold() for one in standing.records(at=at, recorded_before=recorded_before)
        if one.in_force and words.is_given(one.boxes[BOX]))


def of_a_scan(host: str | None) -> Answer:
    """Whether what a scan of ``host`` shows may be learned from."""
    if not ContractRecord.objects.exists():
        return Answer(True, NO_CONTRACT)
    said = standing.holds(BOX, host)
    if not said.on:
        return said
    recorded = set(ContractRecord.objects.filter(kind=ContractRecord.AGREED).values_list("customer", flat=True))
    its_own = {one.row.customer for one in standing.records(host=host)}
    allow = len(teaching())
    if recorded - its_own and allow < LEAST_CUSTOMERS:
        return Answer(False, f"What is learned here serves every customer, and {allow} of the {LEAST_CUSTOMERS} it takes allow it")
    return said


def says() -> str:
    """The state of it, for the page."""
    if not ContractRecord.objects.exists():
        return f"{NO_CONTRACT}, so Athena learns from every test as it did before."
    recorded = ContractRecord.objects.filter(kind=ContractRecord.AGREED).values("customer").distinct().count()
    allow = len(teaching())
    if not allow:
        state = "No recorded customer allows it now, so nothing new is learned"
    elif recorded == 1:
        state = "The one recorded customer allows it, and Athena learns from the tests of that one alone"
    else:
        of = f"{allow} of {recorded} recorded customers allow{'s' if allow == 1 else ''} it"
        state = f"{of}, and Athena learns from their tests alone" if allow >= LEAST_CUSTOMERS else (
            f"{of}. What is learned serves every customer tested from here, so it takes {LEAST_CUSTOMERS}, and nothing new "
            "is learned now")
    return f"{state}. A system with no contract recorded teaches nothing."
