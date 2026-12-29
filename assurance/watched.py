"""Until when each kind of record about a deployment arrived.

A report is read against what was looked at. :mod:`assurance.coverage` answers that for a
deployment's parts and for the checks a scan runs. It does not answer it for activity: if
the records of who signed in stop on a Tuesday, nothing here looked different on the
Wednesday, and everything that was seen before still reads well.

:func:`watched` says, for each kind of record this service takes in, whether one ever
arrived, when the last one did, and what instant that one is about. It JUDGES NOTHING. How
often a kind should arrive is a person's to say (:mod:`assurance.watching.expected`), and a
silence is held against that in :mod:`assurance.watching.last_hours` and not here: a kind that
is old is shown to be old and is not called a gap. A quiet week and a collector that died
look the same from here, and :data:`QUIET` says so beside every row.

What counts as arrived
----------------------
Only a record this service wrote from something it checked when it came: a signed outcome,
a signed record, a run it read from the engine itself. An outcome a person typed in says
that something was done and shows no record of it, so it moves no row here and is counted
apart (``typed_outcomes``). Two instants are given and never mixed: ``last_arrived_at`` by
this service's clock, and ``last_about``, the instant the record itself names. A batch that
comes a week late arrived today and is about last week.

The first row is the one a stop depends on: whether the engines still ask this service for
their commands (``engine_listens``). An engine that no longer asks does not receive a pause
either. It is about every engine that polls this service, not about one deployment, because
no record ties the two; and where this service keeps no record of the polls it is ``cannot
be told``.

Reads only. It writes nothing, takes no lock, and no stop imports it
(``tests/test_each_kind_of_record_says_until_when_it_arrived.py``).
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from django.apps import apps
from django.db import DatabaseError
from django.db.models import Count, Max, Min
from django.utils import timezone

from . import composition

ARRIVED = "arrived"
NEVER_ARRIVED = "never_arrived"
CANNOT_BE_TOLD = "cannot_be_told"
STANDINGS: tuple[str, ...] = (ARRIVED, NEVER_ARRIVED, CANNOT_BE_TOLD)

#: What silence means here, said with every answer.
QUIET = (
    "A kind with no new record is one of two things: nothing happened, or nobody was looking. "
    "Nothing here can tell them apart, so an old instant is shown and is not judged."
)
#: Beside the row of the engines, for whoever would send a stop through this service.
STOP_ELSEWHERE = (
    "A pause, a stand-down or a terminate reaches an engine when that engine next asks for its "
    "commands. If one has stopped asking, stop it on its own machine."
)
NO_RECORD_OF_POLLS = "this service keeps no record of when an engine last asked for its commands"

#: One reading of a kind: how many records, the last one's arrival, and what it is about.
Reading = tuple[int | None, datetime | None, datetime | None]


def _signed_outcomes(*engines: str) -> Callable[[object], Reading]:
    """The outcomes these signers' keys signed: ``outcome_id`` is written only from an
    envelope that verified when it came (:mod:`assurance.observed_outcomes`)."""

    def read(deployment) -> Reading:
        rows = deployment.chain_outcomes.filter(outcome_id__isnull=False, observer_engine__in=engines)
        got = rows.order_by().aggregate(n=Count("id"), came=Max("created_at"), about=Max("observed_at"))
        return got["n"], got["came"], got["about"]

    return read


def _rows(model: str, arrived: str, about: str, path: str = "deployment", **only) -> Callable[[object], Reading]:
    """The rows of one of this app's models, by the columns that hold its two instants."""

    def read(deployment) -> Reading:
        rows = apps.get_model("assurance", model).objects.filter(**{path: deployment}, **only)
        got = rows.order_by().aggregate(n=Count("id"), came=Max(arrived), about=Max(about))
        return got["n"], got["came"], got["about"]

    return read


def _carried_out(deployment) -> Reading:
    """Effects a provider was seen to complete, and what a provider answered later about one
    whose end was not known: both say that an action really left."""
    seen = _signed_outcomes("achilles-effect")(deployment)
    read_back = _rows("EffectReconciliationReceipt", "recorded_at", "read_at")(deployment)
    return seen[0] + read_back[0], _later(seen[1], read_back[1]), _later(seen[2], read_back[2])


def _site_scan(deployment) -> Reading:
    """The last scan that ran to its end, and the last one that said which checks it ran.
    How many there were is kept nowhere by deployment, so no number is given."""
    last = _later(deployment.last_complete_scan_at, deployment.check_coverage_at)
    return None, last, last


def _later(one: datetime | None, other: datetime | None) -> datetime | None:
    return max((at for at in (one, other) if at is not None), default=None)


#: Every kind of record about one deployment that this service takes in: its word, what it
#: is in plain words, and how it is read.
KINDS: tuple[tuple[str, str, Callable[[object], Reading]], ...] = (
    ("gate_decision", "what the action gate decided about an agent's action", _signed_outcomes("achilles")),
    ("carried_out_action", "actions a provider was seen to carry out", _carried_out),
    ("sign_in", "who signed in, and as whom",
     _rows("IdentityEvidence", "recorded_at", "observed_at", kind=composition.EVIDENCE_AUTHENTICATION)),
    ("right_given", "which rights somebody passed on to an agent",
     _rows("IdentityEvidence", "recorded_at", "observed_at", kind=composition.EVIDENCE_DELEGATION)),
    ("site_scan", "scans of the deployment's sites", _site_scan),
    ("assistant_test", "tests of its assistants", _rows("AchillesScanResult", "recorded_at", "observed_at")),
    ("retest", "retests of its findings",
     _rows("RetestCheck", "collected_at", "engine_checked_at", path="finding__deployment")),
)


def _row(kind: str, says: str, read: Callable[[object], Reading], deployment) -> dict:
    row = {"kind": kind, "says": says, "standing": CANNOT_BE_TOLD, "records": None,
           "last_arrived_at": None, "last_about": None, "why": ""}
    try:
        records, came, about = read(deployment)
    except DatabaseError as exc:
        # Not "never arrived": the table was not read, and that is what is said.
        return {**row, "why": f"its records could not be read ({type(exc).__name__})"}
    row.update(records=records, last_arrived_at=_iso(came), last_about=_iso(about))
    row["standing"] = ARRIVED if came is not None else NEVER_ARRIVED
    return row


def _engines() -> dict:
    """Whether the engines still ask for their commands: how many ever did, and when the one
    that has been silent longest last asked. The engines are not named here."""
    row = {"kind": "engine_listens", "says": "engines asking this service for their commands",
           "standing": CANNOT_BE_TOLD, "engines": None, "last_asked_at": None,
           "longest_silent_since": None, "why": NO_RECORD_OF_POLLS, "note": STOP_ELSEWHERE}
    try:
        polls = apps.get_model("pentest", "PollingEngine").objects
    except LookupError:
        return row
    try:
        got = polls.order_by().aggregate(n=Count("pk"), last=Max("last_polled_at"), silent=Min("last_polled_at"))
    except DatabaseError as exc:
        return {**row, "why": f"the record of the polls could not be read ({type(exc).__name__})"}
    return {**row, "standing": ARRIVED if got["n"] else NEVER_ARRIVED, "engines": got["n"],
            "last_asked_at": _iso(got["last"]), "longest_silent_since": _iso(got["silent"]), "why": ""}


def _iso(at: datetime | None) -> str | None:
    return at.isoformat() if at is not None else None


def _expected(deployment) -> tuple[list | None, str]:
    """What a person last said should be heard of ``deployment``, as it was said."""
    try:
        rows = apps.get_model("assurance", "WatchersExpected").objects.filter(deployment_id=deployment.pk)
        said = rows.order_by("-id").values_list("watchers", flat=True).first()
    except DatabaseError as exc:
        return None, f"what should arrive could not be read ({type(exc).__name__}), so nothing here is called missing"
    if said is None:
        return None, ("nobody has written down which kinds have to arrive, or how often, so nothing "
                      "here is called complete or missing")
    return said, "what a person said should be heard; the last hours of the deployment hold the silences against it, this does not"


def watched(deployment, *, engines: bool) -> dict:
    """Until when each kind of record about ``deployment`` arrived, read now. ``engines``:
    whether the reader may see the row about every engine this service serves; where they may
    not, the row is left out and that is said."""
    try:
        typed = deployment.chain_outcomes.filter(outcome_id__isnull=True).count()
    except DatabaseError:
        typed = None
    expected, expected_note = _expected(deployment)
    return {
        "deployment": str(deployment.uuid),
        "read_at": timezone.now().isoformat(),
        "engine_listens": _engines() if engines else None,
        "engine_listens_left_out": "" if engines else "shown to an admin or an analyst only",
        "kinds": [_row(kind, says, read, deployment) for kind, says, read in KINDS],
        "typed_outcomes": typed,
        "typed_outcomes_note": "outcomes a person entered by hand: they say that something was done, "
                               "and no record that came here shows it, so they move no row above",
        "expected": expected,
        "expected_note": expected_note,
        "note": QUIET,
    }
