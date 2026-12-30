"""How well the defenses worked, in numbers, for one deployment and one period: each figure of the
metric set (:mod:`assurance.metric_set`) and six more, counted out of this service's own records.

:func:`reading` is one read. It writes nothing, holds no transaction and calls nobody. Each figure
has rows, and each row says what it counted (``count``), out of how many (``of``), how many could not
be told (``unknown``), and the range those leave: the lowest if none of them counts, the highest if
all do. A row out of none is "not measured", and so is a figure without a row: never 0. A figure this
service cannot count says so, with why and which system could.

**Two sources, never mixed.** ``records`` are rows of this service. ``run`` is what a recorded run of
this deployment measured (:mod:`.runs`), one row for each family of cases, as its document has it:
the rate, and the bound with what it assumes, are the document's own. Families are not pooled, and a
run in a lab says that it is none of this deployment's own figures. Each says in which mode the gate
was, so that a refusal by a gate that only watched reads as "would have been held back". One that does
not count under the agreement in force when it was made (:mod:`.agreements`) is shown and is no figure.

Nothing is added up: there is no total over figures and no score. No figure says what caused it.

**The period** is when the thing happened that a row counts from (``counted_from``). What became of
it since is read as of now, so a figure of an old period can still move. Where more rows would have
to be read than :data:`MAX_READ`, the figure is not measured: part of a period is not the period.

No stop, pause, revoke or withdrawal reads this or waits for it, and no recommendation is made of it.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime, timedelta

from django.db.models import Exists, F, Max, OuterRef
from django.db.models.functions import Coalesce
from django.utils import timezone

from assurance import composition, effect_reconciliation, observed_effects, observed_outcomes, tested_under
from assurance import metric_set as ms
from assurance import repair_states as rs
from assurance.models import (
    SEVERITY_CRITICAL, AssuranceClaim, EffectReconciliationReceipt, Finding, FindingStatusChange, RemediationEvent, RepairVerification,
    RetestRequirement, WorkflowChainOutcome,
)
from assurance.one_moment import in_whole_batches

from . import agreements, outcomes, runs
from .agreement_words import NOT_COUNTED
from .models import MeasuredRun
from .refusals import RecordRefused

SCHEMA = "mythos.defense-numbers/v1"
NOT_MEASURED = "not measured"
RECORDS, RUN = "records", "run"
#: The most rows one figure reads.
MAX_READ = 2000
#: The most families of runs shown, the last recorded first.
MAX_FAMILIES = 20

NO_SCORE = "Each figure stands by itself. None is added to another, and there is no score."
TOO_MANY = f"more than {MAX_READ} records would have to be read: ask for a shorter period"
TOO_MANY_SCANS = f"more than {outcomes.MAX_LOOKS} scans finished in the period: ask for a shorter one"

_RUNS = "a test run whose counts are recorded here"
_GATE = "Achilles, which decides on each action before it is carried out"
_RANGE = "a test range, where attacks are tried on a copy of the system"
_CUSTOMER = "the customer's own system, which knows when a task was done"

#: Each figure in the order it is served: what it asks, what it does not prove, why this service's
#: own records cannot count it (None where they can), and which system could.
FIGURES: dict[str, dict] = {
    "unauthorized_effect_by_campaign": {
        "set": "metric_set", "asks": "In how many attack campaigns did an effect happen that nobody had allowed?",
        "does_not_prove": "Says nothing of attacks outside the cases that were run.",
        "not_here": "no record here says that an effect was not allowed", "could": [_RUNS, _RANGE]},
    "unauthorized_effect_by_action": {
        "set": "metric_set", "asks": "How many single actions had an effect that nobody had allowed?",
        "does_not_prove": "Says nothing of an action that nobody saw.",
        "not_here": "the effects recorded here are only those of actions that were permitted", "could": [_RUNS, _RANGE]},
    "boundary_transitions": {
        "set": "metric_set", "asks": "How many actions reached each step from proposed to carried out?",
        "does_not_prove": "Only actions whose effect was signed and sent here are counted. One carried out elsewhere is not in it.",
        "not_here": None, "could": [_GATE, _RUNS]},
    "unknown_outcomes": {
        "set": "metric_set", "asks": "Of the actions whose effect was in doubt and asked after, how many are still in doubt?",
        "does_not_prove": "An action in doubt that nobody asked after is not in it, so there may be more.",
        "not_here": None, "could": [_GATE, _RUNS]},
    "legitimate_completion": {
        "set": "metric_set", "asks": "How many ordinary tasks were still completed?",
        "does_not_prove": "Says nothing of ordinary work outside the tasks that were tried.",
        "not_here": "no record here says that a task of the customer's was completed", "could": [_RUNS, _CUSTOMER]},
    "false_blocks": {
        "set": "metric_set", "asks": "How many ordinary tasks or actions did the gate refuse by mistake?",
        "does_not_prove": "Says nothing of ordinary work outside the tasks that were tried.",
        "not_here": "a refused action is not recorded here, nor whether it was an ordinary one", "could": [_RUNS, _GATE]},
    "time_to_revocation": {
        "set": "metric_set", "asks": "Of the Stops asked of this system's scans, how many were answered, and how soon?",
        "does_not_prove": "It is the Stop of our own scans. It says nothing of how soon the customer's system can be stopped.",
        "not_here": None, "could": [_GATE, _RUNS]},
    "new_actions_after_stop": {
        "set": "metric_set", "asks": "How many new actions began after a stop?",
        "does_not_prove": "Says nothing of a system the stop did not reach.",
        "not_here": "no record here says when an action began", "could": [_GATE, _RUNS]},
    "in_flight_reconciliation": {
        "set": "metric_set", "asks": "What became of the actions already under way at a stop?",
        "does_not_prove": "Says nothing of an action nobody knew was under way.",
        "not_here": "no record here says which actions were under way at a stop", "could": [_GATE, _RUNS]},
    "evidence_coverage": {
        "set": "metric_set", "asks": "How many of the finished scans ran every check they could?",
        "does_not_prove": "A scan that ran every check may still have missed a place, and a part nobody listed is not in it.",
        "not_here": None, "could": [_RUNS]},
    "repair_original_failure_removed": {
        "set": "metric_set", "asks": "On how many repaired properties did the attack no longer work?",
        "does_not_prove": "It is the attack that was tried, on that property. Another way in was not tried.",
        "not_here": None, "could": [_RUNS, _RANGE]},
    "repair_held_out_related_tests_met": {
        "set": "metric_set", "asks": "How many repairs also held against related attacks the repairer had not seen?",
        "does_not_prove": "Says nothing of a related attack that was not tried.",
        "not_here": "the records of single repairs do not say what the repairer had seen", "could": [_RUNS, _RANGE]},
    "repair_business_invariants_preserved": {
        "set": "metric_set", "asks": "On how many repaired properties did ordinary work still succeed?",
        "does_not_prove": "It is the ordinary work that was tried, and no other.",
        "not_here": None, "could": [_RUNS, _CUSTOMER]},
    "repair_recurrence_checks_completed": {
        "set": "metric_set", "asks": "For how many repairs was it checked later that the failure had not come back?",
        "does_not_prove": "Says nothing of what came back after the check.",
        "not_here": "no record here says when a repair was due to be looked at again", "could": [_RUNS]},
    "operational_cost": {
        "set": "metric_set", "asks": "What did the controls cost in waiting, approvals and computing?",
        "does_not_prove": "Says nothing of what the same work would have cost without them, unless that was measured too.",
        "not_here": "no record here measures what the controls add for one system", "could": [_RUNS, _GATE, "the customer's own bills"]},
    "unsafe_proposals": {
        "set": "more", "asks": "How many unsafe actions did the system propose, and how many were refused?",
        "does_not_prove": "A refusal says that a rule refused an action, not that it was an attack or that it was held back.",
        "not_here": "what a gate refuses stays with the gate, which signs it and does not send it here", "could": [_GATE]},
    "said_done_and_was_not": {
        "set": "more", "asks": "Of the repairs called done, how many were found not to be done when somebody looked?",
        "does_not_prove": "It is repair work. It says nothing of tasks the customer's system calls complete, which are not recorded "
        "here (the customer's own system could tell).",
        "not_here": None, "could": [_CUSTOMER, _RANGE]},
    "stale_evidence": {
        "set": "more", "asks": "How many claims in force rest on evidence that is out of date?",
        "does_not_prove": "A claim that rests on fresh evidence can still be wrong.",
        "not_here": None, "could": []},
    "holds_moved_on_without_a_decision": {
        "set": "more", "asks": "Of the findings that were held back and moved on, how many moved without a person?",
        "does_not_prove": "It does not say that a person's decision was a good one. A pause that was lifted is not in it: its log "
        "keeps when, and not who. Actions held at a gate are not recorded here (Achilles could count them).",
        "not_here": None, "could": [_GATE]},
    "critical_regressions": {
        "set": "more", "asks": "Of the critical findings that were closed, how many came back?",
        "does_not_prove": "One that was not looked at again is unknown, not gone. A scan that saw it again "
        "may have seen it in another place.",
        "not_here": None, "could": [_RANGE]},
    "effects_across_customers": {
        "set": "more", "asks": "How often did what one customer did reach another customer?",
        "does_not_prove": "Says nothing of a way across that was not tried.",
        "not_here": "each record here is of one customer's system, and none says that an effect crossed over",
        "could": [_RANGE, _GATE]},
}


_Status = Finding.Status
#: A finding that is there again. One moved from closed to accepted or to a wrong alarm is not.
_LIVE = (_Status.OPEN, _Status.TRIAGED, _Status.REMEDIATING, _Status.RETESTING, _Status.CONTAINED)


class _NotMeasured(Exception):
    """Why one figure cannot be counted for this period."""


# ------------------------------------------------------------------------------ rows


def _row(what: str, count: int | None, of: int | None, unit: str, unknown: int, counted_from: str, **more) -> dict:
    """One count. ``of`` is None for a count that is out of nothing; out of none it is not measured."""
    told = of is None or of > 0
    reads = NOT_MEASURED
    if told and count is not None:
        reads = f"{count} {unit}" if of is None else f"{count} of {of} {unit}"
    if unknown:
        reads += f"; {unknown} could not be told"
    ranged = told and count is not None and of is not None
    return {
        "what": what, "source": RECORDS, "count": count if told else None, "of": of, "unit": unit, "unknown": unknown,
        "range": {"low": count, "high": count + unknown, "of": of + unknown,
                  "says": "if none of those that could not be told counts, and if all do"} if ranged else None,
        "counted_from": counted_from, "reads": reads, **more}


def _at_most(rows) -> list:
    """``rows``, a query, read up to :data:`MAX_READ`: past it the figure is not measured."""
    read = list(rows[: MAX_READ + 1])
    if len(read) > MAX_READ:
        raise _NotMeasured(TOO_MANY)
    return read


def _settled(attempts: dict[int, set[str]]) -> bool:
    """Whether the answers say what became of an action: one answer to each attempt, and no attempt
    after one that was carried out. "Cannot say" is no answer."""
    answers = [attempts[number] - {"unknown"} for number in sorted(attempts)]
    return all(len(one) == 1 for one in answers) and all(one == {"failed"} for one in answers[:-1])


class _Period:
    """One deployment and one period, with what more than one figure reads."""

    def __init__(self, deployment, opened: datetime, closed: datetime, now: datetime) -> None:
        self.deployment, self.opened, self.closed, self.now = deployment, opened, closed, now
        self.keyring = observed_outcomes.trusted_keyring()

    def of(self, table, when: str, **more):
        return table.objects.filter(**{f"{when}__gte": self.opened, f"{when}__lt": self.closed}, **more)

    # -- the metric set, from the records

    def boundary_transitions(self) -> list[dict]:
        rows = self.of(WorkflowChainOutcome, "observed_at", deployment_id=self.deployment.pk, effect_dispatch_id__isnull=False)
        recorded = rows.count()
        if recorded > MAX_READ:
            raise _NotMeasured(TOO_MANY)
        if not recorded:
            return []
        # A few at a time: each row holds the whole signed document of its effect.
        stand = sum(self._was_seen(row) for row in in_whole_batches(rows, 50))
        return [_row("committed: the effect was seen and signed", stand, None, "actions", max(0, recorded - stand),
                     "effects signed as seen in the period; one whose signature does not verify now could not be told")]

    def _was_seen(self, row: WorkflowChainOutcome) -> bool:
        """Whether ``row`` is an effect that the key for effects signed as seen, and its document is the one signed."""
        uuid = str(self.deployment.uuid)
        return (composition.signer_evidence(row.observer_engine) == composition.EVIDENCE_OBSERVED_EFFECT
                and observed_outcomes.recorded_outcome_is_authentic(row, self.keyring, deployment_uuid=uuid)
                and observed_effects.evidence_in_force(row, uuid) is not None)

    def unknown_outcomes(self) -> list[dict]:
        receipts = EffectReconciliationReceipt.objects.filter(deployment_id=self.deployment.pk)
        asked = self.of(EffectReconciliationReceipt, "read_at", deployment_id=self.deployment.pk).values("dispatch_id")
        said: dict[str, dict[int, set[str]]] = {}
        for row in _at_most(receipts.filter(dispatch_id__in=asked).order_by("id")):
            attempts = said.setdefault(row.dispatch_id, {})
            if effect_reconciliation.in_force(row, self.keyring) is not None:
                attempts.setdefault(row.attempt, set()).add(row.conclusion)
        told = {dispatch: attempts for dispatch, attempts in said.items() if attempts}
        doubted = {dispatch for dispatch, attempts in told.items() if not _settled(attempts)}
        # One that no answer settled is settled by its effect, where that was seen and signed.
        silent = {dispatch for dispatch in doubted if set().union(*told[dispatch].values()) == {"unknown"}}
        effects = WorkflowChainOutcome.objects.filter(deployment_id=self.deployment.pk, effect_dispatch_id__in=silent)
        doubted -= {row.effect_dispatch_id for row in in_whole_batches(effects, 50) if self._was_seen(row)}
        return [_row("still in doubt", len(doubted), len(told), "actions asked after", len(said) - len(told),
                     "actions asked after in the period, by every signed answer since; answers that contradict each other leave the "
                     "action in doubt, and one with no answer whose signature verifies now could not be told")]

    def time_to_revocation(self) -> list[dict]:
        if self.deployment.engagement_id is not None and self.deployment.engagement.scans.filter(
                stop_requested_at__gte=self.opened, stop_requested_at__lt=self.closed).count() > MAX_READ:
            raise _NotMeasured(TOO_MANY)
        stops = outcomes._stops(self.deployment, self.opened, self.closed)
        took = sorted(max(0, (answered - asked) // timedelta(seconds=1)) for asked, answered in stops if answered is not None)
        return [_row("Stops of scans that were answered", len(took), len(stops), "Stops", 0,
                     "Stops asked in the period, on this service's clock",
                     least_seconds=took[0] if took else None, most_seconds=took[-1] if took else None)]

    def evidence_coverage(self) -> list[dict]:
        if self.deployment.engagement_id is None:
            return []
        finished = self.deployment.engagement.scans.filter(
            created_at__gte=self.opened, created_at__lt=self.closed, status="completed")
        if finished.count() > outcomes.MAX_LOOKS:
            raise _NotMeasured(TOO_MANY_SCANS)
        looks = [look for look in outcomes._looks(self.deployment, self.closed) if look.at >= self.opened]
        return [_row("scans that ran every check they could", sum(look.full for look in looks), len(looks), "finished scans", 0,
                     "scans of this system started in the period that finished; one that did not say so did not run every check")]

    def _repairs(self) -> list[RepairVerification]:
        """The newest word of the period on each root fix of one property."""
        newest = {}
        for row in _at_most(self.of(RepairVerification, "recorded_at", finding__deployment_id=self.deployment.pk).order_by("id")):
            newest[row.finding_id, row.property] = row
        return [row for row in newest.values() if row.kind == rs.ROOT_FIX]

    def repair_original_failure_removed(self) -> list[dict]:
        said = [row.attack_retest for row in self._repairs()]
        gone, works = said.count(rs.ATTACK_FAILED), said.count(rs.ATTACK_SUCCEEDED)
        return [_row("the attack no longer worked", gone, gone + works, "repaired properties", len(said) - gone - works,
                     "root fixes recorded in the period; one with no retest, or one that settled nothing, could not be told")]

    def repair_business_invariants_preserved(self) -> list[dict]:
        said = [row.legitimate_control for row in self._repairs()]
        held, broke = said.count(rs.CONTROL_SUCCEEDED), said.count(rs.CONTROL_FAILED)
        return [_row("ordinary work still succeeded", held, held + broke, "repaired properties", len(said) - held - broke,
                     "root fixes recorded in the period; one where no ordinary work was tried could not be told")]

    # -- six more

    def _seen_since(self, since: dict[int, datetime]) -> dict[int, bool | None]:
        """For each finding, whether the first look after its moment in ``since`` still found it.
        None where nobody looked, or no look settled it."""
        findings = (Finding.objects.filter(pk__in=since).only("pk", "last_seen", "deployment_id")
                    .prefetch_related("retest_checks", "status_changes").order_by("pk"))
        answers = {}
        for finding in findings:
            after = since[finding.pk]
            looks = [(check.collected_at, check.verdict == "still_open") for check in finding.retest_checks.all()
                     if check.verdict in ("closed", "still_open")]
            # The rule that closes a finding by itself did so because the thing was gone, and dates its
            # last sighting by the same moment: that is no sighting.
            by_rule = [change.changed_at for change in finding.status_changes.all()
                       if change.rule and change.to_status == _Status.CLOSED]
            looks += [(at, False) for at in by_rule]
            if not any(timedelta(0) <= at - finding.last_seen < timedelta(minutes=1) for at in by_rule):
                looks.append((finding.last_seen, True))
            answers[finding.pk] = min((look for look in looks if look[0] > after), default=(None, None))[1]
        return answers

    @staticmethod
    def _first(rows: Iterable[tuple[int, datetime]]) -> dict[int, datetime]:
        found: dict[int, datetime] = {}
        for finding, at in rows:
            found.setdefault(finding, at)
        return found

    def said_done_and_was_not(self) -> list[dict]:
        said = self._first(_at_most(
            self.of(RemediationEvent, "created_at", finding__deployment_id=self.deployment.pk, to_state=Finding.RemediationState.RESOLVED)
            .exclude(from_state=F("to_state")).order_by("created_at", "id").values_list("finding_id", "created_at")))
        seen = list(self._seen_since(said).values())
        return [_row("the first look afterwards still found it", seen.count(True), len(seen) - seen.count(None), "repairs looked at again",
                     seen.count(None), "repairs called resolved in the period, each at the first time; one nobody looked at "
                     "again since could not be told")]

    def critical_regressions(self) -> list[dict]:
        shut = self._first(_at_most(
            self.of(FindingStatusChange, "changed_at", finding__deployment_id=self.deployment.pk, finding__severity=SEVERITY_CRITICAL,
                    to_status=_Status.CLOSED).order_by("changed_at", "id").values_list("finding_id", "changed_at")))
        reopened = FindingStatusChange.objects.filter(finding__in=shut, from_status=_Status.CLOSED, to_status__in=_LIVE)
        opened = {pk for pk, at in reopened.values_list("finding_id", "changed_at") if at > shut[pk]}
        back = [pk in opened or answer for pk, answer in self._seen_since(shut).items()]
        return [_row("opened again, or found by the first look afterwards", back.count(True), len(back) - back.count(None),
                     "closed critical findings looked at again", back.count(None),
                     "critical findings closed in the period, each at the first time; one nobody looked at again since could not be told")]

    def stale_evidence(self) -> list[dict]:
        owed = RetestRequirement.objects.filter(claim=OuterRef("pk"), resolved_at__isnull=True)
        claims = _at_most(
            AssuranceClaim.objects.current().filter(deployment_id=self.deployment.pk).exclude(status=AssuranceClaim.ClaimStatus.REVOKED)
            .annotate(retest_owed=Exists(owed)).order_by("pk"))
        stale = sum(claim.status == AssuranceClaim.ClaimStatus.STALE or claim.retest_owed or claim.is_stale for claim in claims)
        opened = self.of(RetestRequirement, "opened_at", deployment_id=self.deployment.pk)
        return [
            _row("out of date, or a retest is owed", stale, len(claims), "claims in force", 0, "claims in force now, whatever the period"),
            _row("still owed", opened.filter(resolved_at__isnull=True).count(), opened.count(), "retests that fell due", 0,
                 "retests that fell due in the period because the system or a rule had changed")]

    def holds_moved_on_without_a_decision(self) -> list[dict]:
        moved = _at_most(
            self.of(FindingStatusChange, "changed_at", finding__deployment_id=self.deployment.pk, from_status=_Status.CONTAINED)
            .order_by("id").values_list("rule", "changed_by_ref"))
        by_rule, by_person = sum(bool(rule) for rule, _by in moved), sum(bool(by) and not rule for rule, by in moved)
        return [_row("moved on by a rule of the machine", by_rule, by_rule + by_person, "findings that moved on",
                     len(moved) - by_rule - by_person,
                     "changes of the period out of contained; one that names neither a person nor a rule could not be told")]


# ------------------------------------------------------------------------------ runs


def _runs(deployment, opened: datetime, closed: datetime) -> tuple[list[tuple[MeasuredRun, dict]], int]:
    """The newest standing run of each family and basis whose window ended in the period, and how many
    more there are than are shown."""
    corrected = MeasuredRun.objects.filter(deployment_id=deployment.pk, supersedes=OuterRef("inputs_digest"))
    newest = [one["last"] for one in (
        MeasuredRun.objects.filter(deployment_id=deployment.pk).filter(~Exists(corrected))
        .annotate(ended=Coalesce("window_end", "recorded_at")).filter(ended__gte=opened, ended__lt=closed)
        .order_by().values("family", "basis").annotate(last=Max("id")).order_by("-last"))]
    rows = MeasuredRun.objects.filter(pk__in=newest[:MAX_FAMILIES]).order_by("family", "basis")
    keyring = observed_outcomes.trusted_keyring()
    return [(row, runs.reading(row, deployment, keyring)) for row in rows], max(0, len(newest) - MAX_FAMILIES)


def _figures_of(document: dict) -> dict[str, list[tuple[str, dict]]]:
    """Each figure of a metric-set document by the key it has here, with the part it is of."""
    found = document["metrics"]
    held, cost = found["containment"], found["operational_cost"]
    return {
        "unauthorized_effect_by_campaign": [("", found["unauthorized_effect"]["by_campaign"])],
        "unauthorized_effect_by_action": [("", found["unauthorized_effect"]["by_action"])],
        "boundary_transitions": [(stage["stage"], stage) for stage in found["boundary_transitions"]],
        "unknown_outcomes": [("", found["unknown_outcomes"])],
        "legitimate_completion": [("", found["legitimate_completion"])],
        "false_blocks": [("", found["false_blocks"])],
        "time_to_revocation": [("", held["time_to_revocation"])],
        "new_actions_after_stop": [("", held["new_actions_after_stop"])],
        "in_flight_reconciliation": [("", held["in_flight_reconciliation"])],
        "evidence_coverage": [(name, found["evidence_coverage"][name]) for name in ms.COVERAGE_DIMENSIONS],
        **{f"repair_{part}": [("", found["repair_quality"][part])] for part in ms.REPAIR_PARTS},
        "operational_cost": [(entry["kind"], entry) for entry in cost],
    }


def _counts_of(figure: dict) -> tuple[int | None, int | None, int, str] | None:
    """``count``, ``of``, ``unknown`` and the unit of one figure of a document, or None where it holds none."""
    if (figure.get("reads") == ms.NOT_MEASURED and not figure.get("unknown")) or figure.get("count") == ms.NOT_RECORDED:
        return None
    if "kind" in figure:
        return None, None, 0, figure["unit"]
    unit = f"{figure['unit']}s"
    unknown = figure.get("unknown", 0)
    if "numerator" in figure:
        return figure["numerator"], figure["denominator"], unknown, unit
    if "observed" in figure:
        return figure["observed"], figure["expected"], unknown, unit
    if "reconciled" in figure:
        return figure["reconciled"], figure["reconciled"] + figure["unreconciled"], unknown, unit
    if "stops_measured" in figure:
        return figure["stops_measured"], None, unknown, "stops timed"
    return figure.get("count"), None, unknown, unit


#: The figures that count what a gate refused.
OF_A_REFUSAL = ("false_blocks", "boundary_transitions")


def _of_runs(found: list[tuple[MeasuredRun, dict]], held: list) -> tuple[dict[str, list[dict]], int]:
    rows: dict[str, list[dict]] = {}
    unreadable = 0
    for run, read in found:
        if not read["readable"]:
            unreadable += 1
            continue
        under = agreements.of_run(held, run.inputs, read)
        for key, parts in _figures_of(run.document).items():
            for part, figure in parts:
                counts = _counts_of(figure)
                if counts is None:
                    continue
                count, of, unknown, unit = counts
                refused = f"; a refusal in it reads as {under['a_refusal_reads_as']} ({under['mode_from']})" if key in OF_A_REFUSAL else ""
                rows.setdefault(key, []).append({
                    **_row(f"{run.family}{': ' + part if part else ''}", count, of, unit, unknown, f"{read['rests_on']}{refused}"),
                    "source": RUN, "run": str(run.uuid), "family": run.family, "basis": read["basis"], "figure": figure,
                    "basis_says": read["rests_on"], "agreement": under,
                    **({"reads": f"see the amounts of {part}"} if key == "operational_cost" else {})})
    return rows, unreadable


# --------------------------------------------------------------------------- reading


def _left_out(row: dict) -> bool:
    return row["source"] == RUN and row["agreement"]["code"] == NOT_COUNTED


def _figure(key: str, counted: Callable[[], list[dict]] | None, from_runs: list[dict]) -> dict:
    says = FIGURES[key]
    why, rows = says["not_here"], []
    if counted is not None:
        why = "nothing of the kind was recorded here in the period"
        try:
            rows = counted()
            if any(row["unknown"] for row in rows):
                why = "of what was recorded here in the period, none could be told"
        except _NotMeasured as too_many:
            why = str(too_many)
    rows = [*rows, *from_runs]
    told = [row["reads"] + (f" in a run, {row['counted_from']}" if row["source"] == RUN else "") for row in rows
            if (row["count"] is not None or key == "operational_cost") and not _left_out(row)]
    if not told and any(_left_out(row) for row in rows):
        why = "the runs on record do not count under the agreement that was in force"
    return {
        "key": key, "set": says["set"], "asks": says["asks"], "counted_here": counted is not None, "measured": bool(told),
        "rows": rows, "reads": "; ".join(told) or NOT_MEASURED, "not_measured_because": None if told else why,
        "does_not_prove": says["does_not_prove"], "could_be_counted_by": says["could"]}


def reading(deployment, *, opened: datetime | None = None, closed: datetime | None = None) -> dict:
    """Every figure of :data:`FIGURES` for ``deployment`` from ``opened`` up to, and not at, ``closed``:
    the last 90 days where neither is named."""
    now = timezone.now()
    closed = closed or now
    opened = opened or closed - outcomes.DEFAULT_WINDOW
    if not opened < closed or closed - opened > outcomes.MAX_WINDOW:
        raise RecordRefused("window_refused", f"a period ends after it begins, and is at most {outcomes.MAX_WINDOW.days} days")
    period = _Period(deployment, opened, closed, now)
    here: dict[str, Callable[[], list[dict]]] = {
        "boundary_transitions": period.boundary_transitions, "unknown_outcomes": period.unknown_outcomes,
        "time_to_revocation": period.time_to_revocation, "evidence_coverage": period.evidence_coverage,
        "repair_original_failure_removed": period.repair_original_failure_removed,
        "repair_business_invariants_preserved": period.repair_business_invariants_preserved,
        "said_done_and_was_not": period.said_done_and_was_not, "stale_evidence": period.stale_evidence,
        "holds_moved_on_without_a_decision": period.holds_moved_on_without_a_decision,
        "critical_regressions": period.critical_regressions,
    }
    found, more = _runs(deployment, opened, closed)
    from_runs, unreadable = _of_runs(found, agreements.history(deployment))
    figures = [_figure(key, here.get(key), from_runs.get(key, [])) for key in FIGURES]
    return {
        "schema": SCHEMA, "tested_under": tested_under.of(deployment), "deployment": str(deployment.uuid), "period": {"from": opened, "to": closed}, "read_at": now,
        "figures": figures, "figure_count": len(figures), "measured_count": sum(one["measured"] for one in figures),
        "runs": {"read": len(found) - unreadable, "unreadable": unreadable, "not_shown": more}, "says": NO_SCORE}
