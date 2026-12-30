"""One package on one workflow, for somebody outside: what is on record of a customer's refunds or
payouts, what is recommended, and what the customer decided.

:func:`record` is the only writer of :class:`WorkflowPackage`, :func:`decide` the only one of
:class:`WorkflowPackageDecision`.

**The workflow is the customer's to name** (:func:`_scope`): approved workflows of one deployment,
tools of it, families of test runs, and a period. The tools an approval of a named workflow binds are
in it too, whoever named them: a tool the workflow may use cannot be left out by not naming it. So is
a weakness that names no part of the system. Everything else of the deployment that is on record is
counted in ``left_aside``.

**It gathers, and works nothing out anew** (:func:`gather`). Who can reach a tool is
:mod:`assurance.access`'s, what an action needs :mod:`assurance.consequential`'s, how a workflow
stands :mod:`assurance.composition`'s, how a fix stands :mod:`assurance.repair_states`', what a run
measured :mod:`.defense_numbers`', who can read what the AI was asked :mod:`.trace_stores`'. Each of the seven parts says how many of how many, whose word that
is, of when, and what it does not show. A part with nothing on record reads "nothing recorded",
which is not "none". What a run in a lab measured and what is on record of this system stand in
figures of their own, each with its ``place``, and are never added.

**The agreement comes first** (:mod:`.agreements`): the package names the one in force, in its fixed words,
or says that none is on record. A run says in which mode its gate was and on whose word, and one that
does not count under its agreement is shown and cannot lead to "go on". Scans and tries of approved
workflows state no mode, and the package says so.

**One moment, where it can be had** (:mod:`assurance.one_moment`): everything is read from one
snapshot where that holds no stop back, and one after the other where it would. The document says
which it was (``read``), and never claims one moment where there was none. The reading has an end:
past :data:`MOST_SECONDS` it is refused, and nothing is kept. The package is then written by one insert and never changes. Its digest is over the
whole document. When it is read later, the same is gathered again and what differs is said beside it
(:func:`changed_since`); the document stays as it was made.

**The recommendation** follows from written rules (:mod:`.package_rules`). The release decision is
read and set beside it, never moved.

**The customer's decision** (:func:`decide`) is a record of its own: accept, accept with limits until
a day, or refuse, with the reason, by an administrator of theirs. It names the digest of the package
that person read. A newer package leaves it standing for the old one, and both say so.

It is not signed: this service holds no key, and the engine that signs its receipts signs those and no
package. The file says so. No stop, pause, revoke or withdrawal reads any of this or waits for it.
"""

from __future__ import annotations

import re
from datetime import UTC, date, datetime, timedelta

from django.db import transaction
from django.db.models import Prefetch, Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from assurance import composition, consequential, observed_outcomes, tested_under
from assurance import repair_states as rs
from assurance.incident_scope import person_ref
from assurance.one_moment import EACH, NOT_KNOWN, ONE, TookTooLong, one_moment
from assurance.release_reading import release_decision

from . import defense_numbers, fixed_lists, outcomes, repair_plans, trace_stores, versions
from . import agreement_words as aw
from . import package_rules as rules
from . import trace_access as ta
from .models import MeasuredRun, RepairPlan, WorkflowPackage, WorkflowPackageDecision
from .package_rules import ACCESS, ATTACKS, FIXED, ORDINARY, TRACES, UNKNOWN, WHO
from .refusals import RecordRefused, only
from .repair_plans import _text as text_of

SCHEMA = "mythos.workflow-package/v1"
DECISION_SCHEMA = "mythos.workflow-package-decision/v1"
FILE_SCHEMA = "mythos.workflow-package-file/v1"
NOTHING, ON_RECORD, NOT_HANDED_IN = "nothing recorded", "on record", "not handed in"
#: The most a package names of each, reads of the weaknesses, and shows in one table.
MAX_WORKFLOWS, MAX_TOOLS, MAX_FAMILIES, MAX_STORES = 20, 50, 20, 5
MAX_WEAKNESSES, MAX_ROWS = 300, 25
MAX_LINE = 300
#: How many packages one deployment may have made in a minute.
MOST_A_MINUTE = 3
#: How long the reading of one may take.
MOST_SECONDS = 20
#: After this long a result reads as old.
OLD_AFTER = timedelta(days=90)

NO_MODE = "The scans and the tries of approved workflows do not say in which mode the gate was."
#: Where a result comes from. Two of them never stand in one figure.
SYSTEM, LAB, WORD, LISTED = "this_system", "lab", "a_persons_word", "customers_list"
PLACES = {SYSTEM: "This system", LAB: "A lab", WORD: "A person's word, place not shown", LISTED: "The customer's own list"}

PARTS: dict[str, dict[str, str]] = {
    WHO: {
        "title": "Who can do what", "asks": "Which identities can use the tools of this workflow, and what do the tools do?",
        "does_not_show": "It is what the last scans listed and what each tool says of itself. An identity or a tool that no scan saw is not in it."},
    ATTACKS: {
        "title": "What was tried, and what happened", "asks": "Which attacks were tried on this workflow, and which got through?",
        "does_not_show": "An attack nobody tried is not in it, and a test that found nothing does not show that nothing is there."},
    FIXED: {
        "title": "What was fixed, and whether it held", "asks": "Which weaknesses were called fixed, and was each looked at again?",
        "does_not_show": "It is the attack that was tried again on the part that was fixed. Another way in was not tried."},
    ACCESS: {
        "title": "Which access remains", "asks": "Who can still use the tools, with more than the workflow needs?",
        "does_not_show": "Access that was given outside this system, and that nobody recorded, is not in it."},
    ORDINARY: {
        "title": "Whether ordinary work still runs", "asks": "Do ordinary tasks still finish, beside the controls and after each fix?",
        "does_not_show": "It is the ordinary work that was tried. Work outside those tasks was not."},
    TRACES: {
        "title": "Who can read what the AI was asked", "asks": "Who can read, share or delete what the AI of this workflow was asked and answered?",
        "does_not_show": "It is the customer's own list, and nobody checked it here. It shows who can read, not who did. No rule of the "
                         "recommendation reads it: what it shows counts there once an administrator makes a weakness of it."},
    UNKNOWN: {
        "title": "What is not known", "asks": "Which questions are open, and what is missing here?",
        "does_not_show": "A question nobody has asked is not in it."},
}

SAYS = (
    "This is what this service had on record of the workflow at the time named, and not all there is. What became of a "
    "result since is read as of that moment, also where the period ended before it.")
NOT_SIGNED = (
    "Not signed. This service holds no key of its own, and the engine that signs its receipts signs no package. The digest "
    "shows that the file is whole. It does not show who made it.")
HOW_TO_CHECK = (
    "Write the value of \"package\" as JSON with its keys sorted, no spaces between, and every character as it is (UTF-8). "
    "\"digest\" is sha256: and the SHA-256 of those bytes.")
UNREADABLE = "this package cannot be read: it is not as it was made"

ACCEPT, WITH_LIMITS, REFUSE = "accept", "accept_with_limits", "refuse"
DECISIONS = {ACCEPT: "Accepted", WITH_LIMITS: "Accepted with limits", REFUSE: "Refused"}
MAX_LIMITS = 20
#: What a posted decision has to say, and all it may say. The word in it is the customer's, and no deployment's column.
_HAS_TO_SAY = frozenset({"package", "decision", "reason"})
_MAY_SAY = _HAS_TO_SAY | {"limits", "until", "why", "supersedes"}

_SCANNED = "this service, from the scans' inventory"
_SIGNED_WORD = "an engine, whose signature verifies now"
_PERSONS_WORD = "a person who recorded it; no signature stands behind it now"
_DOES = {
    consequential.CONSEQUENTIAL: "changes something", consequential.READ_ONLY: "only reads",
    consequential.UNKNOWN: "nobody said what it does"}
_REPAIRS = {
    rs.OPEN: "no fix on record", rs.CONTAINED: "contained, not removed", rs.REPAIRED_PENDING_VERIFICATION: "not looked at again",
    rs.VERIFIED_WITHIN_SCOPE: "held: the attack failed and ordinary work succeeded",
    rs.INVALIDATED: "did not hold: seen again since, or its ground changed", rs.INCOMPLETE: "not complete"}
_GROUPS = "critical", "high"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SLUG = re.compile(r"[-a-zA-Z0-9_]{1,200}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
#: Control characters, lone surrogates, and the marks that turn the direction a text is read in.
_UNSEEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff\ud800-\udfff]+")


# ------------------------------------------------------------------------------ words


def line(value: object, most: int = MAX_LINE) -> str:
    """A recorded text as one line of a package: as it is, less what cannot be seen, and cut where it is long."""
    text = " ".join(_UNSEEN.sub(" ", str(value if value is not None else "")).split())
    return text if len(text) <= most else f"{text[: most - 1].rstrip()}…"


_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _day(at: date | None) -> str:
    """A day as it is read, in UTC: "Mar 4, 2026"."""
    if at is None:
        return "no date"
    at = at.astimezone(UTC) if isinstance(at, datetime) else at
    return f"{_MONTHS[at.month - 1]} {at.day}, {at.year}"


def _second(at: datetime) -> str:
    return f"{_day(at)}, {at.astimezone(UTC):%H:%M:%S} UTC"


def _how_read(see: str, began: datetime, ended: datetime) -> dict:
    """How the reads of a package hang together, in words. One moment is said only where there was one."""
    between = f"between {_second(began)} and {_second(ended)}"
    torn = "a change in between can be in one part and not in another"
    return {"see": see, "from": began.isoformat(), "to": ended.isoformat(), "says": {
        ONE: "read from one snapshot",
        EACH: f"read one after the other {between}; {torn}",
        NOT_KNOWN: f"read {between}, and whether from one snapshot is not known; {torn}"}[see]}


def _iso(at: datetime | None) -> str | None:
    return None if at is None else at.isoformat()


def _many(count: int, one: str, more: str | None = None) -> str:
    return f"{count} {one if count == 1 else more or one + 's'}"


def figure(what: str, count: int | None, of: int | None, unit: str, *, place: str, rests_on: str, as_of: datetime | None,
           now: datetime, unknown: int = 0, ages: bool = True) -> dict:
    """One figure: how many of how many, whose word, of when. Out of none it reads "nothing recorded", never 0.
    ``as_of`` is the day of the newest result in it; where every one of several things counts, of the one that was
    looked at longest ago."""
    told = count is not None and (of is None or of > 0)
    reads = NOTHING if not told else f"{count} of {of} {unit}" if of is not None else f"{count} {unit}"
    if unknown:
        reads += f"; {unknown} could not be told"
    old = None
    if ages and (told or unknown):
        if as_of is None:
            old = "It has no date, so nobody can say how old it is."
        elif now - as_of > OLD_AFTER:
            old = f"It is as of {_day(as_of)}, more than {OLD_AFTER.days} days before this was read."
    return {
        "what": what, "count": count if told else None, "of": of, "unit": unit, "unknown": unknown, "reads": reads,
        "place": place, "place_reads": PLACES[place], "rests_on": rests_on, "as_of": _iso(as_of), "old": old}


def table(title: str, columns: list[str], rows: list[list[object]]) -> dict:
    return {
        "title": title, "columns": columns, "rows": [[line(cell) for cell in row] for row in rows[:MAX_ROWS]],
        "count": len(rows), "not_shown": max(0, len(rows) - MAX_ROWS), "reads": ON_RECORD if rows else NOTHING}


def _part(key: str, figures: list[dict], tables: list[dict], notes: list[str] = (), more_old: list[str] = ()) -> dict:
    held = any(one["count"] is not None or one["unknown"] for one in figures) or any(one["rows"] for one in tables)
    return {
        "part": key, **PARTS[key], "reads": ON_RECORD if held else NOTHING, "figures": figures, "tables": tables,
        "notes": [line(one, 600) for one in notes],
        "old": [*(f"{one['what']}: {one['old']}" for one in figures if one["old"]), *more_old]}


# --------------------------------------------------------------------------- the scope


def _named(value: object, what: str, most: int, pattern: re.Pattern) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > most or not all(isinstance(one, str) and pattern.fullmatch(one) for one in value):
        raise RecordRefused("list_malformed", f"{what} is a list of at most {most} names, as they are on record")
    if len(set(value)) != len(value):
        raise RecordRefused("list_malformed", f"{what} names each once")
    return sorted(value)


def _moment(value: object, what: str) -> datetime:
    at = None
    if isinstance(value, str) and len(value) <= 40:
        try:
            at = parse_datetime(value)
        except ValueError:
            at = None
    if at is None or at.tzinfo is None:
        raise RecordRefused("moment_malformed", f"{what} is a moment with its time zone, as 2026-03-01T00:00:00+00:00")
    return at


def _scope(body: object, now: datetime) -> tuple[dict, datetime, datetime]:
    """What the customer named, checked for its form alone, and the period."""
    body = only(body, frozenset({"key", "title", "workflows", "tools", "families", "trace_stores", "from", "to"}),
                frozenset({"key", "title", "from"}), "a package")
    if not isinstance(body["key"], str) or fixed_lists.NAME.fullmatch(body["key"]) is None:
        raise RecordRefused("name_malformed", "key is the short name of the workflow: 1 to 64 of a-z, 0-9, dot, dash and underscore")
    said = {
        "key": body["key"], "title": line(text_of(body["title"], "title", 120)),
        "workflows": _named(body.get("workflows"), "workflows", MAX_WORKFLOWS, _SLUG),
        "tools": _named(body.get("tools"), "tools", MAX_TOOLS, _UUID),
        "families": _named(body.get("families"), "families", MAX_FAMILIES, fixed_lists.NAME),
        "trace_stores": _named(body.get("trace_stores"), "trace_stores", MAX_STORES, fixed_lists.NAME)}
    if not said["workflows"] and not said["tools"]:
        raise RecordRefused("nothing_named", "a package names at least one approved workflow or one tool")
    opened, closed = _moment(body["from"], "from"), now if body.get("to") is None else _moment(body["to"], "to")
    if not opened < closed <= now or closed - opened > outcomes.MAX_WINDOW:
        raise RecordRefused(
            "window_refused", f"a period ends after it begins and not after now, and is at most {outcomes.MAX_WINDOW.days} days")
    return said, opened, closed


# ------------------------------------------------------------------------- gathering


class _Gathering:
    """One reading of one scope. What each part finds against going on is put in ``applies``."""

    def __init__(self, deployment, said: dict, opened: datetime, closed: datetime, now: datetime) -> None:
        self.deployment, self.said, self.opened, self.closed, self.now = deployment, said, opened, closed, now
        self.applies: list[tuple[str, str]] = []
        self.gaps: list[str] = []
        self.keyring = observed_outcomes.trusted_keyring()
        self._name_what_is_in_it()
        self._read()

    def against(self, rule: str, sentence: str) -> None:
        self.applies.append((rule, line(sentence, 600)))

    # -- what is in it

    def _name_what_is_in_it(self) -> None:
        from assurance import authority_chain_records as chains
        from assurance.graph_refs import in_graph
        from assurance.tool_contract import is_tool

        self.approvals = {row.slug: row for row in self.deployment.approved_workflows.all()}
        unknown = sorted(set(self.said["workflows"]) - set(self.approvals))
        self.assets = in_graph(list(self.deployment.assets.all()))
        registered = {str(one.uuid): one for one in self.assets if is_tool(one)}
        unknown += sorted(set(self.said["tools"]) - set(registered))
        if unknown:
            raise RecordRefused("subject_unknown", f"not on record for this deployment: {', '.join(unknown[:5])}")
        self.standing = [one for one in chains.read_chains(self.deployment, self.keyring) if one.standing]
        approved = {row.pk: slug for slug, row in self.approvals.items()}
        effects = chains.approved_effects(self.deployment, self.standing, approved)
        named = set(self.said["workflows"])
        self.unbound = {one.workflow for one in effects if one.workflow in named and "approval_binds_no_tools" in one.reasons}
        bound = {(one.kind, one.identifier) for one in effects if one.workflow in named and one.workflow not in self.unbound}
        self.tools = {
            ref: one for ref, one in registered.items() if ref in self.said["tools"] or (str(one.kind), str(one.identifier)) in bound}
        self.registered = registered
        in_it = {(str(one.kind), str(one.identifier)) for one in self.tools.values()}
        # A tool the approval names and no scan lists any more is not among the tools, and its action still counts.
        self.effects = [one for one in effects if (one.kind, one.identifier) in in_it or one.workflow in named - self.unbound]

    # -- what every part reads

    def _read(self) -> None:
        from assurance.access import assess_effective_access
        from assurance.models import Finding, RepairVerification

        self.access = assess_effective_access(self.deployment)
        self.reaching = [
            (one, sorted({self.tools[hop["target_uuid"]].name for hop in one["effective_reach"] if hop["target_uuid"] in self.tools}))
            for one in self.access["principals"]]
        self.reaching = [(one, names) for one, names in self.reaching if names]
        of_them = {one["key"].partition(":")[2] for one, _names in self.reaching}
        self.identities = [one for one in self.assets if str(one.uuid) in of_them]
        self.parts = {one.pk for one in [*self.tools.values(), *self.identities]}
        rows = list(
            Finding.objects.filter(deployment_id=self.deployment.pk, first_seen__lt=self.closed)
            .filter(Q(asset__isnull=True) | Q(asset_id__in=self.parts))
            .exclude(status=Finding.Status.FALSE_POSITIVE).defer("raw").select_related("asset", "deployment")
            .prefetch_related(
                "closure_evidence", "repair_contracts", "retest_checks",
                Prefetch("repair_verifications", queryset=RepairVerification.objects.select_related("recorded_by")))
            .order_by("-last_seen", "-pk")[: MAX_WEAKNESSES + 1])
        if len(rows) > MAX_WEAKNESSES:
            self.against("not_all_read", f"More than {MAX_WEAKNESSES} weaknesses are on record of these parts, and the newest {MAX_WEAKNESSES} were read.")
        self.weaknesses = sorted(rows[:MAX_WEAKNESSES], key=lambda one: (_order(one.severity), one.title, one.pk))
        self.repairs = {one.pk: rs.repair_of(one) for one in self.weaknesses}
        self.looks = [look for look in outcomes._looks(self.deployment, self.closed) if look.at >= self.opened]
        self.numbers = {one["key"]: one for one in defense_numbers.reading(
            self.deployment, opened=self.opened, closed=self.closed)["figures"]}
        self.runs = {
            str(row.uuid): row for row in MeasuredRun.objects.filter(
                deployment_id=self.deployment.pk, uuid__in={
                    row["run"] for one in self.numbers.values() for row in one["rows"]
                    if row["source"] == defense_numbers.RUN and row["family"] in self.said["families"]})
            .only("uuid", "family", "window_end", "recorded_at")}

    def _weigh_the_agreement(self) -> dict:
        """The agreement the system is tested under now, and every run in this package that does not count
        under the one it was made under. Such a run is shown, what it found against the workflow stands,
        and nothing good rests on it: it leads to "cannot say"."""
        read = tested_under.of(self.deployment)
        if not read["known"]:
            self.against("not_all_read", tested_under.COULD_NOT)
        for one in self.numbers.values():
            for row in one["rows"]:
                if row.get("run") in self.runs and not row["agreement"]["counts"]:
                    self.against("run_does_not_count", f"{row['family']}: {row['agreement']['says']}")
        return {"contract": read["contract"], "version": read.get("version"), "digest": read.get("digest"), "lines": read["lines"]}

    def of_runs(self, key: str, what: str | dict) -> list[dict]:
        """What the runs of the named families measured, each run a figure of its own. ``what`` is what it
        is called, or that by the mode the gate was in."""
        out = []
        for row in self.numbers[key]["rows"]:
            run = self.runs.get(row.get("run"))
            if run is None:
                continue
            place = {"simulated": LAB, "observed": SYSTEM}.get(row["basis"], WORD)
            mode = row["agreement"]["gate_mode"]
            called = what if isinstance(what, str) else what[None if mode == aw.NOT_KNOWN else mode]
            one = figure(f"{called} ({row['family']})", row["count"], row["of"], row["unit"], unknown=row["unknown"], place=place,
                         rests_on=f"{row['basis_says']}. {row['agreement']['gate_says']}", as_of=run.window_end or run.recorded_at, now=self.now)
            out.append(one)
        return out

    # -- who can do what

    def who(self) -> dict:
        effects = {(one.kind, one.identifier): one for one in self.effects}
        verdicts = {one.row.digest: one.verdict.verdict for one in self.standing}
        changing = [one for one in self.effects if one.status in (consequential.COVERED, consequential.MISSING)]
        proven = [one for one in changing if any(verdicts.get(chain) == "proven" for chain in one.chains)
                  and not any(verdicts.get(chain) == "broken" for chain in one.chains)]
        for one in self.effects:
            name = self._tool_name(one)
            if any(verdicts.get(chain) == "broken" for chain in one.chains):
                self.against("authority_broken", f"{name}: the recorded line to the person who allowed it is broken.")
            elif one.status == consequential.UNKNOWN:
                self.against("action_not_proven", f"{name}: nobody said whether it changes something.")
            elif one in changing and one not in proven:
                self.against("action_not_proven", f"{name}: it changes something, and no proven line to the person who allowed it is on record.")
        for slug in sorted(self.unbound):
            self.against("approval_names_no_tools", f"The approval of {self._workflow(slug)} names no tools, so it may use any of "
                         f"the {_many(len(self.registered), 'tool')} on record.")
        self._old_approvals()
        if not self.reaching:
            self.against("nobody_known", "No tool of this workflow is on record as it runs now." if not self.tools else
                         f"No identity on record uses the {_many(len(self.tools), 'tool')} of this workflow.")
        listed = [*self.tools.values(), *self.identities]
        seen = min((one.last_seen for one in listed), default=None)
        said = {"place": SYSTEM, "as_of": seen, "now": self.now}
        figures = [
            figure("Identities that can use these tools", len(self.reaching), len(self.access["principals"]), "identities on record",
                   rests_on=_SCANNED, **said),
            figure("Tools that say what they do", sum(one.klass != consequential.UNKNOWN for one in effects.values()), len(effects),
                   "tools", rests_on="what each tool declares of itself", **said),
            figure("Actions with a proven line to the person who allowed them", len(proven), len(changing),
                   "actions that change something", rests_on="the recorded lines, each step held to the record it names", **said)]
        return _part(WHO, figures, [
            table("Identities", ["Identity", "Kind", "Approved", "Tools of this workflow it can use"], [
                [one["name"], one["kind_label"], "no, nobody approved it" if one["shadow"] else "yes", ", ".join(names)]
                for one, names in self.reaching]),
            table("Tools", ["Tool", "What it does", "In this package because"], [
                [one.name, self._does(effects, one),
                 "the customer named it" if ref in self.said["tools"] else "an approval of the workflow names it"]
                for ref, one in sorted(self.tools.items(), key=lambda pair: (pair[1].name, pair[0]))]),
        ], more_old=[one for rule, one in self.applies if rule == "approval_is_old"])

    def _does(self, effects: dict, tool) -> str:
        """What a tool does: of its approval, or of its own registration where no approval is on record."""
        from assurance.tool_contract import contract_descriptor

        held = effects.get((str(tool.kind), str(tool.identifier)))
        return _DOES[held.klass if held is not None else consequential.classify(contract_descriptor(tool))[0]]

    def _tool_name(self, effect) -> str:
        return next((one.name for one in self.registered.values()
                     if (str(one.kind), str(one.identifier)) == (effect.kind, effect.identifier)), effect.identifier)

    def _workflow(self, slug: str) -> str:
        row = self.approvals.get(slug)
        return row.name if row is not None and row.name else slug

    def _old_approvals(self) -> None:
        from assurance.tool_contract import superseded_bindings

        in_it = {(str(one.kind), str(one.identifier)): one.name for one in self.tools.values()}
        named = {self.approvals[slug].pk for slug in self.said["workflows"]}
        for one in superseded_bindings(self.deployment):
            key = (str(one.tool_kind), str(one.tool_identifier))
            if one.workflow_id in named or (key in in_it and one.workflow_id is not None):
                self.against("approval_is_old", f"{in_it.get(key, key[1])}: it is not as it was when it was approved.")

    # -- what was tried

    def attacks(self) -> dict:
        from assurance.models import Finding
        from assurance.workflow_chains import read_chain_outcomes

        F = Finding.Status
        exercised, tried, figures = self._exercised(read_chain_outcomes(self.deployment, self.keyring))
        full = sum(look.full for look in self.looks)
        newest = max((look.at for look in self.looks), default=None)
        figures = [
            figure("Scans that ran every check they could", full, len(self.looks), "finished scans of the whole system", place=SYSTEM,
                   rests_on="what each scan said it ran", as_of=newest, now=self.now), *figures]
        by_campaign = self.of_runs("unauthorized_effect_by_campaign", "Attack campaigns that had an effect nobody had allowed")
        by_action = self.of_runs("unauthorized_effect_by_action", "Single actions that had an effect nobody had allowed")
        for one in [*by_campaign, *by_action]:
            if one["count"]:
                self.against("attack_got_through", f"{one['what']}: {one['reads']}. {one['place_reads']}.")
            if one["count"] is not None:
                tried.append((datetime.fromisoformat(one["as_of"]), one["place"]))
        if any(one["unknown"] for one in [*by_campaign, *by_action]):
            self.against("attack_result_unknown", "Of some attacks in the runs of the named families nobody could tell what happened.")
        active = [one for one in self.weaknesses if one.status not in (F.CLOSED, F.ACCEPTED)]
        self._weigh(active, F)
        tried += [(look.at, SYSTEM) for look in self.looks]
        self._weigh_what_was_tried(tried)
        figures.append(figure(
            "Weaknesses still open", len(active), len(self.weaknesses), "weaknesses on record of these parts", place=SYSTEM,
            rests_on="this service, from the scans and what people recorded",
            as_of=max((one.last_seen for one in self.weaknesses), default=None), now=self.now, ages=False))
        return _part(ATTACKS, [*figures, *by_campaign, *by_action], [
            table("The approved workflows, when they were tried", ["Workflow", "What happened", "Rests on", "Newest"], exercised),
            table("Weaknesses", ["Weakness", "Severity", "Where", "Stands", "First seen", "Last seen"], [
                [one.title, one.get_severity_display(), "no part named" if one.asset_id is None else one.asset.name,
                 one.get_status_display(), _day(one.first_seen), _day(one.last_seen)] for one in self.weaknesses]),
        ], [NO_MODE, *(["A weakness that names no part of the system is counted here: nobody can say that it is not of this workflow."]
            if any(one.asset_id is None for one in self.weaknesses) else [])],
            [one for rule, one in self.applies if rule == "attacks_old"])

    def _exercised(self, recorded) -> tuple[list[list], list[tuple[datetime, str]], list[dict]]:
        """How each named workflow stood when it was tried, by the rule the release decision uses."""
        rows, tried, held = [], [], {SYSTEM: [], WORD: []}
        dates: dict[str, list[datetime]] = {SYSTEM: [], WORD: []}
        for slug in self.said["workflows"]:
            name = self._workflow(slug)
            of_it = [one for one in recorded if one.workflow == slug and (one.observed_at is None or one.observed_at < self.closed)]
            if not of_it:
                rows.append([name, NOTHING, "", ""])
                self.gaps.append(f"{name}: no try of this approved workflow is on record.")
                continue
            whole = composition.compose(of_it, expected_workflows=[slug])
            status = next(word for word, count in whole.census.items() if count)
            signed = bool(whole.basis_census.get(composition.BASIS_DEMONSTRATED))
            place = SYSTEM if signed else WORD
            newest = max((one.observed_at for one in of_it if one.observed_at is not None), default=None)
            says = {composition.HELD: "stayed within what was allowed", composition.VIOLATED: "did not stay within what was allowed",
                    composition.NOT_DEMONSTRATED: "not shown either way", composition.INCOMPLETE: "not tried to the end"}[status]
            rows.append([name, says, _SIGNED_WORD if signed else _PERSONS_WORD, _day(newest)])
            held[place].append(status)
            if newest is not None:
                dates[place].append(newest)
            if status == composition.VIOLATED:
                self.against("attack_got_through", f"{name}: when it was tried it did not stay within what was allowed.")
            if status in composition.VERDICTS and newest is not None and newest >= self.opened:
                tried.append((newest, place))
            if status == composition.HELD:
                if whole.off_route:
                    self.against("attacks_old", f"{name}: the model it runs on was changed since it was tried.")
                if whole.authorization_checked:
                    self.against("permit_only", f"{name}: the permit was checked, and no record shows what the action did.")
        figures = []
        for place, words in held.items():
            told = [one for one in words if one in composition.VERDICTS]
            if words or place == SYSTEM:
                figures.append(figure(
                    "Approved workflows that stayed within what was allowed", told.count(composition.HELD), len(told),
                    "approved workflows that were tried", unknown=len(words) - len(told), place=place,
                    rests_on=_SIGNED_WORD if place == SYSTEM else _PERSONS_WORD, as_of=min(dates[place], default=None), now=self.now))
        return rows, tried, figures

    def _weigh(self, active: list, F) -> None:
        for one in active:
            of = f"{one.title} ({one.get_severity_display().lower()}): {one.get_status_display().lower()}."
            if one.status == F.INVALIDATED:
                self.against("severity_not_known", of)
            elif one.status == F.CONTAINED:
                self.against("contained_only", of)
            elif one.severity in _GROUPS:
                self.against("serious_weakness_open", of)
            elif one.severity != "info":
                self.against("lesser_weakness_open", of)
        for one in self.weaknesses:
            if one.status == F.ACCEPTED:
                if one.risk_accepted_until is None or one.risk_accepted_until <= self.now:
                    self.against("acceptance_ended", f"{one.title}: accepted until {_day(one.risk_accepted_until)}."
                                 if one.risk_accepted_until else f"{one.title}: accepted, and no end was named.")
                else:
                    self.against("risk_accepted", f"{one.title}: accepted until {_day(one.risk_accepted_until)}.")

    def _weigh_what_was_tried(self, tried: list[tuple[datetime, str]]) -> None:
        if self.deployment.environment != self.deployment.Environment.PRODUCTION:
            self.against("not_production", f"The system on record is \"{self.deployment.get_environment_display()}\".")
        if not tried:
            self.against("attacks_not_recorded", "No finished scan, no run of the named families and no try of an approved workflow is on record in the period.")
            return
        places = {place for _at, place in tried}
        if SYSTEM not in places:
            if LAB in places:
                self.against("lab_only", "Every attack on record in the period was tried in a lab, or rests on a person's word.")
            else:
                self.against("word_only", "Every attack on record in the period rests on a person's word.")
        newest = max(at for at, _place in tried)
        if self.now - newest > OLD_AFTER:
            self.against("attacks_old", f"The newest attack on record was tried on {_day(newest)}, more than {OLD_AFTER.days} days before this was read.")

    # -- what was fixed

    def fixed(self) -> dict:
        from assurance import retest_closure as closure

        self.said_fixed = []
        rows, held, failed, waits, newest = [], 0, 0, 0, []
        for one in self.weaknesses:
            repair = self.repairs[one.pk]
            if not _called_fixed(one, repair):
                continue
            self.said_fixed.append(one)
            state, retest = repair["state"], repair["retest"]
            worked = any(each["attack_retest"] == rs.ATTACK_SUCCEEDED for each in repair["properties"])
            broke = any(each["legitimate_control"] == rs.CONTROL_FAILED for each in repair["properties"])
            if repair["basis"] == "mapped" and state == rs.INCOMPLETE:
                replayed = closure.classify(closure._served_latest(one).document)[0]
                worked, broke = replayed in (closure.RESULT_COSMETIC, closure.RESULT_PARTIAL), replayed == closure.RESULT_UTILITY_BREAKING
            reproduced = state == rs.INCOMPLETE and retest is not None and retest["result"] == "attack_reproduced"
            looked = [datetime.fromisoformat(each["recorded_at"]) for each in repair["properties"] if each["attack_retest"] != rs.NOT_RUN]
            looked += [datetime.fromisoformat(retest["collected_at"])] if retest is not None else []
            looked += [each.created_at for each in one.closure_evidence.all()]
            newest += looked
            says = _REPAIRS.get(state, "no property of it applies")
            if state == rs.VERIFIED_WITHIN_SCOPE:
                held += 1
            elif worked or reproduced or state == rs.INVALIDATED:
                failed, says = failed + 1, "did not hold: the attack still worked" if worked or reproduced else says
                self.against("fix_did_not_hold", f"{one.title}: {says}.")
            elif broke:
                failed, says = failed + 1, "the attack failed, and ordinary work failed too"
                self.against("ordinary_work_broke", f"{one.title}: ordinary work failed after the fix.")
            else:
                waits += 1
                says = says if state != rs.INCOMPLETE else "looked at in part: ordinary work was not tried, or the attack was not settled"
                self.against("fix_not_looked_at_again" if one.severity in _GROUPS else "lesser_fix_not_looked_at_again", f"{one.title}: {says}.")
            rows.append([one.title, one.get_severity_display(), one.get_status_display(), says, _day(max(looked, default=None)) if looked else "never"])
        figures = [figure(
            "Fixes that held when they were looked at again, with ordinary work", held, held + failed, "fixes looked at again",
            unknown=waits, place=SYSTEM, rests_on="the retests on record, by whoever made each", as_of=max(newest, default=None), now=self.now)]
        figures += self.of_runs("repair_original_failure_removed", "Repaired properties on which the attack no longer worked")
        figures += self.of_runs("repair_held_out_related_tests_met", "Repairs that also held against related attacks")
        return _part(FIXED, figures, [table(
            "Weaknesses that were called fixed", ["Weakness", "Severity", "Stands", "Looked at again", "Last looked at"], rows)])

    # -- which access remains

    def access_that_remains(self) -> dict:
        wide = []
        for one, names in self.reaching:
            why = [gap["detail"] for gap in one["gaps"] if gap["type"] in ("shadow_identity", "over_broad", "ungoverned_reach")]
            if one["shadow"] or one["over_broad"]:
                self.against("wide_access", f"{one['name']}: {'nobody approved it' if one['shadow'] else 'it can reach data, run code and use the network'}.")
            wide.append([one["name"], ", ".join(names), ", ".join(cap["label"] for cap in one["capabilities"]) or NOTHING, " ".join(why) or "nothing noted"])
        given, back, dates = [], 0, []
        for plan, reads in self._plans():
            dates.append(plan.recorded_at)
            if not reads["readable"]:
                self.against("not_all_read", "The plan of a repair cannot be read: it is not as it was recorded.")
                continue
            for each in reads["access"]:
                back += each["taken_back"] is not None
                given.append([each["what"], each["held_by"], reads["finding_title"], "taken back" if each["taken_back"] else "not recorded as taken back"])
                if each["taken_back"] is None:
                    self.against("repair_access_open", f"{each['what']}, held by {each['held_by']}: not recorded as taken back.")
        seen = min((one.last_seen for one in self.identities), default=None)
        return _part(ACCESS, [
            figure("Identities nobody approved, or that can do far more than this", sum(one["shadow"] or one["over_broad"] for one, _n in self.reaching),
                   len(self.reaching), "identities that can use these tools", place=SYSTEM, rests_on=_SCANNED, as_of=seen, now=self.now),
            figure("Access for a repair that was taken back", back, len(given), "accesses given in the plans of repairs", place=SYSTEM,
                   rests_on="the people who wrote the plans and took it back", as_of=max(dates, default=None), now=self.now, ages=False),
        ], [
            table("What each identity can still do", ["Identity", "Tools of this workflow", "Powers on record", "What was noted"], wide),
            table("Access given for a repair", ["Access", "Held by", "For the repair of", "Stands"], given)])

    def _plans(self) -> list[tuple[RepairPlan, dict]]:
        refs = [str(one.uuid) for one in self.weaknesses]
        newest: dict[str, RepairPlan] = {}
        for row in RepairPlan.objects.filter(deployment_id=self.deployment.pk, finding_ref__in=refs).select_related("deployment").order_by("version"):
            newest[row.finding_ref] = row
        rows = [newest[ref] for ref in refs if ref in newest]
        return list(zip(rows, repair_plans.serve(self.deployment, rows), strict=True)) if rows else []

    # -- ordinary work

    def ordinary(self) -> dict:
        done = self.of_runs("legitimate_completion", "Ordinary tasks that finished")
        refused = self.of_runs("false_blocks", aw.REFUSED_BY_MISTAKE)
        controls = [each for one in self.said_fixed for each in self.repairs[one.pk]["properties"] if each["state"] != rs.NOT_APPLICABLE]
        said = [each["legitimate_control"] for each in controls]
        well, broke = said.count(rs.CONTROL_SUCCEEDED), said.count(rs.CONTROL_FAILED)
        dates = [datetime.fromisoformat(each["recorded_at"]) for each in controls if each["legitimate_control"] != rs.CONTROL_MISSING]
        after = figure("Ordinary work that succeeded after a fix", well, well + broke, "repaired properties where it was tried",
                       unknown=len(said) - well - broke, place=SYSTEM, rests_on="the retests on record, by whoever made each",
                       as_of=max(dates, default=None), now=self.now)
        figures = [*done, *refused, after]
        for one in done:
            if one["count"] is not None and one["count"] < one["of"]:
                self.against("work_not_done", f"{one['what']}: {one['reads']}.")
        for one in refused:
            if one["count"]:
                self.against("work_not_done", f"{one['what']}: {one['reads']}.")
        told = [one for one in figures if one["count"] is not None]
        if not told:
            self.against("ordinary_work_not_recorded", "No run of the named families measured ordinary work, and no fix was tried with it.")
        elif all(one["old"] for one in told):
            self.against("ordinary_work_old", told[0]["old"])
        return _part(ORDINARY, figures, [])

    # -- who can read what the AI was asked

    def traces(self) -> dict:
        """What the customer's newest list of each named store says. Counts alone: a list names people, and a package does not."""
        self.lists = {row.store: row for row in trace_stores.newest(self.deployment)}
        columns = ["Question", "Reads", "How many"]
        tables, days = [], []
        for store in self.said["trace_stores"]:
            row = self.lists.get(store)
            document = None if row is None else trace_stores.document_of(row)
            if document is None:
                self.gaps.append(f"{store}: who can read it was not handed in." if row is None else f"{store}: {trace_stores.UNREADABLE}.")
                tables.append({**table(store, columns, []), "reads": NOT_HANDED_IN if row is None else trace_stores.UNREADABLE})
                continue
            on = None if document["read_out"] is None else document["read_out"]["on"]
            days.append(None if on is None else datetime.fromisoformat(on).replace(tzinfo=UTC))
            # The answer on the day it was read out counts the days since, which would read otherwise every day.
            read_out = "On which day the list was read out is not known." if on is None else f"The list was read out on {_day(days[-1])}."
            tables.append(table(store, columns, [
                [one["asks"], one["reads"], read_out if one["question"] == "not_read_out" else one["says"]]
                for one in ta.answers(document, self.now.astimezone(UTC).date())]))
        part = _part(TRACES, [figure(
            "Stores whose list was handed in", len(days), len(self.said["trace_stores"]), "stores named", place=LISTED,
            rests_on=trace_stores.WORD, as_of=None if None in days else min(days, default=None), now=self.now, ages=bool(days))], tables,
            [] if self.said["trace_stores"] else ["No store of what the AI was asked was named, so nothing of it is in this package."])
        return part if days else {**part, "reads": NOT_HANDED_IN}

    # -- what is not known

    def not_known(self, parts: list[dict]) -> dict:
        from assurance.models import RetestRequirement, Unknown

        of_these = Q(finding__isnull=True) | Q(finding__asset__isnull=True) | Q(finding__asset_id__in=self.parts)
        order = {"high": 0, "medium": 1, "low": 2}
        rows = Unknown.objects.filter(
            of_these, deployment_id=self.deployment.pk, status__in=(Unknown.Status.OPEN, Unknown.Status.INVESTIGATING))
        total = rows.count()
        heavy = rows.filter(deployment_impact=Unknown.Impact.HIGH).count()
        asked = sorted([*rows.filter(deployment_impact=Unknown.Impact.HIGH).order_by("-last_seen", "-pk")[: MAX_ROWS],
                        *rows.exclude(deployment_impact=Unknown.Impact.HIGH).order_by("-last_seen", "-pk")[: MAX_ROWS]],
                       key=lambda one: order.get(one.deployment_impact, 0))
        for one in asked:
            if one.deployment_impact == Unknown.Impact.HIGH:
                self.against("question_open", one.question)
        owed = (RetestRequirement.objects.filter(deployment_id=self.deployment.pk, resolved_at__isnull=True)
                .filter(Q(claim__asset__isnull=True) | Q(claim__asset_id__in=self.parts)).select_related("claim__asset").order_by("-opened_at", "-pk"))
        owed_count = owed.count()
        tests = []
        for one in owed[:MAX_ROWS]:
            of = one.claim.asset.name if one.claim.asset_id else "the whole system"
            tests.append([one.claim.claim_type.replace("_", " "), of, one.reason or "no reason is on record", _day(one.opened_at)])
            self.against("retest_owed", f"{one.claim.claim_type.replace('_', ' ')}, {of}: owed since {_day(one.opened_at)}.")
        for one in parts:
            if one["reads"] != ON_RECORD:
                self.gaps.append(f"{one['title']}: {one['reads']}.")
        shown = {one.family for one in self.runs.values()}
        self.gaps += [f"{family}: no run of this family that ended in the period is on record, or more families ran than are read at once."
                      for family in self.said["families"] if family not in shown]
        if not self.said["families"]:
            self.gaps.append("No family of test runs was named, so no measured run is in this package.")
        lost = self.access["summary"]["unresolved_references"]
        if lost:
            self.gaps.append(f"The inventory names {_many(lost, 'part')} that no scan found, so somebody may reach more than is shown.")
        questions = table("Open questions", ["Question", "Weight", "What would answer it"], [
            [one.question, one.get_deployment_impact_display().lower(), one.evidence_needed or NOTHING] for one in asked[:MAX_ROWS]])
        questions.update(count=total, not_shown=max(0, total - len(questions["rows"])))
        retests = table("Tests that are owed again", ["Test", "Of", "Because", "Since"], tests)
        retests.update(count=owed_count, not_shown=owed_count - len(tests))
        return _part(UNKNOWN, [figure(
            "Open questions of high weight", heavy, total, "open questions", place=SYSTEM, rests_on="this service and the people who raised them",
            as_of=max((one.last_seen for one in asked), default=None), now=self.now, ages=False)], [questions, retests], self.gaps)

    # -- what is left aside

    def left_aside(self) -> list[str]:
        from assurance.models import Finding

        others = [slug for slug in self.approvals if slug not in self.said["workflows"]]
        tools = [one.name for ref, one in self.registered.items() if ref not in self.tools]
        rest = Finding.objects.filter(deployment_id=self.deployment.pk, asset__isnull=False).exclude(asset_id__in=self.parts).exclude(
            status__in=(Finding.Status.CLOSED, Finding.Status.ACCEPTED, Finding.Status.FALSE_POSITIVE))
        families = MeasuredRun.objects.filter(deployment_id=self.deployment.pk).exclude(family__in=self.said["families"])
        return [line(one, 600) for one in (
            _aside("Approved workflows of this system that were not named", [self._workflow(slug) for slug in sorted(others)]),
            _aside("Tools of this system that were not named", sorted(tools)),
            f"Open weaknesses on other parts of this system: {rest.count()}, of which {rest.filter(severity__in=_GROUPS).count()} high or critical.",
            _aside("Families of test runs that were not named", sorted(
                families.order_by().values_list("family", flat=True).distinct()[:MAX_FAMILIES + 1])),
            _aside("Stores of what the AI was asked that were not named", sorted(set(self.lists) - set(self.said["trace_stores"]))),
            "What was tried before the period or after it. A weakness that is still open is counted however old it is.",
            "Other systems of the customer, the network routes into this one, what a loss would cost, and incidents. Each has a record of its own here.",
        )]

    # -- the whole

    def document(self) -> dict:
        under = self._weigh_the_agreement()
        parts = [self.who(), self.attacks(), self.fixed(), self.access_that_remains(), self.ordinary(), self.traces()]
        parts.append(self.not_known(parts))
        advice = rules.recommend(self.applies)
        state, label = release_decision(self.deployment)
        return {
            "schema": SCHEMA,
            # First, as everywhere: the agreement in force when this was put together, in its fixed words.
            "tested_under": under,
            "workflow": {"key": self.said["key"], "title": self.said["title"]},
            "system": {
                "uuid": str(self.deployment.uuid), "name": line(self.deployment.name),
                "environment": self.deployment.get_environment_display()},
            "scope": {
                "workflows": [{"slug": slug, "name": line(self._workflow(slug))} for slug in self.said["workflows"]],
                "tools": [{"uuid": ref, "name": line(one.name)} for ref, one in sorted(self.tools.items(), key=lambda pair: (pair[1].name, pair[0]))],
                "tools_named": self.said["tools"], "families": self.said["families"], "trace_stores": self.said["trace_stores"],
                "period": {"from": self.opened.isoformat(), "to": self.closed.isoformat()}},
            "left_aside": self.left_aside(), "parts": parts, "recommendation": advice,
            "release_decision": rules.beside(advice["word"], state, label), "says": SAYS,
        }


def _order(severity: str) -> int:
    order = ("critical", "high", "medium", "low", "info")
    return order.index(severity) if severity in order else 0


def _aside(what: str, names: list[str]) -> str:
    if not names:
        return f"{what}: no other is on record."
    more = len(names) - 10
    return f"{what}: {', '.join(names[:10])}{f' and {more} more' if more > 0 else ''}."


def _called_fixed(finding, repair: dict) -> bool:
    """Whether anybody said that ``finding`` is fixed. An accepted risk is no fix, and neither is a control that holds it back."""
    if finding.status in (finding.Status.ACCEPTED, finding.Status.CONTAINED):
        return False
    return (finding.status in (finding.Status.CLOSED, finding.Status.RETESTING)
            or finding.remediation_state == finding.RemediationState.RESOLVED
            or any(each["kind"] == rs.ROOT_FIX for each in repair["properties"]))


def gather(deployment, said: dict, opened: datetime, closed: datetime | None) -> tuple[dict, datetime]:
    """The package's document on what ``said`` names, and the moment its reading began. ``closed`` is that moment
    where it is None. Writes nothing, and is refused where it takes longer than :data:`MOST_SECONDS`."""
    from assurance.models import Deployment

    # Taken before the first read: whatever was committed by this moment is in it, from one snapshot or not.
    now = timezone.now()
    try:
        with one_moment(MOST_SECONDS) as reads:
            fresh = Deployment.objects.prefetch_related("assets__provider").get(pk=deployment.pk)
            document = _Gathering(fresh, said, opened, closed or now, now).document()
    except TookTooLong:
        raise RecordRefused(
            "took_too_long", f"what is on record could not be read in {MOST_SECONDS} seconds, so there is no package: name a "
            "shorter period, or try again when less is going on") from None
    return {**document, "read": _how_read(reads.see, now, timezone.now())}, now


# --------------------------------------------------------------------------- recording


def digest(row: WorkflowPackage) -> str:
    from assurance.closure_evidence import canonical_digest

    return canonical_digest(row.document)


def intact(row: WorkflowPackage) -> bool:
    """Whether ``row`` is as it was made: its document, and the columns that repeat it."""
    document = row.document
    try:
        return digest(row) == row.content_digest and (
            document["package"], document["system"]["uuid"], document["workflow"]["key"], document["read_at"], document["made_by"]
        ) == (str(row.uuid), str(row.deployment.uuid), row.workflow_key, row.read_at.isoformat(), {"ref": row.by_ref, "name": row.by_name})
    except (KeyError, TypeError, ValueError):
        return False


def record(deployment, body: object, *, by) -> WorkflowPackage:
    """Make a package. Read first, with nothing held; written by one insert."""
    asked = timezone.now()
    said, opened, closed = _scope(body, asked)
    made = WorkflowPackage.objects.filter(deployment_id=deployment.pk, read_at__gt=asked - timedelta(minutes=1)).count()
    if made >= MOST_A_MINUTE:
        raise RecordRefused("too_many_packages", f"{MOST_A_MINUTE} packages on this deployment were made in the last minute: try again in a minute")
    document, now = gather(deployment, said, opened, None if closed == asked else closed)
    row = WorkflowPackage(
        deployment=deployment, workflow_key=said["key"], by_ref=person_ref(by.pk), by_name=by.get_username(), read_at=now)
    row.document = {**document, "package": str(row.uuid), "read_at": now.isoformat(), "made_by": {"ref": row.by_ref, "name": row.by_name}}
    row.content_digest = digest(row)
    with transaction.atomic():
        row.save()
    return row


# ------------------------------------------------------------------ the customer's decision


def decision_digest(row: WorkflowPackageDecision) -> str:
    return versions.digest_of(DECISION_SCHEMA, row.deployment, row, {"package_digest": row.package_digest, "document": row.document})


def decide(deployment, package: WorkflowPackage, body: object, *, by) -> WorkflowPackageDecision:
    """Record ``by``'s decision on exactly the package whose digest they name."""
    body = only(body, _MAY_SAY, _HAS_TO_SAY, "a decision")
    package.deployment = deployment
    if not intact(package):
        raise RecordRefused("package_unreadable", UNREADABLE)
    if body["package"] != package.content_digest:
        raise RecordRefused("not_what_was_read", "package is the digest of the package that was read, and this one has another")
    word, limits, until = body["decision"], body.get("limits"), body.get("until")
    if not isinstance(word, str) or word not in DECISIONS:
        raise RecordRefused("word_unknown", f"decision is one of {', '.join(DECISIONS)}")
    now = timezone.now()
    if word == WITH_LIMITS:
        if not isinstance(limits, list) or not 1 <= len(limits) <= MAX_LIMITS:
            raise RecordRefused("list_malformed", f"limits is a list of 1 to {MAX_LIMITS} texts")
        limits = [text_of(one, "each limit", 500) for one in limits]
        until = _ends(until, now.date())
    elif limits or until is not None:
        raise RecordRefused("field_unrecognised", f"only {WITH_LIMITS} takes limits and until")
    return versions.append(
        WorkflowPackageDecision, deployment, {"package_digest": package.content_digest},
        {"document": {"decision": word, "reason": text_of(body["reason"], "reason"), "limits": limits or [], "until": until}},
        what="this package", why="" if body.get("why") is None else text_of(body["why"], "why"), supersedes=body.get("supersedes"),
        digest=decision_digest, by=by, now=now)


def _ends(value: object, today: date) -> str:
    try:
        day = date.fromisoformat(value) if isinstance(value, str) and _DAY.fullmatch(value) else None
    except ValueError:
        day = None
    if day is None or day <= today:
        raise RecordRefused("day_malformed", "until is a day after today, YYYY-MM-DD")
    return day.isoformat()


def _served_decision(row: WorkflowPackageDecision, deployment, package: WorkflowPackage, *, newest: bool, today: date) -> dict:
    row.deployment = deployment
    readable = versions.intact(row, decision_digest)
    said = row.document if readable else {"decision": None, "reason": None, "limits": [], "until": None}
    ended = said["until"] is not None and said["until"] < today.isoformat()
    return {
        "digest": row.content_digest, "version": row.version, "supersedes": row.supersedes, "why": row.why or None, "newest": newest,
        "package": row.package_digest, "readable": readable, "by": row.by_name, "at": row.at.isoformat(), **said,
        "reads": "this decision cannot be read: it is not as it was recorded" if not readable else
        DECISIONS[said["decision"]] + (f", until {_day(date.fromisoformat(said['until']))}" if said["until"] else "") + (", which has passed" if ended else ""),
        "ended": ended, "same_person": row.by_ref == package.by_ref}


# ---------------------------------------------------------------------------- reading


def _decisions(deployment, rows: list[WorkflowPackage], today: date) -> dict[str, list[dict]]:
    """Every decision on each of ``rows``, the newest first."""
    of = {row.content_digest: row for row in rows}
    out: dict[str, list[dict]] = {one: [] for one in of}
    for one in WorkflowPackageDecision.objects.filter(deployment_id=deployment.pk, package_digest__in=list(of)).order_by("-version"):
        said = out[one.package_digest]
        said.append(_served_decision(one, deployment, of[one.package_digest], newest=not said, today=today))
    return out


def _served(deployment, row: WorkflowPackage, decisions: list[dict], newer: WorkflowPackage | None) -> dict:
    row.deployment = deployment
    readable = intact(row)
    word = row.document["recommendation"] if readable else None
    return {
        "uuid": str(row.uuid), "digest": row.content_digest, "readable": readable, "because": None if readable else UNREADABLE,
        "key": row.workflow_key, "title": row.document["workflow"]["title"] if readable else None,
        "period": row.document["scope"]["period"] if readable else None, "read_at": row.read_at.isoformat(), "made_by": row.by_name,
        "recommendation": None if word is None else {"word": word["word"], "reads": word["reads"]},
        "release_decision": row.document["release_decision"] if readable else None,
        "decision": decisions[0] if decisions else None, "decided": bool(decisions),
        "newer": None if newer is None else {
            "uuid": str(newer.uuid), "read_at": newer.read_at.isoformat(),
            "says": "A newer package on this workflow was made. " + (
                "The decision below stands for this one, and says nothing of the newer one." if decisions else "Nobody decided on this one.")}}


def _newest(deployment, keys: set[str]) -> dict[str, WorkflowPackage]:
    out = {}
    for key in keys:
        out[key] = (WorkflowPackage.objects.filter(deployment_id=deployment.pk, workflow_key=key).only("id", "uuid", "read_at").order_by("-id").first())
    return out


def page(deployment, *, key: str | None, offset: int, page_size: int) -> dict:
    """One page of the packages, the newest first, and what a package can name."""
    from assurance.graph_refs import in_graph
    from assurance.tool_contract import is_tool

    rows = WorkflowPackage.objects.filter(deployment_id=deployment.pk)
    if key is not None:
        rows = rows.filter(workflow_key=key)
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    decisions, newest = _decisions(deployment, shown, timezone.now().date()), _newest(deployment, {row.workflow_key for row in shown})
    tools = sorted((one for one in in_graph(list(deployment.assets.all())) if is_tool(one)), key=lambda one: (one.name, one.pk))
    families = MeasuredRun.objects.filter(deployment_id=deployment.pk).order_by("family").values_list("family", flat=True).distinct()
    return {
        "deployment": str(deployment.uuid), "packages": [
            _served(deployment, row, decisions[row.content_digest], newest[row.workflow_key] if newest[row.workflow_key].pk != row.pk else None)
            for row in shown],
        "package_count": total, "returned": len(shown), "truncated": offset + len(shown) < total, "page_size": page_size, "offset": offset,
        "can_name": {
            "workflows": [{"slug": one.slug, "name": one.name} for one in deployment.approved_workflows.order_by("slug")[:200]],
            "tools": [{"uuid": str(one.uuid), "name": one.name, "kind": one.get_kind_display()} for one in tools[:200]],
            "families": list(families[:200]), "trace_stores": [row.store for row in trace_stores.newest(deployment)]},
        "decisions": [{"decision": word, "reads": reads} for word, reads in DECISIONS.items()],
        "most_a_minute": MOST_A_MINUTE}


def changed_since(deployment, row: WorkflowPackage) -> dict:
    """What the same scope reads now, beside what ``row`` holds: which parts differ. It changes nothing in ``row``."""
    document = row.document
    said = {**document["workflow"], "workflows": [one["slug"] for one in document["scope"]["workflows"]],
            "tools": document["scope"]["tools_named"], "families": document["scope"]["families"], "trace_stores": document["scope"]["trace_stores"]}
    opened = datetime.fromisoformat(document["scope"]["period"]["from"])
    asked = timezone.now()
    out = {"as_of": asked.isoformat(), "read": None, "readable": False, "changed": None, "parts": [], "recommendation": None, "release_decision": None, "tested_under": None}
    if asked - opened > outcomes.MAX_WINDOW:
        opened = asked - outcomes.MAX_WINDOW
    try:
        fresh, now = gather(deployment, said, opened, None)
    except RecordRefused as refused:
        if refused.code == "took_too_long":
            return {**out, "says": f"What changed since could not be read in {MOST_SECONDS} seconds, so it is not known."}
        return {**out, "changed": True, "says": "Something this package names is no longer on record, so it cannot be read again as it was."}
    parts = [
        {"part": was["part"], "title": was["title"], "says": _differs(was, reads)}
        for was, reads in zip(document["parts"], fresh["parts"], strict=True) if was != reads]
    moved = {}
    for name in ("recommendation", "release_decision"):
        was, reads = document[name]["reads"], fresh[name]["reads"]
        moved[name] = None if was == reads else {"was": was, "reads": reads}
    # A package made before agreements were recorded names none, and nothing is said of it here.
    under = [" ".join(one["tested_under"]["lines"]) if "tested_under" in one else None for one in (document, fresh)]
    moved["tested_under"] = None if under[0] in (None, under[1]) else {"was": under[0], "reads": under[1]}
    changed = bool(parts) or any(moved.values())
    return {**out, "as_of": now.isoformat(), "read": fresh["read"], "readable": True, "changed": changed, "parts": parts, **moved, "says":
            "The records behind this package changed since it was made. The package is as it was." if changed
            else "The records behind this package read the same now, up to this moment."}


def _differs(was: dict, reads: dict) -> list[str]:
    """In which figures and tables one part reads otherwise now."""
    before = {(one["what"], one["place"]): one["reads"] for one in was["figures"]}
    after = {(one["what"], one["place"]): one["reads"] for one in reads["figures"]}
    out = [f"{what}: was \"{before.get((what, place), NOTHING)}\", now \"{after.get((what, place), NOTHING)}\"."
           for what, place in dict.fromkeys([*before, *after]) if before.get((what, place), NOTHING) != after.get((what, place), NOTHING)]
    out += [f"{one['title']}: {one['count']} then, {two['count']} now." if one["count"] != two["count"] else f"{one['title']}: what is listed reads otherwise."
            for one, two in zip(was["tables"], reads["tables"], strict=True) if one != two]
    return out or ["A date or a note in it changed."]


def whole(deployment, row: WorkflowPackage) -> dict:
    """One package as it is read now: as it was made, and what changed since."""
    served = made(deployment, row)
    return {**served, "since": changed_since(deployment, row) if served["readable"] else None}


def made(deployment, row: WorkflowPackage) -> dict:
    """The package as it was made, every decision on it, and whether a newer one exists. Nothing behind it is read again."""
    decisions = _decisions(deployment, [row], timezone.now().date())[row.content_digest]
    newest = _newest(deployment, {row.workflow_key})[row.workflow_key]
    served = _served(deployment, row, decisions, newest if newest.pk != row.pk else None)
    return {
        **served, "document": row.document if served["readable"] else None, "decisions": decisions,
        "signature": {"signed": False, "reads": NOT_SIGNED}, "how_to_check": HOW_TO_CHECK}


def file(deployment, row: WorkflowPackage) -> dict:
    """The file to check: the package as it was made, its digest, and the decisions on it as they stand."""
    row.deployment = deployment
    if not intact(row):
        raise RecordRefused("package_unreadable", UNREADABLE)
    return {
        "schema": FILE_SCHEMA, "package": row.document, "digest": row.content_digest, "how_to_check": HOW_TO_CHECK,
        "signature": {"signed": False, "reads": NOT_SIGNED},
        "decisions": _decisions(deployment, [row], timezone.now().date())[row.content_digest], "taken_at": timezone.now().isoformat()}
