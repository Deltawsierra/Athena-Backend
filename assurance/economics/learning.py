"""What new evidence on record says about the figures in force of one scenario version, and what a
person decided about it (``docs/economics/spec-v1.md``, section 57).

For each figure that evidence can speak of, :func:`proposals` gives the figure as stated, what the
evidence alone says and both together (:mod:`.engine.learning`). It is a proposal. A person takes
it, or leaves it, with a reason (:class:`~.models.LearningDecision`); taking it gives the entry for
a new version and changes nothing by itself.

**Which evidence speaks of which figure.** Nothing else is ever put to it:

- how often an event comes (the scenario's frequency, or an event's own): the incidents of the
  ledger that a second person confirmed, of this scenario, in the days watched. An incident and its
  corrections are one. A near miss is no incident and is counted beside;
- how many attempts are made: live measured runs that are not in the statement yet. **A test,
  on a copy or not, is never an attempt somebody made**, whatever it found;
- how many attempts get through: finished attack tests of the version in force, retests with them.
  A finding's own retest says whether one hole is closed and is no count of tries;
- how long an incident lasts: the measured lengths of section 58. A stated length and measured ones
  are not mixed: the measured stand beside it, to be taken or left.

**Nothing counts twice.** A person's figure of a day already knows what happened up to that day, so
only what came after it counts, unless the person says why the figure did not know it
(``earlier_because``). A figure that was itself taken from a decision names it, and every piece that
went into it is listed as in it already. Every piece in a proposal names the figure it is for, and
within one scenario an incident goes to one event only.

It writes nothing but the decision a person sends, and no stop, claim or release reads it.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date, timedelta
from decimal import Decimal
from uuid import UUID

from . import frequency_evidence as records
from . import losses, speeds
from .engine import frequency_evidence as fe
from .engine import learning as el
from .engine import scenario_simulation as ss
from .engine import speeds as es
from .engine.parameters import Parameter, Unit
from .engine.stated import StatedRefused, day, text
from .models import (
    FinancialScenario,
    FrequencyEvidence,
    LearningDecision,
    canonical_digest,
)
from .tolerance import whole_scenario

OFTEN, ATTEMPTS, THROUGH, LENGTH = "how_often", "attempts", "gets_through", "how_long"
FREQUENCY = ss.FREQUENCY_PARAMETER
REF = "learning:"
TAKEN, LEFT = "taken", "left"
NOT_NOTICED = "an incident nobody noticed is not in the count, so the true number can be higher"
NOT_SAID = "nobody has said that every incident of these days is in the ledger: it is taken so here"
LIMITS = {
    OFTEN: (NOT_NOTICED, "the count takes incidents as independent of each other: those that come in waves make it less sure than it reads"),
    ATTEMPTS: ("attempts that nobody noticed are not in the count",),
    THROUGH: ("a test's share is that of our attacks, not of every attacker", "tries that repeat one case make it less sure than it reads"),
    LENGTH: speeds.LIMITS,
}
STANDS = "It is a proposal. Nothing changes until a person puts it into a new version."


def _refused(code: str, detail: str = "") -> el.LearningRefused:
    return el.LearningRefused(code, detail)


# ------------------------------------------------------------------------ the days watched


def window(asked: Mapping, today: date) -> dict:
    """The days a person says were watched, and why the ledger is whole for them; or nothing."""
    unknown = set(asked) - {"from", "to", "because", "earlier_because"}
    if unknown:
        raise _refused("learning_window", f"{sorted(unknown)} is not read here")
    try:
        held = {name: day(asked[name], name) for name in ("from", "to") if asked.get(name) is not None}
        held.update({name: text(asked[name], name) for name in ("because", "earlier_because") if asked.get(name) is not None})
    except StatedRefused as refused:
        raise _refused("learning_window", refused.detail) from None
    if held.get("to", "") > today.isoformat() or held.get("from", "") > held.get("to", today.isoformat()):
        raise _refused("learning_window")
    return held


def _days_watched(known: date, taken: bool, asked: Mapping, today: date) -> tuple[date, date, bool]:
    """The first and the last day that count, and whether the figure already knew the days before.
    A figure taken from a decision knows them for certain: no reason opens them again."""
    last = date.fromisoformat(asked["to"]) if "to" in asked else today
    first = date.fromisoformat(asked["from"]) if "from" in asked else known + timedelta(days=1)
    if first <= known and (taken or "earlier_because" not in asked):
        return known + timedelta(days=1), last, True
    return first, last, False


# --------------------------------------------------------------------- the pieces on record


def _before(parameter: Parameter, scenario) -> tuple[dict | None, dict[str, str]]:
    """The decision the figure was taken from, and every piece that went into it by its record."""
    ref = str(parameter.evidence_ref or "")
    if not ref.startswith(REF):
        return None, {}
    try:
        row = LearningDecision.objects.filter(deployment_id=scenario.deployment_id, uuid=UUID(ref.removeprefix(REF))).first()
    except ValueError:
        row = None
    if row is None or not row.holds():
        return {"decision": ref.removeprefix(REF), "on_record": False}, {}
    held = {piece["ref"]: piece["went_into"] for piece in [*row.proposal["already_in"], *row.proposal["pieces"]]}
    return {"decision": str(row.uuid), "on_record": True, "by": row.author_username}, held


def _incidents(scenario, kinds: frozenset[str], elsewhere: frozenset[str], first: date, last: date, known: Mapping,
               goes_into: str) -> dict:
    """The confirmed incidents of the scenario in the days, one piece each, and what is left out."""
    versions = whole_scenario(scenario.pk)
    rows, _, stands = losses.walk(scenario.deployment)

    def root(row):
        while row.corrects_id is not None:
            row = rows[row.corrects_id]
        return row

    pieces, already, left = [], [], []
    near = waiting = nameless = other = 0
    for row, why in stands:
        if why == losses.NOT_VERIFIED:
            waiting += 1
            continue
        if not first.isoformat() <= row.said["happened_on"] <= last.isoformat():
            continue
        if row.scenario_id not in versions:
            nameless += row.scenario_id is None
            continue
        ref = str(root(row).uuid)
        if ref in known:
            already.append({"kind": "incident", "ref": ref, "on": row.said["happened_on"], "went_into": known[ref]})
        elif why == losses.NOT_CONFIRMED:
            waiting += 1
        elif row.said["near_miss"]:
            near += 1
        elif row.said["kind"] in elsewhere or (kinds and row.said["kind"] not in kinds):
            other += 1
        else:
            pieces.append({"kind": "incident", "ref": ref, "on": row.said["happened_on"], "went_into": goes_into})
    for count, why in (
        (waiting, "not confirmed by a second person, or the stored entry does not verify"),
        (near, "a near miss: it came to no loss, and this figure counts losses"),
        (nameless, "it names no scenario, so it is counted for none"),
        (other, "its kind of cost is another event's, or two events', so nothing says that it is of this one"),
    ):
        if count:
            left.append({"entries": count, "why": why})
    pieces.sort(key=lambda one: (one["on"], one["ref"]))
    days = [piece["on"] for piece in pieces]
    twice = sorted({on for on in days if days.count(on) > 1})
    notes = [f"more than one entry is of {', '.join(twice)}: if they are one incident, correct one of them, else it counts twice"] if twice else []
    return {"pieces": pieces, "already_in": already, "left_out": left, "notes": notes}


def _runs(scenario, item: Mapping, part: str, goes_into: str) -> dict:
    """The measured runs that the statement of parts does not hold yet, for one of its parts."""
    held = records._Runs(scenario.deployment, item["family"], item["unit"])
    tests = part == fe.SUCCEEDS
    sources = item[part]["sources"]
    known = {one["ref"] for one in sources}
    digests = {one["digest"] for one in sources}
    new, left = [], {}
    taken = [(row.window_start, row.window_end) for ref, row in held.rows.items() if ref in known and row.window_start and row.window_end]
    for ref, row in sorted(held.rows.items(), key=lambda pair: pair[1].pk):
        if ref in known:
            continue
        why = held._why_not(row)
        if why is not None:
            why = fe.REFUSALS[why]
        elif held.is_test(row) is not tests:
            why = "a live run: it speaks of how many attempts are made" if tests else (
                "our own attack test: it never says how often somebody tries")
        elif row.supersedes in digests:
            why = "it corrects a run that is in the figure already: state the parts anew with it"
        elif tests and records.version_of(row) != item["version"]:
            why = "a test of another version than the one the figure is of"
        elif not tests and (row.window_start is None or row.window_end is None):
            why = "it records no window, so no rate can be read from it"
        elif not tests and any(row.window_start < b and row.window_end > a for a, b in taken):
            why = "its time is counted already by another run"
        if why is not None:
            left[why] = left.get(why, 0) + 1
            continue
        if not tests:
            taken.append((row.window_start, row.window_end))
        new.append(row)
    return {
        "rows": new, "total": held.total(new),
        "pieces": [{"kind": records.RUN, "ref": str(row.uuid), "on": (row.window_end or row.recorded_at).date().isoformat(),
                    "went_into": goes_into} for row in new],
        "already_in": [{"kind": records.RUN, "ref": ref, "on": None, "went_into": goes_into} for ref in sorted(known)],
        "left_out": [{"entries": n, "why": why} for why, n in sorted(left.items())], "notes": [],
    }


# --------------------------------------------------------------------------- one proposal


def _stated(parameter: Parameter) -> dict:
    return {"name": parameter.name, "unit": parameter.unit.value, **{at: Parameter.text(getattr(parameter, at)) for at in ("low", "base", "high")},
            "source_type": parameter.source_type.value, "rests_on": parameter.evidence_ref or "no evidence is named",
            "stated_for": parameter.effective_date.isoformat() if parameter.effective_date else None}


def _proposal(kind: str, parameter: Parameter, found: Mapping, worked: Mapping, **more) -> dict:
    """The one document of a proposal. ``says_first`` is what a reader must see before any figure."""
    together = worked["together"]
    says = [worked["contradiction"]["says"]] if worked["contradiction"] else []
    says += [worked["little"]] if worked["little"] else []
    entry = None
    if together is not None:
        entry = {"unit": parameter.unit.value, "low": together["low"], "base": together["base"], "high": together["high"],
                 "source_type": parameter.source_type.value, "distribution": together.get("distribution")}
    return {
        "figure": parameter.name, "kind": kind, "says_first": says, "stated": _stated(parameter), "evidence_alone": worked["alone"],
        "together": together, "weight": worked["weight"], "contradiction": worked["contradiction"], "little": worked["little"],
        "pieces": found["pieces"], "already_in": found["already_in"], "left_out": found["left_out"], "notes": found["notes"],
        "taken_from": more.pop("taken_from", None), "entry": entry, "does_not_say": list(LIMITS[kind]), "stands": STANDS, **more,
    }


def _no_weight(parameter: Parameter) -> str:
    return el.CERTAIN if parameter.low == parameter.high else el.NEVER


def _how_often(scenario, parameter: Parameter, stated, kinds, elsewhere, asked: Mapping, today: date) -> dict:
    taken, known = _before(parameter, scenario)
    known_on = parameter.effective_date or scenario.recorded_at.date()
    first, last, moved = _days_watched(known_on, taken is not None and taken["on_record"], asked, today)
    if last < first:
        found = {"pieces": [], "already_in": [], "left_out": [], "notes": [f"no day after {known_on} was watched yet"]}
        worked = {"alone": None, "together": None, "weight": None, "contradiction": None, "little": "Nothing was watched since the figure was stated."}
        return _proposal(OFTEN, parameter, found, worked, taken_from=taken, window=None)
    found = _incidents(scenario, kinds, elsewhere, first, last, known, parameter.name)
    if moved:
        found["notes"].append(f"days up to {known_on} are not counted: the figure was stated for that day and knew them"
                              + ("" if taken else ". If it did not, say why"))
    if "because" not in asked:
        found["notes"].append(NOT_SAID)
    weight = _own_weight(stated) or el.rate_weight(parameter.low, parameter.base, parameter.high)
    worked = el.often(weight, len(found["pieces"]), Decimal((last - first).days + 1))
    if weight is None:
        found["notes"].insert(0, _no_weight(parameter))
    return _proposal(OFTEN, parameter, found, worked, taken_from=taken, window={
        "from": first.isoformat(), "to": last.isoformat(), "because": asked.get("because"), "earlier_because": asked.get("earlier_because")})


def _own_weight(stated) -> el.Weight | None:
    """The Gamma that a stated negative binomial says itself: how unsure its own rate is."""
    if stated is None or stated.distribution_id != "negative_binomial":
        return None
    held = ss.build(stated, fe.SourceType.EXPERT_ESTIMATE)
    return el.Weight(held.size, held.probability / (1 - held.probability))


def _part(scenario, item: Mapping, part: str, parameter: Parameter) -> dict:
    """New runs for a part that was itself counted: its weight is what was counted, no guess."""
    found = _runs(scenario, item, part, parameter.name)
    failed, allowed, unknown = found["total"]
    body = item[part]
    if part == fe.SUCCEEDS:
        weight = el.Weight(1 + body["successes"], 1 + body["tries"] - body["successes"])
        worked = el.through(weight, allowed, failed + allowed) if failed + allowed else None
    else:
        weight = el.Weight(sum(body[one] for one in ("blocked", "allowed", "unknown")) + 1, float(Decimal(body["days"]) / 365))
        seconds = sum((row.window_end - row.window_start).total_seconds() for row in found["rows"])
        days = (Decimal(str(seconds)) / 86400).quantize(Decimal("0.000001"))
        worked = el.often(weight, failed + allowed + unknown, days) if days > 0 else None
    if worked is None:
        worked = {"alone": None, "together": None, "weight": None, "contradiction": None, "little": "No new run is on record for this figure."}
    if unknown and part == fe.SUCCEEDS:
        found["notes"].append(f"{unknown} tries with an outcome nobody knows are left out")
    proposal = _proposal(THROUGH if part == fe.SUCCEEDS else ATTEMPTS, parameter, found, worked, window=None)
    # A counted part is never typed in: a new version names the runs, and the service counts them again.
    proposal["entry"] = None if worked["together"] is None else {
        "state_the_parts_with_runs": sorted({one["ref"] for one in [*found["already_in"], *found["pieces"]]})}
    return proposal


def _how_long(scenario, parameter: Parameter) -> dict:
    taken, _ = _before(parameter, scenario)
    held = speeds.for_a_length(scenario.deployment)
    low, high = Decimal(Parameter.text(parameter.low)), Decimal(Parameter.text(parameter.high))
    pieces = [{**piece, "went_into": parameter.name} for piece in held["pieces"]]
    found = {"pieces": pieces, "already_in": [], "left_out": [], "notes": []}
    measured, against = held["range"], None
    if measured is None:
        little = f"{held['count']} measured lengths: {es.TOO_FEW}."
    else:
        little = None
        found["notes"].append(measured["says"])
        if Decimal(measured["low"]) > high or Decimal(measured["high"]) < low:
            against = {"side": "higher" if Decimal(measured["low"]) > high else "lower", "chance": None, "says": (
                f"Your figure and the evidence contradict each other: all {held['count']} measured lengths lie outside your range.")}
    worked = {"alone": None if measured is None else {**{at: measured[at] for at in ("low", "base", "high")}, "count": held["count"]},
              "together": None, "weight": None, "contradiction": against, "little": little}
    proposal = _proposal(LENGTH, parameter, found, worked, taken_from=taken, window=None)
    proposal["notes"].append("a stated length and measured ones are not mixed: take the measured range, or keep yours")
    if measured is not None:
        proposal["entry"] = {"unit": Unit.HOURS.value, **{at: measured[at] for at in ("low", "base", "high")},
                             "source_type": fe.SourceType.CUSTOMER_PROVIDED.value, "distribution": None}
    return proposal


# ------------------------------------------------------------------ every figure of a version


def proposals(scenario: FinancialScenario, asked: Mapping, today: date) -> list[dict]:
    """A proposal for each figure of the version in force that evidence can speak of."""
    from .simulation_service import load_input

    if FinancialScenario.objects.filter(supersedes=scenario).exists():
        raise _refused("learning_not_in_force", str(scenario.uuid))
    asked = window(asked, today)
    si = load_input(scenario)
    kinds = {event.loss_event_id: frozenset(c.family for c in event.components) for event in si.events}
    timings = {} if si.occurrence is None else {t.event_key: t for t in si.occurrence.timings}
    alone = {key for key, timing in timings.items() if timing.frequency is not None or timing.parts}
    found = []
    if si.frequency is not None:
        # The scenario's own frequency is that of every event that states none.
        mine = frozenset().union(*(held for key, held in kinds.items() if key not in alone)) if alone else frozenset()
        others = frozenset().union(*(kinds[key] for key in alone if key in kinds)) if alone else frozenset()
        found.append(_how_often(scenario, si.frequency, si.stated.get(si.frequency.name), mine, others, asked, today))
    for key, timing in sorted(timings.items()):
        if timing.frequency is None:
            continue
        others = frozenset().union(*(held for other, held in kinds.items() if other != key))
        stated = si.occurrence.distributions.get(timing.frequency.name)
        found.append(_how_often(scenario, timing.frequency, None if stated is None else ss.parse_stated(stated, timing.frequency.name),
                                kinds.get(key, frozenset()), others, asked, today))
    row = FrequencyEvidence.objects.filter(scenario=scenario).first()
    for item in () if row is None else row.document["events"]:
        parts = dict(zip(fe.PARTS, timings[item["event_key"]].parts, strict=True))
        found += [_part(scenario, item, part, parts[part]) for part in (fe.ATTEMPTS, fe.SUCCEEDS)]
    named = ss._named(si)
    found += [_how_long(scenario, named[name]) for name in sorted(set(es.hours_read(si).values())) if name in named]
    for one in found:
        one["scenario"] = str(scenario.uuid)
        one["digest"] = canonical_digest(one)
    return found


def decided(scenario: FinancialScenario, said: Mapping, today: date) -> tuple[dict, dict]:
    """``(what is stored of the decision, the proposal it is about)``, worked out again."""
    unknown = set(said) - {"figure", "decision", "because", "digest", "from", "to", "watched_because", "earlier_because"}
    if unknown or said.get("decision") not in (TAKEN, LEFT) or not isinstance(said.get("figure"), str):
        raise StatedRefused("stated_malformed", f"a decision holds figure, decision ({TAKEN} or {LEFT}), because and the digest read")
    because = text(said.get("because"), "because")
    asked = {"from": said.get("from"), "to": said.get("to"), "because": said.get("watched_because"), "earlier_because": said.get("earlier_because")}
    proposal = next((one for one in proposals(scenario, asked, today) if one["figure"] == said["figure"]), None)
    if proposal is None:
        raise _refused("learning_figure_unknown", said["figure"][:100])
    if said.get("digest") != proposal["digest"]:
        raise _refused("learning_differs")
    if said["decision"] == TAKEN:
        if not proposal["pieces"] and not (proposal["kind"] == OFTEN and proposal["window"]):
            raise _refused("learning_no_evidence", proposal["figure"])
        if proposal["entry"] is None:
            raise _refused("learning_nothing_together", proposal["figure"])
    return {"figure": said["figure"], "decision": said["decision"], "because": because}, proposal


def entry_of(row: LearningDecision) -> dict | None:
    """What a new version states for the figure where the proposal was taken: it names the decision."""
    entry = row.proposal["entry"]
    if row.said["decision"] != TAKEN or entry is None or "state_the_parts_with_runs" in entry:
        return None if row.said["decision"] != TAKEN else entry
    held = {key: value for key, value in entry.items() if value is not None}
    watched = row.proposal["window"]
    return {**held, "evidence_ref": f"{REF}{row.uuid}", "effective_date": watched["to"] if watched else row.recorded_at.date().isoformat()}


def served(row: LearningDecision) -> dict:
    if not row.holds():
        return {"uuid": str(row.uuid), "verified": False, "not_reported": "the stored decision does not verify, so what it says is not shown"}
    return {"uuid": str(row.uuid), "verified": True, **row.said, "by": row.author_username, "at": row.recorded_at.isoformat(),
            "scenario": row.proposal["scenario"], "proposal": row.proposal, "entry_for_a_new_version": entry_of(row),
            "changes_a_figure": False}


def document(scenario: FinancialScenario, asked: Mapping, today: date) -> dict:
    """The page: every proposal, contradictions first, each with what was decided on it before."""
    found = proposals(scenario, asked, today)
    rows = list(LearningDecision.objects.filter(scenario_id__in=whole_scenario(scenario.pk)).order_by("-id"))
    for one in found:
        last = next((row for row in rows if row.holds() and row.said["figure"] == one["figure"]
                     and row.proposal["scenario"] == one["scenario"]), None)
        one["decided"] = None if last is None else {
            "decision": last.said["decision"], "by": last.author_username, "at": last.recorded_at.isoformat(), "because": last.said["because"],
            "uuid": str(last.uuid), "evidence_is_the_same": last.proposal["pieces"] == one["pieces"] and last.proposal["window"] == one["window"]}
    found.sort(key=lambda one: (one["contradiction"] is None, not one["pieces"], one["figure"]))
    return {"schema": el.SCHEMA, "scenario": str(scenario.uuid), "proposals": found, "decisions": [served(row) for row in rows],
            "not_learned": "the share of successes that do harm is not learned here: state the three parts anew with the incidents recorded",
            "statement": STANDS, "changes_a_figure": False}


__all__ = ["REF", "decided", "document", "entry_of", "proposals", "served"]
