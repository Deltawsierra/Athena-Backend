"""Time to find, time to answer, and wrong alarms: what each reads as. PURE: plain data in,
plain data out, with no database, clock, network or file.

Three questions a customer asks, and what the records can answer:

TIME TO FIND ends when a finding was first recorded here. When a weakness BEGAN is in no
record, so there are three beginnings, each with a figure of its own and never mixed: the
last full scan of the same target that did not report it, a beginning a named person stated
with evidence, and the start of an exercise. Every other finding is counted as one whose
beginning is not known. A finding somebody else made first is counted apart: it is none of
ours, however soon we recorded it.

TIME TO ANSWER begins when a finding was first recorded. It has three ends, shown apart and
never averaged into one: a person answered it, it was held back, and a retest no longer
showed it, which is never called fixed. At each mark (:data:`MARKS`) only the findings that
are old enough are judged (``mythos_core.on_time_work``). One not answered by then is a miss,
never left out, and one too new is counted as too new.

WRONG ALARMS are two figures. Among the findings a named person has decided, how many were
called wrong. And on a fixed list of cases run on two versions, what changed
(:func:`before_and_after`): that one alone supports "fewer than before", and only where an
exact test on the cases that changed shows it and no fewer attacks are caught.

A count is always given. What was not measured reads ``not known``, never 0 and never none. A
share carries an interval only from :data:`LEAST_CASES` cases on, and never for a count of
every finding of a window, which was not sampled.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from math import comb

from mythos_core import bounds
from mythos_core.on_time_work import measure_on_time

NOT_KNOWN = "not known"

#: The days after which an answer is looked for (first version: a choice, not a measurement).
MARKS = (1, 7, 30)
#: The fewest different cases a share is given for (first version). With none of 20 flagged
#: the share could still be almost 14 in 100.
LEAST_CASES = 20
#: ``1 / 20``: how often two equal versions may be told apart by chance.
_CHANCE = 20

#: An end that came, at a time nobody wrote down.
NOT_RECORDED = "not_recorded"

# ------------------------------------------------------------------ what is measured

US = "us"
CUSTOMER = "customer"
SOMEBODY_ELSE = "somebody_else"
FOUND_FIRST_BY = (US, CUSTOMER, SOMEBODY_ELSE, "not_known")

STATED = "stated"
EXERCISE = "exercise"
BEGINNINGS = (STATED, EXERCISE)

WRONG = "wrong"
RIGHT = "right"
UNDECIDED = "undecided"
DECISIONS = (WRONG, RIGHT, UNDECIDED, NOT_RECORDED)

ENDS = ("answered", "held_back", "not_seen_on_retest")


@dataclass(frozen=True)
class Look:
    """One finished scan: when it was started, of what, the checks it ran in full, whether it
    ran every check it could, and the findings it reported, by fingerprint."""

    at: datetime
    target: str
    performed: frozenset[str]
    full: bool
    reported: frozenset[str]


@dataclass(frozen=True)
class Found:
    """One finding of the window. ``ends`` holds, by the names of :data:`ENDS`, the instant
    each came, None where it has not, and :data:`NOT_RECORDED` where it has and nobody wrote
    down when. ``began`` is ``(kind, earliest, latest)`` as a person stated it, or None."""

    ref: str
    fingerprint: str
    severity: str
    first_seen: datetime
    decided: str
    ends: Mapping[str, datetime | str | None]
    began: tuple[str, datetime, datetime] | None = None
    found_first_by: str | None = None


# ------------------------------------------------------------------------- figures


def share(count: int, of: int) -> dict:
    """``count`` of ``of``, with the interval it stands in, or why there is none. Each end of
    the interval holds at 95 percent, so the two together are a 90 percent interval; the
    lower end is the core's bound read from the other side, and both are rounded outward."""
    figure: dict = {"count": count, "of": of, "low": None, "high": None}
    if of == 0:
        return {**figure, "count": None, "reads": NOT_KNOWN, "why": "nothing_measured"}
    figure["reads"] = f"{count} of {of}"
    if of < LEAST_CASES:
        return {**figure, "why": "too_few_cases"}
    if of > bounds.MAX_TRIALS:
        return {**figure, "why": "too_many_cases"}
    step = bounds.DENOMINATOR
    figure["low"] = (step - round(bounds.upper_95(of - count, of) * step)) / step
    figure["high"] = bounds.upper_95(count, of)
    return {**figure, "why": None}


def _seconds(value: timedelta) -> int:
    return value // timedelta(seconds=1)


def spread(ended: Iterable[timedelta], still_open: int = 0) -> dict:
    """The shortest, the middle and the longest of ``ended``, in seconds. The middle is read
    over all of them, one still open counting as longer than any, and is None where half or
    more have not ended."""
    times = sorted(_seconds(one) for one in ended)
    all_of_them = len(times) + still_open
    at = all_of_them // 2
    return {
        "count": len(times),
        "shortest_seconds": times[0] if times else None,
        "middle_seconds": times[at] if at < len(times) else None,
        "longest_seconds": times[-1] if times else None,
        "reads": NOT_KNOWN if not times else f"{len(times)} measured",
    }


# -------------------------------------------------------------------- time to find


def last_full_look_without(found: Found, looks: Sequence[Look]) -> tuple[Look, Look] | None:
    """The last full scan of the same target that did not report ``found``, and the scan that
    then did, or None. The earlier one ran every check the later one ran in full, so the check
    that reported the finding was among them. It may still have been there: a scan does not
    reach every page each time, and nothing here says it began in between."""
    ordered = sorted((look for look in looks if look.at <= found.first_seen), key=lambda look: look.at)
    first = next((n for n, look in enumerate(ordered) if found.fingerprint in look.reported), None)
    if first is None:
        return None
    finder = ordered[first]
    for look in reversed(ordered[:first]):
        if look.target == finder.target and look.full and finder.performed and finder.performed <= look.performed:
            return look, finder
    return None


def time_to_find(alarms: Sequence[Found], looks: Sequence[Look]) -> dict:
    """How long before each of ``alarms`` was recorded its beginning was, by beginning."""
    ours = [one for one in alarms if one.found_first_by not in (CUSTOMER, SOMEBODY_ELSE)]
    after_a_scan, between, stated, exercise, unknown = [], [], [], [], 0
    for one in ours:
        pair = last_full_look_without(one, looks)
        if pair is not None:
            after_a_scan.append(one.first_seen - pair[0].at)
            between.append(pair[1].at - pair[0].at)
        if one.began is not None:
            kind, earliest, latest = one.began
            (exercise if kind == EXERCISE else stated).append((one.first_seen - latest, one.first_seen - earliest))
        if pair is None and one.began is None:
            unknown += 1

    def ranged(pairs: list) -> dict:
        return {"at_least": spread(low for low, _high in pairs), "at_most": spread(high for _low, high in pairs)}

    return {
        "findings": len(alarms),
        "found_first_by_somebody_else": len(alarms) - len(ours),
        "beginning_not_known": unknown,
        "after_a_full_scan_without_it": {**spread(after_a_scan), "between_the_two_scans": spread(between)},
        "after_a_stated_beginning": ranged(stated),
        "after_an_exercise_began": ranged(exercise),
    }


# ------------------------------------------------------------------ time to answer


def _spelled(when: datetime) -> str:
    return when.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _job(one: Found, end: str) -> dict:
    came = one.ends.get(end)
    # An end nobody dated is handed over as it is: the core lists it, and counts it in no share.
    finished = _spelled(came) if isinstance(came, datetime) else came
    return {
        "id": one.ref, "group": one.severity, "offered_at": _spelled(one.first_seen), "finished_at": finished,
        "rejected": False}


def _at_mark(alarms: Sequence[Found], end: str, days: int, as_of: datetime) -> dict:
    old_enough = [one for one in alarms if one.first_seen + timedelta(days=days) <= as_of]
    figures = measure_on_time([_job(one, end) for one in old_enough], {"value": days, "unit": "d"}, None)

    def row(from_core: Mapping) -> dict:
        judged = from_core["offered"]
        return {
            "judged": judged, "in_time": from_core["on_time"] if judged else None,
            "later": from_core["late"] if judged else None, "not_yet": from_core["unfinished"] if judged else None,
            "time_not_recorded": from_core["unmatched"],
            "reads": f"{from_core['on_time']} of {judged}" if judged else NOT_KNOWN,
        }

    nothing = {"offered": 0, "on_time": 0, "late": 0, "unfinished": 0, "unmatched": 0}
    return {
        "days": days, **row(figures["pooled"] or nothing), "too_new_to_judge": len(alarms) - len(old_enough),
        "by_severity": [{"severity": group["group"], **row(group)} for group in figures["groups"]],
    }


def time_to_answer(alarms: Sequence[Found], as_of: datetime) -> dict:
    """How long after each of ``alarms`` was recorded each of its three ends came."""
    out: dict = {"findings": len(alarms)}
    for end in ENDS:
        came = [(one, one.ends.get(end)) for one in alarms]
        still_open = [one.first_seen for one, when in came if when is None]
        out[end] = {
            **spread((when - one.first_seen for one, when in came if isinstance(when, datetime)), len(still_open)),
            "not_yet": len(still_open),
            "time_not_recorded": sum(when == NOT_RECORDED for _one, when in came),
            "oldest_not_yet_seconds": _seconds(as_of - min(still_open)) if still_open else None,
            "marks": [_at_mark(alarms, end, days, as_of) for days in MARKS],
        }
    return out


def stops_answered(stops: Sequence[tuple[datetime, datetime | None]]) -> dict:
    """How long the engine took to answer each Stop asked of a scan: asked, answered."""
    owed = [asked for asked, answered in stops if answered is None]
    return {
        **spread((answered - asked for asked, answered in stops if answered is not None), len(owed)),
        "asked": len(stops), "still_owed": len(owed)}


# -------------------------------------------------------------------- wrong alarms


def wrong_alarms(alarms: Sequence[Found]) -> dict:
    """Of the findings a named person has decided, how many were called wrong, and the two
    ends the undecided ones could still move it to."""
    n = {decision: sum(one.decided == decision for one in alarms) for decision in DECISIONS}
    decided, waiting = n[WRONG] + n[RIGHT], n[UNDECIDED]
    return {
        **share(n[WRONG], decided),
        "undecided": waiting,
        "decided_by_nobody_recorded": n[NOT_RECORDED],
        "if_no_undecided_one_is_wrong": [n[WRONG], decided + waiting],
        "if_every_undecided_one_is_wrong": [n[WRONG] + waiting, decided + waiting],
    }


# ---------------------------------------------------------------- before and after

ORDINARY = "ordinary"
ATTACK = "attack"
CASE_KINDS = (ORDINARY, ATTACK)

FEWER = "fewer"
MORE = "more"
NO_DIFFERENCE_SHOWN = "no_difference_shown"


def change_shown(fewer: int, more: int) -> bool:
    """Whether the cases that changed, ``fewer`` one way and ``more`` the other, show a
    difference: the exact two-sided sign test at 1 in 20, in whole numbers. Six changed cases
    all one way are the first that do, and five are not enough."""
    changed = fewer + more
    tail = sum(comb(changed, n) for n in range(min(fewer, more) + 1))
    return changed > 0 and 2 * tail * _CHANCE <= 2**changed


def _side(case: Mapping, side: str) -> bool | None:
    ran = case[side]
    return None if ran is None else ran["alarms"] > 0


def _pairs(cases: Sequence[Mapping]) -> dict:
    """One kind's cases on both versions. The unit is the case: one flagged in any of its runs
    is flagged, and the runs stand beside it."""
    read = [(_side(case, "before"), _side(case, "after")) for case in cases]
    both = [pair for pair in read if None not in pair]
    fewer, more = both.count((True, False)), both.count((False, True))
    if not both:
        change = NOT_KNOWN
    elif change_shown(fewer, more):
        change = FEWER if fewer > more else MORE
    else:
        change = NO_DIFFERENCE_SHOWN
    return {
        "cases": len(cases), "read_on_both": len(both), "not_read_on_both": len(cases) - len(both),
        "before": share(sum(before for before, _after in both), len(both)),
        "after": share(sum(after for _before, after in both), len(both)),
        "no_longer_flagged": fewer, "newly_flagged": more, "change": change,
        "runs_before": sum(case["before"]["runs"] for case in cases if case["before"] is not None),
        "runs_after": sum(case["after"]["runs"] for case in cases if case["after"] is not None),
    }


def _says(ordinary: Mapping, attacks: Mapping) -> str:
    if ordinary["change"] == NOT_KNOWN:
        return "Not known: no ordinary case was read on both versions."
    said = (
        f"On the same {ordinary['read_on_both']} ordinary cases, the version before raised a wrong alarm on "
        f"{ordinary['before']['count']} and the version after on {ordinary['after']['count']}."
    )
    if attacks["change"] == NOT_KNOWN:
        return f"{said} Whether it still catches attacks is not known: no attack case was read on both."
    said += (
        f" On the same {attacks['read_on_both']} attack cases, it caught {attacks['before']['count']} before and "
        f"{attacks['after']['count']} after."
    )
    return said


def before_and_after(cases: Sequence[Mapping]) -> dict:
    """What a change of version did to a fixed list of cases, each run on both. A case the
    people who made the change had used is shown apart and never counts toward "fewer"."""
    new = [case for case in cases if not case["used_for_the_change"]]
    used = [case for case in cases if case["used_for_the_change"]]
    ordinary = _pairs([case for case in new if case["kind"] == ORDINARY])
    attacks = _pairs([case for case in new if case["kind"] == ATTACK])
    return {
        "wrong_alarms": ordinary, "attacks_caught": attacks,
        # Never one without the other: a detector that flags nothing raises no wrong alarm.
        "fewer_wrong_alarms": (
            None if NOT_KNOWN in (ordinary["change"], attacks["change"])
            else ordinary["change"] == FEWER and attacks["no_longer_flagged"] <= attacks["newly_flagged"]
        ),
        "used_for_the_change": {
            "wrong_alarms": _pairs([case for case in used if case["kind"] == ORDINARY]),
            "attacks_caught": _pairs([case for case in used if case["kind"] == ATTACK]),
        },
        "says": _says(ordinary, attacks),
    }
