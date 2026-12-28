"""What published changes and new duties mean for one customer, beside that customer's own
records (``docs/economics/spec-v1.md``, section 49).

:func:`insurance_document` holds the changes an admin accepted (:mod:`.watches`)
against each policy the customer entered with its kind and its renewal: how many it may be
asked about before that day, which scenarios rest on the policy, and what hangs on its paying,
from the check that exists (:func:`assurance.economics.insurance_check.what_rests_on`). :func:`questions` puts
the same as questions on the page for the broker. A change dated after the renewal is shown
apart and not counted. So is one that was on record and dated by the renewal before.

:func:`duties_document` holds each duty against what the deployment's people stated of it
(:class:`.watch_models.AboutDeployment`): it may concern you, or it is not known whether it does
(:func:`.watch_words.fit`). A person decides, and records it as a legal obligation at
the route that exists (:mod:`assurance.legal_api`), whose fields are filled in as a proposal.

:func:`dates_document` lists the renewals and the duties of the next 12 months, nearest first.

Nothing here says that a change or a duty applies to the customer, or that an insurer pays or
does not. It writes nothing, changes no figure, claim or release, and no stop reads it.
"""

from __future__ import annotations

import calendar
from datetime import date

from django.urls import reverse

from assurance.economics import insurance_check
from assurance.economics.engine import insurance_check as engine
from assurance.economics.models import CustomerParameterSet, PolicyWording
from assurance.models import Deployment

from . import watch_words, watches
from .incident_words import NOT_KNOWN, span
from .watch_models import DUTY, INSURANCE, AboutDeployment, WatchEntry

ASK_AND_NO_MORE = (
    "A published change is worth asking about. Whether it will be in your policy, only your insurer or broker can say."
)
NO_ADVICE = "This compares recorded words and is no legal advice: whether a duty is yours, a person decides."
MONTHS_AHEAD = 12
_KIND_WORDS = {
    "cyber": "cyber", "professional": "professional liability", "general_liability": "general liability",
    "product_liability": "product liability", "directors": "directors' liability", "employment": "employment practices",
    "crime": "crime", "property": "property", "ai": "AI", "other": "other",
}
_COMES = {"announced": "is announced", "filed": "is filed with an authority", "in_force": "is in force"}


def _day(on: date) -> str:
    return f"{on.day} {calendar.month_name[on.month]} {on.year}"


def _from(when) -> str:
    if when == NOT_KNOWN:
        return "from a day that is not known"
    return f"from {_day(date.fromisoformat(when['on']))}" if "on" in when else f"from about {when['about']}"


def _source(row: WatchEntry) -> dict:
    said = row.said
    return {"entry": str(row.uuid), "source": said["source"], "publisher": said["publisher"], "address": said["address"],
            "published": said["published"], "looks_like_instruction": said["looks_like_instruction"]}


# ------------------------------------------------------------------ insurance


def _wordings(deployment: Deployment) -> dict[tuple[str, str], list[PolicyWording]]:
    """The entries of each policy that verify, the oldest first."""
    held: dict[tuple[str, str], list[PolicyWording]] = {}
    for row in PolicyWording.objects.filter(deployment=deployment).order_by("id"):
        if row.holds():
            held.setdefault((row.said["parameter_set"], row.said["policy"]), []).append(row)
    return held


def _stated(deployment: Deployment) -> list[tuple[str, str]]:
    """The policies the newest version of each parameter set of ``deployment`` states."""
    keys = CustomerParameterSet.objects.filter(deployment=deployment).order_by("set_key").values_list("set_key", flat=True)
    return [(set_key, policy) for set_key in keys.distinct()
            for policy in insurance_check._policies(insurance_check._newest(deployment.pk, set_key))]


def _renewal_before(entries: list[PolicyWording], renews: date) -> date | None:
    """The renewal before ``renews`` that an earlier entry of the policy names."""
    days = [date.fromisoformat(row.said["renews_on"]) for row in entries if row.said["renews_on"]]
    return max((day for day in days if day < renews), default=None)


def _when_asked(row: WatchEntry, renews: date, before: date | None) -> str:
    """Whether a change is one to ask about at this renewal, at a later one, or was already
    dated and on record at the one before."""
    when = span(row.said["says"]["from"])
    if when is not None and when[0] > renews:
        return "after_this_renewal"
    if when is not None and before is not None and when[1] <= before and row.recorded_at.date() <= before:
        return "at_the_renewal_before"
    return "now"


def _change(row: WatchEntry) -> dict:
    says = row.said["says"]
    return {**says, "what_means": watch_words.CHANGES[says["what"]], **_source(row)}


def _policies(deployment: Deployment, today: date, *, money: bool = True) -> tuple[list[dict], list[dict], int]:
    """Each policy that can be compared with the changes to ask about; those that cannot, and
    why; and how many entries of the watch do not verify. Without ``money`` what rests on a
    policy is not read."""
    changes, broken = watches.standing(INSURANCE)
    wordings, compared, not_compared, resting = _wordings(deployment), [], [], None if money else {}
    for set_key, policy in _stated(deployment):
        named, entries = {"parameter_set": set_key, "policy": policy}, wordings.get((set_key, policy), [])
        said = entries[-1].said if entries else {}
        renews = date.fromisoformat(said["renews_on"]) if said.get("renews_on") else None
        kind = said.get("kind")
        why = ("nobody has entered what kind of policy this is" if kind is None
               else "nobody has entered when it renews" if renews is None
               else f"it renewed on {_day(renews)}: enter its new wording and the day it renews next" if renews <= today
               else None)
        if why is not None:
            not_compared.append({**named, "why": why, "enter_it_at": _path("deployment-economics-insurance-check", deployment)})
            continue
        before, found = _renewal_before(entries, renews), {"now": [], "after_this_renewal": [], "at_the_renewal_before": []}
        for row in changes:
            says = row.said["says"]
            if kind in says["policy_kinds"] and says["standing"] != watch_words.WITHDRAWN:
                found[_when_asked(row, renews, before)].append(_change(row))
        if resting is None:
            resting = insurance_check.what_rests_on(deployment)
        count, called = len(found["now"]), _KIND_WORDS[kind]
        compared.append({
            **named, "kind": kind, "renews_on": renews.isoformat(),
            "says": f"Before your {called} policy renews on {_day(renews)} "
                    + ("there is no published change on record to ask about." if not count
                       else f"there {'is 1 change' if count == 1 else f'are {count} changes'} you may be asked about."),
            "changes": found["now"], "after_this_renewal": found["after_this_renewal"],
            "at_the_renewal_before": found["at_the_renewal_before"], "rests_on_it": resting.get((set_key, policy), []),
        })
    compared.sort(key=lambda one: (one["renews_on"], one["parameter_set"], one["policy"]))
    return compared, not_compared, broken


def _path(name: str, deployment: Deployment) -> str:
    return reverse(name, kwargs={"uuid": deployment.uuid})


def insurance_document(deployment: Deployment, today: date) -> dict:
    """Every stated policy of ``deployment`` beside the published changes for its kind."""
    compared, not_compared, broken = _policies(deployment, today)
    return {
        "deployment": str(deployment.uuid), "policies": compared, "not_compared": not_compared,
        "entries_that_do_not_verify": broken, "reads_as": ASK_AND_NO_MORE, "changes_a_figure": False,
    }


def _stake(resting: list[dict]) -> str:
    """The largest amount that hangs on the policy paying, from the check, in one sentence."""
    if not resting:
        return "No scenario on record rests on this policy."
    money = resting[0]["money"]
    if not money["known"]:
        return f"What hangs on this policy paying is not known: {money['why']}."
    each = "a year on average" if money["is_a"] == "annual_loss" else "for one such event"
    most = " at most" if money["reads_as"] == "at most" else ""
    return (f"{money['at_stake']} {money['currency']} {each} hang on this policy paying{most}, in the scenario "
            f"\"{resting[0]['title']}\". Whether the change touches those costs is the question.")


def questions(deployment: Deployment, today: date) -> list[dict]:
    """One question for the broker or the insurer for each change to ask about, in the form of
    the insurance check's own questions."""
    if not WatchEntry.objects.filter(about=INSURANCE).exists():
        return []
    made, helps = [], None
    for policy in _policies(deployment, today)[0]:
        for change in policy["changes"]:
            if helps is None:
                helps = insurance_check.records_that_may_help(deployment)
            form = "" if change["form"] == NOT_KNOWN else f", {change['form']}"
            made.append({
                "question": f"Will this published change be part of the policy \"{policy['policy']}\" when it renews on "
                            f"{_day(date.fromisoformat(policy['renews_on']))}, and what would it take out or ask for: "
                            f"\"{change['in_short']}\" ({change['who']}{form})?",
                "background": f"It is {change['what_means']}. It {_COMES[change['standing']]}, {_from(change['from'])}. "
                              f"Read at {change['address']}.",
                "at_stake": _stake(policy["rests_on_it"]),
                "scenario": policy["rests_on_it"][0]["scenario"] if policy["rests_on_it"] else None,
                "policy": policy["policy"], "published_change": change["entry"], "records_that_may_help": helps,
                "until_answered": engine.ASK,
            })
    return made


# --------------------------------------------------------------------- duties


def about_document(deployment: Deployment) -> dict:
    """What the deployment's people state of it: the newest statement that verifies."""
    rows = list(AboutDeployment.objects.filter(deployment=deployment).order_by("id"))
    held = [row for row in rows if row.holds()]
    newest = held[-1] if held else None
    return {
        "deployment": str(deployment.uuid),
        "stated": None if newest is None else {
            **newest.said, "uuid": str(newest.uuid), "by": newest.author_username, "at": newest.recorded_at.isoformat()},
        "do_not_verify": len(rows) - len(held),
        "choices": {"industry": list(watch_words.INDUSTRIES), "systems": dict(watch_words.SYSTEMS)},
        "changes_a_figure": False,
    }


def _to_record(deployment: Deployment, row: WatchEntry) -> dict:
    """What the route for legal obligations takes, filled in from the entry for a person to
    check; or what is missing."""
    says = row.said["says"]
    missing = [name for name, there in (
        ("tier", says["tier"] != NOT_KNOWN), ("the exact day it takes effect", isinstance(says["from"], dict) and "on" in says["from"]),
    ) if not there]
    body = None if missing else {
        "jurisdiction": says["jurisdiction"], "source": says["name"], "source_version": says["version"],
        "operative_date": says["from"]["on"], "authority_tier": says["tier"],
        "thresholds": {"report": says["report"], "published_at": row.said["address"]},
    }
    return {"at": _path("deployment-legal-obligations", deployment), "body": body, "missing": missing,
            "who": "a person who has decided that the duty is theirs; nothing is recorded by itself"}


def _duties(deployment: Deployment) -> tuple[list[dict], int]:
    rows, broken = watches.standing(DUTY)
    own = about_document(deployment)["stated"]
    bound = {(row.jurisdiction, row.source): str(row.uuid)
             for row in deployment.legal_obligations.filter(superseded_by__isnull=True)}
    found = []
    for row in rows:
        says = row.said["says"]
        if says["standing"] == watch_words.WITHDRAWN:
            continue
        found.append({
            **says, **_source(row), "fit": watch_words.fit(says["concerns"], own),
            "recorded_as": bound.get((says["jurisdiction"], says["name"])), "to_record": _to_record(deployment, row),
        })
    found.sort(key=lambda one: (one["fit"]["answer"] != watch_words.MAY, len(one["fit"]["published_for_others"]),
                                (span(one["from"]) or (date.max,))[0]))
    return found, broken


def duties_document(deployment: Deployment) -> dict:
    """Every duty on record that is not withdrawn, those that may concern the deployment first."""
    found, broken = _duties(deployment)
    return {"deployment": str(deployment.uuid), "duties": found, "entries_that_do_not_verify": broken,
            "reads_as": NO_ADVICE, "changes_a_figure": False}


# --------------------------------------------------------------- the dates ahead


def _year_on(today: date) -> date:
    return date(today.year + 1, today.month, min(today.day, calendar.monthrange(today.year + 1, today.month)[1]))


def dates_document(deployment: Deployment, today: date) -> dict:
    """The renewals and the duties of the next 12 months, the nearest first; what has no day;
    and how many duties were left out because they are published for others."""
    until, dated, undated, others = _year_on(today), [], [], 0

    def add(first: date | None, last: date | None, row: dict) -> None:
        if first is None:
            undated.append(row)
        elif last >= today and first <= until:
            dated.append({"on": first.isoformat(), "exact": first == last, **row})

    compared, not_compared, _ = _policies(deployment, today, money=False)
    for one in compared:
        day = date.fromisoformat(one["renews_on"])
        add(day, day, {"what": "renewal", "title": one["policy"], "says": one["says"],
                       "see": _path("deployment-economics-insurance-watch", deployment)})
    wordings, listed = _wordings(deployment), {(one["parameter_set"], one["policy"]) for one in not_compared}
    for set_key, policy in sorted(listed):
        renews = wordings[set_key, policy][-1].said["renews_on"] if (set_key, policy) in wordings else None
        day = date.fromisoformat(renews) if renews and date.fromisoformat(renews) > today else None
        why = next(one["why"] for one in not_compared if (one["parameter_set"], one["policy"]) == (set_key, policy))
        add(day, day, {"what": "renewal", "title": policy, "says": f"{why[0].upper()}{why[1:]}.",
                       "see": _path("deployment-economics-insurance-check", deployment)})
    for row in deployment.legal_obligations.filter(superseded_by__isnull=True):
        add(row.operative_date, row.operative_date, {
            "what": "obligation", "title": row.source, "says": "A person recorded it as a legal obligation of this deployment.",
            "see": _path("deployment-legal-obligations", deployment)})
    for one in _duties(deployment)[0]:
        if one["recorded_as"] is not None:
            continue
        if one["fit"]["published_for_others"]:
            others += 1
            continue
        first, last = span(one["from"]) or (None, None)
        by_when = one["report"]["by_when"]
        add(first, last, {
            "what": "duty", "title": one["name"],
            "says": f"{one['fit']['says'][0].upper()}{one['fit']['says'][1:]}. To report: {one['report']['what']}. "
                    f"By when: {'not known' if by_when == NOT_KNOWN else by_when}.",
            "see": _path("deployment-economics-duties", deployment)})
    dated.sort(key=lambda one: (one["on"], one["what"], one["title"]))
    return {
        "deployment": str(deployment.uuid), "from": today.isoformat(), "until": until.isoformat(), "dates": dated,
        "without_a_day": undated, "duties_published_for_others": others, "reads_as": f"{ASK_AND_NO_MORE} {NO_ADVICE}",
        "changes_a_figure": False,
    }


__all__ = ["about_document", "dates_document", "duties_document", "insurance_document", "questions"]
