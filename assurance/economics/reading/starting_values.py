"""The releases of starting values: what a question of a pack cost others, as a range, for somebody
who has no figure of their own yet (``docs/economics/spec-v1.md``, section 61).

**What a value is made from.** Either the collection of incidents that happened to others
(:mod:`.incidents`), or one published study whose range a person read and typed in
(:mod:`.outside_values`). Nothing else: no ledger, no scenario and no record of any deployment is
read here, so no customer's own loss ever goes into a value another one sees.

**Out of the collection.** A person names the question and which incidents answer it: the kinds, the
one sort of cost, the currency, and where wanted an industry, a size or a country. The program takes
EVERY incident that fits and stands with a confirmed amount of that one sort. Nobody picks cases, and
each one that fits and is not used is counted with why. With a price index each amount shows both, as
stated and in today's money. An amount whose year is not known is then left out: it is never
adjusted. Under ten amounts there is no value, and the release says so.

**A release** (:func:`publish`) is whole and never changes: its values, their cases, the method, and
what changed since the release in force and why, change by change. It is made from exactly what the
person read before (``digest``). It counts once a second person confirmed it (:func:`confirm`), and
can be withdrawn with a reason (:func:`withdraw`), never rewritten. Nothing makes one by itself.

**What it may never do.** A value carries its own name as its evidence and is an
``INDUSTRY_BENCHMARK``, which the engine holds to (``starting_value_is_no_evidence``). It changes no
scenario: one that used a value keeps the release it used, and is told of a newer one
(:mod:`.used`). No stop, claim or release of software reads it.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from decimal import Decimal
from types import MappingProxyType

from django.db import IntegrityError
from django.utils import timezone

from assurance.economics.engine import governance, starting
from assurance.economics.engine.money import decimal_text
from assurance.economics.engine.parameters import STARTING_VALUE, Unit
from assurance.economics.engine.provenance import SourceType
from assurance.economics.engine.stated import ends
from assurance.economics.models import (
    _role_grant_refusal,
    canonical_digest,
    require_trust_admin,
)

from . import incident_words as spoken
from . import incidents, outside_values
from .incident_words import NOT_KNOWN
from .outside_values import OutsideValueRefused
from .starting_models import (
    CONFIRM,
    INDEX,
    STUDY,
    WITHDRAW,
    StartingRelease,
    StartingReleaseAct,
)

SHOWN = 24
MOST_VALUES = 200
WAITING, IN_FORCE, OLDER, WITHDRAWN = (
    "waits_for_a_second_person",
    "in_force",
    "older",
    "withdrawn",
)
MARK = "A starting value, made from what happened to others. It is not yours: replace it with a figure of your own."
#: What is known to be missing in every value out of the collection.
MISSING = (
    "Small losses are seldom reported, so these are the larger ones: the usual loss is lower by an amount nobody knows.",
    "Settlements that were kept confidential are never in it.",
    "Losses that nobody published, and amounts that nobody confirmed, are not in it.",
    "The amounts are not scaled to the size of your organisation.",
)
TOO_FEW = f"fewer than {starting.ENOUGH} confirmed amounts"
METHOD = (
    f"From {starting.ENOUGH} confirmed amounts on: the least, the middle and the most of them as they are (from 39 on, "
    "one in twenty is cut off at each end). No curve is drawn through them and nothing is corrected for what was not "
    "reported."
)
SHAPE = (
    "An assumption, for a run has to draw from something: a lognormal with the middle of the range as its middle, spread so "
    "that as much lies between the two ends as the count of cases says. It leaves room above the largest case seen."
)
GRADE = MappingProxyType(
    {
        "class": "benchmark",
        "source_type": SourceType.INDUSTRY_BENCHMARK.value,
        "says": "It counts as a benchmark and never as evidence: a result that rests on starting values alone is graded C at best, "
        "and a figure of your own always counts for more.",
    }
)
REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "starting_malformed": "the request is not in the form this route reads",
        "starting_text_is_an_address": "a text holds what looks like an e-mail address: no personal data is kept here",
        "starting_twice": "one question is asked twice for the same industry, size, country and currency",
        "starting_study_of_another_question": "the study's range answers another question",
        "starting_differs": "what the release would hold is not what was read before: read it again",
        "starting_change_without_reason": "each change since the release in force needs its reason, and nothing else does",
        "starting_nothing_changed": "nothing changed since the release in force, so there is nothing to publish",
        "starting_second_person_required": "a second person confirms a release: not the one who published it",
        "starting_outdated": "another release has come into force or was withdrawn since this one was made: make it anew",
        "starting_confirmed_already": "it is confirmed already",
        "starting_withdrawn_already": "it is withdrawn",
        "starting_not_verified": "a stored row of it no longer gives its own digest or its key's mark",
        "starting_unknown": "there is no release of that id",
        "starting_raced": "another release was recorded at the same moment; nothing was recorded, read again",
    }
)


class StartingRefused(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {REFUSALS[code]}{f' ({detail})' if detail else ''}")


def _spoken(read, *args):
    try:
        return read(*args)
    except spoken.IncidentRefused as refused:
        address = refused.code == "incident_text_is_an_address"
        raise StartingRefused(
            "starting_text_is_an_address" if address else "starting_malformed",
            refused.detail,
        ) from None
    except OutsideValueRefused as refused:
        if refused.code != "outside_value_malformed":
            raise
        raise StartingRefused("starting_malformed", refused.detail) from None


# ------------------------------------------------------------------------- one value


def _asked(said, at: int) -> dict:
    """One wish: the question, what it is made from, and why these incidents answer it."""
    path = f"values[{at}]"
    _spoken(
        spoken.fields, said, path, {"pack", "question", "why"}, {"incidents", "study"}
    )
    if ("incidents" in said) == ("study" in said):
        raise StartingRefused(
            "starting_malformed",
            f"{path} is made from incidents or from a study: one of the two",
        )
    pack, question, unit, asks = _spoken(
        outside_values.asked_by, said["pack"], said["question"]
    )
    head = {
        "pack": pack,
        "question": question,
        "unit": unit.value,
        "asks": asks,
        "why": _spoken(spoken.words, said["why"], f"{path}.why"),
    }
    if "study" in said:
        return {**head, "study": said["study"]}
    wish = _spoken(
        spoken.fields,
        said["incidents"],
        f"{path}.incidents",
        {"kinds", "holds", "currency"},
        {"industry", "size", "country", "index"},
    )
    if unit is not Unit.MONEY:
        raise StartingRefused(
            "starting_malformed",
            f"{question} is {unit.value}: the collection holds whole amounts of money and nothing else",
        )
    kinds = wish["kinds"]
    if (
        not isinstance(kinds, list)
        or not kinds
        or any(kind not in spoken.KINDS for kind in kinds)
        or len(set(kinds)) != len(kinds)
    ):
        raise StartingRefused(
            "starting_malformed",
            f"{path}.incidents.kinds is a list of {list(spoken.KINDS)}, each once",
        )
    group = {}
    for name, words in (("industry", spoken.INDUSTRIES), ("size", spoken.SIZES)):
        if name in wish:
            group[name] = _spoken(
                spoken.one_of,
                wish[name],
                [word for word in words if word != NOT_KNOWN],
                f"{path}.incidents.{name}",
            )
    if "country" in wish:
        if (
            not isinstance(wish["country"], str)
            or len(wish["country"]) != 2
            or not wish["country"].isupper()
        ):
            raise StartingRefused(
                "starting_malformed", f"{path}.incidents.country is two capital letters"
            )
        group["country"] = wish["country"]
    return {
        **head,
        "incidents": {
            "kinds": sorted(kinds),
            "holds": _spoken(
                spoken.one_of, wish["holds"], spoken.HOLDS, f"{path}.incidents.holds"
            ),
            "currency": _spoken(
                outside_values._currency, wish["currency"], f"{path}.incidents.currency"
            ),
            **group,
        },
        "index": wish.get("index"),
    }


def _key(value: Mapping) -> str:
    """The name of a value, by which the next release finds it again."""
    group = "".join(
        f";{name}={value['group'][name]}"
        for name in ("industry", "size", "country")
        if name in value["group"]
    )
    return f"{value['pack']}#{value['question']}{group}" + (
        f";{value['currency']}" if value["currency"] else ""
    )


def _counts(cases: list[dict], name: str) -> dict:
    return dict(sorted(Counter(case[name] for case in cases).items()))


def _out_of_incidents(wish: dict, entries: list, today) -> dict:
    """Every entry that fits, with its amount as stated and in today's money; and why the rest is left out."""
    asked = wish["incidents"]
    index = (
        None
        if wish["index"] is None
        else _spoken(outside_values.value_named, wish["index"], INDEX, "index")
    )
    group = {
        name: asked[name] for name in ("industry", "size", "country") if name in asked
    }
    used, spread, left = [], [], Counter()
    for entry in entries:
        facts = entry.facts
        if facts["kind"] not in asked["kinds"] or any(
            facts[name] != wanted for name, wanted in group.items()
        ):
            continue
        loss = incidents._confirmed(entry, today)
        if loss is None:
            left["no confirmed amount is on record"] += 1
            continue
        if loss.said["holds"] != [asked["holds"]]:
            left["its amount is of another sort of cost, or of several together"] += 1
            continue
        amount = loss.said["amount"]
        if amount["currency"] != asked["currency"]:
            left["its amount is in another currency, and none is converted"] += 1
            continue
        report = next(one for one in entry.reports if one.pk == loss.report_id)
        period = outside_values.period_of(report.said["published"])
        both = ends(amount)
        case = {
            "incident": str(entry.incident.uuid),
            "loss": str(loss.uuid),
            "kind": facts["kind"],
            "industry": facts["industry"],
            "size": facts["size"],
            "country": facts["country"],
            "happened": outside_values.period_of(facts["happened"]) or NOT_KNOWN,
            "said_by": loss.said_by,
            "publisher": report.said["publisher"],
            "address": report.said["address"],
            "as_stated": {
                "currency": asked["currency"],
                "of": period or NOT_KNOWN,
                **{
                    end: outside_values.shown(value, asked["currency"])
                    for end, value in zip(("low", "high"), both, strict=True)
                },
            },
            "todays_money": None,
        }
        if index is not None:
            read = [
                outside_values.with_index(value, asked["currency"], period, index)
                for value in both
            ]
            if read[0]["exact"] is None:
                left[read[0]["because"]] += 1
                continue
            both = tuple(one["exact"] for one in read)
            case["todays_money"] = {
                "of": read[0]["index"]["to"],
                **{
                    end: one["todays_money"]["amount"]
                    for end, one in zip(("low", "high"), read, strict=True)
                },
                "index_then": read[0]["index"]["from_value"],
                "index_now": read[0]["index"]["to_value"],
                "because": read[0]["because"],
            }
        used.append(case)
        spread.append(both)
    found = starting.range_of(spread)
    known = [case["happened"][:4] for case in used if case["happened"] != NOT_KNOWN]
    value = {
        "group": group,
        "currency": asked["currency"],
        "made_from": {"incidents": asked},
        "cases": len(used),
        "case_list": sorted(used, key=lambda case: case["incident"]),
        "left_out": [
            {"incidents": count, "why": why} for why, count in sorted(left.items())
        ],
        "rests_on": {
            "industries": _counts(used, "industry"),
            "sizes": _counts(used, "size"),
            "countries": _counts(used, "country"),
            "years": {
                "from": min(known, default=None),
                "to": max(known, default=None),
                "not_known": len(used) - len(known),
            },
        },
        "index": None
        if index is None
        else {
            "value": str(index.uuid),
            "name": index.said["says"]["name"],
            "publisher": index.said["publisher"],
            "money_of": starting.newest_period(index.said["says"]["values"]),
        },
        "money_is": "as each report stated it, of the years they are of"
        if index is None
        else "today's money, by the index named",
        "known_missing": list(MISSING),
    }
    if found is None:
        return {
            **value,
            "range": None,
            "no_value_because": TOO_FEW,
            "held_between": None,
            "shape": None,
        }
    shape = starting.shape_of(
        *(
            Decimal(outside_values.shown(found[at], asked["currency"]))
            for at in ("low", "base", "high")
        ),
        **found["holds"],
    )
    return {
        **value,
        "no_value_because": None,
        "shape": None if shape is None else {"distribution": shape, "says": SHAPE},
        "range": {
            at: outside_values.shown(found[at], asked["currency"])
            for at in ("low", "base", "high")
        },
        "held_between": {
            **found["holds"],
            "says": f"of {len(used)} cases like these, one more would lie in this range about "
            f"{found['holds']['times']} times in {found['holds']['of']}",
        },
    }


def _out_of_a_study(wish: dict) -> dict:
    row = _spoken(outside_values.value_named, wish["study"], STUDY, "study")
    says = row.said["says"]
    if (says["pack"], says["question"]) != (wish["pack"], wish["question"]):
        raise StartingRefused("starting_study_of_another_question", says["question"])
    enough = says["cases"] >= starting.ENOUGH
    return {
        "group": {},
        "currency": says["currency"],
        "cases": says["cases"],
        "case_list": [],
        "left_out": [],
        "made_from": {
            "study": str(row.uuid),
            "publisher": row.said["publisher"],
            "address": row.said["address"],
            "published": row.said["published"],
        },
        "rests_on": {
            "industries": says["industries"],
            "sizes": says["sizes"],
            "countries": says["countries"],
            "years": {
                "from": str(says["from_year"]),
                "to": str(says["to_year"]),
                "not_known": None,
            },
        },
        "index": None,
        "money_is": "as the study states it" if says["currency"] else None,
        "known_missing": [says["missing"], MISSING[3]],
        "no_value_because": None if enough else TOO_FEW,
        "held_between": {"says": says["range_is"]} if enough else None,
        "range": {at: says[at] for at in ("low", "base", "high")} if enough else None,
        "shape": None,
    }


# ----------------------------------------------------------------------------- one release


def _changes(values: list[dict], older: StartingRelease | None) -> list[dict]:
    """Each value that is new, gone or otherwise than in the release in force, and in what."""
    before = (
        {}
        if older is None
        else {value["key"]: value for value in older.document["values"]}
    )
    now = {value["key"]: value for value in values}
    found = []
    for key in sorted(before.keys() | now.keys()):
        was, held = before.get(key), now.get(key)
        if was is None or held is None:
            found.append(
                {
                    "key": key,
                    "what": ["new" if was is None else "gone"],
                    "before": was and was["range"],
                    "after": held and held["range"],
                    "cases_before": was and was["cases"],
                    "cases_after": held and held["cases"],
                    "cases_added": [],
                    "cases_gone": [],
                }
            )
            continue
        cases = [
            {case["incident"]: case for case in one["case_list"]} for one in (was, held)
        ]
        what = [
            says
            for says, differs in (
                ("the range moved", was["range"] != held["range"]),
                (
                    "the cases changed",
                    cases[0].keys() != cases[1].keys() or was["cases"] != held["cases"],
                ),
                (
                    "a case was corrected",
                    any(
                        cases[0][one] != cases[1][one]
                        for one in cases[0].keys() & cases[1].keys()
                    ),
                ),
                ("the price index changed", was["index"] != held["index"]),
                (
                    "what it is made from, or its question, changed",
                    (was["made_from"], was["asks"])
                    != (held["made_from"], held["asks"]),
                ),
            )
            if differs
        ]
        if not what and {**was, "why": ""} != {**held, "why": ""}:
            what = ["what is said beside the range changed"]
        if what:
            found.append(
                {
                    "key": key,
                    "what": what,
                    "before": was["range"],
                    "after": held["range"],
                    "cases_before": was["cases"],
                    "cases_after": held["cases"],
                    "cases_added": sorted(cases[1].keys() - cases[0].keys()),
                    "cases_gone": sorted(cases[0].keys() - cases[1].keys()),
                }
            )
    return found


def _made(wishes) -> dict:
    """What a release of ``wishes`` holds today, with its digest."""
    if not isinstance(wishes, list) or len(wishes) > MOST_VALUES:
        raise StartingRefused(
            "starting_malformed",
            f"values is a list of at most {MOST_VALUES} questions, and may be empty",
        )
    asked = [_asked(said, at) for at, said in enumerate(wishes)]
    entries = [
        entry
        for entry in incidents._entries().values()
        if entry.verified and entry.state == incidents.STANDS
    ]
    today, values = timezone.now().date(), []
    for wish in asked:
        value = {
            name: wish[name] for name in ("pack", "question", "unit", "asks", "why")
        }
        value.update(
            _out_of_a_study(wish)
            if "study" in wish
            else _out_of_incidents(wish, entries, today)
        )
        values.append({"key": _key(value), **value, "grade": dict(GRADE), "mark": MARK})
    values.sort(key=lambda value: value["key"])
    if len({value["key"] for value in values}) != len(values):
        raise StartingRefused("starting_twice")
    older = in_force()
    held = {
        "method": starting.METHOD,
        "method_says": METHOD,
        "compared_with": None if older is None else str(older.uuid),
        "values": values,
        "changes": _changes(values, older),
    }
    return {**held, "digest": canonical_digest(held)}


def preview(person, body) -> dict:
    """What a release would hold, for the person to review. Nothing is recorded."""
    require_trust_admin(person)
    _spoken(spoken.fields, body, "the preview", {"values"})
    return {
        **_made(body["values"]),
        "recorded": False,
        "next": "send the same values with this digest, a note and the reason of each change",
    }


def publish(person, body) -> dict:
    """Record a release of exactly what the person reviewed."""
    require_trust_admin(person)
    _spoken(spoken.fields, body, "the release", {"values", "digest", "because", "note"})
    note, because = _spoken(spoken.words, body["note"], "note"), body["because"]
    held = _made(body["values"])
    if body["digest"] != held["digest"]:
        raise StartingRefused("starting_differs")
    changed = [one["key"] for one in held["changes"]]
    if not isinstance(because, dict) or set(because) != set(changed):
        raise StartingRefused(
            "starting_change_without_reason", ", ".join(changed) or "there is no change"
        )
    if held["compared_with"] is not None and not changed:
        raise StartingRefused("starting_nothing_changed")
    held["changes"] = [
        {
            **one,
            "because": _spoken(
                spoken.words, because[one["key"]], f"because.{one['key']}"
            ),
        }
        for one in held["changes"]
    ]
    last = StartingRelease.objects.order_by("-number").first()
    row = StartingRelease(
        number=last.number + 1 if last else 1,
        document={**held, "note": note},
        recorded_by_ref=f"user:{person.pk}",
    )
    return release_document(_insert(row))


def _insert(row):
    try:
        row.save()
    except IntegrityError:
        raise StartingRefused("starting_raced") from None
    return row


def _named(uuid) -> tuple[StartingRelease, dict[str, StartingReleaseAct]]:
    row = StartingRelease.objects.filter(uuid=uuid).first()
    if row is None:
        raise StartingRefused("starting_unknown")
    return row, {act.act: act for act in StartingReleaseAct.objects.filter(release=row)}


def _verified(row: StartingRelease, acts: Mapping[str, StartingReleaseAct]) -> bool:
    return row.holds() and all(act.holds() for act in acts.values())


def confirm(person, uuid, body) -> dict:
    """The second person confirms a release that was made on the one in force today."""
    require_trust_admin(person)
    _spoken(spoken.fields, body, "the confirmation", {"why"})
    why = _spoken(spoken.words, body["why"], "why")
    row, acts = _named(uuid)
    if not _verified(row, acts):
        raise StartingRefused("starting_not_verified")
    if WITHDRAW in acts:
        raise StartingRefused("starting_withdrawn_already")
    if CONFIRM in acts:
        raise StartingRefused("starting_confirmed_already")
    author = governance.Person(
        id=int(row.recorded_by_ref.removeprefix("user:")), username=""
    )
    if (
        author.id == person.pk
        or _role_grant_refusal(
            person.pk,
            asked_by=[author],
            approver=governance.Person(id=person.pk, username=person.username),
            asked_at=row.recorded_at,
        )
        is not None
    ):
        raise StartingRefused("starting_second_person_required")
    now = in_force()
    if row.document["compared_with"] != (None if now is None else str(now.uuid)):
        raise StartingRefused("starting_outdated")
    _insert(
        StartingReleaseAct(
            release=row, act=CONFIRM, why=why, recorded_by_ref=f"user:{person.pk}"
        )
    )
    return release_document(row)


def withdraw(person, uuid, body) -> dict:
    """Withdraw a release, with why. One admin is enough: it only takes something away."""
    require_trust_admin(person)
    _spoken(spoken.fields, body, "the withdrawal", {"why"})
    why = _spoken(spoken.words, body["why"], "why")
    row, acts = _named(uuid)
    if WITHDRAW in acts:
        raise StartingRefused("starting_withdrawn_already")
    _insert(
        StartingReleaseAct(
            release=row, act=WITHDRAW, why=why, recorded_by_ref=f"user:{person.pk}"
        )
    )
    return release_document(row)


def in_force() -> StartingRelease | None:
    """The newest release a second person confirmed that nobody withdrew and that verifies."""
    acts: dict[int, dict[str, StartingReleaseAct]] = {}
    for act in StartingReleaseAct.objects.all():
        acts.setdefault(act.release_id, {})[act.act] = act
    for row in StartingRelease.objects.filter(pk__in=acts).order_by("-number"):
        if set(acts[row.pk]) == {CONFIRM} and _verified(row, acts[row.pk]):
            return row
    return None


# ------------------------------------------------------------------------------ what is shown


def reference(row: StartingRelease, value: Mapping) -> str:
    return f"{STARTING_VALUE}{row.uuid}#{value['key']}"


def entry_of(row: StartingRelease, value: Mapping) -> dict | None:
    """What a person states in a scenario or a parameter set who takes this value."""
    if value["range"] is None:
        return None
    return {
        "unit": value["unit"],
        **{
            at: decimal_text(Decimal(value["range"][at]))
            for at in ("low", "base", "high")
        },
        **({"currency": value["currency"]} if value["currency"] else {}),
        "source_type": GRADE["source_type"],
        "evidence_ref": reference(row, value),
        "effective_date": row.recorded_at.date().isoformat(),
        **({"distribution": value["shape"]["distribution"]} if value["shape"] else {}),
    }


def _state(
    row: StartingRelease,
    acts: Mapping[str, StartingReleaseAct],
    now: StartingRelease | None,
) -> str:
    if WITHDRAW in acts:
        return WITHDRAWN
    if CONFIRM not in acts:
        return WAITING
    return IN_FORCE if now is not None and now.pk == row.pk else OLDER


def release_document(
    row: StartingRelease, *, whole: bool = True, now: StartingRelease | None = None
) -> dict:
    acts = {act.act: act for act in StartingReleaseAct.objects.filter(release=row)}
    verified = _verified(row, acts)
    head = {
        "uuid": str(row.uuid),
        "number": row.number,
        "published_on": row.recorded_at.date().isoformat(),
        "verified": verified,
    }
    if not verified:
        return {**head, "not_reported": REFUSALS["starting_not_verified"]}
    state = _state(row, acts, now or in_force())
    head.update(
        {
            "state": state,
            "by": row.recorded_by_ref,
            "note": row.document["note"],
            "release_digest": row.content_digest,
            "acts": [
                {
                    "act": act.act,
                    "why": act.why,
                    "by": act.recorded_by_ref,
                    "at": act.recorded_at.isoformat(),
                }
                for act in acts.values()
            ],
            "values_with_a_range": sum(
                value["range"] is not None for value in row.document["values"]
            ),
            "questions": len(row.document["values"]),
            "changes": row.document["changes"],
        }
    )
    if not whole:
        return head
    return {
        **head,
        **row.document,
        "values": [
            {
                **value,
                "entry": entry_of(row, value) if state in (IN_FORCE, OLDER) else None,
            }
            for value in row.document["values"]
        ],
    }


def releases_document() -> dict:
    """The releases, the newest first, and the one in force whole."""
    now = in_force()
    rows = list(StartingRelease.objects.order_by("-number")[:SHOWN])
    return {
        "in_force": None if now is None else release_document(now, now=now),
        "says": None
        if now is not None
        else "No release of starting values is in force, so there is no starting value for any question.",
        "releases": [release_document(row, whole=False, now=now) for row in rows],
        "method_says": METHOD,
        "rhythm": {
            "proposed": "once a month",
            "last_published_on": rows[0].recorded_at.date().isoformat()
            if rows
            else None,
            "says": "a person makes a release; none is made by itself",
        },
        "changes_a_figure": False,
    }


def one_document(uuid) -> dict:
    return release_document(_named(uuid)[0])
