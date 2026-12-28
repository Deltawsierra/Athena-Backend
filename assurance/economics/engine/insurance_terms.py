"""The terms of real insurance policies, as the customer states them, and what each loss
of a year leaves with the customer (``mythos.economics.insurance-policies/v1``).

A parameter-set version states its insurance in one of two ways: as one deductible and one
limit (:class:`.loss.InsurancePolicy`, read exactly as before), or as the ``policies`` of this
module, never both. A policy states what it ``covers`` (kinds of cost), or the policy it sits
``above``, and the terms its paper holds:

- ``retention`` of each loss; ``yearly_retention``, the first part of the year's cost that
  stays with the customer; ``yearly_retention_cap``, after which no further ``retention`` is
  taken in the year;
- ``shared_cost``: a share, and WHOSE it is; ``sublimits`` for one kind of cost; ``limit``
  of each loss; ``yearly_limit``, the most the policy pays in a year, always counted last;
- ``waiting_period``: the first hours of downtime are the customer's own;
- ``defence_cost``: which kinds are the cost of defence, and whether it uses up the limits;
- ``excludes``, by name; and ``unclear_ai_exclusion``, a clause the customer cannot read with
  certainty;
- ``order``: the steps (:data:`STEPS`) in the order the policy writes them.

:func:`settle` takes one loss (one event at one moment) through every policy. It is written
once and runs on three kinds of number: ``Decimal`` (:class:`Exact`, the source of truth),
arrays (:mod:`.insurance_draws`), and :class:`Weighed`, a figure that remembers what it
rests on. Each unit of cost goes to ONE place: a policy paid it, or the customer keeps it
for one stated reason (:data:`WHY`). The rules a policy's paper does not settle:

- A retention or a limit that must be divided among kinds of cost is borne by each in
  proportion to its cost.
- A policy above begins where the one below is used up, by a loss or by the year. What passes
  up is the whole cost beyond that point: the lower policy's shared cost is not taken from it.
  Cost above a sub-limit stays with the customer and does not pass up.
- An open question (an order ``not_known``, a defence cost ``not_known``, an unclear
  exclusion) is counted on the side that keeps more with the customer, and the other side is
  a :class:`Reading` of its own, never dropped. With one policy that side is known before the
  run (:data:`KEEPS_MORE`); with a policy above it depends on the losses, and the run finds it.

Refused, each with its code (:data:`REFUSALS`): an order that is missing or unknown, two
policies side by side that cover one kind of cost (it would be paid twice), a share without
its owner, cover of downtime without a waiting period, and what no term would read.

It does not say whether an insurer would pay. It knows no reinstatement, no notice period and
no policy year other than the simulated one. Pure: no Django, no numpy, no clock.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from decimal import Decimal, localcontext
from fractions import Fraction
from types import MappingProxyType

from .formulas import CASH_FAMILIES
from .money import MoneyRefused, compute_context
from .parameters import Parameter, ParameterRefused, Unit
from .provenance import SourceType
from .taxonomy import LossFamily

SCHEMA = "mythos.economics.insurance-policies/v1"
#: The version of what a run does with stated policies; in the versions of such a run only.
VERSION = "mythos.economics.insurance-terms/v1"
MAX_POLICIES = 8
PREFIX = "insurance_policy:"
DOWNTIME = LossFamily.BUSINESS_INTERRUPTION.value
#: The input that holds the hours of downtime, in each formula that is proportional to them.
DOWNTIME_HOURS: Mapping[tuple[str, int], str] = MappingProxyType(
    {("interruption", 1): "interruption_hours", ("throughput_loss", 1): "hours", ("share_of_spend", 1): "hours"}
)

RETENTION, YEARLY_RETENTION, SHARED_COST, SUBLIMITS, LIMIT = STEPS = (
    "retention", "yearly_retention", "shared_cost", "sublimits", "limit")
YEARLY_LIMIT, YEARLY_RETENTION_CAP, WAITING_PERIOD = "yearly_limit", "yearly_retention_cap", "waiting_period"
NOT_KNOWN = "not_known"
CUSTOMER, INSURER = "customer", "insurer"
#: Of any two steps of one policy, the one named first here pays more when it is taken first.
PAYS_MORE = (YEARLY_RETENTION, RETENTION, SHARED_COST, SUBLIMITS, LIMIT)
KEEPS_MORE = PAYS_MORE[::-1]
ORDER, DEFENCE, AI_EXCLUSION = "order", "defence_cost", "unclear_ai_exclusion"
COUNTED, ALL_OTHER = "counted", "all_the_other_way"

BY_THE_TERMS = "by the terms you stated; whether an insurer would pay is not claimed"
NO_POLICY, EXCLUDED, UNCLEAR, WAITED, HOURS_UNKNOWN, OVER_SUBLIMIT = (
    "not_covered", "excluded", "exclusion_unclear", "waiting_period", "downtime_hours_unknown", "sublimit")
WHY: Mapping[str, str] = MappingProxyType({
    NO_POLICY: "no policy you stated covers this kind of cost",
    EXCLUDED: "the policy excludes this kind of cost by name",
    UNCLEAR: "an exclusion you marked as unclear, counted here as if it holds",
    WAITED: "the first hours of downtime, within the waiting period",
    HOURS_UNKNOWN: "a cost of downtime that does not state its hours, so nothing of it is counted as past the waiting period",
    RETENTION: "your retention of each loss",
    YEARLY_RETENTION: "your retention of the year",
    SHARED_COST: "your share of the shared cost",
    OVER_SUBLIMIT: "above the sub-limit for this kind of cost",
    LIMIT: "above the limit of one loss, with no policy above",
    YEARLY_LIMIT: "the yearly maximum was used up, with no policy above",
})

REFUSALS: Mapping[str, str] = MappingProxyType({
    "insurance_stated_twice": (
        "a version states its insurance as one deductible and limit, or as policies, never both: the same cost would "
        "be read under two sets of terms"
    ),
    "insurance_policy_twice": "each policy has a key of its own",
    "insurance_cover_missing": "a policy names the kinds of cost it covers, or the policy it sits above, one or the other",
    "insurance_cover_overlaps": (
        "two policies side by side cover the same kind of cost, and it would be paid twice: name it under the one that "
        "pays it"
    ),
    "insurance_covered_and_excluded": "a kind of cost is covered or excluded, not both; one you are unsure of is an unclear exclusion",
    "insurance_premium_covered": "no policy covers its own premium",
    "insurance_above_unknown": "a policy sits above another one of the list, and never above itself, however long the way",
    "insurance_above_twice": "two policies sit right above the same one, and one cost would be paid twice",
    "insurance_retention_missing": "a policy states its retention, 0 where it has none: what is not known is never nought",
    "insurance_limit_missing": "a policy states a limit of each loss or of the year: what is not known is never without limit",
    "insurance_waiting_period_missing": "a policy that covers downtime states its waiting period in hours, 0 where it has none",
    "insurance_share_unowned": "a shared cost says whose share it is, the customer's or the insurer's",
    "insurance_share_out_of_range": "a shared cost leaves the insurer a part above nought",
    "insurance_order_missing": (
        "the policy states two terms or more and not their order, and the order changes the figure: list the steps as "
        "the policy writes them, or say not_known and the report shows both"
    ),
    "insurance_order_unrecognised": f"an order lists each step the policy states, once, out of {', '.join(STEPS)}, or is {NOT_KNOWN}",
    "insurance_term_unread": "a term names something the policy does not cover or state, and nothing would read it",
    "insurance_range_not_estimated": "a term is one exact figure, or a range that is an EXPERT_ESTIMATE",
})


class InsuranceRefused(ParameterRefused):
    """Refused policies. ``code`` is one of :data:`REFUSALS`; ``str()`` is its message."""

    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        ValueError.__init__(self, f"{code}: {REFUSALS[code]}" + (f" ({detail})" if detail else ""))


# ------------------------------------------------------------------ what is stated


@dataclass(frozen=True)
class Policy:
    """One policy: its figures by role, and what its paper says of them."""

    key: str
    covers: frozenset[str]
    above: str | None
    figures: Mapping[str, Parameter]
    excludes: frozenset[str] = frozenset()
    unclear: frozenset[str] = frozenset()
    share_of: str | None = None
    #: The steps in their order; ``None`` where the customer does not know it.
    order: tuple[str, ...] | None = ()
    defence: frozenset[str] = frozenset()
    #: Whether defence cost uses up the limits; ``None`` where the customer does not know.
    defence_inside: bool | None = True

    @property
    def steps(self) -> tuple[str, ...]:
        return tuple(s for s in STEPS if s in self.figures or (s == SUBLIMITS and self.sublimited))

    @property
    def sublimited(self) -> tuple[str, ...]:
        return tuple(sorted(r.partition(":")[2] for r in self.figures if r.startswith("sublimit:")))

    @property
    def not_stated(self) -> list[str]:
        """What the figure assumes because the policy as stated does not say it."""
        found = [] if YEARLY_LIMIT in self.figures else ["no yearly maximum is stated: none is counted"]
        if LIMIT not in self.figures:
            found.append("no limit of one loss is stated: none is counted")
        if not self.defence:
            found.append("no cost is named as defence: every covered cost uses up the limits")
        return found


@dataclass(frozen=True)
class Applied:
    """One policy as one reading takes it: every question settled."""

    policy: Policy
    order: tuple[str, ...]
    excluded: frozenset[str]
    unclear: frozenset[str]
    outside: frozenset[str]


@dataclass(frozen=True)
class Reading:
    """Every policy with every open question settled one way."""

    name: str
    policies: Mapping[str, Applied]
    root_of: Mapping[str, str]
    above: Mapping[str, str]
    #: The questions this reading settles on the side that, for one policy, keeps less.
    turned: frozenset[tuple[str, str]] = frozenset()


@dataclass(frozen=True)
class Terms:
    """The stated policies: ``document`` is their one spelling, ``digest`` that spelling's."""

    policies: tuple[Policy, ...]
    document: tuple[Mapping, ...] = field(default=())

    @property
    def digest(self) -> str:
        text = json.dumps([dict(p) for p in self.document], sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return "sha256:" + hashlib.sha256(text.encode("ascii")).hexdigest()

    @property
    def currency(self) -> str:
        return next(f.currency for p in self.policies for f in p.figures.values() if f.unit is Unit.MONEY)

    def figures(self) -> list[tuple[str, Parameter]]:
        """Every figure by its role, ``<policy>:<term>``, in the order stated."""
        return [(f"{p.key}:{role}", figure) for p in self.policies for role, figure in sorted(p.figures.items())]

    def questions(self) -> list[tuple[str, str]]:
        """What the customer does not know: ``(policy, question)``."""
        found = []
        for p in self.policies:
            found += [(p.key, ORDER)] if p.order is None else []
            found += [(p.key, DEFENCE)] if p.defence_inside is None else []
            found += [(p.key, AI_EXCLUSION)] if p.unclear else []
        return found

    def readings(self, counted: frozenset = frozenset()) -> tuple[Reading, ...]:
        """The reading the figure is counted on (``counted``: the questions it turns), each
        open question turned the other way, one at a time, and, where there are several, all
        of them at once."""
        questions = self.questions()
        turned = [(COUNTED, counted)] + [(f"{key}:{asked}", counted ^ {(key, asked)}) for key, asked in questions]
        if len(questions) > 1:
            turned.append((ALL_OTHER, counted ^ set(questions)))
        side_by_side = [p for p in self.policies if p.above is None]
        # A kind one policy excludes and another covers is the other's.
        roots = {family: p.key for p in side_by_side for family in p.excludes}
        roots.update({family: p.key for p in side_by_side for family in p.covers})
        above = {p.above: p.key for p in self.policies if p.above is not None}
        return tuple(Reading(name, {p.key: _applied(p, other) for p in self.policies}, roots, above, other)
                     for name, other in turned)


def _applied(p: Policy, other: frozenset) -> Applied:
    order = p.order
    if order is None:
        order = tuple(s for s in (PAYS_MORE if (p.key, ORDER) in other else KEEPS_MORE) if s in p.steps)
    inside = p.defence_inside if p.defence_inside is not None else (p.key, DEFENCE) not in other
    unclear = frozenset() if (p.key, AI_EXCLUSION) in other else p.unclear
    return Applied(p, order, p.excludes, unclear, frozenset() if inside else p.defence)


# ------------------------------------------------------------------ one loss through the policies


class Exact:
    """The arithmetic of ``Decimal``, in the money engine's context (the caller's)."""

    least, most = staticmethod(min), staticmethod(max)

    @staticmethod
    def scaled(part, new, whole):
        return part * new / whole if whole else part * 0

    @staticmethod
    def where_positive(test, value):
        return value if test > 0 else value * 0


@dataclass(frozen=True)
class Cost:
    """One component of a loss: its kind, its amount, and its hours where it is downtime
    that states them."""

    family: str
    amount: object
    hours: object = None


@dataclass
class Settled:
    """Where one loss went: what each policy paid, and what the customer keeps, by reason,
    policy and kind of cost."""

    paid: dict[str, object] = field(default_factory=dict)
    kept: dict[tuple[str, str | None, str | None], object] = field(default_factory=dict)

    def keep(self, why: str, policy: str | None, family: str | None, amount) -> None:
        at = (why, policy, family)
        self.kept[at] = self.kept[at] + amount if at in self.kept else amount


def fresh(terms: Terms, figures: Mapping[str, object]) -> dict[str, object]:
    """What is left of each yearly term when a policy year begins."""
    return {role: figures[role] for role, _ in terms.figures()
            if role.rpartition(":")[2] in (YEARLY_LIMIT, YEARLY_RETENTION, YEARLY_RETENTION_CAP)}


def settle(ops, reading: Reading, figures: Mapping[str, object], left: dict[str, object], costs: Iterable[Cost]) -> Settled:
    """One loss, its ``costs`` taken through every policy of ``reading``; ``left`` is what the
    year still holds of each yearly term, and is brought up to date."""
    done = Settled()
    parts: dict[str, dict[str, object]] = {}
    for cost in costs:
        key = reading.root_of.get(cost.family)
        if key is None:
            done.keep(NO_POLICY, None, cost.family, cost.amount)
            continue
        applied, amount = reading.policies[key], cost.amount
        if cost.family in applied.excluded or cost.family in applied.unclear:
            done.keep(EXCLUDED if cost.family in applied.excluded else UNCLEAR, key, cost.family, amount)
            continue
        if cost.family == DOWNTIME:
            wait = figures[f"{key}:{WAITING_PERIOD}"]
            if cost.hours is None:
                own, why = ops.where_positive(wait, amount), HOURS_UNKNOWN
            else:
                own, why = ops.scaled(amount, ops.least(wait, cost.hours), cost.hours), WAITED
            done.keep(why, key, cost.family, own)
            amount = amount - own
        held = parts.setdefault(key, {})
        held[cost.family] = held[cost.family] + amount if cost.family in held else amount
    for key, held in parts.items():
        while held:
            held = _one_policy(ops, reading, key, figures, left, held, done)
            key = reading.above.get(key)
    return done


def _sum(parts: Mapping[str, object]):
    amounts = iter(parts.values())
    total = next(amounts)
    for amount in amounts:
        total = total + amount
    return total


def _to(ops, parts: Mapping[str, object], total, new) -> dict[str, object]:
    """``parts`` brought from ``total`` down to ``new``, each in proportion to its cost."""
    if len(parts) == 1:
        return dict.fromkeys(parts, new)
    return {family: ops.scaled(part, new, total) for family, part in parts.items()}


def _one_policy(ops, reading: Reading, key: str, figures, left, parts: dict, done: Settled) -> dict:
    """``parts``, the covered cost of one loss by kind, through one policy. Returns what
    passes to the policy above: nothing where there is none."""
    applied, above = reading.policies[key], reading.above.get(key)
    policy = applied.policy
    if policy.above is not None:
        for family in [f for f in parts if f in applied.excluded or f in applied.unclear]:
            done.keep(EXCLUDED if family in applied.excluded else UNCLEAR, key, family, parts.pop(family))
        if not parts:
            return {}
    total, customer, passes = _sum(parts), None, {}

    def figure(role: str):
        return figures[f"{key}:{role}"]

    def cut(most, why: str) -> object:
        """Bring what uses up the limits down to ``most``; returns it."""
        nonlocal parts, total
        inside = {f: x for f, x in parts.items() if f not in applied.outside}
        if not inside:
            return total * 0
        whole = total if len(inside) == len(parts) else _sum(inside)
        new = ops.least(whole, most)
        kept_parts = _to(ops, inside, whole, new)
        over = whole - new
        beyond = _to(ops, inside, whole, over)
        if above is None:
            done.keep(why, key, None, over)
        else:
            if customer is not None:
                # The policy above begins at the whole cost: the share taken from it here goes back.
                beyond = {f: x / (1 - customer) for f, x in beyond.items()}
                done.keep(SHARED_COST, key, None, over - over / (1 - customer))
            for family, amount in beyond.items():
                passes[family] = passes[family] + amount if family in passes else amount
        outside = {f: x for f, x in parts.items() if f in applied.outside}
        parts = {**kept_parts, **outside}
        total = new if not outside else new + _sum(outside)
        return new

    for step in applied.order:
        if step in (RETENTION, YEARLY_RETENTION):
            most = figure(step) if step == RETENTION else left[f"{key}:{step}"]
            year = f"{key}:{YEARLY_RETENTION_CAP}" if step == RETENTION else f"{key}:{step}"
            if step == RETENTION and year in left:
                most = ops.least(most, left[year])
            taken = ops.least(total, most)
            if year in left:
                left[year] = left[year] - taken
        elif step == SHARED_COST:
            customer = figure(step) if policy.share_of == CUSTOMER else 1 - figure(step)
            taken = total * customer
        elif step == SUBLIMITS:
            for family in policy.sublimited:
                if family in parts:
                    under = ops.least(parts[family], figure(f"sublimit:{family}"))
                    done.keep(OVER_SUBLIMIT, key, family, parts[family] - under)
                    parts = {**parts, family: under}
            total = _sum(parts)
            continue
        else:
            cut(figure(LIMIT), LIMIT)
            continue
        done.keep(step, key, None, taken)
        parts, total = _to(ops, parts, total, total - taken), total - taken
    year = f"{key}:{YEARLY_LIMIT}"
    if year in left:
        left[year] = left[year] - cut(left[year], YEARLY_LIMIT)
    done.paid[key] = total
    return passes


def settle_year(terms: Terms, moments: Iterable[Iterable[Iterable[Cost]]], reading: Reading | None = None, *,
                ops=Exact, figures: Mapping[str, object] | None = None) -> list[list[Settled]]:
    """A policy year, exactly: each moment's losses in the order of their time, at the
    figures' base. The year begins with every yearly term whole."""
    reading = terms.readings()[0] if reading is None else reading
    if figures is None:
        figures = {role: _plain(figure.base) for role, figure in terms.figures()}
    with localcontext(compute_context()):
        left = fresh(terms, figures)
        return [[settle(ops, reading, figures, left, list(costs)) for costs in losses] for losses in moments]


def _plain(value) -> Decimal:
    return value.amount if hasattr(value, "amount") else value


class Weighed:
    """A figure of the base case that remembers what it rests on: ``value``, exactly, and for
    each parameter how much of it moves with that parameter (its size times its elasticity).
    ``a - b`` counts both ends, a product each factor, the lesser of two the one it is, or
    half of each at a tie. So what a customer keeps can be weighed by the figures behind it."""

    __slots__ = ("moves", "value")

    def __init__(self, value: Fraction, moves: Mapping[str, Fraction] | None = None):
        self.value, self.moves = value, dict(moves or {})

    @staticmethod
    def of(other) -> Weighed:
        return other if isinstance(other, Weighed) else Weighed(Fraction(other))

    def _with(self, value: Fraction, other: Weighed, mine: Fraction, theirs: Fraction) -> Weighed:
        moves = {name: size * mine for name, size in self.moves.items()}
        for name, size in other.moves.items():
            moves[name] = moves.get(name, Fraction(0)) + size * theirs
        return Weighed(value, moves)

    def __add__(self, other):
        other = self.of(other)
        return self._with(self.value + other.value, other, Fraction(1), Fraction(1))

    def __sub__(self, other):
        other = self.of(other)
        return self._with(self.value - other.value, other, Fraction(1), Fraction(1))

    def __rsub__(self, other):
        return self.of(other) - self

    def __mul__(self, other):
        other = self.of(other)
        return self._with(self.value * other.value, other, other.value, self.value)

    def __truediv__(self, other):
        other = self.of(other)
        return self._with(self.value / other.value, other, 1 / other.value, self.value / other.value**2)

    @staticmethod
    def least(a, b):
        a, b = Weighed.of(a), Weighed.of(b)
        if a.value == b.value:
            return a._with(a.value, b, Fraction(1, 2), Fraction(1, 2))
        return a if a.value < b.value else b

    @staticmethod
    def scaled(part, new, whole):
        return part * new / whole if whole.value else part * 0

    @staticmethod
    def where_positive(test, value):
        return value if test.value > 0 else value * 0


# ------------------------------------------------------------------ reading the document

_FIELDS = frozenset({
    "covers", "above", "excludes", AI_EXCLUSION, RETENTION, YEARLY_RETENTION, YEARLY_RETENTION_CAP, SHARED_COST,
    SUBLIMITS, LIMIT, YEARLY_LIMIT, WAITING_PERIOD, DEFENCE, ORDER})
_KEY = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")


def _object(value, path: str, required: Iterable[str], optional: Iterable[str] = ()) -> dict:
    if not isinstance(value, dict):
        raise ParameterRefused("field_malformed", f"{path} is not an object")
    value = {k: v for k, v in value.items() if v is not None}
    unknown = sorted(str(k) for k in set(value) - set(required) - set(optional))
    if unknown:
        raise ParameterRefused("field_unrecognised", f"{path}: {unknown}")
    missing = sorted(set(required) - set(value))
    if missing:
        raise ParameterRefused("field_missing", f"{path}: {missing}")
    return value


def _kinds(value, path: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ParameterRefused("field_malformed", f"{path} is a list of at least one kind of cost")
    for kind in value:
        if not isinstance(kind, str) or kind not in CASH_FAMILIES:
            raise ParameterRefused("loss_family_unrecognised", f"{path}: {kind!r}")
        if kind == LossFamily.INSURANCE.value:
            raise InsuranceRefused("insurance_premium_covered", path)
    if len(set(value)) != len(value):
        raise ParameterRefused("duplicate_id", f"{path} names a kind of cost twice")
    return sorted(value)


def _figure(key: str, role: str, unit: Unit, entry, path: str, read: Callable) -> tuple[Parameter, dict]:
    if isinstance(entry, dict) and entry.get("distribution") is not None:
        raise ParameterRefused("field_unrecognised", f"{path}.distribution: a term is a figure, or an expert's range")
    entry = {k: v for k, v in entry.items() if k != "distribution"} if isinstance(entry, dict) else entry
    figure = read(f"{PREFIX}{key}:{role}", unit, entry, path)
    if figure.low != figure.high and figure.source_type is not SourceType.EXPERT_ESTIMATE:
        raise InsuranceRefused("insurance_range_not_estimated", path)
    row = {k: v for k, v in figure.as_dict().items() if k not in ("name", "parameter_id")}
    if row["currency"] is None:
        del row["currency"]
    return figure, row


def _policy(body, path: str, read: Callable) -> tuple[Policy, dict]:
    body = _object(body, path, ("key",), _FIELDS)
    key = body["key"]
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ParameterRefused("field_malformed", f"{path}.key is a short key: lowercase letters, digits, - and _")
    if ("covers" in body) == ("above" in body):
        raise InsuranceRefused("insurance_cover_missing", key)
    document: dict = {"key": key}
    figures: dict[str, Parameter] = {}
    covers = _kinds(body["covers"], f"{path}.covers") if "covers" in body else []
    if covers:
        document["covers"] = covers
    else:
        document["above"] = body["above"]
    excludes = _kinds(body["excludes"], f"{path}.excludes") if "excludes" in body else []
    unclear: list[str] = []
    if excludes:
        document["excludes"] = excludes
    if AI_EXCLUSION in body:
        clause = _object(body[AI_EXCLUSION], f"{path}.{AI_EXCLUSION}", ("kinds", "words"))
        if not isinstance(clause["words"], str) or not clause["words"].strip() or len(clause["words"]) > 2000:
            raise ParameterRefused("field_malformed", f"{path}.{AI_EXCLUSION}.words is the clause, 1 to 2000 characters")
        unclear = _kinds(clause["kinds"], f"{path}.{AI_EXCLUSION}.kinds")
        document[AI_EXCLUSION] = {"kinds": unclear, "words": clause["words"].strip()}
    if set(excludes) & (set(covers) | set(unclear)):
        raise InsuranceRefused("insurance_covered_and_excluded", key)

    def add(role: str, unit: Unit, entry, at: str) -> dict:
        figures[role], row = _figure(key, role, unit, entry, f"{path}.{at}", read)
        return row

    for role in (RETENTION, YEARLY_RETENTION, YEARLY_RETENTION_CAP, LIMIT, YEARLY_LIMIT):
        if role in body:
            document[role] = add(role, Unit.MONEY, body[role], role)
    if WAITING_PERIOD in body:
        document[WAITING_PERIOD] = add(WAITING_PERIOD, Unit.HOURS, body[WAITING_PERIOD], WAITING_PERIOD)
    if SUBLIMITS in body:
        held = body[SUBLIMITS]
        if not isinstance(held, dict):
            raise ParameterRefused("field_malformed", f"{path}.{SUBLIMITS} is an object: a figure for each kind of cost")
        kinds = _kinds(sorted(held), f"{path}.{SUBLIMITS}")
        document[SUBLIMITS] = {k: add(f"sublimit:{k}", Unit.MONEY, held[k], f"{SUBLIMITS}.{k}") for k in kinds}
    share_of = None
    if SHARED_COST in body:
        shared = _object(body[SHARED_COST], f"{path}.{SHARED_COST}", ("share",), ("whose",))
        share_of = shared.get("whose")
        if share_of not in (CUSTOMER, INSURER):
            raise InsuranceRefused("insurance_share_unowned", key)
        document[SHARED_COST] = {"whose": share_of, "share": add(SHARED_COST, Unit.RATIO, shared["share"], SHARED_COST)}
        share = figures[SHARED_COST]
        if (share.high >= 1) if share_of == CUSTOMER else (share.low <= 0):
            raise InsuranceRefused("insurance_share_out_of_range", key)
    defence, inside = frozenset(), True
    if DEFENCE in body:
        said = _object(body[DEFENCE], f"{path}.{DEFENCE}", ("kinds", "uses_up_the_limit"))
        inside = said["uses_up_the_limit"]
        if not (inside is True or inside is False or inside == NOT_KNOWN):
            raise ParameterRefused("field_malformed", f"{path}.{DEFENCE}.uses_up_the_limit is true, false or {NOT_KNOWN}")
        defence = frozenset(_kinds(said["kinds"], f"{path}.{DEFENCE}.kinds"))
        document[DEFENCE] = {"kinds": sorted(defence), "uses_up_the_limit": inside}
        inside = None if inside == NOT_KNOWN else inside
    policy = Policy(key, frozenset(covers), document.get("above"), MappingProxyType(figures), frozenset(excludes),
                    frozenset(unclear), share_of, (), defence, inside)
    order = _order(policy, body.get(ORDER))
    if order is None or len(order) > 1:
        document[ORDER] = NOT_KNOWN if order is None else list(order)
    policy = replace(policy, order=order)
    if YEARLY_RETENTION_CAP in figures and RETENTION not in figures:
        raise InsuranceRefused("insurance_term_unread", f"{key}.{YEARLY_RETENTION_CAP}: no retention of each loss")
    if policy.above is None and not {RETENTION, YEARLY_RETENTION} & set(figures):
        raise InsuranceRefused("insurance_retention_missing", key)
    if not {LIMIT, YEARLY_LIMIT} & set(figures):
        raise InsuranceRefused("insurance_limit_missing", key)
    return policy, document


def _order(policy: Policy, stated) -> tuple[str, ...] | None:
    steps = policy.steps
    if stated is None:
        if len(steps) > 1:
            raise InsuranceRefused("insurance_order_missing", f"{policy.key}: {', '.join(steps)}")
        return steps
    if stated == NOT_KNOWN:
        return None if len(steps) > 1 else steps
    if not isinstance(stated, list) or any(not isinstance(s, str) for s in stated) or sorted(stated) != sorted(steps):
        raise InsuranceRefused("insurance_order_unrecognised", f"{policy.key} states {', '.join(steps)}")
    return tuple(stated)


def parse(body, read: Callable) -> Terms:
    """The policies ``body`` lists, held to every rule of their form, or refused. ``read``
    reads one figure as the parameter set reads its own (name, unit, entry, path)."""
    if not isinstance(body, (list, tuple)) or not 1 <= len(body) <= MAX_POLICIES:
        raise ParameterRefused("field_malformed", f"insurance_policies is a list of 1 to {MAX_POLICIES} policies")
    found = [_policy(item, f"insurance_policies[{i}]", read) for i, item in enumerate(body)]
    by_key = {policy.key: policy for policy, _ in found}
    if len(by_key) != len(found):
        raise InsuranceRefused("insurance_policy_twice")
    held: dict[str, str] = {}
    for policy, _ in found:
        for kind in sorted(policy.covers):
            if kind in held:
                raise InsuranceRefused("insurance_cover_overlaps", f"{kind}: {held[kind]} and {policy.key}")
            held[kind] = policy.key
    for policy, _ in found:
        if policy.above is None:
            continue
        below = by_key.get(policy.above) if isinstance(policy.above, str) else None
        if below is None or _root(policy, by_key) is None:
            raise InsuranceRefused("insurance_above_unknown", policy.key)
        if [p.key for p, _ in found if p.above == policy.above] != [policy.key]:
            raise InsuranceRefused("insurance_above_twice", policy.above)
    for policy, _ in found:
        kinds = _root(policy, by_key).covers
        read_by_none = (policy.unclear | policy.defence | set(policy.sublimited)) - kinds
        if policy.above is not None:
            read_by_none |= policy.excludes - kinds
        if read_by_none or (WAITING_PERIOD in policy.figures and DOWNTIME not in policy.covers):
            raise InsuranceRefused("insurance_term_unread", f"{policy.key}: {', '.join(sorted(read_by_none)) or WAITING_PERIOD}")
        if DOWNTIME in policy.covers and WAITING_PERIOD not in policy.figures:
            raise InsuranceRefused("insurance_waiting_period_missing", policy.key)
    terms = Terms(tuple(p for p, _ in found), tuple(d for _, d in found))
    currencies = sorted({f.currency for _, f in terms.figures() if f.unit is Unit.MONEY})
    if len(currencies) != 1:
        raise MoneyRefused("currency_mismatch", f"the policies' terms span {currencies}")
    return terms


def _root(policy: Policy, by_key: Mapping[str, Policy]) -> Policy | None:
    """The policy at the bottom of ``policy``'s tower; ``None`` where there is no bottom."""
    seen = set()
    while policy is not None and policy.above is not None:
        if policy.key in seen:
            return None
        seen.add(policy.key)
        policy = by_key.get(policy.above)
    return policy


__all__ = [
    "BY_THE_TERMS", "COUNTED", "DOWNTIME", "DOWNTIME_HOURS", "NOT_KNOWN", "REFUSALS", "SCHEMA", "STEPS", "VERSION", "WHY",
    "Cost", "Exact", "InsuranceRefused", "Policy", "Reading", "Settled", "Terms", "Weighed", "fresh", "parse", "settle",
    "settle_year",
]
