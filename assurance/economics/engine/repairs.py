"""Several repairs side by side, and which of them to buy with a given sum: the list's form
and the choice (``docs/economics/spec-v1.md``, section 48).

Pure: no Django, no database, no clock, no numpy. Two halves:

- **The list** (:func:`parse_list`). Each option is one remediation option in the form of
  section 28 (:func:`.remediation.parse_option`: cost once and a year with low, base and
  high, the days until it works, what it depends on, its control effect), or the one a
  scenario already holds, named by its uuid. Around it stands what a choice between several
  needs: other scenarios it also lowers, the options it needs or excludes, the open finding
  or effect it repairs, and two plain answers nobody may leave out, whether it lowers a
  protection people rely on and whether it removes a human approval.
- **The choice** (:class:`Board`). A set of options is allowed where everything an option
  needs is in it, nothing in it excludes another, no option in it was set aside, and every
  open hard finding an option on the list repairs is repaired. With at most :data:`FEW`
  options every allowed set is looked at. With more, sets are built one option at a time
  (:meth:`Board.explore`), and what was found is not said to be the best.

What a set saves is never worked out here and never as a sum of single effects: it is asked of
the caller, who draws it (:mod:`.repairs_draws`).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from decimal import Decimal
from itertools import product
from types import MappingProxyType

from . import currency as _currency
from . import parameter_set as pset
from . import remediation
from .money import Money, MoneyRefused, compute, parse_decimal
from .parameters import POINTS

LIST_SCHEMA = "mythos.economics.repair-options/v1"
ANSWER_SCHEMA = "mythos.economics.best-repairs/v1"

#: With at most this many options to choose from, every allowed set is looked at.
FEW = 10
MAX_OPTIONS = 24
MAX_SCENARIOS = 10
MAX_YEARS = 5
#: The most sets whose loss is worked out in one request.
MAX_SETS = 2048
#: Steps of a curve that are shown.
MAX_STEPS = 12
DAYS_A_YEAR = 365
#: Two sets whose figures differ by less than this share are the same to the search.
SAME = 1e-9

_KEY = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_UUID = remediation._UUID

REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "repairs_malformed": "the list or the request is not in the form this route reads",
        "repairs_option_unknown": "an option needs or excludes a key that is not on this list",
        "repairs_contradict": "an option needs, itself or through another, what it or that other excludes",
        "repairs_over_limit": (
            f"more than one request works out: at most {MAX_OPTIONS} options, {MAX_SCENARIOS} scenarios and the "
            "engine's own bound on the values it holds at once"
        ),
        "repairs_currency_mixed": "the options, the scenarios and the budget are in one currency: none is converted here",
        "repairs_scenario_unknown": "a scenario the list names is not one of this deployment's",
        "repairs_scenario_not_ready": (
            "a scenario on the list was replaced by a newer version, or has no run of its own that a total may sum"
        ),
        "repairs_no_yearly_loss": (
            "a scenario on the list says nothing of how often its events come, or its loss has no mean: there is no "
            "expected loss a year to lower"
        ),
        "repairs_scenarios_share_an_event": (
            "two scenarios on the list hold the same loss event: what a repair saves there would be counted twice"
        ),
        "repair_names_nothing": "an option repairs a finding or an effect that none of its scenarios rests on",
        "repairs_required_conflict": "the open hard findings cannot all be repaired together: the options for them exclude each other",
        "repairs_not_verified": "the stored list no longer gives its own digest or its key's mark, so it is not read",
    }
)


class RepairsRefused(ValueError):
    """A list or a request refused by the rules of this module. ``code`` is one of :data:`REFUSALS`."""

    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {REFUSALS[code]}{f' ({detail})' if detail else ''}")


# ------------------------------------------------------------ the list


def _fields(body, path: str, required: set, optional: set = frozenset()) -> dict:
    if not isinstance(body, dict) or set(body) - required - set(optional) or required - set(body):
        raise RepairsRefused("repairs_malformed", f"{path} holds {sorted(required)} and may hold {sorted(optional)}")
    return body


def _items(value, path: str, most: int) -> list:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > most:
        raise RepairsRefused("repairs_malformed", f"{path} is a list of at most {most}")
    return value


def _keys(value, path: str) -> list[str]:
    found = _items(value, path, MAX_OPTIONS)
    if any(not isinstance(k, str) or not _KEY.fullmatch(k) for k in found) or len(set(found)) != len(found):
        raise RepairsRefused("repairs_malformed", f"{path} names options by their keys, each once")
    return sorted(found)


def _uuid(value, path: str) -> str:
    if not isinstance(value, str) or not _UUID.fullmatch(value):
        raise RepairsRefused("repairs_malformed", f"{path} is a uuid")
    return value


def _entry(body, path: str, recorded: Callable[[str], tuple[str, Mapping]], stated) -> dict:
    body = _fields(body, path, {"key", "lowers_a_protection", "removes_a_human_approval"},
                   {"scenario", "option", "recorded", "also", "needs", "excludes", "repairs"})
    if not isinstance(body["key"], str) or not _KEY.fullmatch(body["key"]):
        raise RepairsRefused("repairs_malformed", f"{path}.key is a short key: lowercase letters, digits, - and _")
    for name in ("lowers_a_protection", "removes_a_human_approval"):
        if type(body[name]) is not bool:
            raise RepairsRefused("repairs_malformed", f"{path}.{name} is true or false: it is never left unsaid")
    named = body.get("recorded")
    if (named is None) == (body.get("option") is None) or (named is None) == (body.get("scenario") is None):
        raise RepairsRefused("repairs_malformed", f"{path} holds an option and its scenario, or names a recorded option")
    if named is not None:
        scenario, document = recorded(_uuid(named, f"{path}.recorded"))
    else:
        scenario, document = _uuid(body["scenario"], f"{path}.scenario"), body["option"]
    option = remediation.parse_option(dict(document) if isinstance(document, Mapping) else document, stated=stated)
    effects = [{"scenario": scenario, "control_effect": option.document["control_effect"]}]
    for at, more in enumerate(_items(body.get("also"), f"{path}.also", MAX_SCENARIOS)):
        more = _fields(more, f"{path}.also[{at}]", {"scenario", "control_effect"})
        other = remediation.parse_option({**option.document, "control_effect": more["control_effect"]}, stated=stated)
        effects.append({"scenario": _uuid(more["scenario"], f"{path}.also[{at}].scenario"),
                        "control_effect": other.document["control_effect"]})
    if len({one["scenario"] for one in effects}) != len(effects):
        raise RepairsRefused("repairs_malformed", f"{path} names a scenario twice")
    repairs = []
    for at, one in enumerate(_items(body.get("repairs"), f"{path}.repairs", remediation.MAX_DEPENDENCIES)):
        one = _fields(one, f"{path}.repairs[{at}]", {"kind", "id"})
        if one["kind"] not in ("finding", "effect") or not isinstance(one["id"], str) or not 0 < len(one["id"]) <= 100:
            raise RepairsRefused("repairs_malformed", f"{path}.repairs[{at}] is a finding's uuid or an effect's key")
        repairs.append({"kind": one["kind"], "id": one["id"]})
    document = {key: value for key, value in option.document.items() if key != "control_effect"}
    return {
        "key": body["key"], "recorded": named, "option": document, "effects": effects,
        "needs": _keys(body.get("needs"), f"{path}.needs"), "excludes": _keys(body.get("excludes"), f"{path}.excludes"),
        "repairs": sorted(repairs, key=lambda one: (one["kind"], one["id"])),
        "lowers_a_protection": body["lowers_a_protection"],
        "removes_a_human_approval": body["removes_a_human_approval"],
    }


def options_of(entry: Mapping, *, stated=pset.stated_distribution) -> list[tuple[str, remediation.Option]]:
    """A stored entry read again: for each scenario it lowers, the option with its effect there."""
    return [(one["scenario"], remediation.parse_option({**entry["option"], "control_effect": one["control_effect"]},
                                                       stated=stated)) for one in entry["effects"]]


def parse_list(body, recorded: Callable[[str], tuple[str, Mapping]], *, stated=pset.stated_distribution) -> dict:
    """The list ``body`` states, in its one spelling, or refused. ``recorded`` gives the
    scenario and the document of an option a scenario already holds."""
    held = _items(_fields(body, "the list", {"options"})["options"], "options", 10**6)
    if not held:
        raise RepairsRefused("repairs_malformed", "options holds at least one option")
    if len(held) > MAX_OPTIONS:
        raise RepairsRefused("repairs_over_limit", f"{len(held)} options; at most {MAX_OPTIONS}")
    entries = [_entry(one, f"options[{at}]", recorded, stated) for at, one in enumerate(held)]
    keys = [one["key"] for one in entries]
    if len(set(keys)) != len(keys):
        raise RepairsRefused("repairs_malformed", "two options have the same key")
    unknown = sorted({k for one in entries for k in one["needs"] + one["excludes"]} - set(keys))
    if unknown:
        raise RepairsRefused("repairs_option_unknown", ", ".join(unknown))
    scenarios = {effect["scenario"] for one in entries for effect in one["effects"]}
    if len(scenarios) > MAX_SCENARIOS:
        raise RepairsRefused("repairs_over_limit", f"{len(scenarios)} scenarios; at most {MAX_SCENARIOS}")
    currencies = {one["option"][cost]["currency"] for one in entries for cost in ("implementation_cost", "recurring_cost")}
    if len(currencies) != 1:
        raise RepairsRefused("repairs_currency_mixed", ", ".join(sorted(currencies)))
    said = {"schema": LIST_SCHEMA, "currency": currencies.pop(), "options": sorted(entries, key=lambda one: one["key"])}
    board = Board(said["options"], [Decimal(0)] * len(entries))
    for at, key in enumerate(board.keys):
        if board.key_mask(key) & board.excludes_of(board.closure[at]):
            raise RepairsRefused("repairs_contradict", key)
        if any(board.closure[at] >> i & 1 and board.closure[at] & board.excludes[i] for i in range(len(keys))):
            raise RepairsRefused("repairs_contradict", key)
    return said


def parse_budget(value) -> Money:
    value = _fields(value, "budget", {"amount", "currency"})
    try:
        amount = parse_decimal(value["amount"], "budget.amount")
        money = Money(amount, value["currency"])
        if amount < 0 or money.display_amount() != amount:
            raise RepairsRefused("repairs_malformed", "budget.amount is nought or more, in its currency's units")
    except MoneyRefused as refused:
        raise RepairsRefused("repairs_malformed", f"budget: {refused.code}") from None
    _currency.minor_units(money.currency)
    return money


def cost_over(option: remediation.Option, years: int) -> dict[str, Decimal]:
    """What the option costs over ``years`` years: once, and every year from the first day."""
    return {point.value: compute(lambda p=point: option.implementation_cost.at(p).amount
                                 + years * option.recurring_cost.at(p).amount) for point in POINTS}


# ------------------------------------------------------------ the choice


def bits(mask: int) -> list[int]:
    return [i for i in range(mask.bit_length()) if mask >> i & 1]


class Enough(Exception):
    """The bound on the sets of one request is reached: what was looked at stands."""


class Board:
    """The options as positions, a set of them as a bit mask, and which sets are allowed."""

    def __init__(self, entries: Sequence[Mapping], costs: Sequence[Decimal], *, aside: Iterable[int] = (),
                 duties: Iterable[int] = ()):
        self.keys = [one["key"] for one in entries]
        self.costs = list(costs)
        at = {key: i for i, key in enumerate(self.keys)}
        n = len(entries)
        needs = [sum(1 << at[k] for k in one["needs"]) | 1 << i for i, one in enumerate(entries)]
        for _ in range(n):
            needs = [mask | self._union(needs[i] for i in bits(mask)) for mask in needs]
        self.closure = needs
        self.excludes = [sum(1 << at[k] for k in one["excludes"]) for one in entries]
        for i, mask in enumerate(list(self.excludes)):
            for j in bits(mask):
                self.excludes[j] |= 1 << i
        barred = sum(1 << i for i in set(aside))
        #: The options a set may hold: none set aside, and none that needs one that is.
        self.open = sum(1 << i for i in range(n) if not needs[i] & barred)
        #: Each open hard finding as the options that repair it: one of them is in every set.
        self.duties = [mask for mask in duties if mask]
        self._cost: dict[int, Decimal] = {}

    @staticmethod
    def _union(masks: Iterable[int]) -> int:
        out = 0
        for mask in masks:
            out |= mask
        return out

    def key_mask(self, key: str) -> int:
        return 1 << self.keys.index(key)

    def excludes_of(self, mask: int) -> int:
        return self._union(self.excludes[i] for i in bits(mask))

    def names(self, mask: int) -> list[str]:
        return [self.keys[i] for i in bits(mask)]

    def cost(self, mask: int) -> Decimal:
        if mask not in self._cost:
            self._cost[mask] = compute(lambda: sum((self.costs[i] for i in bits(mask)), Decimal(0)))
        return self._cost[mask]

    def allowed(self, mask: int) -> bool:
        return (not mask & ~self.open and all(mask & duty for duty in self.duties)
                and all(not self.closure[i] & ~mask and not self.excludes[i] & mask for i in bits(mask)))

    def starts(self) -> list[int]:
        """The least that must be bought, cheapest first: one repair for each open hard finding,
        with what it needs. ``[0]`` where nothing must be."""
        choices = 1
        for duty in self.duties:
            choices *= len(bits(duty))
        if choices > MAX_SETS:
            raise RepairsRefused("repairs_over_limit", f"{choices} ways to repair what must be repaired")
        unions = {self._union(self.closure[i] for i in chosen) for chosen in product(*(bits(d) for d in self.duties))}
        found = sorted((mask for mask in unions if self.allowed(mask)), key=lambda mask: (self.cost(mask), mask))
        if not found:
            raise RepairsRefused("repairs_required_conflict")
        return found

    def every(self) -> list[int]:
        """Every allowed set."""
        places, found = bits(self.open), []
        for number in range(1 << len(places)):
            mask = sum(1 << places[i] for i in bits(number))
            if self.allowed(mask):
                found.append(mask)
        return found

    def explore(self, starts: Sequence[int], value: Callable[[int], float], budget: Decimal) -> set[int]:
        """Sets built from the least that must be bought, one option (with what it needs) at a
        time: by what it lowers for its cost, within the budget and past it, and by what it
        lowers; then each option in the set within the budget changed for others. At most
        ``n`` steps of ``n`` looks each. Every set looked at is given back."""
        seen = set(starts[:4])

        def grow(mask: int, most: Decimal | None, per_cost: bool) -> int:
            while True:
                moves = []
                for i in bits(self.open & ~mask):
                    new = mask | self.closure[i]
                    if not self.allowed(new) or (most is not None and self.cost(new) > most):
                        continue
                    gain = value(mask) - value(new)
                    seen.add(new)
                    more = float(self.cost(new) - self.cost(mask))
                    moves.append((gain / max(more, 1e-9) if per_cost else gain, gain, new))
                if not moves or max(moves)[1] <= 0:
                    return mask
                mask = max(moves)[2]

        try:
            for start in starts[:4]:
                grow(start, None, True)
                if self.cost(start) > budget:
                    continue
                for per_cost in (True, False):
                    best = grow(start, budget, per_cost)
                    for i in bits(best):
                        rest = sum(1 << j for j in bits(best) if not self.closure[j] >> i & 1)
                        if self.allowed(rest):
                            grow(rest, budget, per_cost)
        except Enough:
            pass
        return seen


def pick(masks: Iterable[int], value: Callable[[int], float], cost: Callable[[int], object]) -> int:
    """The set with the lowest value; between sets the search holds for the same, the cheaper,
    then the one with fewer options."""
    masks = list(masks)
    values = {mask: value(mask) for mask in masks}
    least = min(values.values())
    near = [mask for mask in masks if values[mask] <= least + SAME * max(abs(least), 1.0)]
    return min(near, key=lambda mask: (cost(mask), mask.bit_count(), mask))


def frontier(masks: Iterable[int], value: Callable[[int], float], cost: Callable[[int], Decimal]) -> list[int]:
    """The best set at each budget, cheapest first: every set no cheaper set equals."""
    out: list[int] = []
    for mask in sorted(masks, key=lambda mask: (cost(mask), value(mask), mask.bit_count(), mask)):
        if not out or value(mask) < value(out[-1]) - SAME * max(abs(value(out[-1])), 1.0):
            out.append(mask)
    return out


def last_worth(steps: Sequence[int], loss: Callable[[int], Decimal], cost: Callable[[int], Decimal]) -> int:
    """The place in ``steps`` after which more money no longer helps: cost and loss together are
    least there, so from it every later set costs more than it lowers the loss further."""
    return min(range(len(steps)), key=lambda at: (cost(steps[at]) + loss(steps[at]), at))


def shown_steps(steps: Sequence[int], keep: Iterable[int]) -> list[int]:
    """At most :data:`MAX_STEPS` places of ``steps``, with those of ``keep`` among them."""
    places = {0, len(steps) - 1, *keep}
    spare = [at for at in range(len(steps)) if at not in places]
    room = MAX_STEPS - len(places)
    if len(spare) > room:
        spare = [spare[at * len(spare) // room] for at in range(room)] if room > 0 else []
    return sorted(places | set(spare))


def at_most_better(gains: Sequence[tuple[float, float]], budget: float) -> float:
    """The most any set within ``budget`` could lower the loss further, from what each option
    would still lower it by (``gains``: each with its cost). Each further option lowers a loss
    before insurance by no more than it does now, so the options taken by gain for cost, the
    last one in part, are a bound no allowed set passes."""
    total = 0.0
    for gain, cost in sorted(gains, key=lambda one: -one[0] / max(one[1], 1e-9)):
        if gain <= 0 or budget <= 0 and cost > 0:
            continue
        share = 1.0 if cost <= budget else budget / cost
        total += gain * share
        budget -= cost * share
    return total


__all__ = [
    "ANSWER_SCHEMA", "FEW", "LIST_SCHEMA", "MAX_OPTIONS", "MAX_SETS", "REFUSALS", "Board", "Enough", "RepairsRefused",
    "at_most_better", "bits", "cost_over", "frontier", "last_worth", "options_of", "parse_budget", "parse_list", "pick",
    "shown_steps",
]
