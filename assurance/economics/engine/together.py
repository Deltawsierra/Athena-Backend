"""Which costs of a scenario rise together, as a person states it (``docs/economics/spec-v1.md``,
section 51).

Every figure of a scenario is drawn on its own, so a year in which the outage is long, the
overtime high and the sales lost at once is as rare as chance makes it, and the bad year looks
better than it is. A person who knows better says so, in one of two forms:

- **a link**: two or more figures rise ``hardly``, ``clearly`` or ``strongly`` together;
- **a cause**: a named common cause that each figure follows ``hardly``, ``clearly`` or ``strongly``.

:func:`parse` reads the statement strictly and :func:`structure` turns it into the blocks of
figures that hang together, each with its table of pairs. Every pair of a block is stated, by
a link or by a cause, and once: a pair nobody stated is asked for, never filled in.

**Refused, never repaired.** Levels that cannot all be true at once (:data:`REFUSALS`,
``together_contradict``) are refused, with the smallest set of figures that contradicts itself.
So is a link between two figures that one cost multiplies: it would move that cost's average.

It draws nothing (:mod:`.together_draws` does), and it does not know which figures a scenario has:
:mod:`.scenario_simulation` holds the statement to them. Pure: no numpy, no database, no clock.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from .parameters import ParameterRefused

SCHEMA = "mythos.economics.costs-together/v1"
VERSION = 1
#: The correlation each word stands for in the t copula. The steps are of the size the
#: tables of the European insurance rules hold; that a person's word means this step is an
#: ASSUMPTION of ours, said wherever a figure rests on it.
LEVELS: Mapping[str, float] = MappingProxyType({"hardly": 0.25, "clearly": 0.5, "strongly": 0.75})
LEVEL_WORDS: Mapping[str, str] = MappingProxyType({
    "hardly": "of a hundred times one is in its costliest twentieth, the other is too in about 22 (by chance: 5)",
    "clearly": "of a hundred times one is in its costliest twentieth, the other is too in about 34 (by chance: 5)",
    "strongly": "of a hundred times one is in its costliest twentieth, the other is too in about 52 (by chance: 5)",
})
#: What a figure nobody linked reads as, beside the bad year.
APART = "drawn as if they had nothing to do with each other"
MAX_LINKS, MAX_FIGURES, TEXT_MAX = 40, 16, 500
#: A table of pairs whose smallest pivot is at or below this holds a contradiction.
LEAST_PIVOT = 1e-9
_ADDRESS = re.compile(r"[^\s@]@\s*[^\s@]|\(at\)|\[at\]", re.IGNORECASE)

REFUSALS: Mapping[str, str] = MappingProxyType({
    "together_empty": "a statement names at least two figures that rise together",
    "together_level_unrecognised": f"figures rise together {', '.join(LEVELS)}: one of these words",
    "together_text_is_an_address": "a text holds what looks like an e-mail address: no personal data is kept here",
    "together_over_limit": f"a statement holds at most {MAX_LINKS} links and {MAX_FIGURES} figures",
    "together_pair_twice": "the same two figures are stated twice: say once how they stand to each other",
    "together_pair_missing": (
        "two figures each rise with the same others, and nobody said how these two stand to each other: say it"
    ),
    "together_contradict": (
        "these levels cannot all be true at once: several figures that each rise strongly with the same one "
        "cannot all hardly rise with each other. Nothing was changed to make them fit: change one of them"
    ),
    "together_figure_unknown": (
        "a statement links only figures that a known cost of the scenario reads; how often an event comes and the terms "
        "of a policy are no cost"
    ),
    "together_figure_fixed": "a figure that is one single number cannot rise: give it a range first",
    "together_same_cost": (
        "one cost multiplies these two figures, so linking them would move that cost's average: link one of them with a "
        "figure of another cost"
    ),
    "together_two_ways": "one cost rises and another falls with this figure, so 'rises together' has no one meaning for it",
    "together_held": "a scenario version holds one statement of what rises together: another is a new version",
    "together_after_run": (
        "the scenario version has a run made without this statement, and that run stands: state it on a new version that "
        "supersedes this one"
    ),
    "together_not_verified": "the stored statement no longer gives its own digest or its key's mark, so it is not read",
    "together_drawn_differently": "one of these figures is drawn once a year and the other for every event",
})


class TogetherRefused(ParameterRefused):
    """A refused statement. ``code`` is one of :data:`REFUSALS`; ``str()`` is its message."""

    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        ValueError.__init__(self, f"{code}: {REFUSALS[code]}" + (f" ({detail})" if detail else ""))


@dataclass(frozen=True)
class Pair:
    """Two figures and how far they rise together: the ``word`` a link states, or the common ``cause``."""

    figures: tuple[str, str]
    value: float
    word: str | None = None
    cause: str | None = None


@dataclass(frozen=True)
class Block:
    """Figures that hang together, in the order of their names, with the lower triangle of
    their table's root: figure i is ``sum(root[i][j] * own[j])``, each ``own`` independent."""

    figures: tuple[str, ...]
    root: tuple[tuple[float, ...], ...]


@dataclass(frozen=True)
class Together:
    """A whole statement: ``document`` is its one spelling, ``digest`` that spelling's."""

    pairs: tuple[Pair, ...]
    blocks: tuple[Block, ...]
    document: Mapping = field(default_factory=dict)

    @property
    def digest(self) -> str:
        text = json.dumps(dict(self.document), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        return "sha256:" + hashlib.sha256(text.encode("ascii")).hexdigest()

    @property
    def figures(self) -> tuple[str, ...]:
        return tuple(sorted(name for block in self.blocks for name in block.figures))


def _fields(value, path: str, required: set, optional: set = frozenset()) -> dict:
    if not isinstance(value, dict):
        raise ParameterRefused("field_malformed", f"{path} is not an object")
    unknown, missing = sorted(map(str, set(value) - required - optional)), sorted(required - set(value))
    if unknown:
        raise ParameterRefused("field_unrecognised", f"{path}: {unknown}")
    if missing:
        raise ParameterRefused("field_missing", f"{path}: {missing}")
    return value


def _text(value, path: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > TEXT_MAX or not value.strip().isprintable():
        raise ParameterRefused("field_malformed", f"{path} is one line of 1 to {TEXT_MAX} characters")
    if _ADDRESS.search(value):
        raise TogetherRefused("together_text_is_an_address", path)
    return value.strip()


def _figure(value, path: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 255 or not value.isprintable():
        raise ParameterRefused("field_malformed", f"{path} is a figure's name")
    return value


def _level(value, path: str) -> str:
    if not isinstance(value, str) or value not in LEVELS:
        raise TogetherRefused("together_level_unrecognised", path)
    return value


def _once(names: list[str], path: str) -> None:
    if len(names) < 2:
        raise TogetherRefused("together_empty", path)
    if len(set(names)) != len(names):
        raise ParameterRefused("field_malformed", f"{path} names a figure twice")


def _link(item, path: str) -> tuple[dict, list[Pair]]:
    if isinstance(item, dict) and "cause" in item:
        item = _fields(item, path, {"cause", "follow", "because"})
        cause, follow = _text(item["cause"], f"{path}.cause"), item["follow"]
        if not isinstance(follow, list):
            raise ParameterRefused("field_malformed", f"{path}.follow is a list")
        rows = {}
        for i, row in enumerate(follow):
            row = _fields(row, f"{path}.follow[{i}]", {"figure", "how"})
            rows.setdefault(_figure(row["figure"], f"{path}.follow[{i}].figure"), []).append(
                _level(row["how"], f"{path}.follow[{i}].how"))
        _once([name for name, words in rows.items() for _ in words], f"{path}.follow")
        named = sorted((name, words[0]) for name, words in rows.items())
        # Two figures that follow one cause stand to each other as the product of how each
        # follows it. A figure's own share is the root, so two that follow it alike stand
        # exactly as a link of the same word.
        pairs = [Pair((a, b), LEVELS[x] if x == y else math.sqrt(LEVELS[x] * LEVELS[y]), cause=cause)
                 for i, (a, x) in enumerate(named) for b, y in named[i + 1:]]
        said = {"cause": cause, "follow": [{"figure": name, "how": how} for name, how in named]}
    else:
        item = _fields(item, path, {"figures", "how", "because"})
        if not isinstance(item["figures"], list):
            raise ParameterRefused("field_malformed", f"{path}.figures is a list")
        names = sorted(_figure(name, f"{path}.figures") for name in item["figures"])
        _once(names, f"{path}.figures")
        how = _level(item["how"], f"{path}.how")
        pairs = [Pair((a, b), LEVELS[how], word=how) for i, a in enumerate(names) for b in names[i + 1:]]
        said = {"figures": names, "how": how}
    return {**said, "because": _text(item["because"], f"{path}.because")}, pairs


def _root(names, value) -> list[list[float]] | None:
    """The lower triangle whose square is the table of pairs, or ``None`` where no numbers
    stand to each other so. Written out, so that every computer gives the same digits."""
    rows: list[list[float]] = []
    for i, a in enumerate(names):
        row: list[float] = []
        for j, b in enumerate(names[: i + 1]):
            rest = 1.0 if i == j else value[frozenset((a, b))]
            for k in range(j):
                rest -= row[k] * (row[k] if i == j else rows[j][k])
            if i == j:
                if rest <= LEAST_PIVOT:
                    return None
                row.append(math.sqrt(rest))
            else:
                row.append(rest / rows[j][j])
        rows.append(row)
    return rows


def structure(pairs) -> tuple[Block, ...]:
    """The blocks ``pairs`` make: every pair of a block stated, and once, and possible together."""
    value: dict[frozenset, float] = {}
    beside: dict[str, set[str]] = {}
    for pair in pairs:
        key = frozenset(pair.figures)
        if key in value:
            raise TogetherRefused("together_pair_twice", " and ".join(pair.figures))
        value[key] = pair.value
        a, b = pair.figures
        beside.setdefault(a, set()).add(b)
        beside.setdefault(b, set()).add(a)
    blocks, seen = [], set()
    for start in sorted(beside):
        if start in seen:
            continue
        block, waiting = set(), [start]
        while waiting:
            name = waiting.pop()
            if name not in block:
                block.add(name)
                waiting += beside[name] - block
        seen |= block
        names = sorted(block)
        missing = [f"{a} and {b}" for i, a in enumerate(names) for b in names[i + 1:] if frozenset((a, b)) not in value]
        if missing:
            raise TogetherRefused("together_pair_missing", "; ".join(missing[:10]))
        root = _root(names, value)
        if root is None:
            short = names
            for name in names:  # leave out whatever is not needed for the contradiction
                without = [one for one in short if one != name]
                if _root(without, value) is None:
                    short = without
            raise TogetherRefused("together_contradict", ", ".join(short))
        blocks.append(Block(tuple(names), tuple(map(tuple, root))))
    return tuple(blocks)


def lockstep(together: Together, apart) -> Together | None:
    """The same figures in complete lockstep: each at its own rank of one common order, whatever was
    stated of how far. ``apart(a, b)``: two figures that may not be linked (one cost multiplies them, or
    they are drawn differently). Their blocks then stay two, each in lockstep. ``None`` for no block."""
    groups: list[list[str]] = []
    for block in together.blocks:
        for group in groups:
            if not any(apart(a, b) for a in group for b in block.figures):
                group += block.figures
                break
        else:
            groups.append(list(block.figures))
    # A root whose rows are all (1, 0, 0, ...) gives every figure the first one's own number.
    blocks = tuple(Block(tuple(sorted(group)), tuple(tuple(float(j == 0) for j in range(i + 1)) for i in range(len(group))))
                   for group in groups)
    return Together(together.pairs, blocks, together.document) if blocks else None


def parse(body) -> Together:
    """The statement ``body`` gives, held to every rule of its form, or refused. Whether its
    figures are the scenario's is the run's (:func:`.scenario_simulation.plan`)."""
    body = _fields(body, "body", {"links"}, {"schema"})
    if body.get("schema", SCHEMA) != SCHEMA:
        raise ParameterRefused("field_malformed", f"schema is {SCHEMA}")
    items = body["links"]
    if not isinstance(items, list):
        raise ParameterRefused("field_malformed", "links is a list")
    if not items:
        raise TogetherRefused("together_empty")
    if len(items) > MAX_LINKS:
        raise TogetherRefused("together_over_limit", f"{len(items)} links")
    read = sorted((_link(item, f"links[{i}]") for i, item in enumerate(items)),
                  key=lambda one: json.dumps(one[0], sort_keys=True))
    pairs = tuple(pair for _, found in read for pair in found)
    named = {name for pair in pairs for name in pair.figures}
    if len(named) > MAX_FIGURES:
        raise TogetherRefused("together_over_limit", f"{len(named)} figures")
    return Together(pairs, structure(pairs), {"schema": SCHEMA, "links": [said for said, _ in read]})


LOCKSTEP = (
    "every cost named in the statement in complete lockstep: the worst that linking them alone can do to the worst years. It is a "
    "bound and no estimate, and a cost nobody named stays on its own"
)

__all__ = ["APART", "LEVELS", "LEVEL_WORDS", "LOCKSTEP", "REFUSALS", "SCHEMA", "VERSION", "Block", "Pair", "Together",
           "TogetherRefused", "lockstep", "parse", "structure"]
