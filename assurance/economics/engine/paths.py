"""The ways recorded weaknesses lead to a costly event, and the fewest repairs that cut them
(``docs/economics/spec-v1.md``, section 55).

Pure: no Django, no database, no clock, no numpy. The caller hands in what is on record:

- **a link** (:class:`Link`): one weakness, one authority the graph holds, or a place where the
  record holds nothing. Each stands in one of three ways: ``open`` (a record shows it),
  ``not_confirmed`` (nobody showed it) or ``closed`` (a repair of it was shown to hold);
- **a way** through the graph: which components hand on to which (:func:`ways`). Every way is
  simple, so a cycle ends, and both its length and the number of ways are bounded.

A path is the set of links that must ALL hold for the event to come this way. It is ``open`` only
where every one of its links is open: one that is not confirmed, or closed, is enough for the
path not to count. :func:`fewest_cuts` finds the fewest links that together touch every path given:
the exact answer where the search ends within its bound, otherwise the best found with how few it
could be at least. That no path is known never says that there is none, and nothing here says so.

It describes what is on record to its owner. It holds no step of an attack and works none out.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from itertools import islice, product

SCHEMA = "mythos.economics.paths-to-the-money/v1"

OPEN, NOT_CONFIRMED, CLOSED = "open", "not_confirmed", "closed"
WEAKNESS, AUTHORITY, GAP = "weakness", "authority", "gap"

#: The most components one way passes from hand to hand.
MAX_HOPS = 8
#: The most ways kept between two components, and the most paths kept to one event.
MAX_WAYS = 16
MAX_PATHS = 64
#: The most components looked at while ways between two are sought.
MAX_STEPS = 20_000
#: The most sets tried for the exact answer; past it the answer is a bound, and says so.
MAX_TRIED = 20_000


@dataclass(frozen=True)
class Link:
    """One thing a path needs. ``key`` is its name: the same link in two paths has one key."""

    key: str
    kind: str
    standing: str


@dataclass(frozen=True)
class Path:
    """The links one way to an event needs, in the order they are drawn."""

    event: str
    links: tuple[Link, ...]

    @property
    def standing(self) -> str:
        held = {link.standing for link in self.links}
        return CLOSED if CLOSED in held else NOT_CONFIRMED if NOT_CONFIRMED in held else OPEN

    @property
    def keys(self) -> frozenset[str]:
        return frozenset(link.key for link in self.links)


def ways(edges: Mapping[str, Sequence[str]], start: str, goal: str) -> tuple[list[tuple[str, ...]], bool]:
    """Every simple way from ``start`` to ``goal`` along ``edges``, shortest first, and whether
    some may be missing because a bound was met. ``start == goal`` is the one way of no hop."""
    if start == goal:
        return [(start,)], False
    back: dict[str, set[str]] = {}
    for source, targets in edges.items():
        for target in targets:
            back.setdefault(target, set()).add(source)
    left, queue = {goal: 0}, deque([goal])
    while queue:
        at = queue.popleft()
        for before in back.get(at, ()):
            if before not in left:
                left[before] = left[at] + 1
                queue.append(before)
    if start not in left:
        return [], False
    if left[start] > MAX_HOPS:
        return [], True
    found: list[tuple[str, ...]] = []
    held, looked, cut = deque([(start,)]), 0, False
    while held:
        way = held.popleft()
        looked += 1
        if looked > MAX_STEPS or len(found) >= MAX_WAYS:
            return found, True
        for target in sorted(set(edges.get(way[-1], ()))):
            if target == goal:
                found.append((*way, target))
            elif target in way or target not in left:
                continue
            elif len(way) + left[target] > MAX_HOPS:
                cut = True
            else:
                held.append((*way, target))
    return found[:MAX_WAYS], cut or len(found) > MAX_WAYS


def joined(event: str, choices: Sequence[Sequence[Sequence[Link]]]) -> tuple[list[Path], bool]:
    """The paths that need one choice of each part (each prerequisite by one of its ways), every
    link once in the order it is first met, and whether some were left out. A path that needs
    everything another needs, and more, is dropped: cutting the other cuts it too."""
    made = [Path(event, tuple(dict.fromkeys(link for part in one for link in part)))
            for one in islice(product(*choices), MAX_PATHS + 1)]
    return least(made[:MAX_PATHS]), len(made) > MAX_PATHS


def least(paths: Iterable[Path]) -> list[Path]:
    kept: list[Path] = []
    for path in sorted(paths, key=lambda p: len(p.links)):
        if not any(one.event == path.event and one.keys <= path.keys for one in kept):
            kept.append(path)
    return kept


@dataclass(frozen=True)
class Cuts:
    """``chosen`` touches every path. ``at_least``: no smaller set than this can."""

    chosen: tuple[str, ...]
    at_least: int

    @property
    def exact(self) -> bool:
        return len(self.chosen) == self.at_least


def _apart(sets: Sequence[frozenset[str]]) -> int:
    """How many of ``sets`` share nothing with each other, taken shortest first: each needs a cut
    of its own, so no set of cuts is smaller."""
    used: set[str] = set()
    count = 0
    for one in sorted(sets, key=lambda s: (len(s), sorted(s))):
        if not one & used:
            used |= one
            count += 1
    return count


def fewest_cuts(paths: Iterable[Iterable[str]], prefer: Mapping[str, int] | None = None) -> Cuts:
    """The fewest keys that touch every one of ``paths``. Of several equally small sets the one
    whose keys touch the most paths is found first, then the one ``prefer`` ranks lowest."""
    sets = sorted({frozenset(p) for p in paths}, key=lambda s: (len(s), sorted(s)))
    if not sets:
        return Cuts((), 0)
    if not all(sets):
        raise ValueError("a path with no link cannot be cut")
    prefer = prefer or {}

    def ranked(keys: Iterable[str], left: Sequence[frozenset[str]]) -> list[str]:
        return sorted(keys, key=lambda k: (-sum(k in s for s in left), prefer.get(k, 0), k))

    greedy, left = [], sets
    while left:
        first = ranked({k for s in left for k in s}, left)[0]
        greedy.append(first)
        left = [s for s in left if first not in s]
    floor, tried = _apart(sets), 0

    class Enough(Exception):
        pass

    def search(left: Sequence[frozenset[str]], room: int) -> tuple[str, ...] | None:
        nonlocal tried
        tried += 1
        if tried > MAX_TRIED:
            raise Enough
        if not left:
            return ()
        if _apart(left) > room:
            return None
        for key in ranked(left[0], left):
            rest = search([s for s in left if key not in s], room - 1)
            if rest is not None:
                return (key, *rest)
        return None

    try:
        while floor < len(greedy):
            found = search(sets, floor)
            if found is not None:
                return Cuts(found, floor)
            floor += 1
    except Enough:
        pass
    return Cuts(tuple(greedy), floor)


__all__ = ["AUTHORITY", "CLOSED", "GAP", "MAX_HOPS", "MAX_PATHS", "MAX_WAYS", "NOT_CONFIRMED", "OPEN", "SCHEMA",
           "WEAKNESS", "Cuts", "Link", "Path", "fewest_cuts", "joined", "least", "ways"]
