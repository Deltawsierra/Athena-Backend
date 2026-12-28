"""The draws of a scenario whose costs rise together (``docs/economics/spec-v1.md``, section 51).

Each figure is drawn exactly as it is without a statement, from its own stream. Then only the
ORDER of its values is changed: which year (or which event) gets which value. So every figure
keeps its very values, and with them its average, its range and its shape, to the last digit,
whatever its distribution is.

The order comes from a Student t copula with :data:`FREEDOM` degrees of freedom. For each block
of linked figures and each draw, every figure has a normal number of its own, mixed by the
block's table (:mod:`.together`), and all of them are divided by the root of ONE common chi-square
number. In a year where that common number is small, all are far out at once. That is what a
normal (Gaussian) copula lacks: there, however strongly two figures are linked, the far ends come
together no more often than by chance as one goes further out.

Unlinked figures, and two blocks, share nothing: their order is their own stream's, untouched.
The streams are named by the figures, so a link added elsewhere changes no other block's order.

Imports numpy; no Django, no database, no clock.
"""

from __future__ import annotations

import hashlib

import numpy as np

from .together import Block, Together

#: Few degrees of freedom: far ends come together often. A cautious choice, not a measurement.
FREEDOM = 4
METHOD = "mythos.economics.t-copula-reorder/v1"
STREAM_DOMAIN = "mythos.economics.together-stream/v1"
#: Beside a block's own orders: one figure's sum, one product, the common number and a sorting.
TEMPORARIES = 5
#: The share of draws that counts as the far end, for the report's plain sentence.
WORST = 20


def stream(role: str, names) -> str:
    text = "\n".join([STREAM_DOMAIN, role, *names])
    return "together:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _places(block: Block, random, n: int, falling: frozenset[str]) -> dict[str, np.ndarray]:
    """For each figure of ``block``, the place (0 the lowest) its value of each draw takes."""
    own = [random.stream(stream("own", (name,))).standard_normal(n) for name in block.figures]
    common = np.sqrt(random.stream(stream("common", block.figures)).chisquare(FREEDOM, n) / FREEDOM)
    found = {}
    # From the last figure to the first: each reads only its own and the earlier ones', so
    # one that is done lets its numbers go.
    for i in range(len(block.figures) - 1, -1, -1):
        mixed = block.root[i][i] * own[i]
        for j in range(i):
            mixed += block.root[i][j] * own[j]
        own.pop()
        mixed /= common
        if block.figures[i] in falling:
            np.negative(mixed, out=mixed)
        place = np.empty(n, dtype=np.int64)
        place[np.argsort(mixed, kind="stable")] = np.arange(n)
        found[block.figures[i]] = place
    return found


class Order:
    """The orders of one sample. ``falling`` names the figures whose cost rises as they fall:
    they go down where the others go up, so that it is the COSTS that rise together."""

    def __init__(self, together: Together, random, falling: frozenset[str]):
        self._random, self._falling = random, falling
        self._block = {name: block for block in together.blocks for name in block.figures}
        self._held: dict[str, np.ndarray] = {}

    def put(self, name: str, drawn: np.ndarray) -> np.ndarray:
        """``drawn``, the very same values, in the order the statement gives them."""
        block = self._block.get(name)
        if block is None:
            return drawn
        if name not in self._held:
            self._held.update(_places(block, self._random, drawn.size, self._falling))
        ordered = np.sort(drawn, kind="stable")[self._held[name]]
        ordered.flags.writeable = False
        return ordered

    def both_far_out(self, a: str, b: str) -> tuple[int, int]:
        """Of the draws in the costliest twentieth of ``a``: how many there are, and how many
        of them are in the costliest twentieth of ``b`` too."""
        def far(name):
            place = self._held[name]
            edge = place.size // WORST
            return place < edge if name in self._falling else place >= place.size - edge

        one = far(a)
        return int(one.sum()), int((one & far(b)).sum())


def values_held(together: Together, length: int) -> int:
    """The values the orders hold beside a sample of ``length``, at their peak."""
    figures = len(together.figures)
    return (2 * figures + TEMPORARIES) * length


__all__ = ["FREEDOM", "METHOD", "STREAM_DOMAIN", "WORST", "Order", "stream", "values_held"]
