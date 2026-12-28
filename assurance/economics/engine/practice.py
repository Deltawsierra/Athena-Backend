"""Practice in giving honest ranges: ten questions of general knowledge with known answers
(``docs/economics/spec-v1.md``, section 54.3).

A person gives a low and a high end to each, so wide that nine of ten should hold the truth, and
sees how many did. It is practice and no examination: ten questions tell a wide miss from a hit
and no more, and :func:`result` says so. It changes no figure anywhere.

Each answer was read at the source named beside it, on 28 December 2026. The key is given out
only with a result. Pure: no Django, no database.
"""

from __future__ import annotations

from collections.abc import Mapping
from decimal import Decimal

from .guided import GuidedRefused
from .money import MoneyRefused, decimal_text, parse_decimal

_MARS = "NASA, Mars Fact Sheet, nssdc.gsfc.nasa.gov"
_MOON = "NASA, Moon Fact Sheet, nssdc.gsfc.nasa.gov"
#: (id, question, unit, answer, source)
TEN = (
    ("moon", "How far away is the Moon, on average?", "kilometres", "384400", _MOON),
    ("light", "How far does light travel in one second?", "kilometres", "299792.458", "NIST, speed of light in vacuum, physics.nist.gov"),
    ("states", "How many member states do the United Nations have?", "states", "193", "United Nations, un.org/en/about-us"),
    ("mars_year", "How many days does Mars take to go once around the Sun?", "days", "686.98", _MARS),
    ("mars_wide", "How wide is Mars at its equator?", "kilometres", "6792.4", _MARS),
    ("everest", "How high is Mount Everest?", "metres", "8848.86", "the survey of Nepal and China of 2020, as given at en.wikipedia.org/wiki/Mount_Everest"),
    ("marathon", "How long is a marathon?", "metres", "42195", "en.wikipedia.org/wiki/Marathon"),
    ("elements", "How many chemical elements are recognised?", "elements", "118", "IUPAC, as given at en.wikipedia.org/wiki/Chemical_element"),
    ("napoleon", "In which year did Napoleon invade Russia?", "year", "1812", "en.wikipedia.org/wiki/French_invasion_of_Russia"),
    ("moon_round", "How many days does the Moon take to go once around the Earth?", "days", "27.3217", _MOON),
)  # fmt: skip
AIM = 9


def asked() -> dict:
    return {
        "how": "Give a low and a high end to each, without looking it up: so wide that about nine of the ten hold the truth.",
        "questions": [{"id": i, "asks": q, "unit": u} for i, q, u, _, _ in TEN],
    }


def result(body) -> dict:
    """How many of the ten ranges held the truth, each with its answer and source."""
    if not isinstance(body, Mapping) or set(body) != {i for i, *_ in TEN}:
        raise GuidedRefused(
            "guided_malformed", "send a low and a high for each of the ten questions"
        )
    lines = []
    for name, question, unit, truth, source in TEN:
        given = body[name]
        if not isinstance(given, Mapping) or set(given) != {"low", "high"}:
            raise GuidedRefused("guided_malformed", name)
        try:
            low, high = (
                parse_decimal(given[k], f"{name}.{k}") for k in ("low", "high")
            )
        except MoneyRefused as refused:
            raise GuidedRefused(
                "guided_figure_malformed", f"{name}: {refused.code}"
            ) from None
        if low > high:
            raise GuidedRefused("guided_range_inverted", name)
        lines.append(
            {
                "id": name,
                "asks": question,
                "unit": unit,
                "low": decimal_text(low),
                "high": decimal_text(high),
                "truth": truth,
                "source": source,
                "held": low <= Decimal(truth) <= high,
            }
        )
    held = sum(line["held"] for line in lines)
    return {
        "held": held,
        "of": len(TEN),
        "aimed_at": AIM,
        "lines": lines,
        "says": says(held),
    }


def says(held: int) -> str:
    count = f"{held} of your {len(TEN)} ranges held the truth; {AIM} were aimed at."
    if held >= 8:
        return f"{count} That is what honest ranges look like, as far as ten questions can tell."
    if held == 7:
        return f"{count} That can be chance. Try somewhat wider ranges in what follows."
    return f"{count} Your ranges were too narrow, as most people's are at first. Make both ends wider in what follows."


__all__ = ["AIM", "TEN", "asked", "result", "says"]
