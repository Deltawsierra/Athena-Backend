"""Shares and frequencies as the exposure report writes them: numbers without a currency.

The report works out no amount of money, and a test holds it to that by the names it uses. A
share of the years or a number of times a year is none, and is shortened here for reading."""
from __future__ import annotations

from decimal import Decimal


def per_cent(share: str | None) -> str:
    """``share`` (a part of one) in percent, to one place."""
    return "not known" if share is None else f"{(Decimal(share) * 100).quantize(Decimal('0.1'))} percent"


def times_a_year(value: str) -> str:
    """How often in a year, to four places."""
    return str(Decimal(value).quantize(Decimal("0.0001")))


def times_as_often(value: str) -> str:
    """A factor on a frequency, to two places."""
    return str(Decimal(value).quantize(Decimal("0.01")))
