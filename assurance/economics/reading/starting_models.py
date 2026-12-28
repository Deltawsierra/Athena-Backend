"""The tables of the values taken over from outside, and of the releases of starting values:
columns, and the marks (``docs/economics/spec-v1.md``, sections 61 and 62).

:mod:`assurance.models` imports this module, as it does the desk's :mod:`.models`, so the tables
migrate with the ``assurance`` app. What a row may say is checked by the modules that write it
(:mod:`.outside_values`, :mod:`.starting_values`).

Every row of the first three belongs to the installation, names no deployment and holds nothing of
a customer; whoever wrote one is named as text, so removing an operator, which is a stop, runs no
statement on them. :class:`PriceStated` is a customer's own. Every row is inserted once and never
changed or removed, and carries its digest and, where there is a row key, its mark.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.db.models import Q

from assurance.economics.models import (
    SeparationOfDutiesRefused,
    _Marked,
    _read_stated,
    _refuse,
    _signed_in,
)

from .incident_models import _MarkedRow
from .models import OutsideRecord

INDEX, RATE, HOUR, AI_PRICE, STUDY, SHARE_PRICE = (
    "price_index",
    "exchange_rate",
    "hourly_cost",
    "ai_price",
    "study",
    "share_price",
)
ABOUT = (INDEX, RATE, HOUR, AI_PRICE, STUDY, SHARE_PRICE)

CONFIRM, WITHDRAW = "confirm", "withdraw"


class OutsideValue(_MarkedRow):
    """One published value as a person took it over: out of a ``record`` of the reading desk, or
    typed in with its page and its day. A newer one ``replaces`` it, once; this one stays."""

    about = models.CharField(max_length=16, choices=[(a, a) for a in ABOUT])
    record = models.ForeignKey(
        OutsideRecord, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    replaces = models.OneToOneField(
        "self", on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    said = models.JSONField()

    SAYS = ("about", "record_id", "replaces_id", "said")

    class Meta:
        ordering = ["id"]
        constraints = [
            models.CheckConstraint(
                condition=Q(about__in=ABOUT), name="ck_outside_value_about"
            )
        ]


class StartingRelease(_MarkedRow):
    """One release of starting values, whole: the values, their cases, the method, and what changed
    since the one in force before it and why. It counts once a second person confirmed it, and it
    never changes: the next one is another row."""

    number = models.PositiveIntegerField(unique=True)
    document = models.JSONField()

    SAYS = ("number", "document")

    class Meta:
        ordering = ["-number"]


class StartingReleaseAct(_MarkedRow):
    """What a person did with a release: the second person confirmed it, or somebody withdrew it, and
    why. Each once."""

    release = models.ForeignKey(
        StartingRelease, on_delete=models.PROTECT, related_name="+"
    )
    act = models.CharField(
        max_length=8, choices=[(CONFIRM, CONFIRM), (WITHDRAW, WITHDRAW)]
    )
    why = models.TextField()

    SAYS = ("release_id", "act", "why")

    class Meta:
        ordering = ["id"]
        constraints = [
            models.UniqueConstraint(
                fields=["release", "act"], name="uq_starting_release_act_once"
            )
        ]


class PriceStated(_Marked):
    """The price of an AI model that ONE person states a bill scenario, or the bill test behind a
    measured value, was reckoned with (:mod:`.used`). A published price is held against it.
    It is never changed: a newer statement takes its place. It moves no figure, and no stop, claim or
    release reads it."""

    said = models.JSONField()
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+"
    )
    author_username = models.CharField(max_length=150, editable=False)

    class Meta:
        ordering = ["deployment", "id"]

    def content(self) -> dict:
        return {"said": self.said, "author": self.author_username}

    def check_new(self) -> None:
        from .used import price_stated

        self.said = _read_stated(price_stated, self.said, self.deployment_id)
        self.author_username = _signed_in(self.author).username
        _refuse(
            None if self.author_username else "requester_not_named",
            SeparationOfDutiesRefused,
        )
        self._mark()

    def __str__(self) -> str:
        return f"price stated {self.uuid}"


#: Every table here, for the command that marks the rows recorded before there was a row key.
MARKED = (OutsideValue, StartingRelease, StartingReleaseAct, PriceStated)
