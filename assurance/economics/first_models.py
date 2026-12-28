"""The tables of a first answer without an expert (``docs/economics/spec-v1.md``, section 54): what
a person decided about a place where money moves, a round of guided questions with its answers and
its confirmation, and a person's own practice. Columns, and the marks.

:mod:`assurance.models` imports this module, so the tables migrate with the ``assurance`` app.
What a row may say is checked by the modules that write it (:mod:`.money_places`, :mod:`.guided`).

Every row is inserted once and never changed or removed, and carries its digest and, where there
is a row key, its mark. Removing an operator, which is a stop, empties the link to the person and
keeps the name, as at every economics record. :class:`RangePractice` holds an account's number and
no link to it, so it takes no part in that removal at all.
"""

from __future__ import annotations

import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone

from .models import (
    EconomicsRefused,
    FinancialScenario,
    SeparationOfDutiesRefused,
    _AppendOnly,
    _Marked,
    _refuse,
    _signed_in,
)


class _ByPerson(_Marked):
    """A marked row of a deployment that says who wrote it."""

    said = models.JSONField()
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+"
    )
    author_username = models.CharField(max_length=150, editable=False)

    #: The row this one belongs to, of the same deployment.
    OF = ""

    class Meta:
        abstract = True

    def content(self) -> dict:
        of = (
            {self.OF: self._meta.get_field(self.OF).value_from_object(self)}
            if self.OF
            else {}
        )
        return {"said": self.said, "author": self.author_username, **of}

    def check_new(self) -> None:
        if self.OF:
            field = self._meta.get_field(self.OF)
            row = field.related_model._base_manager.filter(
                pk=field.value_from_object(self)
            )
            if (
                row.values_list("deployment_id", flat=True).first()
                != self.deployment_id
            ):
                raise EconomicsRefused("cross_tenant_reference", self.OF)
        self.author_username = _signed_in(self.author).username
        _refuse(
            None if self.author_username else "requester_not_named",
            SeparationOfDutiesRefused,
        )
        self._mark()


class MoneyPlaceDecision(_ByPerson):
    """ONE person took or dropped ONE place the money finder showed, with a reason, and with the
    digest of what the record said then. The newest decision about a place counts; a dropped place
    comes back only when its record says something else."""

    place = models.CharField(max_length=71)

    class Meta:
        ordering = ["deployment", "id"]
        indexes = [
            models.Index(fields=["deployment", "place"], name="ix_money_place_decision")
        ]

    def content(self) -> dict:
        return {**super().content(), "place": self.place}

    def __str__(self) -> str:
        return f"decision about a money place {self.uuid}"


class GuidedRound(_ByPerson):
    """ONE round of questions for ONE ready scenario: which scenario, in which currency, and the
    place it came from, if one was taken."""

    class Meta:
        ordering = ["deployment", "id"]

    def __str__(self) -> str:
        return f"guided round {self.uuid}"


class GuidedAnswer(_ByPerson):
    """ONE answer to one question of a round. The newest answer to a question counts; the ones
    before it stay on record."""

    OF = "round"
    round = models.ForeignKey(GuidedRound, on_delete=models.CASCADE, related_name="+")

    class Meta:
        ordering = ["round", "id"]

    def __str__(self) -> str:
        return f"guided answer {self.uuid}"


class GuidedConfirmation(_ByPerson):
    """A person confirmed the draft of a round, as they read it: the digest of the draft, and the
    parameter set and the scenario that were made of it. Once for a round."""

    OF = "round"
    round = models.OneToOneField(
        GuidedRound, on_delete=models.CASCADE, related_name="+"
    )
    scenario = models.ForeignKey(
        FinancialScenario, on_delete=models.CASCADE, related_name="+"
    )

    class Meta:
        ordering = ["deployment", "id"]

    def content(self) -> dict:
        return {**super().content(), "scenario": self.scenario_id}

    def check_new(self) -> None:
        self._own_scenario()
        super().check_new()

    def __str__(self) -> str:
        return f"confirmation of a guided round {self.uuid}"


class RangePractice(_AppendOnly):
    """ONE person's own practice in giving ranges. It belongs to the person and to no deployment,
    is served to that person alone, is in no admin page, and moves no figure."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    person_ref = models.BigIntegerField(db_index=True)
    said = models.JSONField()
    recorded_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return f"range practice {self.uuid}"


#: Every marked table here, for the command that marks the rows recorded before there was a row key.
MARKED = (MoneyPlaceDecision, GuidedRound, GuidedAnswer, GuidedConfirmation)
