"""The tables of :mod:`assurance.weakened`: columns, and the append-only guard. :mod:`assurance.models` imports this
module, so they are the ``assurance`` app's. A row names people and entries by their reference and holds no key of
another table."""

from __future__ import annotations

import uuid

from django.db import models
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only

REWRITTEN = "What is on the list of weakened guards is history and is never rewritten."
DELETED = "What is on the list of weakened guards is history and is never deleted."


class WeakenedRewriteRefused(ValueError):
    """A recorded row of one of these tables was asked to change."""


class WeakenedQuerySet(HistoryQuerySet):
    refused = WeakenedRewriteRefused
    rewritten = REWRITTEN
    deleted = DELETED


class WeakenedRow(models.Model):
    id = models.BigAutoField(primary_key=True)
    at = models.DateTimeField(default=timezone.now)
    by_ref = models.CharField(max_length=40, blank=True, default="")

    objects = WeakenedQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, WeakenedRewriteRefused(REWRITTEN)))

    def delete(self, *args, **kwargs):
        raise WeakenedRewriteRefused(DELETED)


class WeakenedGuardTold(WeakenedRow):
    """One change a console made to a guard this service does not hold itself, told after it was made."""

    #: The console's own number of the change: told twice, it is one row.
    change = models.UUIDField(unique=True, default=uuid.uuid4)
    act = models.CharField(max_length=40)
    #: Which one, where there are several.
    subject = models.CharField(max_length=80, blank=True, default="")
    detail = models.CharField(max_length=300, blank=True, default="")

    def __str__(self) -> str:
        return f"{self.act} {self.subject}".strip()


class WeakenedGuardSeen(WeakenedRow):
    """Somebody looked at one entry."""

    entry = models.CharField(max_length=80)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["entry", "by_ref"], name="uq_weakened_guard_seen")]

    def __str__(self) -> str:
        return f"{self.entry} seen by {self.by_ref}"
