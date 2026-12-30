"""The table of :mod:`assurance.contracts`: columns, and the append-only guard.

:mod:`assurance.models` imports this module, so the table is the ``assurance`` app's. A row is added and never
changed. Rows name each other by digest and hold no key of another table, so a row written here locks nothing
a stop writes.
"""

from __future__ import annotations

import uuid

from django.db import models
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only

REWRITTEN = "A recorded contract is kept as it was signed and is never rewritten; record the next one."
DELETED = "A recorded contract is kept as it was signed and is never deleted."


class ContractRewriteRefused(ValueError):
    """A recorded row was asked to change."""


class ContractQuerySet(HistoryQuerySet):
    refused = ContractRewriteRefused
    rewritten = REWRITTEN
    deleted = DELETED


class ContractRecord(models.Model):
    """One document of a customer's contract: what was agreed, systems added to it, or something taken back."""

    AGREED, ADDED, TAKEN_BACK = "agreed", "added", "taken_back"
    KINDS = ((AGREED, "What was agreed"), (ADDED, "Systems added"), (TAKEN_BACK, "Taken back"))

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    kind = models.CharField(max_length=12, choices=KINDS)
    #: The customer, by the name its documents use.
    customer = models.CharField(max_length=200, db_index=True)
    #: ``sha256:`` over the document's canonical bytes: how other documents name this one.
    digest = models.CharField(max_length=71, unique=True)
    document = models.JSONField()
    #: As it was signed. Null for a taking back that somebody only told us: that counts all the same.
    envelope = models.JSONField(null=True)
    words = models.CharField(max_length=500, blank=True, default="")
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    objects = ContractQuerySet.as_manager()

    class Meta:
        ordering = ["-id"]

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, ContractRewriteRefused(REWRITTEN)))

    def delete(self, *args, **kwargs):
        raise ContractRewriteRefused(DELETED)

    def __str__(self) -> str:
        return f"{self.kind} of {self.customer}, {self.digest[:19]}"
