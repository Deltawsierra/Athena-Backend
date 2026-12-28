"""The tables of :mod:`assurance.customer_data`: columns, and the append-only guard.

:mod:`assurance.models` imports this module, so the tables are the ``assurance`` app's.
"""

from __future__ import annotations

import uuid

from django.db import models
from django.db.models import Q
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only


class CustomerRemovalRewriteRefused(ValueError):
    """A recorded order, or a step of one, was asked to change."""


REWRITTEN = "A recorded removal order, or a step of one, is history and is never rewritten; record the next step."
DELETED = "A recorded removal order, or a step of one, is history and is never deleted."


class CustomerRemovalQuerySet(HistoryQuerySet):
    refused = CustomerRemovalRewriteRefused
    rewritten = REWRITTEN
    deleted = DELETED


class _RemovalRecord(models.Model):
    id = models.BigAutoField(primary_key=True)

    objects = CustomerRemovalQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, CustomerRemovalRewriteRefused(REWRITTEN)))

    def delete(self, *args, **kwargs):
        raise CustomerRemovalRewriteRefused(DELETED)


class CustomerRemovalOrder(_RemovalRecord):
    """One order to remove what this service holds about one customer. Append-only: what
    became of it are its :class:`CustomerRemovalStep` rows.

    ``named`` is what it is about, by id: ``{"engagements": [<id>, ...], "systems":
    [<deployment uuid>, ...]}``. It holds no name and no address. Who asked is
    ``user:<id>``, never a key: removing an account neither waits for this nor undoes it."""

    REASONS = (
        ("contract_ended", "The contract ended"),
        ("customer_asked", "The customer asked for it"),
        ("other", "Another reason, kept elsewhere"),
    )

    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    named = models.JSONField()
    reason = models.CharField(max_length=32, choices=REASONS)
    asked_at = models.DateTimeField(default=timezone.now)
    asked_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]

    def __str__(self) -> str:
        return f"removal order {self.uuid}"


class CustomerRemovalStep(_RemovalRecord):
    """One thing that became of an order: approved by a second administrator, withdrawn,
    begun, stopped before its end, or finished with its list. Append-only."""

    KINDS = (
        ("approved", "Approved by a second administrator"),
        ("withdrawn", "Withdrawn"),
        ("began", "Begun"),
        ("stopped", "Stopped before its end"),
        ("finished", "Carried out, with its list"),
    )

    order = models.ForeignKey(CustomerRemovalOrder, on_delete=models.PROTECT, related_name="+")
    kind = models.CharField(max_length=16, choices=KINDS)
    #: What a step has to say: at ``began`` the scans it is about, at ``stopped`` and
    #: ``finished`` the list (:func:`assurance.customer_data.removal.carry_out`).
    document = models.JSONField(default=dict, blank=True)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["id"]
        constraints = [
            # Each of these is said once of an order; it may stop, and go on, more than once.
            models.UniqueConstraint(
                fields=["order", "kind"], condition=~Q(kind="stopped"), name="uq_customer_removal_step_once"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.kind} of removal order {self.order_id}"
