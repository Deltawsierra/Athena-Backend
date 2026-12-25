"""The tables of :mod:`assurance.records`: columns, and the append-only guard.

:mod:`assurance.models` imports this module, as it does the economics models, so the
tables are the ``assurance`` app's and migrate with it. What a row may say is checked by
the module that writes it, never here: a stop's request loads this module and nothing
else of the package.
"""

from __future__ import annotations

import uuid

from django.db import models
from django.db.models import Q
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only


class AssuranceRecordRewriteRefused(ValueError):
    """A recorded row of one of these tables was asked to change."""


REWRITTEN = "A recorded assurance record is history and is never rewritten; record the next one."
DELETED = "A recorded assurance record is history and is never deleted."


class AssuranceRecordQuerySet(HistoryQuerySet):
    refused = AssuranceRecordRewriteRefused
    rewritten = REWRITTEN
    deleted = DELETED


class AssuranceRecord(models.Model):
    """What every table here has: a row is inserted once and never changed or removed but
    by its deployment's own cascade."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)

    objects = AssuranceRecordQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, AssuranceRecordRewriteRefused(REWRITTEN)))

    def delete(self, *args, **kwargs):
        raise AssuranceRecordRewriteRefused(DELETED)


def deployment_key():
    """The deployment a row is of. The column, its index and Django's cascade, with NO
    database constraint: on PostgreSQL an insert that has one takes ``FOR KEY SHARE`` on the
    deployment's row and holds it until its transaction ends, and a pause locks that row. A
    row written as its deployment is deleted may then outlive it, and nothing serves it: every
    read here starts at a deployment."""
    return models.ForeignKey(
        "assurance.Deployment", on_delete=models.CASCADE, related_name="+", db_constraint=False
    )


class FixedList(AssuranceRecord):
    """One version of a list whose items were fixed before anything was answered: a
    checklist, an incident's follow-through, the criteria a run is judged by, or the copies
    an update must reach. Append-only: a change to a list is its next version.

    ``content_digest`` is over everything a version says, its deployment, purpose, key and
    version included (:func:`assurance.records.fixed_lists.digest`), and a version whose row
    no longer has it reads as unreadable, never as empty. Who fixed it is ``user:<id>``."""

    PURPOSES = (
        ("checklist", "Checklist"),
        ("fraud_follow_through", "Fraud follow-through"),
        ("acceptance_criteria", "Acceptance criteria"),
        ("running_copies", "Running copies"),
    )

    deployment = deployment_key()
    #: The incident the list is for, as its finding's uuid; "" for a deployment's own list.
    finding_ref = models.CharField(max_length=36, blank=True, default="")
    purpose = models.CharField(max_length=32, choices=PURPOSES)
    key = models.CharField(max_length=64)
    version = models.PositiveIntegerField()
    #: The digest of the version before this one; null at version 1.
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    terms = models.JSONField(default=dict, blank=True)
    items = models.JSONField()
    #: The version of the template the items are, or "" for a list with none.
    template_version = models.CharField(max_length=32, blank=True, default="")
    content_digest = models.CharField(max_length=71)
    fixed_at = models.DateTimeField(default=timezone.now)
    fixed_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "purpose", "key", "version"], name="uq_fixed_list_version"),
            models.CheckConstraint(
                condition=Q(version=1, supersedes__isnull=True) | Q(version__gt=1, supersedes__isnull=False),
                name="fixed_list_supersedes_from_the_second",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.purpose} {self.key} v{self.version}"


class ListAnswer(AssuranceRecord):
    """One answer to one item of a :class:`FixedList`: yes, no or not checked, each with
    the records it rests on. Append-only: the latest answer to an item is the one read, and
    the ones before it are kept."""

    ANSWERS = (("yes", "Yes"), ("no", "No"), ("not_checked", "Not checked"))

    list = models.ForeignKey(FixedList, on_delete=models.CASCADE, related_name="+")
    item_id = models.CharField(max_length=64)
    answer = models.CharField(max_length=16, choices=ANSWERS)
    #: ``[{"kind": ..., "ref": ...}, ...]``, never empty.
    evidence = models.JSONField()
    answered_at = models.DateTimeField(default=timezone.now)
    answered_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["list", "item_id"], name="list_answer_item")]

    def __str__(self) -> str:
        return f"{self.item_id}: {self.answer}"
