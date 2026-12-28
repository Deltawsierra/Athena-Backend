"""The tables of :mod:`assurance.records`: columns, and the append-only guard.

:mod:`assurance.models` imports this module, as it does the economics models, so the
tables are the ``assurance`` app's and migrate with it. What a row may say is checked by
the module that writes it, never here: a stop's request loads this module and nothing
else of the package.
"""

from __future__ import annotations

import uuid

from django.db import models, transaction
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


class SupplierSheet(AssuranceRecord):
    """One version of what one supplier holds of a deployment's customer data: its copies,
    each with the names of its fields, what it is for, who receives it, how long it is kept
    and who holds its key. No value of a field is ever here. Append-only: a change is the
    next version, and one whose row no longer has its ``content_digest`` reads as unreadable
    (:mod:`assurance.records.suppliers`)."""

    deployment = deployment_key()
    key = models.CharField(max_length=64)
    supplier = models.CharField(max_length=120)
    version = models.PositiveIntegerField()
    #: The digest of the version before this one; null at version 1.
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    copies = models.JSONField()
    content_digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "key", "version"], name="uq_supplier_sheet_version"),
            models.CheckConstraint(
                condition=Q(version=1, supersedes__isnull=True) | Q(version__gt=1, supersedes__isnull=False),
                name="supplier_sheet_supersedes_from_the_second",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.key} v{self.version}"


class DeviceSheet(AssuranceRecord):
    """One version of what a device should be set to, who owns its open questions and by when
    they are looked at again (:mod:`assurance.records.devices`). Append-only: a change is the
    next version. A password or a code is never here, only that a setting is one."""

    deployment = deployment_key()
    key = models.CharField(max_length=64)
    version = models.PositiveIntegerField()
    #: The digest of the version before this one; null at version 1.
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    said = models.JSONField()
    content_digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "key", "version"], name="uq_device_sheet_version"),
            models.CheckConstraint(
                condition=Q(version=1, supersedes__isnull=True) | Q(version__gt=1, supersedes__isnull=False),
                name="device_sheet_supersedes_from_the_second",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.key} v{self.version}"


class DeviceReport(AssuranceRecord):
    """What somebody read at a device, or a test of its alarm, as a person or a tool of the
    customer handed it in. Append-only: a mistake is put right by another report of the same
    time, which is read instead."""

    KINDS = (("reading", "Reading"), ("alarm_test", "Alarm test"))

    deployment = deployment_key()
    #: The key of the device's sheet: a report is of the device, whatever version its sheet is at.
    device = models.CharField(max_length=64)
    kind = models.CharField(max_length=16, choices=KINDS)
    #: When it was read or tested, by the word of whoever handed it in.
    at = models.DateTimeField()
    said = models.JSONField()
    content_digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "device", "-at", "-id"], name="device_report_latest")]

    def __str__(self) -> str:
        return f"{self.device} {self.kind}"


class MeasuredRun(AssuranceRecord):
    """What one run measured of one case family: its counts as they were posted or signed
    (``inputs``, ``mythos.measured-run/v1``) and the metric-set document they make.

    ``save`` makes the document again from the inputs and refuses any other, before the
    insert opens its transaction: no figure is ever typed. ``basis`` is ``simulated`` for a
    run in a lab, whoever signed it; otherwise ``observed`` where an engine's measuring key
    signed the inputs, and ``reported`` where an admin posted them. A correction is a new row
    that names the one it supersedes. A run a stop ended is kept, and says so."""

    BASES = (("observed", "Observed"), ("reported", "Reported"), ("simulated", "Simulated"))

    #: What refuses a row that is not what its own inputs make. :mod:`assurance.records.runs`
    #: sets it when it is loaded, and until then no row is written: this module is loaded
    #: with the models, so it imports no other of the package.
    check_row = None

    deployment = deployment_key()
    family = models.CharField(max_length=64)
    inputs = models.JSONField()
    inputs_digest = models.CharField(max_length=71)
    document = models.JSONField()
    document_digest = models.CharField(max_length=71)
    #: The ``content_digest`` of the criteria the run names; "" where it names none.
    criteria_digest = models.CharField(max_length=71, blank=True, default="")
    basis = models.CharField(max_length=16, choices=BASES)
    #: The signed envelope that names ``inputs_digest``, and whose key signed it.
    envelope = models.JSONField(null=True, blank=True)
    signer = models.CharField(max_length=64, blank=True, default="")
    key_id = models.CharField(max_length=80, blank=True, default="")
    #: The run's own window; null where it is not recorded.
    window_start = models.DateTimeField(null=True, blank=True)
    window_end = models.DateTimeField(null=True, blank=True)
    #: The ``inputs_digest`` of the run this one corrects; null for one that corrects none.
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "inputs_digest"], name="uq_measured_run_inputs"),
            models.UniqueConstraint(fields=["deployment", "supersedes"], name="uq_measured_run_supersedes"),
            models.CheckConstraint(
                condition=~Q(basis="observed") | (~Q(signer="") & ~Q(key_id="")), name="measured_run_observed_is_signed"
            ),
        ]

    def save(self, *args, **kwargs):
        insert_only(self, kwargs, AssuranceRecordRewriteRefused(REWRITTEN))
        if self.check_row is None:
            raise AssuranceRecordRewriteRefused("a measured run is written by assurance.records.runs, which checks it")
        self.check_row()
        with transaction.atomic():
            super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.family} run {self.uuid}"
