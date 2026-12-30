"""The three tables of :mod:`assurance.scan_permissions`: columns, and the append-only guard.

:mod:`assurance.models` imports this module, so the tables are the ``assurance`` app's and migrate
with it. A row is added and never changed: the newest version is the one that counts, and the ones
before it are the history. A scan and a system are named by their uuid and by no key of the database,
so that a row written here locks nothing a stop writes.
"""

from __future__ import annotations

import uuid

from django.db import models
from django.db.models import Q
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only

REWRITTEN = "A recorded change of a permission is history and is never rewritten; record the next one."
DELETED = "A recorded change of a permission is history and is never deleted."


class ScanPermissionRewriteRefused(ValueError):
    """A recorded row of one of these tables was asked to change."""


class ScanPermissionQuerySet(HistoryQuerySet):
    refused = ScanPermissionRewriteRefused
    rewritten = REWRITTEN
    deleted = DELETED


class ScanPermissionRow(models.Model):
    """What every table here has: a row is inserted once and never changed or removed."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)

    objects = ScanPermissionQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, ScanPermissionRewriteRefused(REWRITTEN)))

    def delete(self, *args, **kwargs):
        raise ScanPermissionRewriteRefused(DELETED)


#: The scope of a default today. A customer can be one later, in the same column.
INSTALLATION = "installation"


class ScanPermissionDefault(ScanPermissionRow):
    """One change of what holds for every scan that has no setting of its own."""

    scope = models.CharField(max_length=64, default=INSTALLATION)
    permission = models.CharField(max_length=40)
    version = models.PositiveIntegerField()
    on = models.BooleanField()
    locked = models.BooleanField(default=False)
    who_may = models.CharField(max_length=16)
    #: What held before this change, the shipped default where nothing was stored.
    was_on = models.BooleanField()
    was_locked = models.BooleanField()
    was_who_may = models.CharField(max_length=16)
    why = models.CharField(max_length=500, blank=True, default="")
    changed_at = models.DateTimeField(default=timezone.now)
    changed_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["scope", "permission", "version"], name="uq_scan_permission_default"),
            # A lock knows one direction: off.
            models.CheckConstraint(condition=Q(locked=False) | Q(on=False), name="scan_permission_locks_off_only"),
        ]

    def __str__(self) -> str:
        return f"{self.permission} v{self.version}"


class ScanPermissionSetting(ScanPermissionRow):
    """One change of the setting a single scan, system or customer has of its own. ``on`` is null
    where it went back to normal. A customer is the console's own record of one, by its uuid: this
    service holds no name for it."""

    SCAN, SYSTEM, CUSTOMER = "scan", "system", "customer"
    SUBJECTS = ((SCAN, "Scan"), (SYSTEM, "System"), (CUSTOMER, "Customer"))

    subject = models.CharField(max_length=8, choices=SUBJECTS)
    subject_ref = models.UUIDField()
    permission = models.CharField(max_length=40)
    version = models.PositiveIntegerField()
    on = models.BooleanField(null=True)
    was_on = models.BooleanField(null=True)
    why = models.CharField(max_length=500, blank=True, default="")
    changed_at = models.DateTimeField(default=timezone.now)
    changed_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["subject", "subject_ref", "permission", "version"], name="uq_scan_permission_setting"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.permission} of {self.subject} {self.subject_ref} v{self.version}"


class ScanPermissionUse(ScanPermissionRow):
    """What a scan was answered when it was about to use a permission: at its start, and where
    something it was to do was not done. The report reads the second."""

    scan_ref = models.UUIDField()
    permission = models.CharField(max_length=40)
    on = models.BooleanField()
    level = models.CharField(max_length=16)
    asked_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["scan_ref", "permission"], name="scan_permission_use_of")]

    def __str__(self) -> str:
        return f"{self.permission} of scan {self.scan_ref}: {'on' if self.on else 'off'} by {self.level}"
