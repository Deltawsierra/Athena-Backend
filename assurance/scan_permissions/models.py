"""The tables of :mod:`assurance.scan_permissions`: columns, and the append-only guard.

:mod:`assurance.models` imports this module, so the tables are the ``assurance`` app's and migrate
with it. A row is added and never changed: the newest version is the one that counts, and the ones
before it are the history. A scan and a system are named by their uuid and by no key of the database,
so that a row written here locks nothing a stop writes.

:class:`ScanSignIn` alone is no history: it holds a sign-in encrypted while it is not known whether its
scan started, and is removed then.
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


class ScanPermissionSet(ScanPermissionRow):
    """One signed set, as the engine is given it (:mod:`.signing`): the first of a launch, and one more
    each time something was turned off while its run went on. ``scan_ref`` is the scan it is for; of a
    retest, the scan it goes back to."""

    launch_id = models.CharField(max_length=200)
    revision = models.PositiveIntegerField()
    scan_ref = models.UUIDField(null=True)
    retest = models.BooleanField(default=False)
    #: Whether the launch carries a sign-in, so that one sent again never leaves it out.
    signs_in = models.BooleanField(default=False)
    target_host = models.CharField(max_length=253)
    #: What the set says of each permission, ``{name: {"on", "level"}}``, and the envelope that was signed.
    permissions = models.JSONField()
    envelope = models.JSONField()
    signed_at = models.DateTimeField()
    #: Who asked for a retest, and why where it is allowed more than is normal. Empty for a scan and for a later set.
    asked_by_ref = models.CharField(max_length=40, blank=True, default="")
    why = models.CharField(max_length=500, blank=True, default="")

    class Meta:
        ordering = ["-id"]
        constraints = [
            models.UniqueConstraint(fields=["launch_id", "revision"], name="uq_scan_permission_set"),
        ]
        indexes = [models.Index(fields=["scan_ref"], name="scan_permission_set_of")]

    def __str__(self) -> str:
        return f"set {self.revision} of {self.launch_id}"


class ScanSignIn(models.Model):
    """The sign-in of a scan whose launch was sent and not answered: the launch can only be sent again as
    it was. Encrypted as a connector's credential is (:mod:`assurance.crypto`), served by nothing, and gone
    with the first answer (:mod:`.sign_in`)."""

    id = models.BigAutoField(primary_key=True)
    scan_ref = models.UUIDField(unique=True)
    secret_ciphertext = models.TextField()
    kept_at = models.DateTimeField(default=timezone.now)

    def __str__(self) -> str:
        return f"the sign-in of scan {self.scan_ref}"
