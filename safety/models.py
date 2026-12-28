import uuid

from django.db import models
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only


class SignInCount(models.Model):
    """The sign-in attempts counted under one key in one window
    (safety.sign_in). One row per key and window, incremented in the database
    by one atomic ``UPDATE ... SET count = count + 1`` before any password is
    hashed, so every worker process -- and every thread -- counts against the
    same number."""

    #: SHA-256 of the scope and what it counts: an address, or an address and
    #: a username. Neither is stored.
    key = models.CharField(max_length=64)
    #: The window's number: seconds since the epoch, divided by its length.
    window = models.BigIntegerField()
    count = models.PositiveIntegerField(default=0)
    #: When the row stops mattering (the end of the window after this one), in
    #: seconds since the epoch: rows past it are removed.
    until = models.BigIntegerField(db_index=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["key", "window"], name="safety_signin_key_window")]

    def __str__(self):
        return f"{self.key[:12]} window {self.window}: {self.count}"


class GatewayModeRewriteRefused(ValueError):
    """A recorded change of the gateway's mode was asked to change."""


_MODE_REWRITTEN = "A recorded change of the gateway's mode is history and is never rewritten."
_MODE_DELETED = "A recorded change of the gateway's mode is history and is never deleted."


class GatewayModeChangeQuerySet(HistoryQuerySet):
    refused = GatewayModeRewriteRefused
    rewritten = _MODE_REWRITTEN
    deleted = _MODE_DELETED


class GatewayModeChange(models.Model):
    """One change of what the gateway does with a request the engine would refuse: refuse it
    (``ENFORCING``) or only record it (``SHADOW``). Append-only (:mod:`assurance.append_only`).
    Written by :mod:`safety.gateway`.

    Who made it is a number and a name, never a foreign key: removing an operator is a stop,
    and it neither reads this table nor writes to it. A change by a setting names nobody."""

    WHY = [
        ("setting", "By the setting, and by nobody by name"),
        ("turned_off", "Blocking turned off by a person"),
        ("in_force", "Two people signed a record that turns blocking on"),
        ("no_record", "No record that turns blocking on"),
        ("one_signature", "The record needs a second person's signature"),
        ("not_yet", "The record has not started"),
        ("expired", "The record ended"),
        ("rules_changed", "The engine's rules are not the ones the record was signed for"),
        ("engine_stopped", "The engine was stopped after the record was signed"),
        ("approvers_unreadable", "The file of approvers could not be read"),
        ("unreadable", "The record could not be read"),
        ("clock_unsure", "The clock read earlier than what is on record"),
        ("not_read_yet", "The record had not been read yet"),
        ("stale", "The record could not be read for some seconds"),
        # Written once, by the migration that made the columns below: not a change of the mode.
        ("before", "This installation was here before records of who turned blocking on were kept"),
    ]

    #: The change's own identity: one press is one row, however often it was tried.
    change = models.UUIDField(unique=True, default=uuid.uuid4)
    at = models.DateTimeField(default=timezone.now)
    #: Empty on the first row there is.
    before = models.CharField(max_length=10, blank=True)
    mode = models.CharField(max_length=10)
    why = models.CharField(max_length=20, choices=WHY)
    #: The record it blocks under and who signed it (:mod:`audit.gateway_record`), where it does.
    record_digest = models.CharField(max_length=71, blank=True, default="")
    signed_by = models.JSONField(default=list, blank=True)
    by_pk = models.BigIntegerField(null=True, blank=True)
    by_username = models.CharField(max_length=150, blank=True)
    #: On a row a process wrote of what it saw, the key of the row before it: several processes
    #: that see one change write one.
    started_after = models.BigIntegerField(null=True, blank=True, unique=True)

    objects = GatewayModeChangeQuerySet.as_manager()

    class Meta:
        ordering = ["pk"]

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, GatewayModeRewriteRefused(_MODE_REWRITTEN)))

    def delete(self, *args, **kwargs):
        raise GatewayModeRewriteRefused(_MODE_DELETED)

    def __str__(self):
        return f"{self.before or '-'} to {self.mode}: {self.why}"


class WorkTaken(models.Model):
    """What was taken from one of the operator's limits in one window
    (safety.work_limits). One row per limit, who it is counted for, and window, added
    to in the database before the work starts, so every process counts against the
    same number. Nothing is given back."""

    #: SHA-256 of the limit's name, unit and window and of whom it is counted for: a
    #: limit whose unit or window the operator changes starts a count of its own.
    key = models.CharField(max_length=64)
    limit = models.CharField(max_length=200)
    #: ``everybody``, or ``account`` and its number.
    who = models.CharField(max_length=64)
    #: The window's number: seconds since the epoch, divided by its length.
    window = models.BigIntegerField()
    taken = models.BigIntegerField(default=0)
    #: How often work was served although it went over, while the limits only watch.
    over = models.PositiveIntegerField(default=0)
    #: When the row stops mattering (the end of the window after this one), in
    #: seconds since the epoch.
    until = models.BigIntegerField(db_index=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["key", "window"], name="safety_work_key_window")]

    def __str__(self):
        return f"{self.limit} for {self.who}, window {self.window}: {self.taken}"


class UsedStatement(models.Model):
    """An identity provider's statement that has signed somebody in (safety.provider_sign_in),
    by its SHA-256: it signs nobody in again. Never the statement. A row is kept until the
    statement is too old to be taken at all, and then removed."""

    digest = models.CharField(max_length=64, primary_key=True)
    #: Seconds since the epoch: past it the statement is refused for its age.
    until = models.BigIntegerField(db_index=True)

    def __str__(self):
        return f"{self.digest[:12]} until {self.until}"
