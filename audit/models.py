import uuid

from django.db import models
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only


class AuditLog(models.Model):
    timestamp = models.DateTimeField(auto_now_add=True)

    alert_type = models.CharField(
        max_length=50,
        default="email",  # email, sms, etc.
    )
    recipient = models.CharField(max_length=255)
    subject = models.CharField(max_length=255)
    message = models.TextField()

    status = models.CharField(
        max_length=50,
        default="sent",  # sent, failed, etc.
    )
    error = models.TextField(blank=True, null=True)

    # NEW: request metadata for forensics / audit context
    metadata = models.JSONField(default=dict, blank=True)

    def __str__(self):
        return f"[{self.timestamp}] {self.alert_type.upper()} → {self.recipient}"



# ---------------------------------------------------------------------------
# The gateway: who turned its blocking on, who turned it off, and what it saw
# (audit.gateway_record, audit.gateway_mode). Each row is written once and never changed. A
# person is named as text (``user:<id>``) and never by a key, so removing an operator, which
# is a stop, runs no statement on any of them.
# ---------------------------------------------------------------------------


class GatewayRewriteRefused(ValueError):
    """A recorded row of the gateway's was asked to change or go away."""


class GatewayQuerySet(HistoryQuerySet):
    refused = GatewayRewriteRefused
    rewritten = "What the gateway's record says is history and is never rewritten; record the next row."
    deleted = "What the gateway's record says is history and is never deleted."


class _GatewayRow(models.Model):
    id = models.BigAutoField(primary_key=True)
    objects = GatewayQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, GatewayRewriteRefused(GatewayQuerySet.rewritten)))

    def delete(self, *args, **kwargs):
        raise GatewayRewriteRefused(GatewayQuerySet.deleted)


class GatewayRecord(_GatewayRow):
    """One ``mythos.gateway-enforcement/v1`` document, as it was drawn up. It turns nothing on
    until two people have signed it (:class:`GatewaySignature`). The newest is the one read."""

    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    document = models.JSONField()
    digest = models.CharField(max_length=71, unique=True)
    drafted_at = models.DateTimeField(default=timezone.now)
    drafted_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]


class GatewaySignature(_GatewayRow):
    """One person's signed yes to a record, as they signed it. Whether it counts is asked
    again on every read, never stored."""

    record = models.ForeignKey(GatewayRecord, on_delete=models.CASCADE, related_name="+")
    envelope = models.JSONField()
    key_id = models.CharField(max_length=80)
    approver = models.CharField(max_length=200)
    received_at = models.DateTimeField(default=timezone.now)
    received_from_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["id"]
        constraints = [models.UniqueConstraint(fields=["record", "key_id"], name="uq_gateway_signature_key")]


class GatewayOff(_GatewayRow):
    """One person turned the gateway's blocking off, at once. It is a stop: one insert, and
    nothing read first. Only signatures made after the newest of these count."""

    at = models.DateTimeField(default=timezone.now)
    by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]


class GatewayModeChange(_GatewayRow):
    """The gateway went from watching to blocking, or back, or for another reason: when, why,
    under which record, and by whom where a person did it. ``after`` is the row before this
    one, once, so that two processes that see one change write it once."""

    at = models.DateTimeField(default=timezone.now)
    mode = models.CharField(max_length=16)
    why = models.CharField(max_length=40)
    record_digest = models.CharField(max_length=71, blank=True, default="")
    by = models.JSONField(default=list, blank=True)
    after = models.BigIntegerField(unique=True)

    class Meta:
        ordering = ["-id"]


class GatewayWatched(_GatewayRow):
    """What one process saw in one stretch of time under one set of the engine's rules: how
    many requests the engine judged, and for each attack type how many matched, by route. A
    process that ends loses at most its last stretch, so a sum of these is at least so many."""

    since = models.DateTimeField()
    until = models.DateTimeField()
    rules_digest = models.CharField(max_length=71)
    judged = models.PositiveBigIntegerField()
    #: ``{type: {route name: requests}}``.
    matched = models.JSONField(default=dict)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["rules_digest", "until"], name="gateway_watched_rules")]
