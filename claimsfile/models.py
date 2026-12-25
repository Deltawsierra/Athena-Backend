"""One signed version of one subject's claims file, kept as it was signed."""

from __future__ import annotations

from django.db import models
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only


class ClaimsFileRewriteRefused(ValueError):
    """A recorded claims-file version was asked to change."""


REWRITTEN = "A recorded claims-file version is history and is never rewritten; record the next version."
DELETED = "A recorded claims-file version is history and is never deleted."


class ClaimsFileVersionQuerySet(HistoryQuerySet):
    refused = ClaimsFileRewriteRefused
    rewritten = REWRITTEN
    deleted = DELETED


class ClaimsFileVersion(models.Model):
    """One version of a claims file, append-only: its ``save`` writes a new row and
    nothing else, its ``delete`` is refused, and so is every bulk form of either
    (:mod:`assurance.append_only`). A change to a claims file is its next version.

    Written only by :func:`claimsfile.recording.record`, which checks everything first.
    The deployment is protected, so a deployment with recorded versions keeps them. Who
    recorded a version is a number and a username, never a foreign key: removing an
    operator is a stop, and it neither reads this table nor writes to it."""

    #: ``product``, or ``deployment:`` and the deployment's uuid.
    subject = models.CharField(max_length=64)
    deployment = models.ForeignKey(
        "assurance.Deployment", on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    version = models.PositiveBigIntegerField()
    #: ``sha256:`` and the hash of ``payload``.
    digest = models.CharField(max_length=71, unique=True)
    #: The digest of the version before this one; null at version 1.
    supersedes = models.CharField(max_length=71, null=True, blank=True)
    #: The file's canonical bytes: exactly what was signed.
    payload = models.BinaryField()
    #: The signed envelope, as JSON text.
    envelope = models.TextField()
    key_id = models.CharField(max_length=128)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_pk = models.BigIntegerField()
    recorded_by_username = models.CharField(max_length=150)

    objects = ClaimsFileVersionQuerySet.as_manager()

    class Meta:
        ordering = ["subject", "version"]
        constraints = [
            models.UniqueConstraint(fields=["subject", "version"], name="claimsfile_one_row_per_version")
        ]

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, ClaimsFileRewriteRefused(REWRITTEN)))

    def delete(self, *args, **kwargs):
        raise ClaimsFileRewriteRefused(DELETED)

    def __str__(self):
        return f"{self.subject} v{self.version}"
