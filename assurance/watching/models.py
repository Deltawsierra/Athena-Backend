"""The tables of :mod:`assurance.watching`: columns, and the guards.

:mod:`assurance.models` imports this module, so the tables are the ``assurance`` app's. Nothing
else of the package is loaded with it. The key to the deployment is no constraint of the database
(:func:`assurance.records.models.deployment_key`), so writing a row here locks no deployment, and a
pause that writes one waits for nothing."""

from __future__ import annotations

from django.db import models
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only
from assurance.records.models import AssuranceRecord, deployment_key

#: The longest name of a watcher: ``engine:`` and an engine's name of 200 characters.
NAME_CHARS = 207


class WatchersExpected(AssuranceRecord):
    """What one person said about one deployment: which watchers should be heard, and how often.
    The whole list each time. The newest counts, and an empty one says that none is expected."""

    deployment = deployment_key()
    #: ``[{"watcher", "every_minutes", "since"}]``: ``since``, when this watcher was first asked
    #: for with this interval, so that saying the same again starts no new wait.
    watchers = models.JSONField()
    said_at = models.DateTimeField(default=timezone.now)
    said_by_ref = models.CharField(max_length=40)
    said_by_name = models.CharField(max_length=150)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "said_at"], name="watchers_expected_newest")]

    def __str__(self) -> str:
        return f"{len(self.watchers)} watchers expected of deployment {self.deployment_id}"


class SpanRewriteRefused(ValueError):
    """What was heard was asked to change."""


class SpanQuerySet(HistoryQuerySet):
    refused = SpanRewriteRefused
    rewritten = "What was heard is never rewritten; assurance.watching.heard alone moves the end of a span, forward."
    deleted = "What was heard is deleted by its age alone, in assurance.watching.heard."


class _Span(models.Model):
    """From when until when something was heard, by this service's clock. The end moves forward and
    nothing else of a row ever changes; both are done in :mod:`assurance.watching.heard`."""

    id = models.BigAutoField(primary_key=True)
    heard_from = models.DateTimeField()
    heard_until = models.DateTimeField()
    #: The five minutes of the clock in which it began. One row for each, so that two beats at once
    #: make one row, and a watcher has at most 288 rows a day.
    slot = models.BigIntegerField()

    objects = SpanQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, SpanRewriteRefused(SpanQuerySet.rewritten)))

    def delete(self, *args, **kwargs):
        raise SpanRewriteRefused(SpanQuerySet.deleted)


class HeardSpan(_Span):
    """One span in which one watcher of one deployment was heard."""

    deployment = deployment_key()
    watcher = models.CharField(max_length=NAME_CHARS)

    class Meta:
        ordering = ["id"]
        constraints = [
            models.UniqueConstraint(fields=["deployment", "watcher", "slot"], name="uq_heard_span_slot"),
            models.CheckConstraint(condition=models.Q(heard_until__gte=models.F("heard_from")), name="heard_span_forward"),
        ]
        indexes = [
            models.Index(fields=["deployment", "watcher", "heard_until"], name="heard_span_newest"),
            models.Index(fields=["heard_until"], name="heard_span_age"),
        ]

    def __str__(self) -> str:
        return f"{self.watcher} of deployment {self.deployment_id} until {self.heard_until}"


class OwnSpan(_Span):
    """One span of this service itself, written by ``note_who_was_watching``: that the command ran,
    and that this service answered it or did not."""

    RAN, ANSWERED, SILENT = "ran", "answered", "did_not_answer"
    WHAT = ((RAN, "The command ran"), (ANSWERED, "The service answered"), (SILENT, "The service did not answer"))

    what = models.CharField(max_length=16, choices=WHAT)

    class Meta:
        ordering = ["id"]
        constraints = [
            models.UniqueConstraint(fields=["what", "slot"], name="uq_own_span_slot"),
            models.CheckConstraint(condition=models.Q(heard_until__gte=models.F("heard_from")), name="own_span_forward"),
        ]
        indexes = [models.Index(fields=["what", "heard_until"], name="own_span_newest")]

    def __str__(self) -> str:
        return f"{self.what} until {self.heard_until}"
