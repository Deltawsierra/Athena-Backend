"""What happened to each handover, one row for each thing, never changed and never removed on its own.

A :class:`Row` is a signed document or one of the words of ``mythos_core.handover.ROWS``. No row says
what state a thread is in: that is worked out of all of them at each reading
(:mod:`assurance.handovers.threads`). The number of a row is what the other side asks after, so rows
are written under one lock (:func:`assurance.handovers.rows.alone`) and a slow write is never skipped.

They go with their customer (:mod:`assurance.customer_data.catalogue`), and only so.

**The key to the deployment is no constraint of the database.** With one, each row written here would
lock the deployment's row until it is committed, and a pause writes that row. Persons are named by
their number, with no key at all: removing an account is a stop, and it writes every column that
names one."""

from django.db import models
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only


class HandoverRewriteRefused(ValueError):
    """What happened to a handover is never rewritten."""


class HandoverQuerySet(HistoryQuerySet):
    refused = HandoverRewriteRefused
    rewritten = "What happened to a handover is never rewritten; record a new row."
    deleted = "What happened to a handover is never deleted on its own."


class Appended(models.Model):
    id = models.BigAutoField(primary_key=True)
    at = models.DateTimeField(default=timezone.now)
    deployment = models.ForeignKey(
        "assurance.Deployment", on_delete=models.CASCADE, related_name="+", db_constraint=False)

    objects = HandoverQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, HandoverRewriteRefused(HandoverQuerySet.rewritten)))

    def delete(self, *args, **kwargs):
        raise HandoverRewriteRefused(HandoverQuerySet.deleted)


class Row(Appended):
    #: A signed document, ours or theirs, in ``envelope``.
    DOCUMENT = "document"

    #: ``document``, or one of ``mythos_core.handover.ROWS``.
    what = models.CharField(max_length=20)
    #: Both empty for ``stopped`` and ``lifted``: such a row stands in every thread of the deployment.
    pair = models.CharField(max_length=36, blank=True, default="")
    handover = models.CharField(max_length=36, blank=True, default="")
    #: The digest of the document: this row's own, or the one it is about.
    about = models.CharField(max_length=71, blank=True, default="")
    envelope = models.BinaryField(null=True)
    #: The draft: its document, and what a person chose for it.
    draft = models.JSONField(null=True)
    #: Why it was declined, of ``mythos_core.handover.WHY_NOT_TRIED``.
    why = models.CharField(max_length=40, blank=True, default="")
    #: This service's own name of the stop this row was written for, where one is on record.
    mark = models.CharField(max_length=200, blank=True, default="")
    #: The person, by number. None: this service itself.
    by = models.BigIntegerField(null=True)

    class Meta:
        ordering = ["id"]
        indexes = [models.Index(fields=["deployment", "pair", "handover"], name="handovers_rows_of_a_thread")]

    def __str__(self) -> str:
        return f"{self.what} of {self.handover or self.deployment_id}"


class Refusal(Appended):
    """Something that came and was not taken: which rule it broke and its digest, never what came."""

    pair = models.CharField(max_length=36, db_index=True)
    code = models.CharField(max_length=40)
    received = models.CharField(max_length=71, blank=True, default="")

    class Meta:
        ordering = ["-id"]

    def __str__(self) -> str:
        return f"{self.code} for {self.pair}"


class KeptResult(Appended):
    """A signed scan result a document of the other side names: the signature and what it is over, and
    no record of a case. It counts only while its engine's signature holds
    (:mod:`assurance.handovers.results`), and it makes no finding."""

    pair = models.CharField(max_length=36)
    #: The digest of the result, as the document names it.
    digest = models.CharField(max_length=71)
    answer = models.BinaryField()

    class Meta:
        ordering = ["id"]
        constraints = [models.UniqueConstraint(fields=["deployment", "pair", "digest"], name="handovers_one_for_each_result")]

    def __str__(self) -> str:
        return f"result {self.digest} for {self.pair}"


class Reading(models.Model):
    """How far this service has read at the other side of a pair, and when. A bookmark, whose row
    changes, and no record of anything."""

    id = models.BigAutoField(primary_key=True)
    pair = models.CharField(max_length=36)
    deployment = models.ForeignKey(
        "assurance.Deployment", on_delete=models.CASCADE, related_name="+", db_constraint=False)
    after = models.BigIntegerField(default=0)
    read_at = models.DateTimeField(null=True)
    tried_at = models.DateTimeField(null=True)
    #: Why the last try read nothing or stopped before the end. Empty when it read all.
    why = models.CharField(max_length=300, blank=True, default="")

    class Meta:
        constraints = [models.UniqueConstraint(fields=["deployment", "pair"], name="handovers_one_reading_of_a_pair")]

    def __str__(self) -> str:
        return f"{self.pair} read up to {self.after}"


class Turn(models.Model):
    """The lock of this package, which no stop takes: whoever writes a row first writes this one
    (:func:`assurance.handovers.rows.alone`), and whoever fetches holds one for as long as a fetch may
    take (:mod:`assurance.handovers.fetch`)."""

    name = models.CharField(max_length=20, primary_key=True)
    taken = models.BigIntegerField(default=0)
    until = models.DateTimeField(null=True)

    def __str__(self) -> str:
        return self.name
