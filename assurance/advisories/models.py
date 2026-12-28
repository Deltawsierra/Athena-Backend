"""The tables of :mod:`assurance.advisories`: columns, and the append-only guard.

:mod:`assurance.models` imports this module, as it does the economics models, so the tables
are the ``assurance`` app's and migrate with it. What a row may say is checked by the module
that writes it, never here: a stop's request loads this module and :mod:`.packing`, and
nothing else of the package.
"""

from __future__ import annotations

import uuid
from typing import Any

from django.db import models
from django.db.models import Q
from django.utils import timezone

from assurance.append_only import HistoryQuerySet, insert_only

from . import packing


class AdvisoryRecordRewriteRefused(ValueError):
    """A recorded row of one of these tables was asked to change."""


REWRITTEN = "A recorded advisory record is history and is never rewritten; record the next one."
DELETED = "A recorded advisory record is history and is never deleted."


class AdvisoryRecordQuerySet(HistoryQuerySet):
    refused = AdvisoryRecordRewriteRefused
    rewritten = REWRITTEN
    deleted = DELETED


class AdvisoryRecord(models.Model):
    """What every table here has: a row is inserted once, and never changed, or removed but by
    its deployment's own cascade."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)

    objects = AdvisoryRecordQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, AdvisoryRecordRewriteRefused(REWRITTEN)))

    def delete(self, *args, **kwargs):
        raise AdvisoryRecordRewriteRefused(DELETED)


class OwnedList(AdvisoryRecord):
    """One list of what a deployment is built from, as its owner's own tool printed it, read
    to components. Append-only: the next list for the same ``place`` is the one that is read,
    and this one stays on record.

    ``whole`` is what whoever sent it said, and ``not_said`` where they said nothing: a
    component that is missing from such a list is not thereby gone. ``recorded_by_ref`` is
    ``user:<id>`` and no key: removing an operator is a stop, and must write no row here."""

    PACKAGE_LIST, SBOM = "package_list", "sbom"
    SOURCES = ((PACKAGE_LIST, "Package list"), (SBOM, "Bill of materials"))
    WHOLE = (("yes", "Said to be whole"), ("no", "Said to be a part"), ("not_said", "Not said"))

    # No database constraint: on PostgreSQL an insert that has one takes a share lock on the
    # deployment's row until its transaction ends, and a pause locks that row.
    deployment = models.ForeignKey(
        "assurance.Deployment", on_delete=models.CASCADE, related_name="+", db_constraint=False
    )
    place = models.CharField(max_length=80)
    source = models.CharField(max_length=16, choices=SOURCES)
    format = models.CharField(max_length=16)
    whole = models.CharField(max_length=8, choices=WHOLE, default="not_said")
    #: When the list says it was made, or null.
    made_at = models.DateTimeField(null=True, blank=True)
    #: The components, as :func:`.packing.pack` made them before the insert; their digest.
    packed = models.BinaryField()
    digest = models.CharField(max_length=71)
    total = models.PositiveIntegerField()
    unread = models.PositiveIntegerField(default=0)
    unread_places = models.JSONField(default=list, blank=True)
    passed_over = models.PositiveIntegerField(default=0)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "place", "-id"], name="owned_list_newest")]

    def __str__(self) -> str:
        return f"{self.format} list for {self.place}"

    def components(self) -> list[dict[str, Any]]:
        return packing.unpack(self.packed)


class AdvisoryCopy(AdvisoryRecord):
    """One copy of one public advisory file: read whole and kept on disk under its digest, or
    refused, with why. Of the installation, and of no deployment.

    A refused copy takes nothing away: the one in force is the whole copy with the newest news
    in it (:func:`assurance.advisories.holdings.in_force`)."""

    WHOLE, REFUSED = "whole", "refused"
    STATES = ((WHOLE, "Read whole"), (REFUSED, "Refused"))
    BROUGHT_BY = (("fetch", "Fetched"), ("person", "Carried in by a person"))

    source = models.CharField(max_length=32)
    ecosystem = models.CharField(max_length=32)
    state = models.CharField(max_length=8, choices=STATES)
    #: Why it was refused, as a code; "" for a whole one.
    why = models.CharField(max_length=32, blank=True, default="")
    sha256 = models.CharField(max_length=64, blank=True, default="")
    size = models.BigIntegerField(null=True, blank=True)
    records = models.PositiveIntegerField(null=True, blank=True)
    #: The latest change any record in it tells of.
    newest_change = models.DateTimeField(null=True, blank=True)
    fetched_at = models.DateTimeField()
    brought_by = models.CharField(max_length=8, choices=BROUGHT_BY)
    recorded_at = models.DateTimeField(default=timezone.now)
    #: ``user:<id>`` of who carried it in; "" for a fetch.
    recorded_by_ref = models.CharField(max_length=40, blank=True, default="")

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["source", "ecosystem", "state", "-newest_change"], name="advisory_copy_newest")]
        constraints = [
            models.CheckConstraint(
                condition=(
                    Q(state="whole", why="", size__isnull=False, records__gt=0, newest_change__isnull=False)
                    & ~Q(sha256="")
                )
                | (Q(state="refused") & ~Q(why="")),
                name="advisory_copy_whole_or_says_why",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.source} {self.ecosystem}: {self.state}"


class AdvisoryReading(AdvisoryRecord):
    """What the copies held said of one list at one instant: the answers of Mythos-Core's
    advisory rule. Append-only: a later copy, a later rule or a withdrawn advisory makes the
    next reading, and this one still says what was known that day.

    ``rule`` is the digest of the rule's own source. ``copies`` are the copies it was read
    against, each with how old it was. What was said is
    :func:`assurance.advisories.readings.content_of`, packed."""

    owned_list = models.ForeignKey(OwnedList, on_delete=models.CASCADE, related_name="+")
    as_of = models.DateTimeField()
    rule = models.CharField(max_length=71)
    copies = models.JSONField()
    counts = models.JSONField()
    packed = models.BinaryField()
    digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["owned_list", "-id"], name="advisory_reading_newest")]

    def __str__(self) -> str:
        return f"reading of list {self.owned_list_id} at {self.as_of:%Y-%m-%d}"

    def content(self) -> dict[str, Any]:
        return packing.unpack(self.packed)


class SecretsFound(AdvisoryRecord):
    """Which secrets Achilles found in one file a customer handed in: their kinds, how often
    and where, and never what they are. Append-only: the newest for a ``place`` is the one
    that is read.

    ``packed`` is Achilles' own document as :func:`assurance.advisories.secrets_found.read`
    held it to its format.
    ``whole`` is whether the file was read to its end; where it was not, ``why`` says so, and
    no count here is of the whole file."""

    deployment = models.ForeignKey(
        "assurance.Deployment", on_delete=models.CASCADE, related_name="+", db_constraint=False
    )
    place = models.CharField(max_length=80)
    file_sha256 = models.CharField(max_length=64)
    whole = models.BooleanField()
    why = models.CharField(max_length=32, blank=True, default="")
    records = models.PositiveIntegerField()
    secrets = models.PositiveIntegerField()
    packed = models.BinaryField()
    digest = models.CharField(max_length=71)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "place", "-id"], name="secrets_found_newest")]
        constraints = [
            models.CheckConstraint(
                condition=Q(whole=True, why="") | (Q(whole=False) & ~Q(why="")), name="secrets_found_whole_or_says_why"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.secrets} secrets found in {self.place}"

    def document(self) -> dict[str, Any]:
        return packing.unpack(self.packed)


class FixPromise(AdvisoryRecord):
    """What somebody said of when a fix will be out, in their own words: about one product, and
    one advisory of it where they named one, or about one finding. Append-only: a moved date is
    a :class:`PromiseLook`, and a promise that was typed wrongly is recorded again and
    ``supersedes`` the one it corrects.

    How it stands is never stored. It is read from its dates, the looks and the newest lists
    (:func:`assurance.advisories.watch.stands`), and nobody types that a fix is installed."""

    deployment = models.ForeignKey(
        "assurance.Deployment", on_delete=models.CASCADE, related_name="+", db_constraint=False
    )
    #: The product's id, as a list spells it, or "" for a promise about a finding.
    product_id = models.CharField(max_length=300, blank=True, default="")
    #: The advisory they spoke of, or "" where they named none.
    advisory_id = models.CharField(max_length=128, blank=True, default="")
    #: The finding's uuid, or "".
    finding_ref = models.CharField(max_length=36, blank=True, default="")
    said_by = models.CharField(max_length=200)
    said_by_role = models.CharField(max_length=120, blank=True, default="")
    said_where = models.CharField(max_length=500)
    said_where_digest = models.CharField(max_length=71, blank=True, default="")
    said_on = models.DateField()
    words = models.CharField(max_length=300)
    #: The day they gave, or null where they gave none.
    promised_for = models.DateField(null=True, blank=True)
    look_again_on = models.DateField()
    supersedes = models.UUIDField(null=True, blank=True)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["deployment", "-id"], name="fix_promise_of_deployment")]
        constraints = [
            models.UniqueConstraint(
                fields=["supersedes"], condition=Q(supersedes__isnull=False), name="uq_fix_promise_supersedes"
            ),
            models.CheckConstraint(
                condition=(~Q(product_id="") & Q(finding_ref="")) | (Q(product_id="", advisory_id="") & ~Q(finding_ref="")),
                name="fix_promise_is_about_one_thing",
            ),
        ]

    def __str__(self) -> str:
        return f"promised by {self.said_by} for {self.promised_for or 'no date'}"


class PromiseLook(AdvisoryRecord):
    """What a person saw when they looked for a promised fix, on one day. Append-only: the
    looks before it stay, and so does every date the promise was moved from."""

    OUT, NOT_OUT, MOVED, WITHDRAWN, COULD_NOT_LOOK = "out", "not_out", "moved", "withdrawn", "could_not_look"
    FOUND = (
        (OUT, "The fix is out"),
        (NOT_OUT, "The fix is not out"),
        (MOVED, "The date was moved"),
        (WITHDRAWN, "The promise was taken back"),
        (COULD_NOT_LOOK, "Could not look"),
    )

    promise = models.ForeignKey(FixPromise, on_delete=models.CASCADE, related_name="+")
    looked_on = models.DateField()
    found = models.CharField(max_length=16, choices=FOUND)
    #: What was seen, in the looker's words, and where: "" only where nobody could look.
    saw = models.CharField(max_length=300)
    where = models.CharField(max_length=500, blank=True, default="")
    where_digest = models.CharField(max_length=71, blank=True, default="")
    #: For a moved date: the new one, and who gave it.
    new_date = models.DateField(null=True, blank=True)
    said_by = models.CharField(max_length=200, blank=True, default="")
    #: The next day to look, or null where there is nothing more to look for.
    look_again_on = models.DateField(null=True, blank=True)
    recorded_at = models.DateTimeField(default=timezone.now)
    recorded_by_ref = models.CharField(max_length=40)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["promise", "-looked_on", "-id"], name="promise_look_newest")]
        constraints = [
            models.CheckConstraint(
                condition=Q(found="moved", new_date__isnull=False) | (~Q(found="moved") & Q(new_date__isnull=True)),
                name="promise_look_moves_to_a_date",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.found} on {self.looked_on}"
