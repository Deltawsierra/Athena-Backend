"""The tables of the reading desk: columns, and the append-only guard.

:mod:`assurance.models` imports this module, as it does the economics models, so the tables
are the ``assurance`` app's and migrate with it. What a row may say is checked by the module
that writes it (:mod:`.desk`, :mod:`.rounds`): a stop's request loads this module and nothing
else of the package.

The desk belongs to the installation: no row names a deployment, and none holds anything of a
customer. A person is named as text (``user:<id>``) and never by a key, so removing an
operator, which is a stop, runs no statement on any of them.
"""

from __future__ import annotations

import uuid

from django.db import models
from django.db.models import Q
from django.utils import timezone

from assurance.advisories import packing
from assurance.append_only import HistoryQuerySet, insert_only

#: The four states of a source's licence.
NOT_REVIEWED = "not_reviewed"
ALLOWED = "reviewed_allowed"
FORBIDDEN = "reviewed_forbidden"
NEEDS_PERMISSION = "needs_permission"
LICENCE_STATES = (ALLOWED, FORBIDDEN, NEEDS_PERMISSION, NOT_REVIEWED)

#: The three lanes.
STRAIGHT = "straight_in"
PROPOSAL = "proposal"
READ_ONLY = "read_only"
LANES = (STRAIGHT, PROPOSAL, READ_ONLY)

#: The one state a proposal has: it waits for a person. A penalty can be made a draft of
#: the collection of incidents (:mod:`.incidents`), which leaves its record here as it is.
WAITING = "waiting"

#: What became of one source in one round.
READ = "read"
UNCHANGED = "unchanged"
REFUSED = "refused"
FAILED = "failed"
OUTCOMES = (READ, UNCHANGED, REFUSED, FAILED)


class ReadingRewriteRefused(ValueError):
    """A recorded row of the reading desk was asked to change."""


REWRITTEN = "A recorded row of the reading desk is history and is never rewritten; record the next one."
DELETED = "A recorded row of the reading desk is history and is never deleted."


class ReadingQuerySet(HistoryQuerySet):
    refused = ReadingRewriteRefused
    rewritten = REWRITTEN
    deleted = DELETED


class ReadingRow(models.Model):
    """What every table here has: a row is inserted once and never changed or removed."""

    id = models.BigAutoField(primary_key=True)
    uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)

    objects = ReadingQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        super().save(*args, **insert_only(self, kwargs, ReadingRewriteRefused(REWRITTEN)))

    def delete(self, *args, **kwargs):
        raise ReadingRewriteRefused(DELETED)


class OutsideLicenceReview(ReadingRow):
    """What a person found in a source's terms, and the words they relied on. The newest one
    of a source holds. It is of one address: where the list names another one later, the
    source counts as not reviewed."""

    source_key = models.CharField(max_length=100)
    address = models.CharField(max_length=500)
    before = models.CharField(max_length=32, choices=[(s, s) for s in LICENCE_STATES])
    state = models.CharField(max_length=32, choices=[(s, s) for s in LICENCE_STATES])
    #: The words of the licence the review relies on, and where they stand. Text, both.
    words = models.TextField(blank=True, default="")
    words_at = models.CharField(max_length=500, blank=True, default="")
    #: The most characters of one item the licence lets be kept.
    extract_limit = models.PositiveIntegerField(default=0)
    reason = models.TextField()
    recorded_by_ref = models.CharField(max_length=40)
    recorded_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["source_key", "-id"], name="assurance_reading_review")]
        constraints = [
            models.CheckConstraint(condition=Q(state__in=LICENCE_STATES), name="ck_reading_review_state"),
            models.CheckConstraint(
                condition=Q(state=NOT_REVIEWED) | ~Q(words=""), name="ck_reading_review_has_its_words"
            ),
        ]


class OutsideSourceSwitch(ReadingRow):
    """An admin switched a source on or off, and why. The newest one of a source holds; a
    source with none is off."""

    source_key = models.CharField(max_length=100)
    before = models.BooleanField()
    on = models.BooleanField()
    reason = models.TextField()
    recorded_by_ref = models.CharField(max_length=40)
    recorded_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["source_key", "-id"], name="assurance_reading_switch")]


class OutsideRound(ReadingRow):
    """One round through the list began. ``number`` is unique, so of two that begin at the
    same moment one is refused by the database. A round with no end counts as running until
    ``lapses_at``: one whose process was killed holds the next one back no longer."""

    number = models.PositiveIntegerField(unique=True)
    begun_at = models.DateTimeField()
    lapses_at = models.DateTimeField()

    class Meta:
        ordering = ["-number"]


class OutsideRoundEnd(ReadingRow):
    """A round ended: through the whole list, or broken off."""

    round = models.OneToOneField(OutsideRound, on_delete=models.PROTECT, related_name="+")
    ended_at = models.DateTimeField()
    whole = models.BooleanField()
    #: Sources whose line the database did not take.
    without_line = models.PositiveIntegerField(default=0)


class OutsideRoundLine(ReadingRow):
    """What became of one source in one round."""

    round = models.ForeignKey(OutsideRound, on_delete=models.PROTECT, related_name="+")
    source_key = models.CharField(max_length=100)
    lane = models.CharField(max_length=16, choices=[(lane, lane) for lane in LANES])
    outcome = models.CharField(max_length=16, choices=[(o, o) for o in OUTCOMES])
    #: Why it was refused or failed: a code, never a word of the answer.
    code = models.CharField(max_length=64, blank=True, default="")
    requests = models.PositiveIntegerField(default=0)
    #: The digest of the answer's bytes as they came, where one was read whole.
    answer_digest = models.CharField(max_length=71, blank=True, default="")
    new = models.PositiveIntegerField(default=0)
    changed = models.PositiveIntegerField(default=0)
    seen_again = models.PositiveIntegerField(default=0)
    #: Items of the answer that were not kept: past the source's limit, or naming an item
    #: the same answer had named already.
    left_out = models.PositiveIntegerField(default=0)
    begun_at = models.DateTimeField()
    ended_at = models.DateTimeField()

    class Meta:
        ordering = ["id"]
        indexes = [models.Index(fields=["source_key", "begun_at"], name="assurance_reading_line")]
        constraints = [
            models.UniqueConstraint(fields=["round", "source_key"], name="uq_reading_line_of_a_source"),
            models.CheckConstraint(
                condition=(Q(outcome__in=(REFUSED, FAILED)) & ~Q(code=""))
                | (Q(outcome__in=(READ, UNCHANGED)) & Q(code="")),
                name="ck_reading_line_says_why",
            ),
        ]


class OutsideRecord(ReadingRow):
    """One thing read: an item of a listing, or an official source's one answer.

    ``follows`` is the record of the same item before the publisher changed it. A record has
    one successor at most and an item one beginning, which the database holds, so what an
    item says now is the record nothing follows."""

    round = models.ForeignKey(OutsideRound, on_delete=models.PROTECT, related_name="+")
    source_key = models.CharField(max_length=100)
    lane = models.CharField(max_length=16, choices=[(lane, lane) for lane in LANES])
    address = models.CharField(max_length=500)
    read_at = models.DateTimeField()
    #: The publisher's own date; null where it states none that can be read, and for an
    #: official source, whose observations carry their own dates in the source version.
    published_at = models.DateTimeField(null=True, blank=True)
    licence_state = models.CharField(max_length=32)
    licence_review = models.ForeignKey(OutsideLicenceReview, on_delete=models.PROTECT, related_name="+")
    #: Of the whole answer's bytes, as they came.
    answer_digest = models.CharField(max_length=71)
    #: Of what this item says, whole: more than the extract keeps.
    content_digest = models.CharField(max_length=71)
    #: Of the publisher's own identifier of the item.
    item_digest = models.CharField(max_length=71)
    #: The address the item names, as text. Nothing here opens it.
    link = models.CharField(max_length=500, blank=True, default="")
    extract = models.TextField(blank=True, default="")
    extract_cut = models.BooleanField(default=False)
    invisible_removed = models.PositiveIntegerField(default=0)
    looks_like_instruction = models.BooleanField(default=False)
    #: ``waiting`` for a proposal, and nothing for the other lanes.
    state = models.CharField(max_length=16, blank=True, default="")
    #: Straight in: the uuid of the source version the figures are kept as.
    kept_as = models.CharField(max_length=36, blank=True, default="")
    follows = models.OneToOneField("self", on_delete=models.PROTECT, null=True, blank=True, related_name="+")

    class Meta:
        ordering = ["-id"]
        indexes = [
            models.Index(fields=["lane", "-id"], name="assurance_reading_lane"),
            models.Index(fields=["source_key", "-id"], name="assurance_reading_source"),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["source_key", "item_digest"], condition=Q(follows__isnull=True), name="uq_reading_item_begins_once"
            ),
            models.CheckConstraint(
                condition=(Q(lane=PROPOSAL) & Q(state=WAITING)) | (~Q(lane=PROPOSAL) & Q(state="")),
                name="ck_reading_only_a_proposal_waits",
            ),
            models.CheckConstraint(
                condition=(Q(lane=STRAIGHT) & ~Q(kept_as="")) | (~Q(lane=STRAIGHT) & Q(kept_as="")),
                name="ck_reading_only_straight_in_is_a_source",
            ),
            models.CheckConstraint(condition=Q(licence_state=ALLOWED), name="ck_reading_record_was_allowed"),
        ]


class OutsideSighting(ReadingRow):
    """A later round found a record's content again, unchanged."""

    round = models.ForeignKey(OutsideRound, on_delete=models.PROTECT, related_name="+")
    record = models.ForeignKey(OutsideRecord, on_delete=models.PROTECT, related_name="+")

    class Meta:
        constraints = [models.UniqueConstraint(fields=["round", "record"], name="uq_reading_sighting")]


class OutsideContents(ReadingRow):
    """The facts of one answer that was read whole: the catalogue of exploited holes, or a
    provider's status history. Beside its record, which says where and when it was read."""

    record = models.OneToOneField(OutsideRecord, on_delete=models.PROTECT, related_name="+")
    form = models.CharField(max_length=16)
    #: When the publisher says the file was made; null where the form says none.
    made_at = models.DateTimeField(null=True, blank=True)
    total = models.PositiveIntegerField()
    #: The facts, as :func:`assurance.advisories.packing.pack` made them, and their digest.
    packed = models.BinaryField()
    digest = models.CharField(max_length=71)

    class Meta:
        ordering = ["-id"]

    def facts(self) -> dict:
        return packing.unpack(self.packed)
