"""The tables of the collection of incidents that happened to others: columns, and the marks.

:mod:`assurance.models` imports this module, as it does the desk's :mod:`.models`, so the
tables migrate with the ``assurance`` app. What a row may say is checked by the modules that
write it (:mod:`.incident_words`, :mod:`.incidents`): what Django loads at start is this module.

Every row is inserted once and never changed or removed (:class:`.models.ReadingRow`), and
carries its own digest and, where there is a row key, its mark
(:func:`assurance.economics.row_mac.stated_mac`). The collection belongs to the installation:
no row names a deployment, and none holds anything of a customer. Whoever wrote one is named as
text (``user:<id>``) and never by a key, so removing an operator, which is a stop, runs no
statement on any of them.
"""

from __future__ import annotations

from django.db import models
from django.db.models import Q
from django.utils import timezone

from assurance.economics import row_mac as _row_mac
from assurance.economics.models import canonical_digest

from .models import OutsideRecord, ReadingRow

CLAIMED, REPORTED, CONFIRMED = "claimed", "reported", "confirmed"
STANDINGS = (CLAIMED, REPORTED, CONFIRMED)
ATTACKER = "attacker"
#: Who can confirm an amount, and who else can state one.
CONFIRMERS = ("organisation_hit", "authority", "court", "insurer")
SAID_BY = (*CONFIRMERS, ATTACKER, "press", "researcher", "other")

#: What a person did with an entry.
ACCEPT, JOIN, FACTS = "accept", "join", "facts"
ACTS = (ACCEPT, JOIN, FACTS)


class _MarkedRow(ReadingRow):
    """A row with its digest and its mark. :meth:`holds` is asked before what it says is used."""

    recorded_by_ref = models.CharField(max_length=40)
    recorded_at = models.DateTimeField(default=timezone.now, editable=False)
    content_digest = models.CharField(max_length=71, editable=False)
    row_mac = models.CharField(max_length=80, blank=True, default="", editable=False)

    #: The columns the digest is taken over.
    SAYS: tuple[str, ...] = ()

    class Meta:
        abstract = True

    def content(self) -> dict:
        columns = {column.attname: column for column in self._meta.concrete_fields}
        return {name: columns[name].value_from_object(self) for name in (*self.SAYS, "recorded_by_ref")}

    def mac_fields(self) -> tuple:
        return (self.uuid, self.recorded_at.isoformat(), self.content_digest)

    def digest_holds(self) -> bool:
        try:
            return canonical_digest(self.content()) == self.content_digest
        except (TypeError, ValueError):
            return False

    def holds(self) -> bool:
        key = _row_mac.row_key()
        return self.digest_holds() and (
            key is None or _row_mac.macs_equal(self.row_mac, _row_mac.stated_mac(self, key))
        )

    def save(self, *args, **kwargs):
        if self._state.adding:
            self.recorded_at = timezone.now()
            self.content_digest = canonical_digest(self.content())
            key = _row_mac.row_key()
            self.row_mac = "" if key is None else _row_mac.stated_mac(self, key)
        super().save(*args, **kwargs)


class Incident(_MarkedRow):
    """ONE incident, however many write about it. What is known of it is in its reports and in
    the facts a person set (:class:`IncidentAct`)."""

    class Meta:
        ordering = ["-id"]


class IncidentReport(_MarkedRow):
    """One text about an incident: its source, address, publisher and date, its licence at that
    time, a short extract, its reference numbers, and what it states. One that was made from a
    proposal of the desk names that ``record``, and is a draft until a person accepts it."""

    incident = models.ForeignKey(Incident, on_delete=models.PROTECT, related_name="+")
    record = models.OneToOneField(OutsideRecord, on_delete=models.PROTECT, null=True, blank=True, related_name="+")
    said = models.JSONField()

    SAYS = ("incident_id", "record_id", "said")

    class Meta:
        ordering = ["id"]


class IncidentMark(_MarkedRow):
    """A reference number an authority or a published database gave the incident. Each stands
    here once, which the database holds, so two reports that carry it are of one incident."""

    report = models.ForeignKey(IncidentReport, on_delete=models.PROTECT, related_name="+")
    #: As :func:`.incident_words.mark_key` writes it.
    issuer = models.CharField(max_length=300)
    number = models.CharField(max_length=300)

    SAYS = ("report_id", "issuer", "number")

    class Meta:
        ordering = ["id"]
        constraints = [models.UniqueConstraint(fields=["issuer", "number"], name="uq_incident_mark")]


class IncidentAct(_MarkedRow):
    """What a person did with an entry, and why: accepted a draft, joined it to another
    incident, or set the facts."""

    act = models.CharField(max_length=8, choices=[(a, a) for a in ACTS])
    incident = models.ForeignKey(Incident, on_delete=models.PROTECT, related_name="+")
    #: Accepted: which report.
    report = models.OneToOneField(IncidentReport, on_delete=models.PROTECT, null=True, blank=True, related_name="+")
    #: Joined: to which incident.
    into = models.ForeignKey(Incident, on_delete=models.PROTECT, null=True, blank=True, related_name="+")
    facts = models.JSONField(null=True, blank=True)
    why = models.TextField()

    SAYS = ("act", "incident_id", "report_id", "into_id", "facts", "why")

    class Meta:
        ordering = ["id"]
        constraints = [
            models.UniqueConstraint(fields=["incident"], condition=Q(act=JOIN), name="uq_incident_joined_once"),
            models.CheckConstraint(
                condition=Q(act=ACCEPT, report__isnull=False, into__isnull=True)
                | Q(act=JOIN, report__isnull=True, into__isnull=False, facts__isnull=True)
                | Q(act=FACTS, report__isnull=True, into__isnull=True, facts__isnull=False),
                name="ck_incident_act_of_one_kind",
            ),
        ]


class IncidentLoss(_MarkedRow):
    """One amount in one report, with its standing and who says so. A correction is a new row
    that ``corrects`` this one, once; this one stays. An attacker's word is a claim, which the
    database holds too."""

    report = models.ForeignKey(IncidentReport, on_delete=models.PROTECT, related_name="+")
    corrects = models.OneToOneField("self", on_delete=models.PROTECT, null=True, blank=True, related_name="+")
    standing = models.CharField(max_length=16, choices=[(s, s) for s in STANDINGS])
    said_by = models.CharField(max_length=20, choices=[(s, s) for s in SAID_BY])
    said = models.JSONField()

    SAYS = ("report_id", "corrects_id", "standing", "said_by", "said")

    class Meta:
        ordering = ["id"]
        constraints = [
            models.CheckConstraint(condition=~Q(said_by=ATTACKER) | Q(standing=CLAIMED), name="ck_incident_claim_stays"),
            models.CheckConstraint(
                condition=~Q(standing=CONFIRMED) | Q(said_by__in=CONFIRMERS), name="ck_incident_who_confirms"
            ),
        ]


#: Every table here, for the command that marks the rows recorded before there was a row key.
MARKED = (Incident, IncidentReport, IncidentMark, IncidentAct, IncidentLoss)
