"""The tables of the two watches: what changes in insurers' policies for AI, and new duties to
report; and what a deployment's people state of it. Columns, and the marks.

:mod:`assurance.models` imports this module, as it does the desk's :mod:`.models`, so the
tables migrate with the ``assurance`` app. What a row may say is checked by the modules that
write it (:mod:`.watch_words`, :mod:`.watches`).

Drafts and entries belong to the installation: no row of them names a deployment, and none
holds anything of a customer. :class:`AboutDeployment` is a customer's own. Every row is
inserted once and never changed or removed, and carries its digest and, where there is a row
key, its mark. Whoever wrote a draft or an entry is named as text, so removing an operator,
which is a stop, runs no statement on them; at a customer's statement the link to the person
is emptied and the name stays, as at every economics record.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.db.models import Q

from assurance.economics.models import (
    SeparationOfDutiesRefused,
    _Marked,
    _read_stated,
    _refuse,
    _signed_in,
)

from .incident_models import _MarkedRow
from .models import OutsideRecord

#: What an entry is about.
INSURANCE, DUTY = "insurance", "duty"
ABOUT = (INSURANCE, DUTY)


class WatchDraft(_MarkedRow):
    """One proposal of the reading desk that may be a change to watch: where it stands and the
    extract its licence allows. It says nothing else and is counted nowhere: what it means is
    what a person read in it (:class:`WatchEntry`)."""

    record = models.OneToOneField(OutsideRecord, on_delete=models.PROTECT, related_name="+")
    about = models.CharField(max_length=16, choices=[(a, a) for a in ABOUT])
    said = models.JSONField()

    SAYS = ("record_id", "about", "said")

    class Meta:
        ordering = ["id"]
        constraints = [models.CheckConstraint(condition=Q(about__in=ABOUT), name="ck_watch_draft_about")]


class WatchEntry(_MarkedRow):
    """One published change as a person read it: entered by hand, or accepted from a ``draft``,
    once. A newer entry ``replaces`` it, once, as when what was announced comes into force;
    this one stays on record."""

    about = models.CharField(max_length=16, choices=[(a, a) for a in ABOUT])
    draft = models.OneToOneField(WatchDraft, on_delete=models.PROTECT, null=True, blank=True, related_name="+")
    replaces = models.OneToOneField("self", on_delete=models.PROTECT, null=True, blank=True, related_name="+")
    said = models.JSONField()

    SAYS = ("about", "draft_id", "replaces_id", "said")

    class Meta:
        ordering = ["id"]
        constraints = [models.CheckConstraint(condition=Q(about__in=ABOUT), name="ck_watch_entry_about")]


class AboutDeployment(_Marked):
    """What ONE person states of a deployment: its industry, the countries it is used in, and
    what kind of system it is (:func:`.watch_words.about`). A published duty is held
    against it (:mod:`.ahead`). It is never changed: a newer statement takes its place. It
    moves no figure, and no stop, claim or release reads it."""

    said = models.JSONField()
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+")
    author_username = models.CharField(max_length=150, editable=False)

    class Meta:
        ordering = ["deployment", "id"]

    def content(self) -> dict:
        return {"said": self.said, "author": self.author_username}

    def check_new(self) -> None:
        from .watch_words import about

        self.said = _read_stated(about, self.said)
        self.author_username = _signed_in(self.author).username
        _refuse(None if self.author_username else "requester_not_named", SeparationOfDutiesRefused)
        self._mark()

    def __str__(self) -> str:
        return f"statement about a deployment {self.uuid}"


class OtherNames(_Marked):
    """The other names ONE person states for the suppliers and providers a deployment's records
    name (:func:`.watch_words.other_names`), so that an incident that names one of them is found
    (:mod:`.concerns`). It is never changed: a newer statement takes its place. It moves no
    figure, and no stop, claim or release reads it."""

    said = models.JSONField()
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+")
    author_username = models.CharField(max_length=150, editable=False)

    class Meta:
        ordering = ["deployment", "id"]

    def content(self) -> dict:
        return {"said": self.said, "author": self.author_username}

    def check_new(self) -> None:
        from .watch_words import other_names

        self.said = _read_stated(other_names, self.said)
        self.author_username = _signed_in(self.author).username
        _refuse(None if self.author_username else "requester_not_named", SeparationOfDutiesRefused)
        self._mark()

    def __str__(self) -> str:
        return f"other names {self.uuid}"


#: Every table here, for the command that marks the rows recorded before there was a row key.
MARKED = (WatchDraft, WatchEntry, AboutDeployment, OtherNames)
