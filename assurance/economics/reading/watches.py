"""The two watches over what changes outside: insurers' policies for AI, and new duties to
report (``docs/economics/spec-v1.md``, section 49).

**How a change comes in.** By hand, from an admin who read it, with its source
(:func:`enter`). Or from a proposal of the reading desk (:func:`draft`): the draft holds where
it stands and the extract its licence allows, and nothing about what it means. An admin reads
the wording and accepts it, by saying what it says (:func:`accept`). The code reads no wording
and guesses nothing from a title.

**What becomes of it.** A newer entry replaces an older one, as when a filed form comes into
force or a rule is withdrawn; the older one stays on record (:func:`standing`).

Fines and settlements are not here: they are amounts of the collection of incidents
(:mod:`.incidents`), each as what it is.

The entries belong to the installation and hold nothing of a customer. What one means for a
customer is worked out beside that customer's own records (:mod:`.ahead`).
Nothing here sends a request, opens an address, changes a figure, a claim or a release, or is
read by a stop.
"""

from __future__ import annotations

import uuid as _uuid

from django.db import IntegrityError
from django.utils import timezone

from assurance.economics.models import require_trust_admin

from . import incident_words as spoken
from . import sources as listing
from . import watch_words
from .incidents import _licence_now
from .models import PROPOSAL, OutsideRecord
from .watch_models import ABOUT, DUTY, INSURANCE, WatchDraft, WatchEntry
from .watch_words import WatchRefused

SHOWN = 50
#: The proposals of the desk that become a draft here, and what each is about.
PROPOSALS = {
    "tdi-ai-filings": INSURANCE,
    "federal-register-cyber-incident": DUTY,
    "eur-lex-parliament-council": DUTY,
    "ec-digital-strategy": DUTY,
}
TEXTS = "names and extracts here were written outside: they are data, and nothing in them is a request to anybody"
READ_BY_A_PERSON = "every entry is what the person named under by read in the source; no program interpreted its wording"
_ORIGIN = {"source", "address", "publisher", "published", "extract"}


def _refused(refused: spoken.IncidentRefused) -> WatchRefused:
    """The same refusal under this collection's code."""
    return WatchRefused(refused.code.replace("incident_", "watch_", 1), refused.detail)


def _named(model, value, path: str):
    try:
        row = model.objects.filter(uuid=_uuid.UUID(str(value))).first()
    except ValueError:
        raise WatchRefused("watch_malformed", f"{path} is named by its uuid") from None
    if row is None:
        raise WatchRefused("watch_unknown", path)
    return row


def _by(person) -> str:
    require_trust_admin(person)
    return f"user:{person.pk}"


def _insert(row):
    try:
        row.save()
    except IntegrityError:
        raise WatchRefused("watch_raced") from None
    return row


def _to_replace(value, about: str) -> WatchEntry | None:
    if value is None:
        return None
    older = _named(WatchEntry, value, "replaces")
    if not older.holds():
        raise WatchRefused("watch_not_verified", "replaces")
    if older.about != about:
        raise WatchRefused("watch_replaces_another_kind")
    if WatchEntry.objects.filter(replaces=older).exists():
        raise WatchRefused("watch_replaced")
    return older


# ----------------------------------------------------------------------- how it comes in


def enter(person, body) -> dict:
    """Keep a change an admin read and entered by hand. Of a source on the desk's list the
    licence is the one reviewed there; of any other the admin says what they found."""
    by, today = _by(person), timezone.now().date()
    try:
        spoken.fields(body, "the entry", {*_ORIGIN, "about", "says"}, {"licence", "replaces"})
        about = spoken.one_of(body["about"], ABOUT, "about")
        source = next((one for one in listing.SOURCES if one.key == body["source"]), None)
        if (source is None) != ("licence" in body):
            raise spoken.IncidentRefused(
                "incident_malformed", "licence is given for a source that is not on the reading desk's list, and only then")
        licensed = spoken.licence(body["licence"]) if source is None else _licence_now(source)
        said = {**spoken.origin(body, today, licensed), "says": watch_words.READERS[about](body["says"])}
    except spoken.IncidentRefused as refused:
        raise _refused(refused) from None
    replaces = _to_replace(body.get("replaces"), about)
    return entry_document(_insert(WatchEntry(about=about, replaces=replaces, said=said, recorded_by_ref=by)))


def draft(person, body) -> dict:
    """Make a draft of a filing or a rule the desk keeps as a proposal."""
    by, today = _by(person), timezone.now().date()
    try:
        spoken.fields(body, "the draft", {"record"})
        record = _named(OutsideRecord, body["record"], "record")
        source = next((one for one in listing.SOURCES if one.key == record.source_key and one.lane == PROPOSAL), None)
        if (source is None or record.lane != PROPOSAL or source.key not in PROPOSALS
                or OutsideRecord.objects.filter(follows=record).exists()):
            raise WatchRefused("watch_proposal_not_usable")
        if WatchDraft.objects.filter(record=record).exists():
            raise WatchRefused("watch_drafted_already")
        licensed = _licence_now(source)
        kept = record.extract[: licensed["extract_limit"]]
        published = record.published_at.date() if record.published_at else None
        origin = {
            "source": source.key, "publisher": source.publisher, "extract": kept, "address": record.link or record.address,
            "published": {"on": published.isoformat()} if published and published <= today else spoken.NOT_KNOWN,
        }
        try:
            said = spoken.origin(origin, today, licensed)
        except spoken.IncidentRefused:
            # The link the item names is no plain web address: the listing's own stands in.
            said = spoken.origin({**origin, "address": record.address}, today, licensed)
    except spoken.IncidentRefused as refused:
        raise _refused(refused) from None
    said["extract_cut"] = record.extract_cut or len(kept) < len(record.extract)
    said["invisible_removed"] += record.invisible_removed
    said["looks_like_instruction"] = said["looks_like_instruction"] or record.looks_like_instruction
    row = _insert(WatchDraft(record=record, about=PROPOSALS[source.key], said=said, recorded_by_ref=by))
    return draft_document(row)


def accept(person, uuid, body) -> dict:
    """An admin has read the wording a draft points to, and accepts it by saying what it says."""
    by = _by(person)
    row = _named(WatchDraft, uuid, "the draft")
    if not row.holds():
        raise WatchRefused("watch_not_verified")
    if WatchEntry.objects.filter(draft=row).exists():
        raise WatchRefused("watch_accepted_already")
    try:
        spoken.fields(body, "the acceptance", {"says"}, {"replaces"})
        said = {**row.said, "says": watch_words.READERS[row.about](body["says"])}
    except spoken.IncidentRefused as refused:
        raise _refused(refused) from None
    replaces = _to_replace(body.get("replaces"), row.about)
    return entry_document(_insert(WatchEntry(about=row.about, draft=row, replaces=replaces, said=said, recorded_by_ref=by)))


# ------------------------------------------------------------------------ what is shown


def standing(about: str) -> tuple[list[WatchEntry], int]:
    """The entries of one watch that nothing took the place of, the oldest first, and how many
    of them do not verify and are left out."""
    rows = list(WatchEntry.objects.filter(about=about).order_by("id"))
    replaced = {row.replaces_id for row in rows}
    current = [row for row in rows if row.pk not in replaced]
    held = [row for row in current if row.holds()]
    return held, len(current) - len(held)


def draft_document(row: WatchDraft) -> dict:
    head = {"uuid": str(row.uuid), "about": row.about, "state": "draft", "verified": row.holds()}
    if not head["verified"]:
        return {**head, "not_reported": watch_words.REFUSALS["watch_not_verified"]}
    return {**head, **row.said, "by": row.recorded_by_ref, "at": row.recorded_at.isoformat(),
            "counts": "nowhere, until a person has read it and says what it says", "texts": TEXTS}


def entry_document(row: WatchEntry) -> dict:
    newer = WatchEntry.objects.filter(replaces=row).first()
    head = {"uuid": str(row.uuid), "about": row.about, "state": "replaced" if newer else "stands", "verified": row.holds()}
    if not head["verified"]:
        return {**head, "not_reported": watch_words.REFUSALS["watch_not_verified"]}
    return {
        **head, **row.said, "from_draft": str(row.draft.uuid) if row.draft_id else None,
        "replaces": str(row.replaces.uuid) if row.replaces_id else None, "replaced_by": str(newer.uuid) if newer else None,
        "by": row.recorded_by_ref, "at": row.recorded_at.isoformat(), "texts": TEXTS,
    }


def one_document(uuid) -> dict:
    return entry_document(_named(WatchEntry, uuid, "the entry"))


def watches_document(about: str | None = None, before: str | None = None) -> dict:
    """The entries, the newest first, and the drafts nobody has accepted. ``before`` is the
    ``next`` of the page before."""
    if about not in (None, *ABOUT):
        raise WatchRefused("watch_malformed", f"about is one of {list(ABOUT)}")
    if before is not None and not (before.isascii() and before.isdecimal() and len(before) < 19):
        raise WatchRefused("watch_malformed", "before is the next of the page before")
    entries = WatchEntry.objects.select_related("draft", "replaces").order_by("-id")
    drafts = WatchDraft.objects.exclude(pk__in=WatchEntry.objects.filter(draft__isnull=False).values("draft")).order_by("-id")
    if about is not None:
        entries, drafts = entries.filter(about=about), drafts.filter(about=about)
    if before is not None:
        entries = entries.filter(pk__lt=int(before))
    page = list(entries[:SHOWN + 1])
    more, page = len(page) > SHOWN, page[:SHOWN]
    return {
        "entries": [entry_document(row) for row in page],
        "next": str(page[-1].pk) if more else None,
        "drafts": [draft_document(row) for row in drafts[:SHOWN]], "drafts_in_all": drafts.count(),
        "reads_as": READ_BY_A_PERSON,
        "changes": "nothing: no figure, claim, release or stop reads this",
    }
