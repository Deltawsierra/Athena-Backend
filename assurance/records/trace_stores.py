"""Who can read what an AI was asked and answered: a customer's list of each store that keeps it,
recorded, and the questions a person asks of it.

:func:`hand_in` is the only writer of :class:`TraceStoreAccess`. A person hands in, for one store,
what they read out of it: from a CSV file or as a list (:mod:`.trace_access` says what is taken
and what is refused). It is one version, it holds only what that hand-in said, and a change is the
next version. Nobody is asked over the network, and no key to a store is asked for.

:func:`page` answers the questions for each store and over all of them, beside what is on record of
the store already: the secrets found in what was handed in from it, and the version and the
advisories of the part the AI is built with (:mod:`assurance.advisories.ai_stack`).

:mod:`assurance.trace_findings` makes findings of what the newest lists say, when an admin asks for it.
Nothing here moves a finding, a claim or a decision. No stop, pause, revoke or withdrawal
reads any of this, writes it or waits for it.
"""

from __future__ import annotations

from datetime import UTC, date, datetime

from django.db.models import Max
from django.utils import timezone

from . import trace_access as ta
from . import versions
from .fixed_lists import NAME
from .models import TraceStoreAccess
from .refusals import RecordRefused, only
from .repair_plans import _text as text_of
from .trace_words import MAKERS, READ_ON, served

SCHEMA = "mythos.trace-store-access/v1"
UNREADABLE = "It cannot be read: it is not as it was recorded"
#: The most stores of one deployment.
MAX_STORES = 20
WORD = "The customer's own list. It was not checked here."


def digest(row: TraceStoreAccess) -> str:
    return versions.digest_of(SCHEMA, row.deployment, row, {"store": row.store, "document": row.document})


def _today() -> date:
    return timezone.now().astimezone(UTC).date()


def hand_in(deployment, said: object, *, by, file: bytes | None = None) -> TraceStoreAccess:
    """Record the next version of one store's list: from ``file``, a CSV file, or from the ``rows``
    that ``said`` holds."""
    fields = {"store", "why", "supersedes", *ta.SAID} | (set() if file is not None else {"rows"})
    if isinstance(said, dict) and not set(said) <= fields:
        # Which one is not said: a field's name could be a key somebody pasted in the wrong place.
        raise RecordRefused("field_unrecognised", f"a store takes {', '.join(sorted(fields))}, and nothing else")
    said = only(said, frozenset(fields), frozenset({"store", "product"}), "a store")
    store = said["store"]
    try:
        ta.no_secret(store, "store")
        if not isinstance(store, str) or NAME.fullmatch(store) is None:
            raise RecordRefused("key_malformed", "a store's name here is 1 to 64 of a-z, 0-9, dot, dash and underscore")
        rows = said.get("rows", []) if file is None else ta.rows_of_file(file)
        document = ta.check({name: said[name] for name in ta.SAID if name in said}, rows, _today())
        ta.no_secret(said.get("why"), "why")
    except ta.AccessRefused as refused:
        raise RecordRefused(refused.code, str(refused)) from None
    held = TraceStoreAccess.objects.filter(deployment_id=deployment.pk)
    if not held.filter(store=store).exists() and held.order_by().values("store").distinct().count() >= MAX_STORES:
        raise RecordRefused("list_malformed", f"at most {MAX_STORES} stores are kept for one system")
    return versions.append(
        TraceStoreAccess, deployment, {"store": store}, {"document": document}, what="this store",
        why="" if said.get("why") is None else text_of(said["why"], "why"), supersedes=said.get("supersedes"), digest=digest,
        by=by, now=timezone.now())


# ----------------------------------------------------------------------------- reading


def newest(deployment) -> list[TraceStoreAccess]:
    """The newest version of each store's list, by the store's name."""
    ids = [one["last"] for one in TraceStoreAccess.objects.filter(deployment_id=deployment.pk).order_by()
           .values("store").annotate(last=Max("id")).order_by("store")[:MAX_STORES]]
    rows = list(TraceStoreAccess.objects.filter(id__in=ids).order_by("store"))
    for row in rows:
        row.deployment = deployment
    return rows


def document_of(row: TraceStoreAccess) -> dict | None:
    """What ``row`` holds, or None where it is not as it was recorded."""
    return row.document if versions.intact(row, digest) else None


def _word(row: TraceStoreAccess) -> dict:
    return {"digest": row.content_digest, "version": row.version, "why": row.why or None, "by": row.by_name,
            "at": row.at.isoformat(), "says": WORD}


def _secrets(place: str | None, stack: dict) -> dict:
    if place is None:
        return {"reads": ta.NOT_KNOWN, "says": "The list names no place under which found secrets are on record."}
    row = next((one for one in stack["secrets"] if one["place"] == place), None)
    if row is None:
        return {"reads": ta.NOT_KNOWN, "says": "Nothing is on record of a search for secrets under that place."}
    looked, found = row["looked_at"], row["secrets"]
    kinds = sorted({one["kind"] for one in row["found"]})
    whole = looked["whole"]
    return {
        "reads": "found" if found else ("none found" if whole else ta.NOT_KNOWN), "place": place, "secrets": found, "kinds": kinds,
        "records": looked["records"], "read_whole": whole, "recorded_at": row["recorded_at"],
        "says": f"{found} secrets in {looked['records']} records of one file that was handed in, "
                f"{'read to its end' if whole else 'which was not read to its end'}."}


def _parts(product: str, place: str | None, stack: dict) -> dict:
    name = MAKERS[product]["part"]
    parts = [one for one in stack["parts"]
             if one["kind"] == "trace_store" and one["product"] == name and place in (None, one["place"])]
    if name is None:
        says = "No part of an AI is known here by that product, so its version and its advisories are not known."
    elif not parts:
        says = "It is in none of the lists of parts on record, so its version and its advisories are not known."
    elif all(one["part"] == "client" for one in parts):
        says = "This is the part that talks to the store. Its version says nothing of the store's own."
    else:
        says = "The version is as a list of parts says it. What the advisories say is under each part."
    return {"reads": "on record" if parts else ta.NOT_KNOWN, "parts": parts, "says": says}


def _serve(row: TraceStoreAccess, stack: dict, today: date) -> tuple[dict, list[dict]]:
    document = document_of(row)
    given = ta.answers(document, today, UNREADABLE)
    if document is None:
        return {"store": row.store, "because": UNREADABLE, "said": None, "listed": None, "answers": given, "beside": None,
                "word": _word(row)}, given
    return {
        "store": row.store, "because": None, "said": {name: said for name, said in document.items() if name != "rows"},
        "listed": {kind: sum(1 for one in document["rows"] if one["kind"] == kind) for kind in ta.KINDS}, "answers": given,
        "beside": {"secrets": _secrets(document["secrets_place"], stack),
                   "versions": _parts(document["product"], document["parts_place"], stack)},
        "word": _word(row)}, given


def page(deployment, *, now: datetime) -> dict:
    """Every store with its answers, the questions over all of them, and what is not shown."""
    from assurance.advisories.ai_stack import stack as stack_of

    today, stack = now.astimezone(UTC).date(), stack_of(deployment, now=now)
    rows = newest(deployment)
    read = [_serve(row, stack, today) for row in rows]
    have = {MAKERS[one["said"]["product"]]["part"] for one, _ in read if one["said"]}
    # A store the AI is built to write to, and of which nobody handed anything in.
    unlisted = sorted({one["product"] for one in stack["parts"] if one["kind"] == "trace_store"} - have)
    return {
        "questions": ta.together([(one["store"], given) for one, given in read], len(unlisted)),
        "stores": [one for one, _ in read], "without_a_list": unlisted, "does_not_show": list(ta.LIMITS),
        "form": {"columns": list(ta.COLUMNS), "words_read_on": READ_ON, "words": served(),
                 "is": "No maker's documentation that was read describes a file of who can read a store. This is a form of our own, "
                       "and what each maker's words stand for in it."}}


def of(deployment, row: TraceStoreAccess) -> dict:
    from assurance.advisories.ai_stack import stack as stack_of

    now, row.deployment = timezone.now(), deployment
    return _serve(row, stack_of(deployment, now=now), now.astimezone(UTC).date())[0]


def rows_page(deployment, store: str, *, version: int | None, question: str | None, offset: int, page_size: int) -> dict:
    """The rows of one store's list, in the order they came: of its newest version or of ``version``,
    all of them or those a question is asked of, each with whether it is so."""
    held = TraceStoreAccess.objects.filter(deployment_id=deployment.pk, store=store)
    row = held.order_by("-version").first() if version is None else held.filter(version=version).first()
    if row is None:
        raise RecordRefused("subject_unknown", "no list of that store is on record here")
    row.deployment = deployment
    head = {"store": store, "word": _word(row), "question": question, "offset": offset, "page_size": page_size}
    document = document_of(row)
    if document is None:
        return {**head, "because": UNREADABLE, "total": None, "rows": []}
    if question is None:
        rows = document["rows"]
    else:
        words = {True: ta.YES, False: ta.NO, None: ta.NOT_KNOWN}
        rows = [{**one, "reads": words[holds]} for one, holds in ta.holding(document, question)]
    return {**head, "because": None, "total": len(rows), "rows": rows[offset : offset + page_size]}
