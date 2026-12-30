"""Every way this system's software can send money, and where nobody outside it approves.

:func:`record` is the only writer of :class:`MoneyWay`: one row is one version of one way, by a
person or from evidence, with its source and the day the source is of. A way that is no longer
there is recorded as gone, with why, and stays in the history. What is taken and which of the four
words a way reads is said by :mod:`.money_way_words`; the word is worked out on every read.

:func:`page` lists them. **On top** stand the ways nobody outside is known to approve, the ones that
pay the most first, currency by currency, since two currencies are not compared here; those whose
amount nobody knows are named beside them, never as small ones. An entry says how old its source
is. One that rests on a record that no longer stands is not read as approved outside.

It is built on what is here: the parts of the inventory, the connections
(:mod:`.connections`), a crossover in which the gate held something back (:mod:`.crossovers`), and
the evidence of :mod:`.evidence`. The money finder of the inventory says beside each part whose records
speak of payments which ways here name it (:func:`parts_named`). THE LIST HOLDS WHAT WAS ENTERED. It is no scan and no
proof that there is no other way, and it says so.

Nothing here sends, holds or approves a payment. No stop, pause, revoke, permission or release
decision reads this, writes it or waits for it.
"""

from __future__ import annotations

import re
import uuid as uuids
from datetime import datetime, timedelta
from decimal import Decimal

from django.utils import timezone

from . import evidence as ev
from . import money_way_words as words
from . import versions
from .models import ConnectionList, CrossoverRun, MoneyWay
from .no_key_kept import text_of
from .own_incidents import _moment, _one_of
from .recovery_reads import ELSEWHERE
from .refusals import RecordRefused, only

SCHEMA = "mythos.money-way/v1"
THERE, GONE = "there", "gone"
#: After how long an entry is called old. The word it reads does not change for it: how old it is is said.
OLD = timedelta(days=90)
MAX_WAYS = 200
IS = ("The ways software of this system can send money, as they were entered: who writes the order, what carries it, which account "
      "pays, who takes it, and whether anybody outside that software approves.")
NO_PROOF = "It holds what was entered and is no proof that there is no other way. Nothing was scanned."
ON_TOP = ("Nobody outside the software that writes the order is known to approve on these. The ones that pay the most come first, "
          "currency by currency.")
LOOK_ALSO = "The money finder of this system lists the parts whose records speak of payments, and which of them no way here names."
NOT_SEEN = "Nobody has seen it hold anything back."
FALLEN = "what the entry rests on no longer stands"
UNREADABLE = "the entry cannot be read: it is not as it was recorded"
_REF = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_BODY = frozenset({"way", "says", "document", "why", "supersedes"})


def digest(row: MoneyWay) -> str:
    return versions.digest_of(SCHEMA, row.deployment, row, {"way": row.way_ref, "says": row.says, "document": row.document})


# --------------------------------------------------------------------------- recording


def _assets(deployment) -> dict[str, str]:
    from assurance.graph_refs import in_graph
    from assurance.models import Asset

    return {str(one.uuid): one.name for one in in_graph(Asset.objects.filter(deployment_id=deployment.pk))}


def _on_record(deployment, document: dict) -> None:
    """Refuse a way that names a part, a connection or a crossover this system has not."""
    approval = document["approval"]
    named = [one["asset"] for one in (document["writes_the_order"], approval["stands_in"]) if one is not None and one["asset"]]
    if named and set(named) - set(_assets(deployment)):
        raise RecordRefused("subject_unknown", "an asset is the uuid of a part in this system's inventory")
    connection = document["carried_by"]["connection"]
    if connection is not None:
        newest: dict = {}
        for row in ConnectionList.objects.filter(deployment_id=deployment.pk).order_by("version"):
            newest[row.kind] = row.connections
        if connection not in {one["name"] for listed in newest.values() for one in listed}:
            raise RecordRefused("subject_unknown", "connection is one on this system's lists of connections, as it is spelled there")
    held = approval["held_back"]
    if held is not None and held["crossover"] is not None:
        row = CrossoverRun.objects.filter(deployment_id=deployment.pk, uuid=held["crossover"]).first()
        if row is None:
            raise RecordRefused("subject_unknown", "crossover is one on record for this system")
        if row.basis == "simulated":
            raise RecordRefused("record_does_not_show_it", "that crossover was run in a lab, and shows nothing held back here")


def record(deployment, body: object, *, by) -> MoneyWay:
    """Record ``by``'s next version of one way. A body that names none enters one."""
    from .recoveries import _rests_on

    body, now = only(body, _BODY, frozenset({"says"}), "a way money can be sent"), timezone.now()
    says, ref = _one_of(body["says"], "says", (THERE, GONE)), body.get("way")
    why = "" if body.get("why") is None else text_of(body["why"], "why")
    heads = MoneyWay.objects.filter(deployment_id=deployment.pk, version=1)
    if ref is None:
        if says == GONE:
            raise RecordRefused("subject_malformed", "a way that is gone is one that was entered: name it")
        if heads.count() >= MAX_WAYS:
            raise RecordRefused("list_malformed", f"at most {MAX_WAYS} ways are kept for one system")
        ref = str(uuids.uuid4())
    elif not isinstance(ref, str) or _REF.fullmatch(ref) is None or not heads.filter(way_ref=ref).exists():
        raise RecordRefused("subject_unknown", "no way is on record here under that ref")
    if says == GONE:
        if body.get("document") is not None:
            raise RecordRefused("field_unrecognised", "a way that is gone says why, and holds nothing else")
        document = {}
    else:
        document = words.check(
            body.get("document"), moment=lambda value, what: _moment(value, what, now),
            rests_on=lambda value: _rests_on(deployment, value, "a way entered from evidence"))
        _on_record(deployment, document)
    return versions.append(
        MoneyWay, deployment, {"way_ref": ref}, {"says": says, "document": document}, what="this way", why=why,
        supersedes=body.get("supersedes"), digest=digest, by=by, now=now)


# ----------------------------------------------------------------------------- reading


def _word(row: MoneyWay) -> dict:
    return {"digest": row.content_digest, "version": row.version, "says": row.says, "why": row.why, "by": row.by_name,
            "at": row.at.isoformat()}


def _age(moment: str, now: datetime) -> dict:
    age = now - datetime.fromisoformat(moment)
    days = max(age.days, 0)
    ago = "today" if not days else f"{days} day{'' if days == 1 else 's'} ago"
    return {"at": moment, "days_ago": days, "old": age > OLD, "reads": ago}


def _named(held: dict) -> list[tuple[str, str]]:
    return [(one["kind"], one["ref"]) for one in held["source"]["rests_on"] if one["kind"] != ELSEWHERE]


def _read(ref: str, rows: list[MoneyWay], assets: dict[str, str], stands: set, now: datetime) -> dict:
    row = rows[-1]
    out = {"ref": ref, "word": _word(row), "history": [_change(rows, at) for at in reversed(range(len(rows)))]}
    if not versions.intact(row, digest) or (row.says == THERE and not row.document):
        return {**out, "readable": False, "name": "not known", "approved": words.NOT_KNOWN, "reads": words.READS[words.NOT_KNOWN],
                "because": UNREADABLE}
    held = row.document
    word, because = words.word(held)
    if word == words.OUTSIDE and set(_named(held)) - stands:
        word, because = words.NOT_KNOWN, FALLEN
    approval, source = held["approval"], _age(held["source"]["seen_at"], now)
    back = None if approval["held_back"] is None else {**approval["held_back"], **_age(approval["held_back"]["at"], now)}

    def part(one: dict | None) -> dict | None:
        return None if one is None else {**one, "asset_name": assets.get(one["asset"])}

    said = [f"What this entry rests on was seen {source['reads']}" + (
        f", more than {OLD.days} days: look again." if source["old"] else ".")]
    if word in (words.OUTSIDE, words.INSIDE):
        said = [*words.limits(held), NOT_SEEN if back is None else f"It was last seen to hold something back {back['reads']}.", *said]
    return {
        **out, "readable": True, **{name: held[name] for name in ("name", "carried_by", "pays_from", "taken_by", "pays_at_most")},
        "writes_the_order": part(held["writes_the_order"]), "approved": word, "reads": words.READS[word], "because": because,
        "approval": {**approval, "stands_in": part(approval["stands_in"]), "held_back": back},
        "source": {**held["source"], **source}, "says": said}


def _change(rows: list[MoneyWay], at: int) -> dict:
    """One version, and what it changed: each field that differs, from what to what."""
    now, before = rows[at], rows[at - 1] if at else None
    fields = [] if before is None or not now.document or not before.document else [
        {"field": name, "from": before.document.get(name), "to": now.document.get(name)}
        for name in words.FIELDS if before.document.get(name) != now.document.get(name)]
    return {**_word(now), "was": None if before is None else before.says, "changed": fields}


def _all(deployment) -> dict[str, list[MoneyWay]]:
    rows: dict[str, list] = {}
    for row in MoneyWay.objects.filter(deployment_id=deployment.pk).order_by("id"):
        row.deployment = deployment
        rows.setdefault(row.way_ref, []).append(row)
    return rows


def _amount(way: dict) -> dict | None:
    return words.most_of(way) if way["readable"] else None


def _on_top(ways: list[dict]) -> dict:
    """The ways nobody outside is known to approve: by currency, the largest first, and those of no known amount."""
    by_currency: dict[str, list] = {}
    unknown = []
    for way in ways:
        if way["approved"] == words.OUTSIDE:
            continue
        amount = _amount(way)
        entry = {"ref": way["ref"], "name": way["name"], "approved": way["approved"], "reads": way["reads"]}
        if amount is None:
            unknown.append(entry)
        else:
            per = "one day" if way["pays_at_most"]["in_one_day"] else "one order; in one day is not known"
            by_currency.setdefault(amount["currency"], []).append({**entry, "at_most": amount, "in": per})
    return {
        "says": ON_TOP, "count": len(unknown) + sum(map(len, by_currency.values())),
        "by_currency": [
            {"currency": currency, "ways": sorted(listed, key=lambda one: (-Decimal(one["at_most"]["amount"]), one["name"]))}
            for currency, listed in sorted(by_currency.items())],
        "amount_not_known": sorted(unknown, key=lambda one: one["name"])}


def parts_named(deployment) -> dict[str, list[str]]:
    """The parts of the inventory that a way on the list names, each with the ways: what the money
    finder (:mod:`assurance.economics.money_places`) shows beside a part whose records speak of payments."""
    named: dict[str, list[str]] = {}
    for ref, rows in _all(deployment).items():
        if rows[-1].says == THERE and versions.intact(rows[-1], digest):
            held = rows[-1].document
            assets = {one["asset"] for one in (held["writes_the_order"], held["approval"]["stands_in"]) if one is not None}
            for asset in assets - {None}:
                named.setdefault(asset, []).append(ref)
    return named


def serve(deployment, *, only_ref: str | None = None) -> tuple[list[dict], list[dict]]:
    """The ways that are there and those that are gone, each as it reads now."""
    now, rows = timezone.now(), _all(deployment)
    if only_ref is not None:
        rows = {only_ref: rows[only_ref]} if only_ref in rows else {}
    there = {ref: one for ref, one in rows.items() if one[-1].says != GONE}
    gone = [{"ref": ref, "name": next((row.document["name"] for row in reversed(one) if row.document), "not known"),
             "word": _word(one[-1]), "history": [_change(one, at) for at in reversed(range(len(one)))]}
            for ref, one in rows.items() if one[-1].says == GONE]
    named = {pair for one in there.values() if one[-1].document for pair in _named(one[-1].document)}
    stands = ev.standing(deployment, named) if named else set()
    assets = _assets(deployment)
    return [_read(ref, one, assets, stands, now) for ref, one in there.items()], gone


def page(deployment, *, offset: int, page_size: int) -> dict:
    ways, gone = serve(deployment)
    top = _on_top(ways)
    first = [one["ref"] for listed in top["by_currency"] for one in listed["ways"]] + [one["ref"] for one in top["amount_not_known"]]
    place = {ref: at for at, ref in enumerate(first)}
    ways.sort(key=lambda way: (place.get(way["ref"], len(first)), way["name"].casefold()))
    counts = {word: sum(way["approved"] == word for way in ways) for word in words.READS}
    return {
        "is": IS, "holds": NO_PROOF, "words": dict(words.READS), "counts": counts, "on_top": top,
        "look_also": LOOK_ALSO, "total": len(ways), "offset": offset, "page_size": page_size,
        "ways": ways[offset : offset + page_size], "gone": gone}
