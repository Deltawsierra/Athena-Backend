"""What still uses a key, or a name in the DNS, before anybody turns it off.

An emergency change can lock out the people who are putting things right. So for a key this keeps
what uses it and since when, which newer one replaces it, and how far the change has come; and for
a name, what uses it and what each of three layers says.

:func:`record` is the only writer of :class:`DependentsEntry`. Each word is of one ``part``:

- ``what_it_is`` opens a key or a name, and says when it was made and which key it was made from;
- ``uses``: what uses it, since when, when it was last seen to, whether it has moved, and whether
  the recovery itself needs it; and whether that list is whole. A list nobody called whole says
  that something may be missing from it;
- **a key's four states**, each said by itself and none following from another: ``new_one_made``,
  ``both_work``, ``old_one_refused``, ``old_one_gone``;
- **a name's three layers**: ``record``, what the zone's own server holds; ``resolver``, what a
  resolver answers; ``certificate``, what is shown to who connects. A resolver may go on giving an
  old answer, so one read before the record was last looked at reads "not known".

**Revoked.** A key reads as revoked only where somebody tried the old one, after it was turned off,
and it was refused. The issuer's "done" is no such try. Until then it reads "not known", and it does
so again when a use is seen later than the try. ``old_one_gone`` needs that refusal first. A key
that was made from another is a key of its own: turning the first one off says nothing about it.

**Never a value.** It holds the name a key goes by. A text that looks like a key is refused, is not
stored and is not said back. The check knows the common forms and long mixed strings; it can miss
one, so a person still reads what they post.

It is a list to look at, and no gate: a key that has to go is turned off at once, whatever is
written here. Nothing here turns anything off, and no stop, pause, revoke or withdrawal reads this,
writes it or waits for it.
"""

from __future__ import annotations

import re
import uuid as uuids
from datetime import datetime

from django.db.models import Max
from django.utils import timezone

from . import versions
from .models import DependentsEntry
from .own_incidents import _exactly, _moment, _one_of, _sentence
from .refusals import RecordRefused, only
from .repair_plans import _text as plain_text

SCHEMA = "mythos.dependents-entry/v1"
KEY, NAME = "key", "dns_name"
KINDS = {KEY: "a key", NAME: "a name in the DNS"}
IT, USES = "what_it_is", "uses"
STATES = {
    "new_one_made": "A new one was made", "both_work": "The old one and the new one both work",
    "old_one_refused": "The old one is refused", "old_one_gone": "The old one is gone",
}
LAYERS = {
    "record": "What the zone's own server holds", "resolver": "What a resolver answers",
    "certificate": "The certificate shown to who connects",
}
REFUSED, GONE = "old_one_refused", "old_one_gone"
OF_KIND = {KEY: tuple(STATES), NAME: tuple(LAYERS)}
YES, NO, NOT_KNOWN = "yes", "no", "not_known"
AS_MEANT, NOT_AS_MEANT = "as_meant", "not_as_meant"
WHOLE, NOT_WHOLE = "whole", "not_whole"
WORDS = {
    IT: ("opened",), USES: (WHOLE, NOT_WHOLE, NOT_KNOWN), **dict.fromkeys(STATES, (YES, NO, NOT_KNOWN)),
    **dict.fromkeys(LAYERS, (AS_MEANT, NOT_AS_MEANT, NOT_KNOWN)),
}
READS = {YES: "yes", NO: "no", NOT_KNOWN: "not known", AS_MEANT: "as meant", NOT_AS_MEANT: "not as meant"}
MOVED, NOT_MOVED = "moved", "not_moved"
NOBODY = "nobody has said so"
UNREADABLE = "the word on record cannot be read: it is not as it was recorded"
USED_SINCE = "something was seen to use it after the old one was tried"
NOT_REFUSED = "nobody has tried the old one since it was turned off and been refused"
BEFORE_THE_RECORD = "it was read before the record was last looked at, and may be an old answer"
ENDED = "it held until a moment that has passed"
NO_GATE = ("This is a list to look at before a key or a name is changed. It holds nothing up: what has to be turned off at "
           "once is turned off at once.")
MADE_FROM_IT = "Each of these is a key of its own. Turning this one off says nothing about them."
MAX_USES = 100
#: The forms keys commonly have, and a long run of capitals, small letters and digits together.
_A_VALUE = re.compile(
    r"-----BEGIN|(?<![A-Za-z0-9])(?:[spr]k[-_]|gh[opsur]_|github_pat_|glpat-|xox[abeprs]-|hf_|npm_|AKIA|ASIA|AIza|eyJ)"
    r"(?=[A-Za-z_-]*[0-9])[A-Za-z0-9_-]{12,}"
    r"|(?<![A-Za-z0-9])(?=[A-Za-z0-9+_=-]*[a-z])(?=[A-Za-z0-9+_=-]*[A-Z])(?=[A-Za-z0-9+_=-]*[0-9])[A-Za-z0-9+_=]{20,}"
    r"|(?<![A-Za-z0-9])[0-9a-fA-F]{32,}")
_BODY = frozenset({"subject", "part", "says", "document", "why", "supersedes"})
_REF = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def digest(row: DependentsEntry) -> str:
    return versions.digest_of(SCHEMA, row.deployment, row, {
        "subject": row.subject_ref, "part": row.part, "says": row.says, "document": row.document})


def text_of(value: object, what: str, most: int = 1000) -> str:
    """A text that holds no key's value, as far as its form shows."""
    said = plain_text(value, what, most)
    if _A_VALUE.search(said):
        raise RecordRefused(
            "looks_like_a_key", f"{what} looks as if it holds a key. Give the name it goes by. Nothing was stored, and what "
            "was sent is not said back. If it was a real key, treat it as seen by others")
    return said


# --------------------------------------------------------------------------- recording


def _known(value: object, what: str, now: datetime) -> str:
    at = _moment(value, what, now)
    if at is None:
        raise RecordRefused("moment_malformed", f"{what} is a moment that has come, with its time zone")
    return at


def _at(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _key(deployment, value: object, what: str, not_this: str | None) -> str | None:
    """The ref of another key on record here, or None."""
    if value is None:
        return None
    row = None if not isinstance(value, str) or _REF.fullmatch(value) is None or value == not_this else (
        DependentsEntry.objects.filter(deployment_id=deployment.pk, subject_ref=value, part=IT).order_by("-version").first())
    if row is None or row.document.get("kind") != KEY:
        raise RecordRefused("subject_unknown", f"{what} is the ref of another key on record here, or null: not known")
    return value


def _what_it_is(deployment, given: object, ref: str, before: dict | None, now: datetime) -> dict:
    given = _exactly(given, "what it is", ("kind", "name", "used_at", "made_at", "made_from"))
    kind = _one_of(given["kind"], "kind", tuple(KINDS))
    if before is not None and before["kind"] != kind:
        raise RecordRefused("document_malformed", "a key stays a key, and a name stays a name")
    if kind == NAME and given["made_from"] is not None:
        raise RecordRefused("document_malformed", "only a key is made from another")
    return {
        "kind": kind, "name": text_of(given["name"], "name", 200), "used_at": text_of(given["used_at"], "used_at", 300),
        "made_at": _moment(given["made_at"], "made_at", now), "made_from": _key(deployment, given["made_from"], "made_from", ref)}


def _uses(given: object, now: datetime) -> dict:
    listed = _exactly(given, "what uses it", ("uses",))["uses"]
    if not isinstance(listed, list) or len(listed) > MAX_USES:
        raise RecordRefused("list_malformed", f"uses is a list of at most {MAX_USES}")
    out = []
    for one in listed:
        _exactly(one, "each use", ("what", "since", "last_seen", "how_known", "moved", "recovery_needs_it"))
        since, seen = _moment(one["since"], "since", now), _moment(one["last_seen"], "last_seen", now)
        if since is not None and seen is not None and _at(seen) < _at(since):
            raise RecordRefused("moment_malformed", "last_seen is not before since")
        out.append({
            "what": text_of(one["what"], "what", 300), "since": since, "last_seen": seen,
            "how_known": text_of(one["how_known"], "how_known", 300),
            "moved": _one_of(one["moved"], "moved", (MOVED, NOT_MOVED, NOT_KNOWN)),
            "recovery_needs_it": _one_of(one["recovery_needs_it"], "recovery_needs_it", (YES, NO, NOT_KNOWN))})
    return {"uses": out}


def _tried(given: object, now: datetime) -> dict:
    given = _exactly(given, "that the old one is refused", ("turned_off_at", "tried_at", "tried_from", "answer"))
    off, tried = _known(given["turned_off_at"], "turned_off_at", now), _known(given["tried_at"], "tried_at", now)
    if _at(tried) < _at(off):
        raise RecordRefused("not_tried_since", "the old one is tried after it was turned off, or it shows nothing of that")
    if given["answer"] != "refused":
        raise RecordRefused("not_refused", "the old one is refused only where somebody tried it and it was refused")
    return {"turned_off_at": off, "tried_at": tried, "tried_from": text_of(given["tried_from"], "tried_from", 300),
            "answer": "refused"}


def _state(deployment, ref: str, part: str, given: object, now: datetime) -> dict:
    if part == "new_one_made":
        given = _exactly(given, "that a new one was made", ("new_one", "at"))
        new = _key(deployment, given["new_one"], "new_one", ref)
        if new is None:
            raise RecordRefused("subject_unknown", "the new one is on record here as a key of its own first")
        return {"new_one": new, "at": _moment(given["at"], "at", now)}
    if part == "both_work":
        given = _exactly(given, "that both work", ("old_tried_at", "new_tried_at", "tried_from"))
        return {"old_tried_at": _known(given["old_tried_at"], "old_tried_at", now),
                "new_tried_at": _known(given["new_tried_at"], "new_tried_at", now),
                "tried_from": text_of(given["tried_from"], "tried_from", 300)}
    if part == REFUSED:
        return _tried(given, now)
    given = _exactly(given, "that the old one is gone", ("seen_at", "seen_in"))
    rows = _newest(deployment, [ref])[ref]
    refused = _state_read(REFUSED, rows.get(REFUSED), rows)
    if refused["reads"] != "yes":
        raise RecordRefused("not_refused_yet", f"a key is gone only after it was turned off and refused: {refused['because']}")
    seen = _known(given["seen_at"], "seen_at", now)
    if _at(seen) < _at(rows[REFUSED].document["turned_off_at"]):
        raise RecordRefused("not_tried_since", "that it is gone is seen after it was turned off")
    return {"seen_at": seen, "seen_in": text_of(given["seen_in"], "seen_in", 300)}


def _layer(given: object, now: datetime) -> dict:
    given = _exactly(given, "what a layer says", ("saw", "seen_at", "seen_from", "holds_until"))
    until = given["holds_until"]
    if until is not None:
        try:
            held = datetime.fromisoformat(until) if isinstance(until, str) else None
        except ValueError:
            held = None
        if held is None or held.tzinfo is None:
            raise RecordRefused("moment_malformed", "holds_until is a moment with its time zone, or null: not known")
        until = held.isoformat()
    return {"saw": text_of(given["saw"], "saw", 500), "seen_at": _known(given["seen_at"], "seen_at", now),
            "seen_from": text_of(given["seen_from"], "seen_from", 300), "holds_until": until}


def record(deployment, body: object, *, by) -> DependentsEntry:
    """Record ``by``'s word on one part of one key or name. A body that names none opens one."""
    body, now = only(body, _BODY, frozenset({"part", "says"}), "a word on a key or a name"), timezone.now()
    part = _one_of(body["part"], "a part", tuple(WORDS))
    says, ref, before = _one_of(body["says"], part, WORDS[part]), body.get("subject"), None
    why = "" if body.get("why") is None else text_of(body["why"], "why")
    if ref is None:
        if part != IT:
            raise RecordRefused("subject_malformed", f"a key or a name is opened first, with the part {IT}")
        ref = str(uuids.uuid4())
    else:
        before = _newest(deployment, [ref]).get(ref, {}).get(IT) if isinstance(ref, str) and _REF.fullmatch(ref) else None
        if before is None:
            raise RecordRefused("subject_unknown", "no key and no name is on record here under that ref")
        if part not in (IT, USES, *OF_KIND[before.document["kind"]]):
            raise RecordRefused("part_unknown", f"that is no part of {KINDS[before.document['kind']]}")
    given = body.get("document")
    if says in (NO, NOT_KNOWN):
        if given is not None:
            raise RecordRefused("field_unrecognised", f"a word that {part} is {says} says why, and holds nothing else")
        if not why:
            raise RecordRefused("reason_missing", f"why says what is known where {part} is {says}")
        document = {}
    elif part == IT:
        document = _what_it_is(deployment, given, ref, None if before is None else before.document, now)
    elif part == USES:
        document = _uses(given, now)
    elif part in STATES:
        document = _state(deployment, ref, part, given, now)
    else:
        document = _layer(given, now)
    return versions.append(
        DependentsEntry, deployment, {"subject_ref": ref, "part": part}, {"says": says, "document": document},
        what=part, why=why, supersedes=body.get("supersedes"), digest=digest, by=by, now=now)


# ----------------------------------------------------------------------------- reading


def _rows(deployment, refs: list[str]) -> dict[str, list[DependentsEntry]]:
    rows: dict[str, list] = {}
    for row in DependentsEntry.objects.filter(deployment_id=deployment.pk, subject_ref__in=refs).order_by("id"):
        row.deployment = deployment
        rows.setdefault(row.subject_ref, []).append(row)
    return rows


def _newest(deployment, refs: list[str]) -> dict[str, dict[str, DependentsEntry]]:
    return {ref: {row.part: row for row in rows} for ref, rows in _rows(deployment, refs).items()}


def _word(row: DependentsEntry | None) -> dict | None:
    return None if row is None else {
        "digest": row.content_digest, "version": row.version, "says": row.says, "why": row.why, "by": row.by_name,
        "at": row.at.isoformat()}


def _held(row: DependentsEntry | None) -> dict:
    """The document of ``row``, or nothing where it is not as it was recorded."""
    return row.document if row is not None and versions.intact(row, digest) else {}


def _used_after(rows: dict, moment: str) -> bool:
    return any(one["last_seen"] is not None and _at(one["last_seen"]) > _at(moment) for one in _held(rows.get(USES)).get("uses", []))


def _state_read(part: str, row: DependentsEntry | None, rows: dict) -> dict:
    """One of a key's four states as it reads now."""
    reads, because, held = "not known", NOBODY, _held(row)
    if row is not None and not versions.intact(row, digest):
        because = UNREADABLE
    elif row is not None and row.says == YES and part == REFUSED and _used_after(rows, held["tried_at"]):
        because = USED_SINCE
    elif row is not None and row.says == YES and part == GONE and _state_read(REFUSED, rows.get(REFUSED), rows)["reads"] != "yes":
        because = NOT_REFUSED
    elif row is not None:
        reads, because = READS[row.says], row.why or None
    return {"part": part, "is": STATES[part], "reads": reads, "because": because, "rests_on": held, "word": _word(row)}


def _layer_read(part: str, row: DependentsEntry | None, rows: dict, now: datetime) -> dict:
    """One of a name's three layers as it reads now."""
    reads, because, held = "not known", NOBODY, _held(row)
    record_ = _held(rows.get("record"))
    if row is not None and not versions.intact(row, digest):
        because = UNREADABLE
    elif held and held["holds_until"] is not None and _at(held["holds_until"]) <= now:
        because = ENDED
    elif part == "resolver" and held and record_ and _at(held["seen_at"]) < _at(record_["seen_at"]):
        because = BEFORE_THE_RECORD
    elif row is not None:
        reads, because = READS[row.says], row.why or None
    return {"part": part, "is": LAYERS[part], "reads": reads, "because": because, "rests_on": held, "word": _word(row)}


def _uses_read(row: DependentsEntry | None) -> dict:
    held = _held(row)
    listed = held.get("uses", [])
    still = [one for one in listed if one["moved"] != MOVED]
    whole = row is not None and bool(held) and row.says == WHOLE
    if not held:
        says = f"What uses it is not known: {NOBODY if row is None else UNREADABLE if row.document else row.why.rstrip('.')}."
    else:
        needs = sum(one["recovery_needs_it"] == YES for one in still)
        says = f"{len(still)} of {len(listed)} uses are not known to have moved" + (
            f", and the recovery itself needs {needs} of them" if needs else "") + (
            "." if whole else ". The list is not said to be whole: something else may use it.")
    return {
        "uses": sorted(listed, key=lambda one: (one["moved"] == MOVED, one["recovery_needs_it"] != YES)), "use_count": len(listed),
        "still_use_it": len(still), "whole": READS[YES] if whole else READS[NO] if held else READS[NOT_KNOWN],
        "says": says, "word": _word(row)}


def _read(ref: str, rows: list[DependentsEntry], titles: dict[str, str], from_it: list[str], made_for: list[str], now: datetime) -> dict:
    newest = {row.part: row for row in rows}
    it = _held(newest[IT])
    # A kind never changes, so it is known even where the newest word cannot be read.
    kind = newest[IT].document.get("kind")
    out = {
        "ref": ref, "kind": kind, "is": KINDS.get(kind, "not known"), "name": it.get("name", "not known"),
        "used_at": it.get("used_at", "not known"), "made_at": it.get("made_at"), "word": _word(newest[IT]),
        "uses": _uses_read(newest.get(USES)), "says": NO_GATE,
        # Every word ever said, the newest first: when it was made, replaced and refused, and by whose word.
        "history": [{"part": row.part, **_word(row)} for row in reversed(rows)],
    }
    if kind == NAME:
        layers = [_layer_read(part, newest.get(part), newest, now) for part in LAYERS]
        return {**out, "layers": layers, "not_known": [one["part"] for one in layers if one["reads"] == "not known"]}
    states = [_state_read(part, newest.get(part), newest) for part in STATES]
    reads = {one["part"]: one for one in states}
    new = reads["new_one_made"]["rests_on"].get("new_one") if reads["new_one_made"]["reads"] == "yes" else None

    def named(one: str | None) -> dict | None:
        return None if one is None else {"ref": one, "name": titles.get(one, "not known")}

    return {
        **out, "made_from": named(it.get("made_from")), "replaced_by": named(new), "replaces": [named(one) for one in made_for],
        "states": states, "not_known": [part for part, one in reads.items() if one["reads"] == "not known"],
        "revoked": {"reads": reads[REFUSED]["reads"], "because": reads[REFUSED]["because"] if reads[REFUSED]["reads"] != "yes" else
                    f"the old one was tried at {reads[REFUSED]['rests_on']['tried_at']} from {reads[REFUSED]['rests_on']['tried_from']}, and refused"},
        "made_from_it": {"keys": [named(one) for one in from_it], "says": MADE_FROM_IT if from_it else None},
    }


def serve(deployment, refs: list[str]) -> list[dict]:
    """Each of ``refs`` as it reads now, in a fixed number of queries."""
    now, around, titles = timezone.now(), {}, {}
    for row in DependentsEntry.objects.filter(deployment_id=deployment.pk, part__in=(IT, "new_one_made")).order_by("version"):
        row.deployment = deployment
        around[row.subject_ref, row.part] = _held(row) if row.says != NO else {}
    from_it: dict[str, list] = {}
    made_for: dict[str, list] = {}
    for (ref, part), held in around.items():
        if part == IT:
            titles[ref] = held.get("name", "not known")
            from_it.setdefault(held.get("made_from"), []).append(ref)
        else:
            made_for.setdefault(held.get("new_one"), []).append(ref)
    rows = _rows(deployment, refs)
    return [_read(ref, rows[ref], titles, from_it.get(ref, []), made_for.get(ref, []), now) for ref in refs if ref in rows]


def page(deployment, *, kind: str | None, offset: int, page_size: int) -> dict:
    named = DependentsEntry.objects.filter(deployment_id=deployment.pk, part=IT)
    if kind is not None:
        named = named.filter(document__kind=kind)
    refs = [one["subject_ref"] for one in named.order_by().values("subject_ref").annotate(last=Max("id")).order_by("-last")]
    return {"is": NO_GATE, "total": len(refs), "offset": offset, "page_size": page_size,
            "subjects": serve(deployment, refs[offset : offset + page_size])}


def use_line(one: dict) -> str:
    needs = {YES: ". The recovery needs it", NOT_KNOWN: ". Whether the recovery needs it is not known"}.get(one["recovery_needs_it"], "")
    return (f"{one['what']}: {one['moved'].replace('_', ' ')}, used since {one['since'] or 'not known'}, last seen "
            f"{one['last_seen'] or 'not known'} ({one['how_known']}){needs}.")


def text(read: dict) -> str:
    """One key or name as a page of plain text."""
    title = f"{read['name']}: {read['is']}"
    lines = [title, "=" * len(title), "", read["says"], "", f"Where it is used: {read['used_at']}",
             f"Made: {read['made_at'] or 'not known'}"]
    if read["kind"] == KEY:
        lines += [f"Made from: {read['made_from']['name'] if read['made_from'] else 'not known, or from none'}",
                  f"Replaced by: {read['replaced_by']['name'] if read['replaced_by'] else 'not known'}"]
    lines += ["", "What still uses it", "", f"  {read['uses']['says']}", *(f"  {use_line(one)}" for one in read["uses"]["uses"])]
    lines += ["", "How far the change has come" if read["kind"] == KEY else "What each layer says", ""]
    for one in read.get("states", read.get("layers", [])):
        lines.append(f"  {one['is']}: {one['reads']}. {_sentence(one['because'] or '')}".rstrip())
        if one["rests_on"].get("saw"):
            lines.append(f"    Seen from {one['rests_on']['seen_from']} at {one['rests_on']['seen_at']}: {one['rests_on']['saw']}")
    if read["kind"] == KEY:
        lines += ["", f"Revoked: {read['revoked']['reads']}. {_sentence(read['revoked']['because'] or '')}".rstrip()]
        if read["made_from_it"]["keys"]:
            lines += ["", f"Keys made from it: {', '.join(one['name'] for one in read['made_from_it']['keys'])}.",
                      f"  {read['made_from_it']['says']}"]
    return "\n".join(lines).rstrip() + "\n"
