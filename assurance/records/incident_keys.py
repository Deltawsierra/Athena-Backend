"""The keys of an incident, and which of them their issuers still take.

:func:`page` lists every key that somebody said was in an incident of this system, the ones still
accepted first and the longest open of those on top, then what is not known, what nobody tried,
what the issuer has refused for less than half an hour, and at the end what is ended.
:func:`counts` is the same in one line, for the incident's own page.

It writes nothing: a key and every word on it are recorded by :mod:`assurance.records.dependents`,
and what a key reads as is said by :mod:`assurance.records.issuer_answers`. It tries no key.
No stop, pause, revoke or withdrawal reads this or waits for it.
"""

from __future__ import annotations

from datetime import datetime

from . import dependents
from . import issuer_answers as issuer
from .models import DependentsEntry
from .no_key_kept import KEPT

IS = ("The keys somebody said were in an incident. A key counts as ended once its issuer has refused it over half an hour: "
      "some issuers go on accepting an ended key for a while. Turn a key off at once, and look again after. That it was deleted in a list "
      "of our own ends nothing. This service tries no key: a person or a tool of the customer's own records what came back.")
NOT_ALL = "It holds the keys that were entered, and is no proof that no other was taken."
_SHOWN = ("ref", "name", "used_at", "in_an_incident", "our_side", "issuer")


def _refs(deployment, subject: dict | None) -> list[str]:
    """The keys whose newest word names ``subject``, or any incident where none is asked for."""
    newest: dict[str, dict] = {}
    for row in DependentsEntry.objects.filter(deployment_id=deployment.pk, part=issuer.INCIDENT).order_by("version"):
        newest[row.subject_ref] = row.document
    asked = None if subject is None else {"kind": subject["subject_kind"], "ref": subject["subject_ref"]}
    return [ref for ref, held in newest.items() if (asked in held.get("incidents", []) if asked else held.get("incidents"))]


def _place(key: dict) -> tuple:
    opened = key["issuer"]["open_since"]
    return (issuer.ORDER.index(key["issuer"]["says"]), key["issuer"]["ended"],
            0.0 if opened is None else datetime.fromisoformat(opened["at"]).timestamp(), key["name"].casefold())


def _keys(deployment, subject: dict | None) -> list[dict]:
    return sorted(dependents.serve(deployment, _refs(deployment, subject)), key=_place)


def _counted(keys: list[dict]) -> dict:
    counts = {word: sum(key["issuer"]["says"] == word for key in keys) for word in issuer.ORDER}
    ended, total = sum(key["issuer"]["ended"] for key in keys), len(keys)
    once = counts[issuer.REFUSED] - ended
    if not total:
        says = "No key is on record for it. That is not a no: nobody has entered one."
    else:
        says = f"{ended} of {total} keys on record are ended: their issuer has refused them over half an hour."
        if once:
            says = f"{says} {once} of {total} were refused and are turned off already: only one more look is missing."
        if counts[issuer.ACCEPTED]:
            says = f"{counts[issuer.ACCEPTED]} of {total} keys on record are still accepted. {says}"
    return {"total": total, "ended": ended, "to_ask_again": once, "all_ended": bool(total) and ended == total,
            "by_answer": counts, "says": says}


def counts(deployment, subject: dict) -> dict:
    return _counted(_keys(deployment, subject))


def page(deployment, subject: dict | None, *, offset: int, page_size: int) -> dict:
    keys = _keys(deployment, subject)
    return {
        "is": IS, "holds": NOT_ALL, "what_is_kept": KEPT, "words": dict(issuer.READS), "counts": _counted(keys),
        "total": len(keys), "offset": offset, "page_size": page_size,
        "keys": [{**{name: key[name] for name in _SHOWN}, "history": [one for one in key["history"] if one["part"] in issuer.PARTS]}
                 for key in keys[offset : offset + page_size]]}
