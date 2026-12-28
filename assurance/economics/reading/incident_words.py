"""What a person enters about an incident that happened to somebody else, read strictly.

:func:`facts` reads who was hit, when, what happened and what else was published of it.
:func:`report` reads one text about it: where it stands, what its licence allows, a short
extract, its reference numbers, and what it states. :func:`loss` reads one amount with its
standing. Each returns the one document that is stored; an amount is a decimal string at no
more digits than its currency has.

What is refused, each with its code (:data:`REFUSALS`): a victim that is said to be a private
person; an e-mail address in any text; characters nobody sees, except in an extract, where they
are taken out and counted as the reading desk does; an extract longer than its licence allows;
an attacker's word as anything but a claim; a sum that was only demanded as a confirmed loss.
What was not published is written ``not_known``, and never guessed or left out.

It cannot tell a person's name from a company's: it refuses what the entry itself says is one.
It checks a country's form and not that there is such a country. Nothing here opens an address.
Pure.
"""

from __future__ import annotations

import re
from calendar import monthrange
from collections.abc import Mapping
from datetime import date
from types import MappingProxyType
from urllib.parse import urlsplit

from assurance.economics.engine import stated
from assurance.economics.engine.money import decimal_text

from . import text
from .incident_models import (
    ATTACKER,
    CLAIMED,
    CONFIRMED,
    CONFIRMERS,
    SAID_BY,
    STANDINGS,
)
from .models import ALLOWED, LICENCE_STATES

REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "incident_malformed": "the document is not in the form this route reads",
        "incident_names_a_person": "a private person is named: the collection holds organisations only",
        "incident_text_is_an_address": "a text holds what looks like an e-mail address: no personal data is kept here",
        "incident_amount_malformed": "an amount is one exact figure above nought, or a low and a higher high, in its "
        "currency's units, or not_known",
        "incident_extract_over_limit": "the extract is longer than the licence allows; without a licence that allows "
        "one, there is none",
        "incident_claim_stays_a_claim": "what an attacker says is a claim, and never more",
        "incident_not_theirs_to_confirm": "an amount is confirmed by the organisation that was hit, an authority, a "
        "court or an insurer, and by nobody else",
        "incident_demand_is_not_a_loss": "a sum that was only demanded is not a confirmed loss",
        "incident_names_no_amount": "an appeal or a lifting says which confirmed amount of this incident it is of",
        "incident_correction_changes_standing": "a correction keeps the standing of what it corrects; another standing "
        "is another amount, in the report that gives it",
        "incident_replaced": "a newer amount has taken this one's place",
        "incident_draft": "it is a draft until a person has read and accepted it",
        "incident_not_a_draft": "it was entered by hand: there is nothing to accept",
        "incident_accepted_already": "it is accepted already",
        "incident_joined_already": "it is joined to another incident already",
        "incident_same_entry": "both are the same incident already",
        "incident_marks_disagree": "its reference numbers belong to different incidents: a person joins those first",
        "incident_proposal_not_usable": "only the newest version of a penalty the reading desk proposed becomes a draft",
        "incident_drafted_already": "this proposal is a draft already",
        "incident_not_verified": "a stored row of it no longer gives its own digest or its key's mark",
        "incident_unknown": "the collection holds nothing of that id",
        "incident_raced": "another entry was recorded at the same moment; nothing was recorded, read again",
    }
)

NOT_KNOWN = "not_known"

#: What happened, from a short list.
KINDS: Mapping[str, str] = MappingProxyType(
    {
        "data_leak": "personal or secret data got out",
        "extortion": "systems were locked, or data was held, for a ransom",
        "payment_fraud": "somebody was tricked into paying",
        "outage": "a service stood still",
        "wrong_output": "a system said, decided or did something wrong",
        "rule_breach": "an authority or a court found a rule broken",
        "physical_harm": "people or things came to harm",
        "other": "something else",
    }
)
INDUSTRIES = (
    "banking", "insurance", "healthcare", "software", "manufacturing", "mobility", "government", "energy", "retail",
    "education", "media", "other", NOT_KNOWN,
)
#: By the people it employs, as published: under 50, 50 to 249, 250 and more.
SIZES = ("small", "medium", "large", NOT_KNOWN)
ORGANISATION, PUBLIC_BODY, PRIVATE_PERSON = "organisation", "public_body", "private_person"

HOLDS = ("fine", "settlement", "response", "business_lost", "ransom", "other")
DEMANDED, UNDER_APPEAL, LIFTED = "demanded", "under_appeal", "lifted"
#: How far the money has gone. A fine demanded or decided is not a fine paid.
STAGES = (DEMANDED, "decided", "paid", UNDER_APPEAL, LIFTED, NOT_KNOWN)
#: An amount somebody confirmed that is no cost of the incident, or not yet one.
NOT_A_COST = (UNDER_APPEAL, LIFTED)

MARKS_MAX = 10
_ABOUT = re.compile(r"[0-9]{4}(-[0-9]{2}(-[0-9]{2})?)?")


class IncidentRefused(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {REFUSALS[code]}{f' ({detail})' if detail else ''}")


def fields(body, path: str, required: set, optional: set = frozenset()) -> dict:
    if not isinstance(body, dict) or set(body) - required - optional or required - set(body):
        raise IncidentRefused(
            "incident_malformed", f"{path} is an object that holds {sorted(required)} and may hold {sorted(optional)}")
    return body


def one_of(value, words, path: str) -> str:
    if not isinstance(value, str) or value not in words:
        raise IncidentRefused("incident_malformed", f"{path} is one of {list(words)}")
    return value


def words(value, path: str, most: int = stated.TEXT_MAX) -> str:
    """A text an admin wrote or copied, whole: one that holds what nobody sees is refused."""
    try:
        said = stated.text(value, path)
    except stated.StatedRefused as refused:
        address = refused.code == "stated_text_is_an_address"
        raise IncidentRefused("incident_text_is_an_address" if address else "incident_malformed", refused.detail) from None
    if len(said) > most:
        raise IncidentRefused("incident_malformed", f"{path} is at most {most} characters")
    if text.clean(said)[1]:
        raise IncidentRefused("incident_malformed", f"{path} holds characters nobody sees")
    return said


def span(when) -> tuple[date, date] | None:
    """The first and the last day a stored date can mean, or ``None`` where it is not known."""
    if when == NOT_KNOWN:
        return None
    said = when.get("on") or when["about"]
    year, month, day = (int(part) for part in f"{said}-0-0".split("-")[:3])
    return (date(year, month or 1, day or 1),
            date(year, month or 12, day or monthrange(year, month or 12)[1]))


def _when(value, path: str, today: date | None):
    """``{"on": day}``, ``{"about": year, month or day}`` or ``not_known``; not after ``today``,
    where there is one."""
    if value == NOT_KNOWN:
        return NOT_KNOWN
    if not isinstance(value, dict) or set(value) not in ({"on"}, {"about"}):
        raise IncidentRefused("incident_malformed", f'{path} is {{"on": a day}}, {{"about": a year, month or day}} or not_known')
    ((how, said),) = value.items()
    if not isinstance(said, str) or not _ABOUT.fullmatch(said) or (how == "on" and len(said) != 10):
        raise IncidentRefused("incident_malformed", f"{path}.{how} is written YYYY-MM-DD; about may be YYYY or YYYY-MM")
    try:
        first, _ = span({how: said})
    except ValueError:
        raise IncidentRefused("incident_malformed", f"{path} is no day of the calendar") from None
    if today is not None and first > today:
        raise IncidentRefused("incident_malformed", f"{path} is not in the future")
    return {how: said}


def facts(body, today: date) -> dict:
    """The stored document of what is known of one incident."""
    fields(body, "the facts", {"who", "happened", "became_known", "kind", "ai", "industry", "size", "country"})
    who = body["who"]
    if who != NOT_KNOWN:
        fields(who, "who", {"name", "is"})
        if who["is"] == PRIVATE_PERSON:
            raise IncidentRefused("incident_names_a_person", "who")
        who = {"name": words(who["name"], "who.name", 300), "is": one_of(who["is"], (ORGANISATION, PUBLIC_BODY), "who.is")}
    ai = fields(body["ai"], "ai", {"part"}, {"known_from"})
    part = one_of(ai["part"], ("yes", "no", NOT_KNOWN), "ai.part")
    if (part == NOT_KNOWN) == ("known_from" in ai):
        raise IncidentRefused("incident_malformed", "ai.known_from says how a yes or a no is known, and only then")
    country = body["country"]
    if country != NOT_KNOWN and not (isinstance(country, str) and re.fullmatch(r"[A-Z]{2}", country)):
        raise IncidentRefused("incident_malformed", "country is two capital letters, or not_known")
    held = {
        "who": who,
        "happened": _when(body["happened"], "happened", today),
        "became_known": _when(body["became_known"], "became_known", today),
        "kind": one_of(body["kind"], tuple(KINDS), "kind"),
        "ai": {"part": part, "known_from": words(ai["known_from"], "ai.known_from") if part != NOT_KNOWN else None},
        "industry": one_of(body["industry"], INDUSTRIES, "industry"),
        "size": one_of(body["size"], SIZES, "size"),
        "country": country,
    }
    happened, known = span(held["happened"]), span(held["became_known"])
    if happened and known and known[1] < happened[0]:
        raise IncidentRefused("incident_malformed", "an incident becomes known after it happened, or on the day")
    return held


def _address(value) -> str:
    said = words(value, "address", text.LINK_MAX)
    try:
        parts = urlsplit(said)
        host = parts.hostname
    except ValueError:
        host = None
    if not host or parts.scheme not in ("https", "http") or parts.username is not None or re.search(r"\s", said):
        raise IncidentRefused("incident_malformed", "address is a web address, without a name or a password in it")
    return said


def licence(body) -> dict:
    """What a person found of the licence of a source that is not on the desk's list."""
    fields(body, "licence", {"state", "extract_limit", "words"})
    state, limit = one_of(body["state"], LICENCE_STATES, "licence.state"), body["extract_limit"]
    if type(limit) is not int or not 0 <= limit <= text.EXTRACT_MAX or (state != ALLOWED and limit):
        raise IncidentRefused(
            "incident_malformed", f"licence.extract_limit is 0 to {text.EXTRACT_MAX}, and 0 unless the licence allows it")
    said = words(body["words"], "licence.words") if state == ALLOWED or body["words"] else ""
    return {"state": state, "extract_limit": limit, "words": said, "review": None}


def mark_key(issuer: str) -> str:
    """How the issuer of a reference number is compared: without regard to case and spacing.
    The number itself is compared as it is written."""
    return " ".join(issuer.casefold().split())


def origin(body: Mapping, today: date, licensed: Mapping, *also: str) -> dict:
    """Where one text stands and what of it is kept, under the licence ``licensed``: a part of
    a stored document. ``also``: what else is looked at for words that speak to an AI."""
    given = body["extract"]
    if not isinstance(given, str):
        raise IncidentRefused("incident_malformed", "extract is a text, and may be empty")
    kept, hidden = text.clean(given)
    if stated._ADDRESS.search(kept):
        raise IncidentRefused("incident_text_is_an_address", "extract")
    if len(kept) > licensed["extract_limit"]:
        raise IncidentRefused("incident_extract_over_limit", f"at most {licensed['extract_limit']} characters")
    source, publisher = (words(body[name], name, 300) for name in ("source", "publisher"))
    return {
        "source": source, "address": _address(body["address"]), "publisher": publisher,
        "published": _when(body["published"], "published", today), "licence": dict(licensed),
        "extract": kept, "extract_cut": False, "invisible_removed": hidden,
        "looks_like_instruction": any(text.looks_like_instruction(said) for said in (kept, source, publisher, *also)),
    }


def report(body, today: date, licensed: Mapping) -> dict:
    """The stored document of one text about an incident, under the licence ``licensed``."""
    fields(body, "the report", {"source", "address", "publisher", "published", "extract", "states"}, {"marks", "licence"})
    marks = body.get("marks", [])
    if not isinstance(marks, list) or len(marks) > MARKS_MAX:
        raise IncidentRefused("incident_malformed", f"marks is a list of at most {MARKS_MAX} reference numbers")
    held = []
    for at, mark in enumerate(marks):
        fields(mark, f"marks[{at}]", {"issuer", "number"})
        held.append({name: words(mark[name], f"marks[{at}].{name}", 200) for name in ("issuer", "number")})
    states = facts(body["states"], today)
    name = "" if states["who"] == NOT_KNOWN else states["who"]["name"]
    return {**origin(body, today, licensed, name), "marks": held, "states": states}


def loss(body) -> tuple[str, str, dict]:
    """``(standing, who says so, the stored document)`` of one amount in one report."""
    fields(body, "the loss", {"standing", "said_by", "amount", "holds", "stage", "leaves_out"})
    standing = one_of(body["standing"], STANDINGS, "standing")
    said_by = one_of(body["said_by"], SAID_BY, "said_by")
    stage, holds = one_of(body["stage"], STAGES, "stage"), body["holds"]
    if said_by == ATTACKER and standing != CLAIMED:
        raise IncidentRefused("incident_claim_stays_a_claim")
    if standing == CONFIRMED and said_by not in CONFIRMERS:
        raise IncidentRefused("incident_not_theirs_to_confirm")
    if standing == CONFIRMED and stage == DEMANDED:
        raise IncidentRefused("incident_demand_is_not_a_loss")
    if not isinstance(holds, list) or not holds or any(h not in HOLDS for h in holds) or len(set(holds)) != len(holds):
        raise IncidentRefused("incident_malformed", f"holds is a list of {list(HOLDS)}, each once")
    return standing, said_by, {
        "amount": _amount(body["amount"]), "holds": [h for h in HOLDS if h in holds], "stage": stage,
        "leaves_out": words(body["leaves_out"], "leaves_out"),
    }


def _amount(body):
    if body == NOT_KNOWN:
        return NOT_KNOWN
    if not isinstance(body, dict) or set(body) not in ({"currency", "exact"}, {"currency", "low", "high"}):
        raise IncidentRefused("incident_amount_malformed")
    try:
        held = {end: stated._figure(body[end], body["currency"], end) for end in ("exact", "low", "high") if end in body}
    except stated.StatedRefused as refused:
        raise IncidentRefused("incident_amount_malformed", refused.detail) from None
    if held.get("exact") == 0 or ("low" in held and held["low"] >= held["high"]):
        raise IncidentRefused("incident_amount_malformed")
    return {"currency": body["currency"], **{end: decimal_text(value) for end, value in held.items()}}
