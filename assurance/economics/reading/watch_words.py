"""What a person enters about a published change, read strictly, and how a duty is held against
what a deployment's own people recorded about it (``docs/economics/spec-v1.md``, section 49).

:func:`change` reads one change in an insurer's policies or a standard form: whose, what
changed in that person's own words, from when, for which kinds of policy, and its standing.
:func:`duty` reads one duty to report: who issued it, whom it concerns as published, from
when, by when to report and to whom. :func:`about` reads what a deployment's people state of
it: industry, countries, kinds of system.

:func:`fit` compares a duty with that statement, and gives one of two answers: it may concern
you, or it is not known whether it does. The first only where industry, country and kind of
system each match or the duty is published for all. It never says that a duty applies, or
that it does not: what was published for others than recorded here is not known either, and
the reason says so.

This module interprets no wording and gives no legal advice: it compares words of short lists
that people chose. What was not published is ``not_known``. Nothing here opens an address or
reads the clock. Pure.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType

from assurance.economics.engine import stated
from assurance.economics.engine.insurance_check import POLICY_KINDS

from . import incident_words as spoken
from .incident_words import NOT_KNOWN
from .watch_models import DUTY, INSURANCE

REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "watch_malformed": "the document is not in the form this route reads",
        "watch_text_is_an_address": "a text holds what looks like an e-mail address: no personal data is kept here",
        "watch_extract_over_limit": "the extract is longer than the licence allows; without a licence that allows one, "
        "there is none",
        "watch_replaced": "a newer entry has taken this one's place",
        "watch_replaces_another_kind": "a newer entry is about the same: insurance or a duty",
        "watch_accepted_already": "this draft is accepted already",
        "watch_drafted_already": "this proposal is a draft already",
        "watch_proposal_not_usable": "only the newest version of a filing or a rule the reading desk proposed becomes a draft",
        "watch_not_verified": "a stored row of it no longer gives its own digest or its key's mark",
        "watch_unknown": "the watches hold nothing of that id",
        "watch_raced": "another entry was recorded at the same moment; nothing was recorded, read again",
    }
)

#: What an insurer or the author of a standard form changed.
CHANGES: Mapping[str, str] = MappingProxyType(
    {
        "new_exclusion": "a new exclusion", "new_condition": "a new condition", "price": "a new price",
        "new_product": "a new product for AI", "other": "another change",
    }
)
WITHDRAWN = "withdrawn"
#: How far a change, or a duty, has come. Withdrawn, it is asked about no more.
STANDINGS = MappingProxyType(
    {INSURANCE: ("announced", "filed", "in_force", WITHDRAWN), DUTY: ("proposed", "adopted", "in_force", WITHDRAWN)}
)
#: What kind of rule a duty stands in, as :class:`assurance.models.LegalObligation` names it.
TIERS = ("statute", "regulation", "binding_guidance", "case_law", "advisory")

ALL = "all"
INDUSTRIES = tuple(name for name in spoken.INDUSTRIES if name != NOT_KNOWN)
#: The most organisations, and the most other names of one, a statement holds.
MOST_NAMES = 50
#: What a system does, in words the people who run it can choose from.
SYSTEMS: Mapping[str, str] = MappingProxyType(
    {
        "talks_with_people": "it answers customers, staff or the public",
        "acts_by_itself": "it does things in other systems without asking each time",
        "decides_about_people": "it scores, selects or decides about people",
        "makes_content": "it makes texts, pictures or code that others use",
        "keeps_people_safe": "it is a part of a product or a plant that keeps people safe",
        "other": "something else",
    }
)
EU = "EU"
#: The member states of the European Union, by ISO 3166-1.
EU_MEMBERS = frozenset(
    ["AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GR", "HR", "HU", "IE", "IT", "LT", "LU", "LV", "MT", "NL", "PL", "PT", "RO", "SE", "SI", "SK"]
)
_PLACE = re.compile(r"[A-Z]{2}(-[A-Z0-9]{1,3})?")

MAY, UNSURE = "may_concern_you", "not_known"
SAYS = MappingProxyType({MAY: "may concern you", UNSURE: "not known whether it concerns you"})


class WatchRefused(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {REFUSALS[code]}{f' ({detail})' if detail else ''}")


def _malformed(detail: str) -> spoken.IncidentRefused:
    return spoken.IncidentRefused("incident_malformed", detail)


def _some(value, words, path: str) -> list[str]:
    """A list of ``words``, each once, in their own order."""
    if not isinstance(value, list) or not value or any(one not in words for one in value) or len(set(value)) != len(value):
        raise _malformed(f"{path} is a list of {list(words)}, each once")
    return [one for one in words if one in value]


def _places(value, path: str) -> list[str]:
    if (not isinstance(value, list) or not 0 < len(value) <= 60 or len({str(one) for one in value}) != len(value)
            or any(not isinstance(one, str) or not _PLACE.fullmatch(one) for one in value)):
        raise _malformed(f"{path} is a list of places, each once: EU, a country as DE, or a state as US-CA")
    return sorted(value)


def _or_not_known(value, read, *args):
    return NOT_KNOWN if value == NOT_KNOWN else read(value, *args)


def _published_for(value, read, *args):
    """Whom a duty is published for in one respect: all, some, or not known."""
    return ALL if value == ALL else _or_not_known(value, read, *args)


def _named(words) -> tuple[str, ...]:
    """What a duty can be published for: ``other`` names nobody, and would match anybody's."""
    return tuple(one for one in words if one != "other")


def change(body) -> dict:
    """What one published change of insurance says, in its one spelling."""
    spoken.fields(body, "the change", {"who", "form", "what", "in_short", "from", "policy_kinds", "where", "standing"})
    return {
        "who": spoken.words(body["who"], "who", 300),
        "form": _or_not_known(body["form"], spoken.words, "form", 300),
        "what": spoken.one_of(body["what"], tuple(CHANGES), "what"),
        "in_short": spoken.words(body["in_short"], "in_short", 300),
        "from": spoken._when(body["from"], "from", None),
        "policy_kinds": _some(body["policy_kinds"], POLICY_KINDS, "policy_kinds"),
        "where": _or_not_known(body["where"], _places, "where"),
        "standing": spoken.one_of(body["standing"], STANDINGS[INSURANCE], "standing"),
    }


def duty(body) -> dict:
    """What one duty to report says, in its one spelling. ``name``, ``version`` and
    ``jurisdiction`` are as long as the record of a legal obligation takes them."""
    spoken.fields(body, "the duty", {
        "issuer", "name", "version", "jurisdiction", "tier", "concerns", "from", "report", "standing"})
    concerns = spoken.fields(body["concerns"], "concerns", {"as_published", "industries", "where", "systems"})
    report = spoken.fields(body["report"], "report", {"what", "by_when", "to_whom"})
    return {
        "issuer": spoken.words(body["issuer"], "issuer", 300),
        "name": spoken.words(body["name"], "name", 255),
        "version": spoken.words(body["version"], "version", 64),
        "jurisdiction": spoken.words(body["jurisdiction"], "jurisdiction", 64),
        "tier": _or_not_known(body["tier"], spoken.one_of, TIERS, "tier"),
        "concerns": {
            "as_published": spoken.words(concerns["as_published"], "concerns.as_published", 500),
            "industries": _published_for(concerns["industries"], _some, _named(INDUSTRIES), "concerns.industries"),
            "where": _published_for(concerns["where"], _places, "concerns.where"),
            "systems": _published_for(concerns["systems"], _some, _named(SYSTEMS), "concerns.systems"),
        },
        "from": spoken._when(body["from"], "from", None),
        "report": {
            "what": spoken.words(report["what"], "report.what", 300),
            "by_when": _or_not_known(report["by_when"], spoken.words, "report.by_when", 300),
            "to_whom": _or_not_known(report["to_whom"], spoken.words, "report.to_whom", 300),
        },
        "standing": spoken.one_of(body["standing"], STANDINGS[DUTY], "standing"),
    }


READERS = MappingProxyType({INSURANCE: change, DUTY: duty})


def same_name(name: str) -> str:
    """A name as it is compared: without regard to case and spacing, and exact in all else."""
    return " ".join(name.split()).casefold()


def other_names(body) -> dict:
    """The other names a person states for suppliers and providers, or refused as every stated
    document is: ``{"names": [{"of": a name on record, "also": [other names]}]}``."""
    body = stated._fields(body, "the statement", {"names"})
    rows = body["names"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MOST_NAMES:
        raise stated.StatedRefused("stated_malformed", f"names is a list of 1 to {MOST_NAMES}")
    found, met = [], {}
    for i, row in enumerate(rows):
        row = stated._fields(row, f"names[{i}]", {"of", "also"})
        if not isinstance(row["also"], list) or not 1 <= len(row["also"]) <= MOST_NAMES:
            raise stated.StatedRefused("stated_malformed", f"names[{i}].also is a list of 1 to {MOST_NAMES}")
        of, also = (stated.text(row["of"], f"names[{i}].of"), [stated.text(one, f"names[{i}].also") for one in row["also"]])
        for name in (of, *also):
            if len(name) > 200 or not name.isprintable() or met.setdefault(same_name(name), i) != i:
                raise stated.StatedRefused("stated_malformed", f"names[{i}]: a name is one line of at most 200 characters "
                                           "and belongs to one organisation")
        found.append({"of": of, "also": sorted(set(also))})
    return {"names": sorted(found, key=lambda one: one["of"])}


def about(body) -> dict:
    """What a deployment's people state of it, or refused as every stated document is."""
    try:
        spoken.fields(body, "the statement", {"industry", "countries", "systems"})
        return {
            "industry": _or_not_known(body["industry"], spoken.one_of, INDUSTRIES, "industry"),
            "countries": _or_not_known(body["countries"], _own_places),
            "systems": _or_not_known(body["systems"], _some, tuple(SYSTEMS), "systems"),
        }
    except spoken.IncidentRefused as refused:
        raise stated.StatedRefused("stated_malformed", refused.detail) from None


def _own_places(value) -> list[str]:
    places = _places(value, "countries")
    if EU in places:
        raise _malformed("countries names each country, and not the EU")
    return places


# --------------------------------------------------------------------------- the comparison

_YES, _NO = "matches", "differs"
_NOTHING_STATED = {"industry": NOT_KNOWN, "countries": NOT_KNOWN, "systems": NOT_KNOWN}
_RESPECTS = (("industry", "industries", "industry"), ("country", "where", "countries"), ("kind of system", "systems", "systems"))


def _place(published: str, own: str) -> str:
    if own == published or own.startswith(f"{published}-") or (published == EU and own[:2] in EU_MEMBERS):
        return _YES
    return NOT_KNOWN if published.startswith(f"{own}-") else _NO


def _one(respect: str, published, own) -> tuple[str, str]:
    """One respect: whether it matches, and why, in words."""
    if published == ALL:
        return _YES, f"{respect}: it is published for all"
    if published == NOT_KNOWN:
        return NOT_KNOWN, f"{respect}: whom it is published for is not known"
    of = ", ".join(published).replace("_", " ")
    if own == NOT_KNOWN:
        return NOT_KNOWN, f"{respect}: it is published for {of}, and yours is not recorded"
    held = own if isinstance(own, list) else [own]
    if respect == "country":
        met = {_place(one, mine) for one in published for mine in held}
        found = next(state for state in (_YES, NOT_KNOWN, _NO) if state in met)
    else:
        found = _YES if set(published) & set(held) else _NO
    yours = ", ".join(held).replace("_", " ")
    return found, f"{respect}: it is published for {of}, and yours is recorded as {yours}" + (
        ", without the state" if found == NOT_KNOWN else "")


def fit(concerns: Mapping, own: Mapping | None) -> dict:
    """Whether a duty published for ``concerns`` may concern the deployment that recorded
    ``own`` (``None``: nothing), and why."""
    own = own or _NOTHING_STATED
    found = {name: _one(name, concerns[theirs], own[mine]) for name, theirs, mine in _RESPECTS}
    answer = MAY if all(state == _YES for state, _ in found.values()) else UNSURE
    return {
        "answer": answer, "says": SAYS[answer], "because": [why for _, why in found.values()],
        "published_for_others": [name for name, (state, _) in found.items() if state == _NO],
        "decided_by": "a person: this compares recorded words, and is no legal advice",
    }
