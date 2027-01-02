"""Where a finding falls in three published lists: OWASP's Top 10 for LLM Applications, its Top 10
for Agentic Applications and NIST's draft Cyber AI Profile, each with its edition.

The lists, the map from a finding's type to their items, and every word beside a tag are
Mythos-Core's (``mythos_core.standards_tags``), pinned there by digest. Nothing is mapped here.
What a finding reads in one list is one of four:

``mapped``          its type falls under the items in ``tags``
``fits none``       the list has no item for its type, and ``why`` says so
``not mapped yet``  a person has to choose, or nobody has looked at this type
``not known``       the core's files could not be read

A tag is assigned by a rule. One that nobody has checked against the list says so
(:data:`BY_A_RULE`), and a tag never says that a list is met. With a core whose maps cannot tell the
second from the third, a type without an item reads "not mapped yet" and ``why`` says that.

**A code never stands without its edition.** The LLM list was reissued with the same codes on other
items: LLM06 was excessive agency in 2025 and is unbounded consumption in 2026. Every text here
writes the year beside the code, and a code that arrives from elsewhere without one reads "edition
not stated" (:func:`code_said`). It is never guessed.

:func:`of_type` is read when a finding is served, so a finding stored long ago gets its tag too and
no row is rewritten. It touches no table, raises nothing, and is on no stop's path.
"""

from __future__ import annotations

import logging
from functools import lru_cache

logger = logging.getLogger(__name__)

MAPPED, FITS_NONE, NOT_MAPPED_YET, NOT_KNOWN = "mapped", "fits none", "not mapped yet", "not known"
LLM = "owasp-llm"
#: The families served, in the order they are shown: the edition published last stands first.
FAMILIES = (LLM, "owasp-agentic", "nist-cyber-ai")
BY_A_RULE = "assigned by a rule, not checked by a person"
NOBODY_LOOKED = "nobody has decided yet where a finding of this type falls"
CANNOT_TELL = "the map in use does not tell a type that fits no item from one nobody has mapped"
UNREADABLE = "the published lists could not be read on this server"


@lru_cache(maxsize=1)
def _maps() -> tuple:
    """The newest map of each family's newest edition that the core ships, read once."""
    from mythos_core.standards_tags import shipped

    newest: dict = {}
    for held in shipped().maps:
        order = (held.edition.published_on, held.version)
        if held.edition.family in FAMILIES and order > newest.get(held.edition.family, (("", 0), None))[0]:
            newest[held.edition.family] = (order, held)
    return tuple(newest[family][1] for family in FAMILIES if family in newest)


@lru_cache(maxsize=8)
def _shipped_map(family: str, edition: str):
    from mythos_core.standards_tags import shipped

    of_it = [held for held in shipped().maps if (held.edition.family, held.edition.edition) == (family, edition)]
    return max(of_it, key=lambda held: held.version)


def map_of(family: str, edition: str):
    """The newest map the core ships of this one edition, or None where it cannot be read or the
    core holds none. Another edition is never given in its place."""
    try:
        return _shipped_map(family, edition)
    except Exception:  # noqa: BLE001 - as in of_type: a list that cannot be read costs no page
        logger.exception("the %s edition of the list %s could not be read from the core", edition, family)
        return None


def code_said(taxonomy: str, code) -> str:
    """A code an engine or another tool attached to a finding, as a person reads it: one of the LLM
    list with its year, or with the words that no year was stated. Any other is given as it came."""
    if str(taxonomy).strip().lower().replace("_", "-") != LLM:
        return str(code)
    from mythos_core.standards_tags import UNREADABLE as NO_CODE
    from mythos_core.standards_tags import read_reference

    read = read_reference(LLM, str(code), ())
    return f"{code} (edition not stated)" if read.state == NO_CODE else read.shown


def _without_an_item(kind: str, held) -> tuple[str, str]:
    """What a type with no tag reads, and why."""
    decided = getattr(held, "without_item", None)  # a core before the maps of the second form has none
    if decided is None:
        return NOT_MAPPED_YET, CANNOT_TELL
    state, why = decided.get(kind, ("", NOBODY_LOOKED))
    return (FITS_NONE if state == "fits_none" else NOT_MAPPED_YET), why


def of_type(finding_type: str) -> dict:
    """What a finding of ``finding_type`` falls under in each list."""
    from mythos_core.standards_tags import WHAT_A_TAG_SHOWS, tags_for

    try:
        maps = _maps()
    except Exception:  # noqa: BLE001 - a list that cannot be read costs no page of findings
        logger.exception("the published lists the core ships could not be read; findings are served without a tag")
        return {"says": WHAT_A_TAG_SHOWS, "lists": [
            {"family": family, "reads": NOT_KNOWN, "why": UNREADABLE, "tags": []} for family in FAMILIES]}
    lists, kind = [], finding_type.strip().lower()
    for held in maps:
        found = tags_for(kind, [held])
        tags = [{**one.canonical(), "assigned": None if one.checked else BY_A_RULE} for one in found]
        reads, why = (MAPPED, found[0].row.why) if found else _without_an_item(kind, held)
        edition = held.edition
        lists.append({
            "family": edition.family, "title": edition.title, "edition": edition.edition, "standing": edition.standing,
            "reads": reads, "why": why, "tags": tags})
    return {"says": WHAT_A_TAG_SHOWS, "lists": lists}


def in_words(finding_type: str) -> list[str]:
    """The same, one line for each list, as a report prints it beside a finding."""
    lines = []
    for one in of_type(finding_type)["lists"]:
        if one["reads"] == NOT_KNOWN:
            lines.append(f"{one['family']}: not known, {one['why']}.")
            continue
        # A draft is called one, once: some titles say it themselves.
        draft = "" if "draft" in one["title"].lower() else ", a draft"
        edition = one["title"] + (draft if one["standing"] == "draft" else f", edition {one['edition']}")
        if one["reads"] != MAPPED:
            lines.append(f"{edition}: {'fits none of its items' if one['reads'] == FITS_NONE else NOT_MAPPED_YET}, {one['why']}.")
            continue
        # A code of ours for an item that has none is not printed: its title is the list's own.
        coded = one["family"] != "nist-cyber-ai"
        names = "; ".join(f"{tag['label']} {tag['title']}" if coded else tag["title"] for tag in one["tags"])
        checked = [tag["says"][0] if tag["assigned"] is None else tag["assigned"] for tag in one["tags"]]
        # The year stands beside each code, so the list is named without it here.
        lines.append(f"{one['title'] if coded else edition}: {names} ({'; '.join(dict.fromkeys(checked))}).")
    return lines
