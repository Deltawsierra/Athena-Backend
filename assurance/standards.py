"""Where a finding falls in two published lists: OWASP's Top 10 for Agentic Applications and NIST's
draft Cyber AI Profile, each with its edition.

The lists, the map from a finding's type to their items, and every word beside a tag are
Mythos-Core's (``mythos_core.standards_tags``), pinned there by digest. Nothing is mapped here. A
finding whose type no map holds reads "not mapped", which is a gap in the map and says nothing of
the finding. A tag that nobody has checked against the list says so, and a tag never says that a
list is met.

:func:`of_type` is read when a finding is served. It touches no table, raises nothing, and is on no
stop's path: where the core's files cannot be read, every finding reads "not known".
"""

from __future__ import annotations

import logging
from functools import lru_cache

logger = logging.getLogger(__name__)

MAPPED, NOT_MAPPED, NOT_KNOWN = "mapped", "not mapped", "not known"
#: The families served, in the order they are shown.
FAMILIES = ("owasp-agentic", "nist-cyber-ai")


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


def of_type(finding_type: str) -> dict:
    """What a finding of ``finding_type`` falls under in each list."""
    from mythos_core.standards_tags import WHAT_A_TAG_SHOWS, tags_for

    try:
        maps = _maps()
    except Exception:  # noqa: BLE001 - a list that cannot be read costs no page of findings
        logger.exception("the published lists the core ships could not be read; findings are served without a tag")
        return {"says": WHAT_A_TAG_SHOWS, "lists": [{"family": family, "reads": NOT_KNOWN, "tags": []} for family in FAMILIES]}
    lists = []
    for held in maps:
        tags = [one.canonical() for one in tags_for(finding_type.strip().lower(), [held])]
        edition = held.edition
        lists.append({
            "family": edition.family, "title": edition.title, "edition": edition.edition, "standing": edition.standing,
            "reads": MAPPED if tags else NOT_MAPPED, "tags": tags})
    return {"says": WHAT_A_TAG_SHOWS, "lists": lists}
