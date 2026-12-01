"""A claim is narrowed or withdrawn when what it ran on changes, and a correction reaches
every claim derived from it (item 48).

A claim version is made on something: the served route of each component it ran on
(the model, its revision, the adapter and the rest of
:data:`assurance.served_route.ROUTE_FIELDS`), and the claims it was derived from. Its
footing (:class:`~assurance.models.ClaimFooting`, append-only) records both. Every read
compares it with what serves now and with the claims it rests on, and says how the claim
stands (:func:`standings_of`), never stored and never written back to the claim:

- ``current``    -- every component it ran on serves the same route, nothing else serves,
  and nothing it rests on moved;
- ``narrowed``   -- some component it ran on still serves the same route and another does
  not (or a component it never ran on serves now): it holds for those it ran on only
  (``narrowed_to``). Also a claim that rests on a narrowed one;
- ``withdrawn``  -- no component it ran on serves the route it ran on; or a person
  revoked it; or it rests, directly or through other claims, on one that is superseded
  or withdrawn (``mythos_core.provenance.rests_on_superseded``: a superseded claim
  supports nothing, and a correction reaches everything built on what it corrects,
  until it is corrected in turn); or it rests on a claim nobody can find (unknown is
  never current);
- ``superseded`` -- a later version replaced it. Kept and readable, marked superseded,
  never deleted.

A withdrawn or superseded claim never counts in a figure (:func:`counted`). A claim with
no footing reads as it always did. Nothing here writes a claim, locks one, or sits on a
claim's revoke or contradict (a stop): the standing is read beside them.
"""

from __future__ import annotations

import re

from mythos_core import provenance

CURRENT = "current"
NARROWED = "narrowed"
WITHDRAWN = "withdrawn"
SUPERSEDED = "superseded"
STANDINGS = (CURRENT, NARROWED, WITHDRAWN, SUPERSEDED)

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
#: The most claims one claim rests on, and the most components it ran on.
MAX_RESTS_ON = 64
MAX_RAN_ON = 256


class FootingRefused(ValueError):
    """A footing that cannot be recorded. ``errors`` maps each field to why."""

    def __init__(self, errors: dict):
        self.errors = dict(errors)
        super().__init__("; ".join(f"{k}: {v}" for k, v in self.errors.items()))


class FootingIsAppendOnly(ValueError):
    """An edit or a delete of a recorded footing. A change is a new row."""


def validate(*, claim_uuid, ran_on, rests_on) -> None:
    """Refuse a footing that is not one, naming every field that is wrong. ``rests_on``
    is the core's (``provenance.check_rests_on``): names, each once, never the claim."""
    errors = {}
    if not isinstance(ran_on, dict) or len(ran_on) > MAX_RAN_ON or not all(
        isinstance(k, str) and _UUID.fullmatch(k) and isinstance(v, str) and _FINGERPRINT.fullmatch(v)
        for k, v in ran_on.items()
    ):
        errors["ran_on"] = "each component's uuid to its route fingerprint (64 hex)"
    if not isinstance(rests_on, list) or len(rests_on) > MAX_RESTS_ON or not all(
        isinstance(one, str) and _UUID.fullmatch(one) for one in rests_on
    ):
        errors["rests_on"] = f"a list of at most {MAX_RESTS_ON} claim uuids"
    else:
        try:
            provenance.check_rests_on(claim_uuid, rests_on)
        except provenance.ProvenanceError as exc:
            errors["rests_on"] = exc.code
    if errors:
        raise FootingRefused(errors)
