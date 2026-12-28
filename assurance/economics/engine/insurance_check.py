"""What a policy says about AI, in the words a person typed in
(``docs/economics/spec-v1.md``, section 47).

:func:`wording` reads one person's entry for one policy: each passage with its place in the
policy, the kinds of cost it speaks of, and what that person reads it to say (``covered``,
``excluded`` or ``unclear``); the day the policy renews; and what kind of policy it is. An entry with no passage says
that the person looked and found no word on AI.

:func:`reading` puts the terms the customer stated (section 17.1) beside those passages, for
one policy and one kind of cost, and gives one of four answers. No passage at all is
``unclear``, never ``covered``: silence is not cover. Two passages that say different things,
or a passage that speaks of a cost the stated terms do not list, are ``unclear`` too.

This module interprets no wording. It compares what people said about it, and says nothing
of what an insurer would pay. Pure: no Django, no clock.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from types import MappingProxyType

from . import insurance_terms as it
from .stated import StatedRefused, _fields, _one_of, day, text

SCHEMA = "mythos.economics.insurance-check/v1"
COVERED, EXCLUDED, UNCLEAR, NOT_NAMED = "covered", "excluded", "unclear", "not_named"
#: What kind of policy a person says one is, as a published change names it.
POLICY_KINDS = ("cyber", "professional", "general_liability", "product_liability", "directors", "employment", "crime",
                "property", "ai", "other")
SAYS = (COVERED, EXCLUDED, UNCLEAR)
MAX_PASSAGES = 40
#: The key of the one policy of a set that states a deductible and a limit and no policies.
ONE_POLICY = "stated-terms"
_KEY = re.compile(r"[a-z0-9][a-z0-9_-]{0,99}")
BY_THE_WORDING = "by the wording you entered"
ASK = "ask before you rely on it"
REFUSALS: Mapping[str, str] = MappingProxyType({
    "policy_not_stated": "the newest version of this parameter set states no policy of that name",
    "wording_not_verified": "the stored entry no longer gives its own digest or its key's mark, so it is not read",
})


def wording(body) -> dict:
    """One person's entry for one policy, in its one spelling, or refused."""
    body = _fields(body, "the entry", {"parameter_set", "policy", "passages"}, {"renews_on", "kind"})
    for name in ("parameter_set", "policy"):
        if not isinstance(body[name], str) or not _KEY.fullmatch(body[name]):
            raise StatedRefused("stated_malformed", f"{name} is a short key: lowercase letters, digits, - and _")
    held = body["passages"]
    if not isinstance(held, list) or len(held) > MAX_PASSAGES:
        raise StatedRefused("stated_malformed", f"passages is a list of at most {MAX_PASSAGES}, empty where none speaks of AI")
    passages = []
    for at, one in enumerate(held):
        path = f"passages[{at}]"
        one = _fields(one, path, {"place", "words", "kinds", "says"})
        try:
            kinds = it._kinds(one["kinds"], f"{path}.kinds")
        except ValueError as refused:
            raise StatedRefused("stated_malformed", str(refused)) from None
        passages.append({"place": text(one["place"], f"{path}.place"), "words": text(one["words"], f"{path}.words"),
                         "kinds": kinds, "says": _one_of(one["says"], SAYS, f"{path}.says")})
    renews = body.get("renews_on")
    held = {"parameter_set": body["parameter_set"], "policy": body["policy"], "passages": passages,
            "renews_on": None if renews is None else day(renews, "renews_on")}
    if body.get("kind") is not None:
        held["kind"] = _one_of(body["kind"], POLICY_KINDS, "kind")
    return held


def reading(kind: str, *, listed: bool, excluded: bool, clause: str | None, passages: Iterable[Mapping] | None) -> dict:
    """What one policy says of one kind of cost when AI is the cause. ``listed`` and
    ``excluded``: the stated terms name the kind so. ``clause``: the words of an exclusion the
    customer marked as unclear. ``passages``: the entry's, or ``None`` where nobody made one."""
    mine = [one for one in passages or () if kind in one["kinds"]]
    said = {one["says"] for one in mine} | ({UNCLEAR} if clause is not None else set())
    words = [{"place": one["place"], "words": one["words"], "says": one["says"]} for one in mine]
    if clause is not None and all(one["words"] != clause for one in mine):
        words.append({"place": "stated with the policy's terms, without its place", "words": clause, "says": UNCLEAR})

    def answer(state: str, why: str) -> dict:
        return {"kind": kind, "answer": state, "why": why, "words": words}

    if excluded and said <= {EXCLUDED}:
        return answer(EXCLUDED, "the terms you stated exclude this kind of cost by name")
    if not listed and not excluded:
        if not mine:
            return answer(NOT_NAMED, "the terms you stated do not list this kind of cost, so nothing of it is counted as paid")
        if said == {EXCLUDED}:
            return answer(EXCLUDED, "the passage you entered excludes it")
        return answer(UNCLEAR, "a passage you entered speaks of it, and the terms you stated do not list it")
    if excluded:
        return answer(UNCLEAR, "the terms you stated exclude this kind of cost, and a passage you entered does not")
    if not said:
        return answer(UNCLEAR, "nobody has entered what this policy says about AI" if passages is None
                      else "whoever looked entered no passage on AI for this kind of cost, and silence is not cover")
    if said == {COVERED}:
        return answer(COVERED, f"{BY_THE_WORDING}; {ASK}")
    if said == {EXCLUDED}:
        return answer(EXCLUDED, "the passage you entered excludes it")
    if said == {UNCLEAR}:
        return answer(UNCLEAR, "you marked the passage as unclear")
    return answer(UNCLEAR, "the passages you entered say different things")


def overall(kinds: Iterable[Mapping]) -> str:
    """One word for a scenario under one policy: unclear as soon as one cost is."""
    said = {one["answer"] for one in kinds}
    return next((word for word in (UNCLEAR, COVERED, EXCLUDED) if word in said), NOT_NAMED)


__all__ = ["ASK", "BY_THE_WORDING", "COVERED", "EXCLUDED", "NOT_NAMED", "ONE_POLICY", "POLICY_KINDS", "REFUSALS", "SCHEMA", "UNCLEAR",
           "overall", "reading", "wording"]
