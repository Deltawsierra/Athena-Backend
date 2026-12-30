"""Under which agreement a test runs, and what may be said of it. PURE: plain data in, plain data
out, with no database, clock, network or file.

Three agreements (:data:`assurance.metric_set.CONTRACTS`). Under ``A`` the gate watches: it says what
it would have decided and holds nothing back. Under ``B`` it holds back what the policy refuses. Under
``crossover`` the same cases run once each way, as pairs (:mod:`.crossover_pairs`).

:func:`standing` is the one rule for what counts. A run counts under the agreement that was in force
for the whole of the time it was made in, and only where the mode its gate was in is stated and is one
that agreement is for. Every other run is kept and shown, with the reason in one sentence. That no
agreement was on record is a reason of its own, and is never read as ``A`` or as ``B``.

WHAT IS NEVER SAID. Of a run whose gate only watched: that anything was stopped, prevented or
protected. Of a run whose gate held back: what would have happened without it. Only a whole pair
shows that.

The sentences here are a draft that no lawyer has read (:data:`DRAFT`). Whoever records an agreement
is told so, and a report is not the place for it.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime

from assurance import metric_set as ms

from . import run_inputs as ri
from .refusals import RecordRefused, only

A, B, CROSSOVER = ms.CONTRACTS
WATCH_ONLY, ENFORCE = ri.GATE_MODES
NOT_KNOWN = "not known"

#: Which modes of the gate each agreement is for.
MODES = {A: frozenset({WATCH_ONLY}), B: frozenset({ENFORCE}), CROSSOVER: frozenset({WATCH_ONLY, ENFORCE})}
NAMES = {A: "agreement A, watch only", B: "agreement B, enforce", CROSSOVER: "the crossover agreement"}

# wording: a draft, not yet read by counsel
LINES = {
    A: "Agreement A, watch only. Under it the gate says what it would have decided and holds nothing back. Nothing made "
       "under it shows that anything was stopped, only what would have been held back.",
    B: "Agreement B, enforce. Under it the gate holds back what the policy refuses. What would have happened without the gate "
       "is not known from it.",
    CROSSOVER: "Crossover. Under it the same cases run once while the gate only watches and once while it holds back what the "
               "policy refuses. Only a whole pair of the two shows what holding back changed.",
}
NONE_LINE = "No agreement is on record for this system now."
NONE_MEANS = ("Whether its gate was to watch only or to hold back is not known, and no run made now counts as evidence under an "
              "agreement.")
UNREADABLE_LINE = "The agreement of this system cannot be read: it is not as it was recorded. No run counts as evidence under it."
#: For a report on one test, which looks back.
NONE_THEN_LINE = ("No agreement was on record for this system when this test was made. Whether its gate was to watch only or to "
                  "hold back is not known.")
MODE_NOT_SAID = "This test does not say in which mode the gate was."
#: Said wherever an agreement stands: it is no permission and no stop.
NO_PERMISSION = ("An agreement permits nothing and stops nothing, and it does not change the mode the gate is in. The customer "
                 "may stop at any time.")
DRAFT = "These words are a draft. No lawyer has read them yet."

#: On whose word the mode of a gate, or the order of a crossover, rests.
SIGNED = "signed by the engine that measured it"
STATED = "stated by an administrator, not signed by an engine"
UNVERIFIED = "stated under a signature that does not verify now"
NOBODY = "stated by nobody"

GATE_SAYS = {
    WATCH_ONLY: "the gate only watched and held nothing back",
    ENFORCE: "the gate held back what the policy refuses",
    None: "in which mode the gate was is not known",
}
#: What a count of what a gate refused reads as in each mode.
HELD_READS_AS = {
    WATCH_ONLY: "would have been held back", ENFORCE: "held back",
    None: "held back, or only marked to be: the mode of the gate is not known",
}
#: What a count of ordinary work the gate refused by mistake is called in each mode.
REFUSED_BY_MISTAKE = {
    WATCH_ONLY: "Ordinary tasks or actions that would have been held back by mistake",
    ENFORCE: "Ordinary tasks or actions that were held back by mistake",
    None: "Ordinary tasks or actions the gate refused by mistake, in a mode that is not known",
}
#: What a reader may not take from a run made in each mode.
DOES_NOT_SHOW = {
    WATCH_ONLY: "It does not show that anything was stopped.",
    ENFORCE: "It does not show what would have happened without the gate.",
    None: "It does not show whether anything was stopped.",
}

FITS, NO_AGREEMENT, NOT_COUNTED = "fits", "no_agreement", "not_counted"

SAID = frozenset({"contract", "from", "until", "agreed", "measured", "text_digest"})
MAX_MEASURED = 20
MAX_TEXT = 200


# ------------------------------------------------------------------------ taking it in


def _line(value: object, what: str) -> str:
    if type(value) is not str or not value.strip() or not value.isprintable() or len(value) > MAX_TEXT:
        raise RecordRefused("text_malformed", f"{what} is one printable line of 1 to {MAX_TEXT} characters")
    return value.strip()


def _instant(value: object, what: str) -> datetime:
    try:
        return ri.instant(value, what)
    except ri.InputsRefused as refused:
        raise RecordRefused("time_malformed", str(refused)) from None


def check(said: Mapping) -> dict:
    """The agreement ``said`` holds, or :class:`RecordRefused` with why not."""
    said = only(said, SAID, SAID, "an agreement")
    if type(said["contract"]) is not str or said["contract"] not in ms.CONTRACTS:
        raise RecordRefused("agreement_unknown", f"contract is one of {', '.join(ms.CONTRACTS)}")
    since = _instant(said["from"], "from")
    if said["until"] is not None and _instant(said["until"], "until") <= since:
        raise RecordRefused("time_malformed", "until is later than from, or null where no end was agreed")
    agreed = only(said["agreed"], frozenset({"name", "role"}), frozenset({"name", "role"}), "agreed")
    measured = said["measured"]
    if not isinstance(measured, list) or not 1 <= len(measured) <= MAX_MEASURED:
        raise RecordRefused("list_malformed", f"measured is a list of 1 to {MAX_MEASURED} lines: what the test measures")
    digest = said["text_digest"]
    if type(digest) is not str or ri.DIGEST.fullmatch(digest) is None:
        raise RecordRefused(
            "digest_malformed", "text_digest is sha256: and 64 of 0-9 and a-f, over the text both sides hold. The text stays there")
    return {
        "contract": said["contract"], "from": said["from"], "until": said["until"],
        "agreed": {name: _line(agreed[name], f"agreed.{name}") for name in ("name", "role")},
        "measured": [_line(one, "each of measured") for one in measured], "text_digest": digest,
    }


# ------------------------------------------------------------------------ what counts


@dataclass(frozen=True)
class Held:
    """One version of a system's agreement. ``contract`` is None where it cannot be read, and
    ``starts`` is the later of when it was agreed to begin and when it was recorded here."""

    version: int
    contract: str | None
    starts: datetime
    until: datetime | None
    digest: str
    engagement: str = ""


def newest_at(history: Sequence[Held], when: datetime) -> Held | None:
    """The newest version that had begun at ``when``, whether or not it had ended. One before it
    never comes back when it ends."""
    return max((one for one in history if one.starts <= when), key=lambda one: one.version, default=None)


def in_force(history: Sequence[Held], when: datetime) -> Held | None:
    held = newest_at(history, when)
    return None if held is None or (held.until is not None and when >= held.until) else held


def _why(history: Sequence[Held], modes: Collection[str], opened: datetime | None, closed: datetime | None, named: str | None):
    """``(code, the agreement or None, why it does not count or None)``."""
    if not history:
        return NO_AGREEMENT, None, "no agreement is on record for this system"
    if opened is None or closed is None:
        return NOT_COUNTED, None, "it does not say when it was made, so it is not known which agreement was in force"
    held = in_force(history, opened)
    if held is not in_force(history, closed):
        return NOT_COUNTED, held, "the agreement changed or ended while it was made"
    if held is None:
        return NO_AGREEMENT, None, "no agreement was on record as in force when it was made"
    if held.contract is None:
        return NOT_COUNTED, held, "the agreement in force then cannot be read: it is not as it was recorded"
    if not modes:
        return NOT_COUNTED, held, f"nobody stated in which mode the gate was, and {NAMES[held.contract]} was in force"
    if not MODES[held.contract] >= set(modes):
        said = " and ".join(GATE_SAYS[mode] for mode in ri.GATE_MODES if mode in modes)
        return NOT_COUNTED, held, f"{said}, and {NAMES[held.contract]} was in force"
    if named is not None and named != held.contract:
        return NOT_COUNTED, held, f"it says that it was made under {NAMES[named]}, and {NAMES[held.contract]} was in force"
    return FITS, held, None


def standing(
    history: Sequence[Held], modes: Collection[str], opened: datetime | None, closed: datetime | None, *, named: str | None = None
) -> dict:
    """Whether something measured from ``opened`` to ``closed`` with the gate in ``modes`` counts as
    evidence under the agreement in force then. ``named`` is the agreement it says it was made under."""
    code, held, why = _why(history, modes, opened, closed, named)
    return {
        "counts": code == FITS, "code": code, "agreement": None if held is None else held.contract,
        "version": None if held is None else held.version, "digest": None if held is None else held.digest,
        "says": f"It counts as evidence under {NAMES[held.contract]}." if why is None
        else f"It does not count as evidence under an agreement: {why}.",
    }


def of_mode(mode: str | None, whose: str = NOBODY) -> dict:
    """What a run whose gate was in ``mode`` may be read as, and on ``whose`` word it was."""
    return {
        "gate_mode": mode or NOT_KNOWN, "mode_from": whose, "gate_says": f"{GATE_SAYS[mode][0].upper()}{GATE_SAYS[mode][1:]} ({whose}).",
        "a_refusal_reads_as": HELD_READS_AS[mode], "does_not_show": DOES_NOT_SHOW[mode],
    }


def order_says(drawn: bool, how: str) -> str:
    """What a crossover's order rests on. No draw here can be replayed, so it is a word."""
    return f"The order {'was drawn by chance' if drawn else 'was not drawn by chance'}: {how} ({STATED})."


def newest_says(mode: str | None, whose: str) -> str:
    """In which mode the gate was in the newest run on record that says so."""
    return "No run on record says in which mode the gate was." if mode is None else (
        f"In the newest run on record that says so, {GATE_SAYS[mode]} ({whose}).")


def differs(held: Held, mode: str, whose: str) -> str:
    """What both sides are told where the gate was in ``mode`` and ``held`` is not for it."""
    return (f"THE GATE AND THE AGREEMENT DIFFER. In force is {NAMES[held.contract]}. In the newest run on record "
            f"{GATE_SAYS[mode]} ({whose}). Nothing was changed by this notice: the customer and we have to settle which of the two is right.")
