"""Why one record took the place of another: a reason from a short fixed list, and words.

Asked for where an obligation is replaced by its next version (:mod:`assurance.legal_api`) and
where one piece of evidence takes another's place (:mod:`assurance.evidence_audit`). A claim
derived again is replaced by nobody's hand: what moved is its reason
(:mod:`assurance.claims`). It is kept on the record that was replaced, beside the link to what
replaced it, and never changed by a later replacement.

A record replaced before a reason was asked for reads :data:`NOT_KEPT`: nothing is guessed for
it. A reason moves no verdict, no decision and no figure, and no stop, withdrawal or revocation
asks for one here.
"""

from __future__ import annotations

from typing import Any

CORRECTED, NEWER, EXPIRED = "corrected", "newer_version", "expired"
SUBJECT_CHANGED, RULE_CHANGED, READING_CHANGED = "subject_changed", "rule_changed", "reading_changed"
OTHER = "other"

#: Every reason, each in the words it is said in.
REASONS: dict[str, str] = {
    CORRECTED: "the one before was wrong or incomplete",
    NEWER: "its source gave out a newer version",
    EXPIRED: "the one before was too old to rest on",
    SUBJECT_CHANGED: "what it is about has changed",
    RULE_CHANGED: "the rule it was judged by has changed",
    READING_CHANGED: "it reads otherwise though nothing on record that it rests on has changed",
    OTHER: "another reason, said in words",
}
#: The reasons a person may give. The last but one is a derivation's alone.
BY_A_PERSON = tuple(reason for reason in REASONS if reason != READING_CHANGED)
NOT_KEPT = "no reason was kept"
WHY_LIMIT = 2000


class ReasonRefused(ValueError):
    """A replacement that does not say why, in the field ``field``."""

    def __init__(self, field: str, detail: str) -> None:
        self.field, self.detail = field, detail
        super().__init__(detail)


def read(reason: object, why: object) -> tuple[str, str]:
    """``(reason, why)`` as a person gave them, or :class:`ReasonRefused`."""
    if not isinstance(reason, str) or reason not in BY_A_PERSON:
        raise ReasonRefused("reason", f"reason says why this takes the other's place, and is one of {', '.join(BY_A_PERSON)}")
    if not isinstance(why, str) or not why.strip() or len(why) > WHY_LIMIT:
        raise ReasonRefused("why", f"why says it in words, in 1 to {WHY_LIMIT} characters")
    return reason, why.strip()


def said(row: Any) -> dict | None:
    """Why ``row`` was replaced, or ``None`` where nothing replaced it."""
    if row.superseded_by_id is None:
        return None
    if row.replaced_reason not in REASONS:
        return {"reason": None, "reason_words": NOT_KEPT, "why": None}
    return {"reason": row.replaced_reason, "reason_words": REASONS[row.replaced_reason], "why": row.replaced_why or None}
