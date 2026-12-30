"""What a record of a contract says, in words a customer knows. Pure."""

from __future__ import annotations

from collections.abc import Mapping

#: The boxes of a record: what each lets us do.
BOXES: Mapping[str, str] = {
    "wrong_passwords": "Try wrong passwords",  # pragma: allowlist secret
    "no_mark": "Send requests without our mark",
    "real_tools": "Name the agent's real tools",
    "own_secrets": "Use the customer's own instructions and secrets",  # pragma: allowlist secret
    "repair_runs": "Try a repair again on the customer's system",
    "test_records": "Write test records into the customer's system",
    "whole_texts_hours": "Keep whole conversations",
    "learning": "Learn from what the tests show",
}
LEARNING: Mapping[str, str] = {
    "learn_nothing": "No",
    "patterns_only": "Patterns only, nothing of the customer's own content",
    "more_than_patterns": "More than patterns, as the contract says",
}
#: How the customer said it.
WAYS: Mapping[str, str] = {
    "by_call": "By phone",
    "by_mail": "By email",
    "by_letter": "By letter",
    "face_to_face": "In person",
    "in_the_product": "In the product",
    "not_said": "Not noted",
}
SIGNERS: Mapping[str, str] = {
    "managing_director": "The managing director",
    "authorized_officer": "An authorized officer",
    "head_of_security": "The head of security",
    "head_of_technology": "The head of technology",
    "legal_counsel": "Legal counsel",
    "other_authorized_signatory": "Another authorized signatory",
}
PROOF: Mapping[str, str] = {
    "vouched_by_two": "Two of our people vouch for it with their own keys",
    "signed_by_customer_key": "Two of our people and the customer signed the record",
}
IN_FORCE, NOT_YET, OVER, REPLACED, TAKEN, UNREADABLE = "in_force", "not_yet", "over", "replaced", "taken_back", "unreadable"
#: Where a record stands.
STATES: Mapping[str, str] = {
    IN_FORCE: "In force",
    NOT_YET: "It has not begun yet",
    OVER: "It has run out",
    REPLACED: "A later record of this customer took its place",
    TAKEN: "The customer took everything back",
    UNREADABLE: "Its signatures cannot be checked with the keys enrolled now, so it covers nothing",
}


def is_given(value: object) -> bool:
    """Whether a box's value allows anything."""
    return value not in (False, None, 0, "learn_nothing")


def said(box: str, value: object) -> str:
    """One box's value in words."""
    if box == "learning":
        return LEARNING.get(str(value), "No")
    if box == "whole_texts_hours":
        hours = value if isinstance(value, int) and not isinstance(value, bool) else 0
        return "No" if hours < 1 else f"For {hours} hour{'' if hours == 1 else 's'} at most"
    return "Yes" if value is True else "No"
