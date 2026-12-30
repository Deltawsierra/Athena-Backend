"""How a record is refused: by a code, with a sentence, and with nothing recorded."""

from __future__ import annotations

#: The refusals that are not the body's own fault, and what each is answered with. Every
#: other code is a 400.
STATUS = {
    **dict.fromkeys(
        (
            "template_not_set", "template_version_not_current", "supersedes_not_head",
            "nothing_changed", "raced", "answers_are_computed", "list_superseded", "list_unreadable", "already_recorded",
            "already_agreed", "agreed_by_the_writer", "agreed_by_the_repairer", "nothing_claimed",
            "not_what_was_read", "gates_not_open", "record_does_not_show_it", "closure_incomplete", "nothing_to_accept",
            "nothing_owed", "evidence_not_admitted", "evidence_of_another_step", "yes_missing", "nothing_on_record",
            "package_unreadable",
        ),
        409,
    ),
    **dict.fromkeys(("body_too_large", "report_too_large", "report_too_many", "report_too_deep"), 413),
    "too_many_packages": 429,
    "took_too_long": 503,
    "keyring_unavailable": 503,
}


class RecordRefused(ValueError):
    """A record refused, with nothing recorded, and why."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.status = STATUS.get(code, 400)


def only(body: object, allowed: frozenset, required: frozenset, what: str) -> dict:
    """``body`` where it is one object with every field of ``required`` and none but those
    of ``allowed``."""
    if not isinstance(body, dict):
        raise RecordRefused("malformed", f"{what} is posted as one object")
    unknown = sorted(str(name)[:60] for name in body if name not in allowed)
    if unknown:
        raise RecordRefused(
            "field_unrecognised", f"{what} takes {', '.join(sorted(allowed))}; not {', '.join(unknown[:5])}")
    missing = sorted(required - set(body))
    if missing:
        raise RecordRefused("field_missing", f"{what} needs {', '.join(missing)}")
    return body
