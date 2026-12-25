"""The failsafe's audit trail, a page at a time: what ``failsafe:audit`` serves and what the
report of it prints (``audit.views``). One reader, so that the two never page or count it
differently."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from .models import FailsafeAuditEvent

#: The rows one page holds, and the last row a cursor can name (a BigAutoField's last).
PAGE = 200
_LAST_ROW = 2**63 - 1


class Unread(ValueError):
    """A command or a cursor that names nothing: answered 400, never as an empty trail."""


@dataclass(frozen=True)
class Page:
    """Rows newest first. ``total`` is how many the trail has in all, ``newer`` how many come
    before these, and ``next`` the cursor of the page after, or None when these are the last."""

    rows: list
    total: int
    newer: int
    next: str | None


def page(params) -> Page:
    """The page ``params`` asks for: ``command``, one command's trail counted on its own, and
    ``cursor``, a row's place in the order they were written, so that a row written meanwhile
    moves no page. A fixed number of queries."""
    rows = FailsafeAuditEvent.objects.all()
    command = params.get("command")
    if command:
        try:
            rows = rows.filter(command__uuid=uuid.UUID(command))
        except ValueError:
            raise Unread("command is a command's uuid") from None
    total, newer, cursor = rows.count(), 0, params.get("cursor")
    if cursor is not None:
        if not (cursor.isascii() and cursor.isdigit() and len(cursor) <= 19 and int(cursor) <= _LAST_ROW):
            raise Unread("cursor is one a page of this trail gave")
        rows = rows.filter(pk__lt=int(cursor))
        newer = total - rows.count()
    found = list(rows.select_related("command").order_by("-pk")[: PAGE + 1])
    kept = found[:PAGE]
    return Page(rows=kept, total=total, newer=newer, next=str(kept[-1].pk) if len(found) > PAGE else None)
