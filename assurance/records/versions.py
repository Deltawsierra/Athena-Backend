"""Writing the next version of a word that may change: one insert, held to the version it was
read against, with why it replaces the one before.

Used by the tables whose rows carry ``version``, ``supersedes``, ``why`` and ``content_digest``.
Nothing here says what a word may be: the module that owns the table does. It is checked with no
transaction open and written by one insert, so that nothing else waits for it.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from django.db import IntegrityError, transaction

from assurance.incident_scope import person_ref

from .refusals import RecordRefused


def digest_of(schema: str, deployment, row, said: dict) -> str:
    """``sha256:`` over ``said``, and over whose word it is, which version and when."""
    from assurance.closure_evidence import canonical_digest

    return canonical_digest({
        "schema": schema, "deployment": str(deployment.uuid), "version": row.version, "supersedes": row.supersedes,
        "why": row.why, "by": [row.by_ref, row.by_name], "at": row.at.isoformat(), **said})


def intact(row, digest: Callable) -> bool:
    """Whether ``row`` is as it was recorded."""
    try:
        return digest(row) == row.content_digest
    except (TypeError, ValueError):
        return False


def append(table, deployment, of: dict, says: dict, *, what: str, why: str, supersedes: object, digest: Callable, by,
           now: datetime):
    """Record the next version of ``what``, the word ``of`` names in ``table``."""
    head = table.objects.filter(deployment_id=deployment.pk, **of).order_by("-version").first()
    if supersedes != (None if head is None else head.content_digest):
        raise RecordRefused(
            "supersedes_not_head", f"nothing is on record of {what} yet, so its first supersedes none" if head is None
            else f"supersedes is the digest of the newest word on {what}, version {head.version}")
    if head is not None and not why:
        raise RecordRefused("reason_missing", f"why says for what reason this replaces version {head.version}")
    row = table(
        deployment=deployment, **of, **says, version=1 if head is None else head.version + 1,
        supersedes=None if head is None else head.content_digest, why=why, by_ref=person_ref(by.pk),
        by_name=by.get_username(), at=now)
    row.content_digest = digest(row)
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("raced", f"another word on {what} was recorded at the same moment: read it first") from None
    return row
