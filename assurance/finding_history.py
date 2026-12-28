"""Who changed a finding's status, from what to what, and when.

``Finding.status`` is rewritten in place, so the record could say that a finding was called a
false alarm and not who said so, or on which day. Now every save that moves it writes one
:class:`~assurance.models.FindingStatusChange` in the save's own transaction
(:meth:`Finding.save` asks :func:`moving` before it writes, and :func:`note` after). A save
that leaves the status as it was reads one column and writes nothing, and one that names its
fields and not the status, as every ingest does, reads nothing either.

WHO. The person or the machine rule the caller said it is acting for (:func:`changed_by`,
:func:`changed_by_rule`): the API's signed-in person, the admin site's, and the rule that
opens and closes a finding by itself. A save outside both, a shell's, names nobody, and
reads so. Nobody is ever guessed from the finding's owner.

A finding whose status moved before these rows were kept has none, and none is invented: it
reads as not recorded.

Not on a stop's path: no stop changes a finding's status. A person is named as text
(``user:<id>``) and never by a key, so removing an operator, which is a stop, runs nothing
here.
"""

from __future__ import annotations

import contextlib
import contextvars

#: Whom a status change on this context is written down to: ``(person_ref, rule)``.
_BY: contextvars.ContextVar = contextvars.ContextVar("assurance_finding_changed_by", default=("", ""))


@contextlib.contextmanager
def _by(person_ref: str, rule: str):
    token = _BY.set((person_ref, rule))
    try:
        yield
    finally:
        _BY.reset(token)


def changed_by(person):
    """While this runs, a finding's status change on this context is ``person``'s."""
    from .incident_scope import person_ref

    return _by(person_ref(getattr(person, "pk", None)), "")


def changed_by_rule(rule: str):
    """While this runs, a finding's status change on this context is the machine's own, made
    by ``rule``."""
    return _by("", rule)


def moving(finding, update_fields=None) -> str | None:
    """The status a save of ``finding`` moves it from, or None where the save leaves it. A
    finding made in any status but open moves from ``""``."""
    from .models import Finding

    if update_fields is not None and "status" not in set(update_fields):
        return None
    if finding._state.adding:
        return "" if finding.status != Finding.Status.OPEN else None
    stored = Finding.objects.filter(pk=finding.pk).values_list("status", flat=True).first()
    return None if stored is None or stored == finding.status else stored


def note(finding, moved_from: str):
    """Write down that ``finding`` moved from ``moved_from`` to the status it has now. Runs in
    the transaction the save made it in."""
    from .models import FindingStatusChange

    person_ref, rule = _BY.get()
    return FindingStatusChange.objects.create(
        finding=finding, from_status=moved_from, to_status=finding.status, changed_by_ref=person_ref, rule=rule)
