"""The release decision, read for a document that sets it beside something else.

:func:`release_decision` is all there is: the decision that :func:`assurance.decision.decision_support`
serves, worked out now from the same parts by the same function, and its words. It writes nothing,
takes no lock and moves nothing. It opens no transaction either: that one begins with the write lock
of an SQLite database, which a stop needs. Whether its reads share one moment is its caller's to say
(:mod:`assurance.one_moment`).

The records an assessment is read from (:mod:`assurance.records`) name none of the decision's own
code, and :mod:`assurance.records.workflow_packages` reads it through here and through nothing else,
so what that package can do with a decision is what stands in this file.
"""

from __future__ import annotations


def release_decision(deployment) -> tuple[str | None, str | None]:
    """The state and how it is read, or two ``None`` where nothing was decided yet."""
    from .decision import compute_decision, read_decision_parts
    from .revision import published_decision

    # The parts first, as decision_support reads them: a pause made meanwhile is then the one that is read.
    parts, row = read_decision_parts(deployment), published_decision(deployment.pk)
    paused = row is not None and row[0] == deployment.Decision.PAUSED
    state = compute_decision(deployment, paused=paused, parts=parts)
    return (None, None) if state is None else (str(state), str(deployment.Decision(state).label))
