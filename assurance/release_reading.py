"""The release decision, read for a document that sets it beside something else.

:func:`release_decision` is all there is: the decision as :func:`assurance.decision.decision_support`
works it out now, and its words. It writes nothing, takes no lock and moves nothing. The records an
assessment is read from (:mod:`assurance.records`) name none of the decision's own code, and
:mod:`assurance.records.workflow_packages` reads it through here and through nothing else, so what
that package can do with a decision is what stands in this file.
"""

from __future__ import annotations


def release_decision(deployment) -> tuple[str | None, str | None]:
    """The state and how it is read, or two ``None`` where nothing was decided yet."""
    from .decision import decision_support

    state = decision_support(deployment)["decision"]
    return (None, None) if state is None else (str(state), str(deployment.Decision(state).label))
