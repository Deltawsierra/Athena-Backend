"""What the settings of this service hold for the handovers. Their last lines call :func:`wire`.

The settings are read before a stop can be answered, so nothing is imported here but ``os``, and
nothing is opened: the operator's file is read by the request that needs it
(:mod:`assurance.handovers.pairs`)."""

import os

#: The variable that names the operator's file of pairs. Without it nothing is handed over.
PAIRS = "HANDOVER_PAIRS_FILE"


def wire(scope: dict) -> None:
    """Put what the handovers need into ``scope``, the settings' own names."""
    scope[PAIRS] = os.environ.get(PAIRS, "")
    app = "assurance.handovers"
    if app not in scope["INSTALLED_APPS"]:
        scope["INSTALLED_APPS"] = [*scope["INSTALLED_APPS"], app]
