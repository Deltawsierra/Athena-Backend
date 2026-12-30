"""The agreement a system is tested under, for the first lines of a decision, a report and an evidence
file. What it is and what counts under it is :mod:`assurance.records.agreements`.

Nothing here raises: whatever it stands in front of is given all the same, and says that the agreement
could not be read. The records are loaded by the call that needs them, so a fault in them costs these
lines and nothing else. No decision is moved by any of it, and no stop reads it or waits for it.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

COULD_NOT = "It could not be read which agreement this system is tested under. None is to be assumed."


def of(deployment) -> dict:
    """Which agreement holds for ``deployment`` now, its fixed words, and whether the gate's mode fits."""
    try:
        from .records.agreement_page import present

        return {"known": True, **present(deployment)}
    except Exception:  # noqa: BLE001 - what it stands beside is answered all the same, and this says that it could not be read
        logging.getLogger(__name__).exception("the agreement of a system could not be read")
        return {"known": False, "contract": None, "differs": None, "warning": None, "lines": [COULD_NOT]}


def lines_of_scan(scan) -> list[str]:
    """The first lines of the report on ``scan``: the agreement in force when it was made."""
    try:
        from .ingest import existing_deployment_for_scan
        from .records.agreement_page import lines_at

        return lines_at(existing_deployment_for_scan(scan), scan.created_at)
    except Exception:  # noqa: BLE001 - the report is made all the same, and says that it could not be read
        logging.getLogger(__name__).exception("the agreement scan %s was made under could not be read", getattr(scan, "uuid", "unknown"))
        return [COULD_NOT]


def lines_of_many(deployments: Iterable) -> list[str]:
    """One line for each system, for the head of an evidence file."""
    return [f"{one.name}: {' '.join(of(one)['lines'])}" for one in deployments]
