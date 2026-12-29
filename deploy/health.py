"""Whether this service could take a stop now. For the container's health check.

``GET /api/health/`` answers whatever is down, so by itself it would call a service healthy that
cannot write a pause. ``GET /api/health/ready/`` asks more than is wanted here: it says 503 while an
engine is away, and a stop is still taken then. So this reads the second, whatever its status, and
looks at :data:`A_STOP_NEEDS` alone: the database, where a pause and its signatures are rows, and
Mythos-Core, which judges the signatures. Both readings are bounded and kept for a second there, so a
check costs one small read of the database.

It says no when nothing answers in four seconds and when one of the two is not ``ok``. An engine that
is away is not asked about. It follows no redirect and reads no proxy (``safety/outbound.py``). It
sends no stop, so it does not show that one is carried out, and a database that can be read and not
written reads ``ok``.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# Run as a program, it finds this service's own code beside its folder.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from safety import outbound

WHERE = "http://127.0.0.1:8000/api/health/ready/"
WITHIN_SECONDS = 4.0
A_STOP_NEEDS = ("the database", "Mythos-Core")


def _asked_as() -> str:
    """A name this service answers to: the first of ``DJANGO_ALLOWED_HOSTS``."""
    first = os.environ.get("DJANGO_ALLOWED_HOSTS", "").split(",")[0].strip().lstrip(".")
    return first if first and first != "*" else "localhost"


def why_not(where: str = WHERE) -> str | None:
    """Why a stop could not be taken, or None when it could."""
    # Said as the proxy in front says it: plain HTTP is answered with a redirect to HTTPS.
    told = {"Host": _asked_as(), "X-Forwarded-Proto": "https"}
    try:
        answer = outbound.get(where, headers=told, timeout=WITHIN_SECONDS, total=WITHIN_SECONDS)
        read = json.loads(answer.text)["dependencies"]
        for name in A_STOP_NEEDS:
            if read[name]["status"] != "ok":
                return f"{name} is {read[name]['status']}"
    except Exception as exc:  # noqa: BLE001 - whatever it is, a stop is not known to be taken
        return f"the service did not answer as it should ({type(exc).__name__})"
    return None


if __name__ == "__main__":
    reason = why_not()
    print(reason or "a stop could be taken")
    sys.exit(1 if reason else 0)
