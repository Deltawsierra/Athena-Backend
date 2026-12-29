"""What a person said should be heard of a deployment.

:func:`say` appends a statement: the whole list of watchers, each with how often. The newest counts,
who said it and when is kept, and none is ever changed. Until one is made nothing is expected, and no
silence is called a gap. It asks for nothing and starts nothing: it only says what a silence means."""

from __future__ import annotations

import re

from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from assurance.incident_scope import person_ref

from .heard import ENGINE, RECORD_KINDS, WATCHERS_AT_MOST
from .models import NAME_CHARS, WatchersExpected

SHORTEST_MINUTES, LONGEST_MINUTES = 5, 31 * 24 * 60
LISTED = 20
#: The name of a watcher that calls. A kind of record and an engine are named otherwise.
CALLS = re.compile(r"[a-z0-9][a-z0-9._-]{0,59}")
_ENGINE = re.compile(r"[^\x00-\x1f\x7f-\x9f]{1,200}")
NAMES = (
    f"a kind of record ({', '.join(RECORD_KINDS)}), {ENGINE} and the name an engine polls under, or the name a watcher "
    "calls with: small letters, digits, dots, hyphens and underscores, 60 at most"
)


def newest(deployment_id: int) -> WatchersExpected | None:
    return WatchersExpected.objects.filter(deployment_id=deployment_id).order_by("-id").first()


def say(deployment, body: object, *, by) -> WatchersExpected:
    """Append what ``by`` says should be heard of ``deployment`` from now on."""
    asked = _read(body)
    now = timezone.now()
    before = newest(deployment.pk)
    since = {(one["watcher"], one["every_minutes"]): one["since"] for one in (before.watchers if before else [])}
    watchers = [
        {"watcher": watcher, "every_minutes": every, "since": since.get((watcher, every), now.isoformat())}
        for watcher, every in asked.items()
    ]
    with transaction.atomic():
        return WatchersExpected.objects.create(
            deployment=deployment, watchers=watchers, said_at=now, said_by_ref=person_ref(by.pk),
            said_by_name=by.get_username(),
        )


def _read(body: object) -> dict[str, int]:
    watchers = body.get("watchers") if isinstance(body, dict) and set(body) == {"watchers"} else None
    if not isinstance(watchers, list) or len(watchers) > WATCHERS_AT_MOST:
        raise ValidationError({"watchers": f"send only this: a list of at most {WATCHERS_AT_MOST}; an empty one expects nothing"})
    asked: dict[str, int] = {}
    for one in watchers:
        if not isinstance(one, dict) or set(one) != {"watcher", "every_minutes"}:
            raise ValidationError({"watchers": "each has a watcher and every_minutes, and nothing else"})
        name, every = one["watcher"], one["every_minutes"]
        if not isinstance(name, str) or not _is_a_name(name):
            raise ValidationError({"watcher": f"it is {NAMES}"})
        if type(every) is not int or not SHORTEST_MINUTES <= every <= LONGEST_MINUTES:
            raise ValidationError({"every_minutes": f"a whole number from {SHORTEST_MINUTES} to {LONGEST_MINUTES}"})
        if name in asked:
            raise ValidationError({"watchers": f"{name} is named twice"})
        asked[name] = every
    return asked


def _is_a_name(name: str) -> bool:
    if name.startswith(ENGINE):
        return len(name) <= NAME_CHARS and _ENGINE.fullmatch(name.removeprefix(ENGINE)) is not None
    return name in RECORD_KINDS or CALLS.fullmatch(name) is not None


def shown(row: WatchersExpected) -> dict:
    return {"watchers": row.watchers, "said_at": row.said_at.isoformat(), "said_by": row.said_by_name}


def listing(deployment) -> dict:
    rows = list(WatchersExpected.objects.filter(deployment_id=deployment.pk).order_by("-id")[: LISTED + 1])
    return {
        "deployment": str(deployment.uuid),
        "expected": shown(rows[0]) if rows else None,
        "earlier": [shown(row) for row in rows[1:LISTED]],
        "earlier_cut": len(rows) > LISTED,
        "note": "" if rows else "Nobody has said which watchers should be heard, so nothing is expected and no silence is a gap.",
    }
