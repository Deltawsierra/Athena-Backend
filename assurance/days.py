"""Which day it is depends on where one is: when it is January 1 in Tokyo, it is still December 31 in New York.

Every moment is recorded in UTC. A DAY that a person states is that person's own, and their zone is seldom known. So a day is
read in favor of whoever states it, and never against:

* what somebody reports of a day (a loss, a promise, a copy that was read) counts once that day has begun anywhere:
  :func:`furthest`;
* what somebody owes by a day is late once that day is over everywhere: :func:`latest`;
* what has to be done before a day begins (a forecast) has to be done before it begins anywhere: :func:`furthest` again."""

from datetime import date, datetime, timedelta, timezone

from django.utils import timezone as clock

FIRST = timezone(timedelta(hours=14))
LAST = timezone(timedelta(hours=-12))


def furthest(now: datetime | None = None) -> date:
    """The newest day that has begun somewhere."""
    return (now or clock.now()).astimezone(FIRST).date()


def latest(now: datetime | None = None) -> date:
    """The oldest day that is not over everywhere."""
    return (now or clock.now()).astimezone(LAST).date()
