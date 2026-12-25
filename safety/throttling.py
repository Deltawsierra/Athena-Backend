"""The project's default throttles, which never refuse or count a stop.

DRF's anonymous (30/min per address) and per-user (300/min) throttles applied to
every view, stops included. A user flooded past their rate got 429 on a pause, a
revoke or a stand-down (#310). The engines' poll of ``/api/failsafe/pending/``
is anonymous, and the engines poll every 2 s, which is exactly 30/min: one extra
poll, or a second engine behind the same address, got 429 with Retry-After 60,
and every pause, stand-down and terminate waited behind it.

A stop (:func:`safety.stops.is_stop`) is allowed before the rate is looked at,
so it is never refused and never recorded: a flood cannot exhaust a stop, and a
stop does not spend the caller's budget. The same holds for a token refresh
whose refresh token verifies, for an account that exists and is active, and
has not been spent by an earlier refresh, which is how an operator signed in to
this project's frontend stays signed in. A poll without the poll token is not a
stop, so it keeps the anonymous throttle and the token cannot be guessed at
speed; nor is a request on a stop route that is not a stop (a draft of a
resume, a cancel of a pause, a promotion, a body that is not in the canonical
form), so it spends the caller's budget like any other.

A throttle lets a stop through only if StopsPass's allow_request is the first
one it calls: a subclass that overrides allow_request before it never asks.
The test module checks every exempt view's throttles for exactly that, and
drives every stop through the whole stack with every throttle refusing.

The judgement is made once per request and kept on it: the gateway has usually
made it already.
"""

from __future__ import annotations

from rest_framework.throttling import AnonRateThrottle, UserRateThrottle

from . import work_limits
from .stops import is_stop


class StopsPass:
    """Mixin for a DRF throttle: a stop passes, uncounted."""

    def allow_request(self, request, view):
        if is_stop(getattr(request, "_request", request)):
            return True
        return super().allow_request(request, view)


class StopExemptAnonRateThrottle(StopsPass, AnonRateThrottle):
    pass


class CountsCostlyWork:
    """Mixin for the per-user throttle: a request that may go on takes the price of its work
    from the operator's allowance, if the operator set one (:mod:`safety.work_limits`). It is
    asked after :class:`StopsPass`, so of no stop, and after the rate, so of nothing the rate
    refused; and a view's throttles run once its caller is known and may ask it."""

    def allow_request(self, request, view):
        if not super().allow_request(request, view):
            return False
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            plain = getattr(request, "_request", request)
            work_limits.take(request, work_limits.action_of(plain), user)
        return True


class StopExemptUserRateThrottle(StopsPass, CountsCostlyWork, UserRateThrottle):
    pass
