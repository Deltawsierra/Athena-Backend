"""The engine's question while a run goes on: the newest signed set of its launch.

``GET /api/pentest/engine/scan-permissions/<launch id>/?since=<revision>``, with the engine's own credential in
``X-Failsafe-Poll-Token``, the one its poll carries. 200 ``{"set": <envelope>}`` where there is a newer one, 304
where there is none, and both only after the rows were read. What cannot be read is a 503: the engine takes
that for no answer, and after a minute of them turns off what ships off.

Something turned off since the last set is signed into the next one here (:func:`~.signing.renewed`), so a
change needs nobody to pass it on. It names the launch it is asked for and nothing it did not send already.

It is no stop and stands in no stop's way: a stop goes to the engine by itself, on a route and a connection of
its own, and none of them reads these rows. The question is not counted against the engine; a guess at the
credential is.
"""

from __future__ import annotations

import logging

from django.db import DatabaseError
from rest_framework.response import Response
from rest_framework.views import APIView

from failsafe.views import poll_token_ok
from safety.throttling import StopExemptAnonRateThrottle

from . import sign_in, signing

logger = logging.getLogger(__name__)


class GuessThrottle(StopExemptAnonRateThrottle):
    """Guesses at the credential are counted by their address. Whoever shows the right one is not."""

    def allow_request(self, request, view):
        return poll_token_ok(request) or super().allow_request(request, view)


class NewestSetView(APIView):
    authentication_classes = ()
    permission_classes = ()
    throttle_classes = (GuessThrottle,)

    def get(self, request, launch_id):
        if not poll_token_ok(request):
            return Response({"detail": "poll token required"}, status=401)
        since = request.query_params.get("since", "0")
        if not (since.isascii() and since.isdigit() and len(since) <= 16):
            return Response({"detail": "since is the number of a revision"}, status=400)
        try:
            row = signing.newest(launch_id)
            if row is None:
                return Response({"detail": "no set was signed for this launch"}, status=404)
            row = signing.renewed(row)
        except (DatabaseError, signing.NoKey, ValueError, LookupError, TypeError):
            logger.exception("the permissions of a launch could not be read for the engine")
            return Response({"detail": "what this launch may do could not be read"}, status=503)
        sign_in.end_those_over()
        if row.revision <= int(since):
            return Response(status=304, headers={"Cache-Control": "no-store"})
        return Response({"set": row.envelope}, headers={"Cache-Control": "no-store"})
