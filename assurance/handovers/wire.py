"""What the other side of a pair fetches from here, and nothing else does.

``GET /api/handovers/out/?pair=&after=`` gives the documents of that pair a person said yes to.
``X-Handover-Key`` holds the key of that pair (``mythos_core.handover.wire_key``), which opens this pair
and no other route of this service. A wrong key, a pair nobody knows and one that is closed are
answered alike. This side has no signed scan results, so it has no route for one.

The stop is asked first. Stopped, or not known: the list is empty, which says "gives nothing out now"
and not why. That a document was fetched is written before it leaves."""

from __future__ import annotations

from mythos_core import handover as ho
from rest_framework.response import Response
from rest_framework.views import APIView

from assurance.models import Deployment
from safety.throttling import StopExemptAnonRateThrottle

from . import gate, pairs, steps
from .fetch import KEY_HEADER
from .rooms import in_a_room


def _opened(request) -> tuple[Deployment, pairs.Pair] | None:
    """The pair the caller's key opens, with its deployment."""
    try:
        pair = pairs.load().by_number.get(request.query_params.get("pair", ""))
    except pairs.PairsNotRead:
        return None
    if pair is None or pair.closed or not ho.opens(request.headers.get(KEY_HEADER), pair.line):
        return None
    found = Deployment.objects.select_related("engagement").filter(uuid=pair.deployment).first()
    return None if found is None else (found, pair)


class WrongKeyThrottle(StopExemptAnonRateThrottle):
    """Guesses at a key are counted by their address. Whoever shows the right one is not."""

    def allow_request(self, request, view):
        return view.opened is not None or super().allow_request(request, view)


class OutView(APIView):
    authentication_classes = ()
    permission_classes = ()
    throttle_classes = (WrongKeyThrottle,)
    opened: tuple[Deployment, pairs.Pair] | None = None
    dispatch = in_a_room(APIView.dispatch)

    def check_throttles(self, request):
        self.opened = _opened(request)
        super().check_throttles(request)

    def get(self, request):
        if self.opened is None:
            return Response({"detail": "there is no such handover"}, status=404)
        after = request.query_params.get("after", "0")
        if not (after.isascii() and after.isdigit() and len(after) <= 18):
            return Response({"detail": "after is the number of a row"}, status=400)
        deployment, pair = self.opened
        given, more = steps.give_out(deployment, pair, gate.ask(deployment.pk), int(after))
        return Response({"handovers": given, "more": more}, headers={"Cache-Control": "no-store"})
