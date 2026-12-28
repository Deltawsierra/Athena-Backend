"""What each route does when the gateway gets no answer, over HTTP (:mod:`audit.gateway_routes`).

    GET  /api/audit/gateway/routes/   every route and method a choice is taken for, what is chosen,
                                      and the delay this gateway added in the last hour
    POST /api/audit/gateway/routes/   choose for one route and method (admin)

The delay and the counts are those of the process that answers, and the answer says so.
"""

from __future__ import annotations

from django.db import transaction
from rest_framework import status
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsAdminOrAnalyst

from . import gateway_routes as gr
from . import unanswered
from .models import GatewayRouteChoice

_FIELDS = {"route", "method", "choice", "why"}
MOST_OF_WHY = 500


def _served(klass: str, row, at) -> dict:
    ended = row is not None and gr.ended(row, at)
    return {
        "operation_class": klass,
        "does": gr.GO_ON if row is None or ended else row.choice,
        "chosen": None if row is None else {
            "choice": row.choice, "why": row.why, "by": row.by_name, "at": row.at,
            "ended_by_a_press_at": at if ended else None},
    }


def page() -> dict:
    rows, at = gr.in_force(), gr.pressed_at()
    read = unanswered.LEDGER.read()
    return {
        "by_default": gr.GO_ON,
        "routes": [
            {"route": name, "method": method, **_served(klass, rows.get((name, method)), at)}
            for (name, method), klass in gr.choosable().items()],
        "always_pass": "Every route with a stop on it and every way to a stop. No choice is taken for one.",
        "added_delay_last_hour": unanswered.LEDGER.last_hour(),
        "counted_by": read["counted_by"],
        "went_on_without_a_decision": read["went_on_without_a_decision"], "held": read["held"],
        "in_force_elsewhere_within_seconds": gr.READ_EVERY_SECONDS_WITH_NONE,
    }


class GatewayRoutesView(APIView):
    permission_classes = [IsAdminOrAnalyst]

    def get(self, request):
        return Response(page(), headers={"Cache-Control": "no-store"})

    def post(self, request):
        if not request.user.is_admin:
            raise PermissionDenied("Choosing what a route does without a decision requires an admin role.")
        body = request.data
        if not isinstance(body, dict) or set(body) != _FIELDS or not all(isinstance(body[name], str) for name in _FIELDS):
            raise ValidationError({"detail": f"A choice is {', '.join(sorted(_FIELDS))}, each a text, and nothing else."})
        name, method, why = body["route"], body["method"].upper(), body["why"].strip()
        if (reason := gr.outside(name)) is not None:
            raise ValidationError({"route": f"No choice is taken for this route: {reason}."})
        if (name, method) not in gr.choosable():
            raise ValidationError({"route": "This service has no such route with this method."})
        if body["choice"] not in gr.CHOICES:
            raise ValidationError({"choice": f"must be one of {', '.join(gr.CHOICES)}."})
        if not 1 <= len(why) <= MOST_OF_WHY:
            raise ValidationError({"why": f"says why, in 1 to {MOST_OF_WHY} characters."})
        GatewayRouteChoice(
            route=name, method=method, choice=body["choice"], why=why, by_ref=f"user:{request.user.pk}",
            by_name=request.user.get_username()[:150]).save()
        transaction.on_commit(gr.load)  # this process at once; each other one with its next read
        return Response(page(), status=status.HTTP_201_CREATED, headers={"Cache-Control": "no-store"})
