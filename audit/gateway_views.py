"""Whether the gateway blocks, and the press that ends it (:mod:`safety.gateway`)."""

from __future__ import annotations

import logging

from django.db import DatabaseError, transaction
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsAdminOrAnalyst
from safety import gateway
from safety.limit import NOT_IN_FORCE_HEADERS, STOP_WAITS_AT_MOST_SECONDS, not_in_force_body, waiting_at_most

logger = logging.getLogger(__name__)

#: The changes one answer holds, newest first.
SHOWN = 200


class GatewayWatchView(APIView):
    """End blocking: one person, one press, no body and no reason asked. A stop
    (``safety.stops.STOP_ROUTES``)."""

    permission_classes = [IsAdminOrAnalyst]
    parser_classes: list = []  # The body is never read, so none is refused.

    #: What tests/test_a_stop_not_let_in_says_so_in_two_seconds.py reads of a stop route.
    waits_at_most = STOP_WAITS_AT_MOST_SECONDS

    @classmethod
    def as_view(cls, **initkwargs):
        """Never wrapped in a request transaction, which would wait for the write lock before
        the press is in force anywhere."""
        view = transaction.non_atomic_requests(super().as_view(**initkwargs))
        view.waits_at_most = cls.waits_at_most
        return view

    def post(self, request):
        change = gateway.watch_now(request.user)
        try:
            with waiting_at_most(STOP_WAITS_AT_MOST_SECONDS):
                gateway.record(change)
        except DatabaseError as exc:
            gateway.owed()
            logger.error("Blocking was turned off in this process and could not be recorded (%s); it is written again "
                         "until it is", type(exc).__name__)
            return Response(
                {
                    **not_in_force_body(),
                    "mode": gateway.SHADOW,
                    "in_force_here": True,
                    "detail": (
                        "In force in the process that answered, and NOT YET in the others: the database did not let it "
                        "in. It is kept and written as soon as it can be. Send it again to be sure of it."
                    ),
                },
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
                headers=NOT_IN_FORCE_HEADERS,
            )
        return Response(
            {
                "mode": gateway.SHADOW,
                "in_force": True,
                "turned_off_by": change["by_username"],
                "turned_off_at": change["at"],
                "detail": (
                    "This process refuses nothing from now on. Every other one follows within about "
                    f"{gateway.READ_EVERY_SECONDS:g} second. Requests are still judged and recorded."
                ),
            },
            headers={"Cache-Control": "no-store"},
        )


def _change(row) -> dict:
    return {
        "at": row.at, "before": row.before or None, "mode": row.mode, "why": row.why, "said": row.get_why_display(),
        "by": row.by_username or None,
    }


class GatewayModeView(APIView):
    """What the gateway does now, in the process that answers, and every change recorded."""

    permission_classes = [IsAdminOrAnalyst]

    def get(self, request):
        from safety.models import GatewayModeChange

        rows = GatewayModeChange.objects.order_by("-pk")
        changes = [_change(row) for row in rows[:SHOWN]]
        mode = gateway.mode()
        return Response(
            {
                "mode": mode,
                "blocks": mode == gateway.ENFORCING,
                "allowed_by_setting": not gateway.watches_by_setting(),
                # No record of an approval exists yet, so none is ever claimed.
                "approved_by": [],
                "detail": (
                    "Blocking by a setting. No named person approved it." if mode == gateway.ENFORCING
                    else "Watching: what the engine would refuse is recorded and let through."
                ),
                "last_change": changes[0] if changes else None,
                "changes": changes,
                "changes_recorded": rows.count(),
            },
            headers={"Cache-Control": "no-store"},
        )
