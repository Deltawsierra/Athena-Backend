from django.http import HttpResponse
from django.template.loader import render_to_string
from django.utils import timezone
from rest_framework import generics, status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

try:
    from weasyprint import HTML
    WEASYPRINT_AVAILABLE = True
except Exception:  # noqa: BLE001 - a missing wheel and a broken native library both mean "no weasyprint", and the flag below says so
    HTML = None
    WEASYPRINT_AVAILABLE = False

from accounts.permissions import IsAdmin, IsAdminOrAnalyst
from assurance.inert_export import disposition

from . import unanswered
from .models import AuditLog
from .serializers import AuditLogSerializer

#: What of a row's detail the report prints beside it, and what it says before each.
_NOTES = (("key_id", "signed with the key "), ("why", ""), ("reason", ""), ("superseded_by", "superseded by "))
_MOST_OF_A_NOTE = 300


def _line(event):
    """One row of the trail as the report prints it. A name that is not known is said to be
    that: the row of an account removed before names were kept has none."""
    detail = event.detail if isinstance(event.detail, dict) else {}
    notes = [f"{said}{detail[key]}"[:_MOST_OF_A_NOTE] for key, said in _NOTES if isinstance(detail.get(key), str)]
    by = detail.get("by") if isinstance(detail.get("by"), str) else None
    return {
        "at": event.timestamp,
        "event": event.get_event_display(),
        "command": event.command,
        "by": event.actor_name or by or "not recorded",
        "from": detail.get("ip_address") or "",
        "notes": "; ".join(notes),
    }


class StopTrailPDFView(APIView):
    """One page of the stop trail as a PDF: what was done to stop and start an engine, and by
    whom (``failsafe.trail``). It takes the ``command`` and ``cursor`` the trail's own route
    takes, and says which rows of how many it prints. A page is bounded, because drawing one
    uses the processor a stop needs too.

    This printed ``AuditLog`` under the title "Cybersecurity Audit Logs". No code writes that
    table, so the document said that nothing had happened."""

    permission_classes = [IsAuthenticated, IsAdminOrAnalyst]

    def get(self, request):
        from failsafe import trail

        if HTML is None:
            return Response(
                {"detail": "No PDF can be drawn here: the library that draws one is not installed. "
                           "The same rows are at /api/failsafe/audit/."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        try:
            page = trail.page(request.query_params)
        except trail.Unread as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        html_string = render_to_string("audit/stop_trail_pdf.html", {
            "lines": [_line(event) for event in page.rows],
            "first": page.newer + 1, "last": page.newer + len(page.rows), "total": page.total, "next": page.next,
            "one_command": request.query_params.get("command"), "printed_at": timezone.now(),
        })
        response = HttpResponse(HTML(string=html_string).write_pdf(), content_type="application/pdf")
        response["Content-Disposition"] = disposition("stop_trail", "pdf", inline=True)
        return response


class AuditLogListAPIView(generics.ListAPIView):
    queryset = AuditLog.objects.all().order_by("-timestamp")
    serializer_class = AuditLogSerializer
    permission_classes = [IsAuthenticated, IsAdmin]


class GatewayWithoutADecisionView(APIView):
    """How many requests the gateway let go on without a decision of the engine, by the hour,
    the reason and the kind of request, how many of them would have waited, and what asking
    the engine adds to a request (``audit.unanswered``). A read of this process's own counts:
    it holds nothing, and it says that each worker counts for itself."""

    permission_classes = [IsAuthenticated, IsAdmin]

    def get(self, request):
        return Response(unanswered.LEDGER.read())
