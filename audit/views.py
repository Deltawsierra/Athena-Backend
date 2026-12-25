from rest_framework.views import APIView
from rest_framework import generics
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from django.http import HttpResponse
from django.template.loader import render_to_string
try:
    from weasyprint import HTML
    WEASYPRINT_AVAILABLE = True
except Exception:  # noqa: BLE001 - a missing wheel and a broken native library both mean "no weasyprint", and the flag below says so
    HTML = None
    WEASYPRINT_AVAILABLE = False

from assurance.inert_export import disposition

from . import unanswered
from .models import AuditLog
from .serializers import AuditLogSerializer
from accounts.permissions import IsAdmin, IsAdminOrAnalyst


class AuditLogPDFView(APIView):
    permission_classes = [IsAuthenticated, IsAdminOrAnalyst]

    def get(self, request):
        logs = AuditLog.objects.all().order_by("-timestamp")
        html_string = render_to_string(
            "audit/audit_log_pdf.html",
            {"logs": logs},
        )
        pdf = HTML(string=html_string).write_pdf()
        response = HttpResponse(pdf, content_type="application/pdf")
        response["Content-Disposition"] = disposition("audit_logs", "pdf", inline=True)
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
