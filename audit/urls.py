from django.urls import path
from .views import AuditLogPDFView, AuditLogListAPIView, GatewayWithoutADecisionView

urlpatterns = [
    path('export-pdf/', AuditLogPDFView.as_view(), name='export_pdf'),
    path('logs/', AuditLogListAPIView.as_view(), name='audit_log_list'),
    path('gateway/no-answer/', GatewayWithoutADecisionView.as_view(), name='gateway_no_answer'),
]

