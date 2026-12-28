from django.urls import path
from .gateway_views import GatewayModeView, GatewayWatchView
from .views import AuditLogListAPIView, GatewayWithoutADecisionView, StopTrailPDFView

urlpatterns = [
    path('export-pdf/', StopTrailPDFView.as_view(), name='export_pdf'),
    path('gateway/', GatewayModeView.as_view(), name='gateway-mode'),
    path('gateway/watch/', GatewayWatchView.as_view(), name='gateway-watch'),
    path('logs/', AuditLogListAPIView.as_view(), name='audit_log_list'),
    path('gateway/no-answer/', GatewayWithoutADecisionView.as_view(), name='gateway_no_answer'),
]

