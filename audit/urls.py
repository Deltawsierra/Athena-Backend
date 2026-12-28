from django.urls import path

from .gateway_api import GatewayRecordsView, GatewaySignaturesView
from .gateway_routes_api import GatewayRoutesView
from .gateway_views import GatewayModeView, GatewayWatchView
from .views import AuditLogListAPIView, GatewayWithoutADecisionView, StopTrailPDFView

urlpatterns = [
    path('export-pdf/', StopTrailPDFView.as_view(), name='export_pdf'),
    path('gateway/', GatewayModeView.as_view(), name='gateway-mode'),
    path('gateway/watch/', GatewayWatchView.as_view(), name='gateway-watch'),
    # The record two people sign to turn blocking on (audit.gateway_record).
    path('gateway/records/', GatewayRecordsView.as_view(), name='gateway-records'),
    path('gateway/records/<uuid:record>/signatures/', GatewaySignaturesView.as_view(), name='gateway-signatures'),
    # What each route does without a decision, chosen beforehand (audit.gateway_routes).
    path('gateway/routes/', GatewayRoutesView.as_view(), name='gateway-routes'),
    path('logs/', AuditLogListAPIView.as_view(), name='audit_log_list'),
    path('gateway/no-answer/', GatewayWithoutADecisionView.as_view(), name='gateway_no_answer'),
]
