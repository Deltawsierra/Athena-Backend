from django.urls import path
from .gateway_api import GatewayRecordsView, GatewaySignaturesView, GatewayView, GatewayWatchView
from .views import AuditLogListAPIView, StopTrailPDFView

urlpatterns = [
    path('export-pdf/', StopTrailPDFView.as_view(), name='export_pdf'),
    path('logs/', AuditLogListAPIView.as_view(), name='audit_log_list'),
    # Whether the gateway blocks or only watches, and who turned it on (audit.gateway_record).
    path('gateway/', GatewayView.as_view(), name='gateway'),
    path('gateway/records/', GatewayRecordsView.as_view(), name='gateway-records'),
    path('gateway/records/<uuid:record>/signatures/', GatewaySignaturesView.as_view(), name='gateway-signatures'),
    # A stop: one person turns blocking off.
    path('gateway/watch/', GatewayWatchView.as_view(), name='gateway-watch'),
]

