from django.urls import path
from .views import AuditLogListAPIView, StopTrailPDFView

urlpatterns = [
    path('export-pdf/', StopTrailPDFView.as_view(), name='export_pdf'),
    path('logs/', AuditLogListAPIView.as_view(), name='audit_log_list'),
]

