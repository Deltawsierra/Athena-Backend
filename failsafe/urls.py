from django.urls import path

from safety.limit import limited

from . import views

app_name = "failsafe"

urlpatterns = [
    # Operator console. A stop made through one of these waits a bounded time for the
    # database (safety.limit).
    path("commands/", limited(views.commands), name="commands"),
    path("commands/<uuid:cmd_uuid>/", views.command_detail, name="command-detail"),
    path("commands/<uuid:cmd_uuid>/signatures/", limited(views.submit_signature), name="submit-signature"),
    path("commands/<uuid:cmd_uuid>/cancel/", limited(views.cancel_command), name="cancel-command"),
    path("state/", views.state, name="state"),
    path("audit/", views.audit, name="audit"),
    # Engine poll (poll-token auth, not operator JWT)
    path("pending/", views.pending, name="pending"),
]
