from django.apps import AppConfig


class HandoversConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "assurance.handovers"
    label = "handovers"
    verbose_name = "Handovers"

    def ready(self):
        # A reverse that would drop what happened to a handover is refused before anything is
        # unapplied. It listens to the migrate command alone.
        from . import signals  # noqa: F401
