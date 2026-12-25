from django.apps import AppConfig


class ClaimsFileConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "claimsfile"
    verbose_name = "Claims files"

    def ready(self):
        # A reverse that would drop a recorded version is refused before anything is
        # unapplied. It listens to the migrate command alone.
        from . import signals  # noqa: F401
