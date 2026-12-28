"""A reverse of a migration that made one of these tables drops every row recorded in it."""

from __future__ import annotations

from django.db.models.signals import pre_migrate
from django.dispatch import receiver

APP = "assurance"
TABLES = ("AdvisoryCopy", "OwnedList", "AdvisoryReading", "SecretsFound", "FixPromise", "PromiseLook")


@receiver(pre_migrate, dispatch_uid="assurance_refuse_a_reverse_that_drops_an_advisory_record")
def refuse_a_reverse_that_drops_an_advisory_record(sender, plan=None, using="default", **kwargs):
    """Refuse a plan that unapplies the migration that made one of these tables while a row
    is on record. A row is append-only and cannot be written again from here.

    The migration is known by what it makes, and not by its name. Django commits each step
    of a reverse on its own, so the whole plan is read on ``pre_migrate``, before anything is
    touched. With no row recorded the reverse is allowed."""
    if getattr(sender, "name", None) != APP or not plan:
        return
    dropped = {
        getattr(operation, "name", "")
        for migration, backwards in plan
        if backwards and migration.app_label == APP
        for operation in migration.operations
        if type(operation).__name__ == "CreateModel"
    }
    from django.db.migrations.exceptions import IrreversibleError

    from . import models

    recorded = sum(getattr(models, name).objects.using(using).count() for name in TABLES if name in dropped)
    if recorded:
        raise IrreversibleError(
            f"the reverse drops advisory records on record (lists, copies, readings, secrets found, promises): {recorded} recorded "
            f"row{'' if recorded == 1 else 's'} that cannot be made again from here. This is refused before anything "
            "is unapplied, so the database stays where it is. To go back, restore a backup made before the upgrade."
        )
