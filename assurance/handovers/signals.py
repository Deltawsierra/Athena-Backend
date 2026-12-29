"""Refuse a reverse of this app's migrations that would drop what happened to a handover."""

from django.db.models.signals import pre_migrate
from django.dispatch import receiver

APP = "handovers"
#: Each migration that adds tables of what happened, and those tables.
TABLES = {
    "0001_initial": ("Row", "Refusal", "KeptResult"),
    "0002_what_a_try_showed": ("Piece", "Allowed", "LessonNote"),
}


@receiver(pre_migrate, dispatch_uid="handovers_refuse_a_reverse_that_drops_a_row")
def refuse_a_reverse_that_drops_a_row(sender, plan=None, using="default", **kwargs):
    """Refuse a plan that unapplies one of these migrations while a row is on record: that step drops the
    tables, and a row of what was handed over cannot be written again. Read on ``pre_migrate``, from the
    whole plan, before anything is touched. With nothing recorded the reverse is allowed."""
    if getattr(sender, "name", None) != "assurance.handovers":
        return
    undone = [
        migration.name for migration, backwards in plan or ()
        if backwards and migration.app_label == APP and migration.name in TABLES
    ]
    if not undone:
        return
    from django.apps import apps
    from django.db.migrations.exceptions import IrreversibleError

    for name in undone:
        recorded = sum(apps.get_model(APP, table).objects.using(using).count() for table in TABLES[name])
        if recorded:
            raise IrreversibleError(
                f"{APP}.{name} cannot be reversed while a handover is on record: it drops the tables, and "
                f"{recorded} recorded row{'' if recorded == 1 else 's'} with them. This is refused before anything is "
                "unapplied, so the database stays where it is. To go back, restore a backup made before the upgrade."
            )
