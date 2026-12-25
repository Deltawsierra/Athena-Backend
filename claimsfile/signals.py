"""A reverse of this app's first migration drops every recorded claims-file version."""

from django.db.models.signals import pre_migrate
from django.dispatch import receiver

APP = "claimsfile"
FIRST_MIGRATION = "0001_initial"


@receiver(pre_migrate, dispatch_uid="claimsfile_refuse_a_reverse_that_drops_a_recorded_version")
def refuse_a_reverse_that_drops_a_recorded_version(sender, plan=None, using="default", **kwargs):
    """Refuse a plan that unapplies this app's first migration while any version is recorded.

    That step drops the table, and the record is append-only: a signed version that left it
    cannot be written again from here. Django unapplies one migration at a time and commits
    each, so a refusal inside the step would come after the steps before it. This reads the
    whole plan on ``pre_migrate``, before anything is touched, for a reverse of this app and
    for one of ``assurance`` that takes this app with it. With no version recorded the
    reverse is allowed. The migration executor called by itself sends no such signal."""
    if getattr(sender, "name", None) != APP or not plan:
        return
    if not any(
        backwards and (migration.app_label, migration.name) == (APP, FIRST_MIGRATION) for migration, backwards in plan
    ):
        return
    from django.db.migrations.exceptions import IrreversibleError

    from .models import ClaimsFileVersion

    recorded = ClaimsFileVersion.objects.using(using).count()
    if recorded:
        raise IrreversibleError(
            f"{APP}.{FIRST_MIGRATION} cannot be reversed while a claims file is on record. The reverse drops the "
            f"table, and {recorded} recorded version{'' if recorded == 1 else 's'} with it; a signed version cannot "
            "be made again from here. This is refused before anything is unapplied, so the database stays where "
            "it is. To go back, restore a backup made before the upgrade."
        )
