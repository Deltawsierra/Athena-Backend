from django.conf import settings
from django.db import migrations, models


def keep_the_names(apps, _schema_editor):
    """The name of each row's account, where that is still there. One statement: the name of
    an account removed before this ran is not known any more, and stays empty."""
    people = apps.get_model(settings.AUTH_USER_MODEL).objects.filter(pk=models.OuterRef("actor_id"))
    apps.get_model("failsafe", "FailsafeAuditEvent").objects.filter(actor__isnull=False, actor_name="").update(
        actor_name=models.Subquery(people.values("username")[:1])
    )


class Migration(migrations.Migration):

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ("failsafe", "0007_a_stop_marks_signed_instant"),
    ]

    operations = [
        migrations.AddField(
            model_name="failsafeauditevent",
            name="actor_name",
            field=models.CharField(blank=True, default="", editable=False, max_length=150),
        ),
        migrations.RunPython(keep_the_names, migrations.RunPython.noop),
    ]
