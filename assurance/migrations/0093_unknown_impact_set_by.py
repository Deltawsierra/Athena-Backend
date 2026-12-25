# Who set a gap's impact grade, and the machine's own grade beside it. Additive, and no row
# is rewritten: one that was there before reads null for both, "not recorded", since nothing
# says whose grade it carries. The next derive that still finds a machine's gap takes the
# machine's grade, as every derive did before this, and records it as the machine's.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("assurance", "0092_repair_contract_properties"),
    ]

    operations = [
        migrations.AddField(
            model_name="unknown",
            name="impact_set_by_person",
            field=models.BooleanField(blank=True, default=None, null=True),
        ),
        migrations.AddField(
            model_name="unknown",
            name="machine_impact",
            field=models.CharField(
                blank=True,
                choices=[("low", "Low"), ("medium", "Medium"), ("high", "High")],
                default=None,
                max_length=16,
                null=True,
            ),
        ),
    ]
