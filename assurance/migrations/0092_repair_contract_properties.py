# The properties a repair contract names (owner, 1 Dec: "properties come from the repair
# contract"). Additive: every contract already agreed names none, keeps its digest and is
# not rewritten (the column's default is read for it).

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("assurance", "0091_claim_footing"),
    ]

    operations = [
        migrations.AddField(
            model_name="repaircontract",
            name="properties",
            field=models.JSONField(blank=True, default=list),
        ),
    ]
