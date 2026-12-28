# UsedStatement: an identity provider's statement signs somebody in once
# (safety.provider_sign_in). A new table and nothing else.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [("safety", "0004_who_signed_for_the_gateways_mode")]

    operations = [
        migrations.CreateModel(
            name="UsedStatement",
            fields=[
                ("digest", models.CharField(max_length=64, primary_key=True, serialize=False)),
                ("until", models.BigIntegerField(db_index=True)),
            ],
        ),
    ]
