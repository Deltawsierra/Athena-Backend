# ProviderIdentity: which account a person of an identity provider is
# (safety.provider_sign_in). A new table and nothing else: the account table is
# unchanged, and the account is named by id, not a foreign key, so loading an account
# reads nothing new and removing an operator (a stop) neither cascades here nor writes.

import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [("accounts", "0002_role_grants")]

    operations = [
        migrations.CreateModel(
            name="ProviderIdentity",
            fields=[
                ("id", models.BigAutoField(primary_key=True, serialize=False)),
                ("issuer", models.CharField(max_length=255)),
                ("subject", models.CharField(max_length=255)),
                ("account_pk", models.BigIntegerField(unique=True)),
                ("account_username", models.CharField(max_length=150)),
                ("linked_by", models.CharField(blank=True, default="", max_length=150)),
                ("linked_at", models.DateTimeField(default=django.utils.timezone.now)),
            ],
            options={"ordering": ["account_username", "id"]},
        ),
        migrations.AddConstraint(
            model_name="provideridentity",
            constraint=models.UniqueConstraint(fields=("issuer", "subject"), name="accounts_provider_person"),
        ),
    ]
