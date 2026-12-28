"""A parameter-set version may list the customer's insurance policies with the terms their
paper holds. One new column, empty for every version there is: no row's content or digest moves."""

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("assurance", "0115_loss_forecasts"),
    ]

    operations = [
        migrations.AddField(
            model_name="customerparameterset",
            name="insurance_policies",
            field=models.JSONField(blank=True, default=list),
        ),
    ]
