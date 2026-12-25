from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("safety", "0002_the_gateways_mode"),
    ]

    operations = [
        migrations.CreateModel(
            name="WorkTaken",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("key", models.CharField(max_length=64)),
                ("limit", models.CharField(max_length=200)),
                ("who", models.CharField(max_length=64)),
                ("window", models.BigIntegerField()),
                ("taken", models.BigIntegerField(default=0)),
                ("over", models.PositiveIntegerField(default=0)),
                ("until", models.BigIntegerField(db_index=True)),
            ],
            options={
                "constraints": [
                    models.UniqueConstraint(fields=("key", "window"), name="safety_work_key_window")
                ],
            },
        ),
    ]
