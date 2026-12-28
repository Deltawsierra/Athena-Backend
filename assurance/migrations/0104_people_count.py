# PeopleCount: how many people an incident affects, one version after another
# (assurance.records.people). A new append-only table and nothing else.

import django.db.models.deletion
import django.utils.timezone
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("assurance", "0101_customer_removal"),
    ]

    operations = [
        migrations.CreateModel(
            name="PeopleCount",
            fields=[
                ("id", models.BigAutoField(primary_key=True, serialize=False)),
                (
                    "uuid",
                    models.UUIDField(default=uuid.uuid4, editable=False, unique=True),
                ),
                ("finding_ref", models.CharField(max_length=36)),
                ("version", models.PositiveIntegerField()),
                ("supersedes", models.CharField(blank=True, max_length=71, null=True)),
                ("reason", models.CharField(blank=True, default="", max_length=500)),
                ("document", models.JSONField()),
                ("content_digest", models.CharField(max_length=71)),
                (
                    "recorded_at",
                    models.DateTimeField(default=django.utils.timezone.now),
                ),
                ("recorded_by_ref", models.CharField(max_length=40)),
                (
                    "deployment",
                    models.ForeignKey(
                        db_constraint=False,
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="+",
                        to="assurance.deployment",
                    ),
                ),
            ],
            options={
                "ordering": ["-id"],
                "constraints": [
                    models.UniqueConstraint(
                        fields=("deployment", "finding_ref", "version"),
                        name="uq_people_count_version",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(
                            models.Q(("supersedes__isnull", True), ("version", 1)),
                            models.Q(
                                ("supersedes__isnull", False),
                                ("version__gt", 1),
                                models.Q(("reason", ""), _negated=True),
                            ),
                            _connector="OR",
                        ),
                        name="people_count_says_why_from_the_second",
                    ),
                ],
            },
        ),
    ]
