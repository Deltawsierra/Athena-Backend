"""The two watches over what changes outside: drafts and entries of the installation, and what
a deployment's people state of it. Three new append-only tables; no other row changes."""

import uuid

import django.db.models.deletion
import django.utils.timezone
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("assurance", "0119_incident_collection"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="AboutDeployment",
            fields=[
                ("id", models.BigAutoField(primary_key=True, serialize=False)),
                (
                    "uuid",
                    models.UUIDField(default=uuid.uuid4, editable=False, unique=True),
                ),
                ("content_digest", models.CharField(editable=False, max_length=71)),
                (
                    "recorded_at",
                    models.DateTimeField(
                        default=django.utils.timezone.now, editable=False
                    ),
                ),
                (
                    "row_mac",
                    models.CharField(
                        blank=True, default="", editable=False, max_length=80
                    ),
                ),
                ("said", models.JSONField()),
                ("author_username", models.CharField(editable=False, max_length=150)),
                (
                    "author",
                    models.ForeignKey(
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
                (
                    "deployment",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="+",
                        to="assurance.deployment",
                    ),
                ),
            ],
            options={
                "ordering": ["deployment", "id"],
            },
        ),
        migrations.CreateModel(
            name="WatchDraft",
            fields=[
                ("id", models.BigAutoField(primary_key=True, serialize=False)),
                (
                    "uuid",
                    models.UUIDField(default=uuid.uuid4, editable=False, unique=True),
                ),
                ("recorded_by_ref", models.CharField(max_length=40)),
                (
                    "recorded_at",
                    models.DateTimeField(
                        default=django.utils.timezone.now, editable=False
                    ),
                ),
                ("content_digest", models.CharField(editable=False, max_length=71)),
                (
                    "row_mac",
                    models.CharField(
                        blank=True, default="", editable=False, max_length=80
                    ),
                ),
                (
                    "about",
                    models.CharField(
                        choices=[("insurance", "insurance"), ("duty", "duty")],
                        max_length=16,
                    ),
                ),
                ("said", models.JSONField()),
                (
                    "record",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name="+",
                        to="assurance.outsiderecord",
                    ),
                ),
            ],
            options={
                "ordering": ["id"],
            },
        ),
        migrations.CreateModel(
            name="WatchEntry",
            fields=[
                ("id", models.BigAutoField(primary_key=True, serialize=False)),
                (
                    "uuid",
                    models.UUIDField(default=uuid.uuid4, editable=False, unique=True),
                ),
                ("recorded_by_ref", models.CharField(max_length=40)),
                (
                    "recorded_at",
                    models.DateTimeField(
                        default=django.utils.timezone.now, editable=False
                    ),
                ),
                ("content_digest", models.CharField(editable=False, max_length=71)),
                (
                    "row_mac",
                    models.CharField(
                        blank=True, default="", editable=False, max_length=80
                    ),
                ),
                (
                    "about",
                    models.CharField(
                        choices=[("insurance", "insurance"), ("duty", "duty")],
                        max_length=16,
                    ),
                ),
                ("said", models.JSONField()),
                (
                    "draft",
                    models.OneToOneField(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name="+",
                        to="assurance.watchdraft",
                    ),
                ),
                (
                    "replaces",
                    models.OneToOneField(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name="+",
                        to="assurance.watchentry",
                    ),
                ),
            ],
            options={
                "ordering": ["id"],
            },
        ),
        migrations.AddConstraint(
            model_name="watchdraft",
            constraint=models.CheckConstraint(
                condition=models.Q(("about__in", ("insurance", "duty"))),
                name="ck_watch_draft_about",
            ),
        ),
        migrations.AddConstraint(
            model_name="watchentry",
            constraint=models.CheckConstraint(
                condition=models.Q(("about__in", ("insurance", "duty"))),
                name="ck_watch_entry_about",
            ),
        ),
    ]
