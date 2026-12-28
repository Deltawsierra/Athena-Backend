"""Two customers in every table of this service, for the tests that take one of them out.

Each row is built from its columns alone and written past the checks of its own module
(``_base_manager.bulk_create``): what is tested is whose row it is, not what it says. Every
text of a customer's rows holds the customer's ``mark``."""

from __future__ import annotations

import contextlib
import datetime
import uuid
from decimal import Decimal

from django.core.files.base import ContentFile
from django.db import connection, models
from django.utils import timezone

from assurance.customer_data.catalogue import CATALOGUE, PART, REMOVE
from assurance.customer_data.holdings import model_of
from assurance.decision import recompute_decision
from assurance.models import DecisionDispatchDue, Deployment, Finding
from pentest.models import Engagement, PentestScan


@contextlib.contextmanager
def _any_row_is_taken():
    """The tables' own checks let go for a moment: a row here is built from its columns
    alone, and says nothing that has to make sense."""
    with connection.cursor() as cursor:
        cursor.execute("PRAGMA ignore_check_constraints = ON")
        try:
            yield
        finally:
            cursor.execute("PRAGMA ignore_check_constraints = OFF")


class World:
    """One customer's rows: a permission, a system, two scans and one row of each kind."""

    def __init__(self, name: str, owner, *, paused: bool = False):
        self.name, self.mark, self.owner = name, f"zq-{name}-mark", owner
        self.engagement = Engagement.objects.create(
            name=f"{self.mark} work", client_name=f"{self.mark} company", scope_hosts=[f"{self.mark}.example"],
            status="completed", created_by=owner,
        )
        self.system = Deployment.objects.create(
            name=f"{self.mark} system", description=self.mark, engagement=self.engagement, owner=owner,
        )
        # Its log of decisions, by the one writer there is: paused, and lifted again or not.
        recompute_decision(self.system, paused=True)
        if not paused:
            recompute_decision(self.system, paused=False)
        self.system = Deployment.objects.get(pk=self.system.pk)
        self.scan = self._scan()
        self.stopped = self._scan(
            status=PentestScan.STATUS_STOPPED, stop_requested_at=timezone.now(), stop_delivered_at=timezone.now(),
            engine_run_id=f"run-{name}-2",
        )
        self.rows: dict[type, models.Model] = {Deployment: self.system, PentestScan: self.scan}
        with _any_row_is_taken():
            for kind in CATALOGUE:
                if kind.does in (REMOVE, PART):
                    self.row(model_of(kind))
        Finding._base_manager.filter(deployment=self.system).update(scan=self.scan)
        # A message still owed to a tracker stands in the way of a removal: a test that wants
        # one writes it.
        DecisionDispatchDue._base_manager.filter(deployment=self.system).delete()

    def _scan(self, **more) -> PentestScan:
        values = {
            "user": self.owner, "target_url": f"https://{self.mark}.example/", "consent": True,
            "status": PentestScan.STATUS_COMPLETED, "engagement": self.engagement, "error_message": self.mark,
            "recipient_email": f"{self.mark}@mail.example", "engine_response": {"said": self.mark},
            "engine_run_id": f"run-{self.name}-1",
        }
        scan = PentestScan(**{**values, **more})
        scan.pdf_file.save(f"{self.mark}-{uuid.uuid4().hex}.pdf", ContentFile(self.mark.encode()), save=False)
        PentestScan._base_manager.bulk_create([scan])
        return scan

    def row(self, model):
        """The customer's row of ``model``, and first the rows it points at."""
        if model in self.rows:
            return self.rows[model]
        values = {}
        for field in model._meta.concrete_fields:
            if (field.primary_key and not field.is_relation) or field.name == "uuid":
                continue
            values[field.name] = self._value(model, field)
        made = model(**values)
        # A row this service writes itself with every system is there already.
        there = model._base_manager.filter(deployment=self.system).first() if "deployment" in values else None
        self.rows[model] = there or made
        if there is None:
            model._base_manager.bulk_create([made])
        return self.rows[model]

    def _for_everybody(self, model):
        mark, self.mark = self.mark, "for-everybody"
        try:
            return self.row(model)
        finally:
            self.mark = mark

    def _value(self, model, field):
        if field.is_relation:
            target = field.related_model
            if target._meta.app_label == "accounts":
                return self.owner
            if target is Engagement:
                return self.engagement
            if field.null and (target is model or target in _STILL_BUILDING):
                return None
            if target not in _THEIRS:  # a row for everybody, of no customer's words
                return target._base_manager.first() or self._for_everybody(target)
            _STILL_BUILDING.add(model)
            try:
                return self.row(target)
            finally:
                _STILL_BUILDING.discard(model)
        if isinstance(field, models.JSONField):
            return {"said": self.mark}
        if isinstance(field, models.UUIDField):
            return uuid.uuid4()
        if isinstance(field, models.BooleanField):
            return False
        if isinstance(field, models.DateTimeField):
            return timezone.now()
        if isinstance(field, models.DateField):
            return datetime.date.today()
        if isinstance(field, models.BinaryField):
            return self.mark.encode()
        if isinstance(field, models.DecimalField):
            return Decimal(1)
        if isinstance(field, models.DurationField):
            return datetime.timedelta(1)
        if isinstance(field, models.FloatField):
            return 1.0
        if isinstance(field, models.IntegerField):
            return 1
        if field.choices:
            return field.choices[0][0]
        # A run's id is the engine's own, and holds no word of a customer's.
        text = f"{'run' if field.name.endswith('run_id') else self.mark}-{uuid.uuid4().hex}"
        return text[: field.max_length] if field.max_length else text


_STILL_BUILDING: set = set()
_THEIRS = {model_of(kind) for kind in CATALOGUE if kind.does in (REMOVE, PART)}
