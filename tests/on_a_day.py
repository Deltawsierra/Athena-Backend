"""``on_a_day("2026-06-01")``: a day for everything made meanwhile.

Patching ``timezone.now`` alone leaves out every model field written ``default=timezone.now``: a field took hold of the
function when its model was loaded, and stamps the real day. A test that mixes the two passes until the real
day overtakes the one it names, and is red from then on."""

import contextlib
from datetime import UTC, datetime
from unittest import mock

from django.apps import apps
from django.utils import timezone

_REAL = timezone.now


@contextlib.contextmanager
def on_a_day(day: str):
    at = datetime.fromisoformat(f"{day}T12:00:00").replace(tzinfo=UTC)

    def now():
        return at

    fields = [field for model in apps.get_models() for field in model._meta.concrete_fields if getattr(field, "default", None) is _REAL]
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(timezone, "now", now))
        for field in fields:
            # Django keeps the way to a field's default on the field itself, under this name.
            stack.enter_context(mock.patch.dict(field.__dict__, {"_get_default": now}))
        yield at
