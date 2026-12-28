"""The routes of :mod:`assurance.advisories`, mounted under ``/api/assurance/`` by
:mod:`assurance.urls` behind a guard of their own: a fault here leaves these routes unserved
and nothing else.

- ``GET deployments/<uuid>/ai-stack/``: the AI parts the deployment is built from, what the
  advisories on record say of each, and the secrets found in what its owner handed in, by
  kind and place (:func:`assurance.advisories.ai_stack.stack`).
- ``GET  deployments/<uuid>/fix-promises/``: the promised fixes in force, the ones to act on
  first, each with how it stands today, and how many stand at each state. ``?offset=``.
- ``POST deployments/<uuid>/fix-promises/``: record what somebody said of when a fix will be
  out (201).
- ``GET  deployments/<uuid>/fix-promises/<promise uuid>/looks/``: one promise, how it stands,
  and every look for it, the newest first. ``?offset=``.
- ``POST deployments/<uuid>/fix-promises/<promise uuid>/looks/``: record what a person saw
  when they looked (201).

- ``GET deployments/<uuid>/advisory-updates/``: for each part whose version changed between the two
  newest lists of a place, which advisories that closed and which stay open
  (:func:`assurance.advisories.updates.updates`).

They read what is on record and work no advisory out (:mod:`assurance.advisories.watch`). A
deployment the caller cannot see is 404 whether or not it exists, and so is a promise of
another deployment. Every role reads; only an admin writes. A body is strict JSON, and every
refusal has a code and says that nothing was recorded. No route here is a stop, and none is on
a stop's path (``safety.stops.NOT_STOPS``).
"""

from __future__ import annotations

from django.shortcuts import get_object_or_404
from django.urls import path
from django.utils import timezone
from rest_framework import status
from rest_framework.response import Response

from assurance.records.api import PAGE_SIZE, RecordsView

from . import watch
from .ai_stack import stack
from .models import FixPromise
from .updates import updates


class AiStackView(RecordsView):
    def get(self, request, uuid):
        return Response(stack(self.deployment(uuid), now=timezone.now()))


class AdvisoryUpdatesView(RecordsView):
    def get(self, request, uuid):
        return Response(updates(self.deployment(uuid), now=timezone.now()))


class FixPromisesView(RecordsView):
    def get(self, request, uuid):
        return Response(
            watch.page(self.deployment(uuid), now=timezone.now(), offset=self.offset(), page_size=PAGE_SIZE)
        )

    def post(self, request, uuid):
        deployment, by, now = self.deployment(uuid), self.writer(), timezone.now()
        row = watch.promise(deployment, self.body(), by=by, now=now)
        [read] = watch.read(deployment, [row], now=now)
        return Response({"recorded": True, "promise": watch.served(*read)}, status=status.HTTP_201_CREATED)


class PromiseLooksView(RecordsView):
    def _promise(self, deployment, promise) -> FixPromise:
        return get_object_or_404(FixPromise.objects.filter(deployment_id=deployment.pk), uuid=promise)

    def get(self, request, uuid, promise):
        deployment = self.deployment(uuid)
        row = self._promise(deployment, promise)
        return Response(
            watch.looks_page(deployment, row, now=timezone.now(), offset=self.offset(), page_size=PAGE_SIZE)
        )

    def post(self, request, uuid, promise):
        deployment, by, now = self.deployment(uuid), self.writer(), timezone.now()
        row = self._promise(deployment, promise)
        recorded = watch.look(deployment, row, self.body(), by=by, now=now)
        [read] = watch.read(deployment, [row], now=now)
        return Response(
            {"recorded": True, "look": str(recorded.uuid), "promise": watch.served(*read)},
            status=status.HTTP_201_CREATED,
        )


urlpatterns = [
    path("deployments/<uuid:uuid>/ai-stack/", AiStackView.as_view(), name="deployment-ai-stack"),
    path("deployments/<uuid:uuid>/advisory-updates/", AdvisoryUpdatesView.as_view(), name="deployment-advisory-updates"),
    path("deployments/<uuid:uuid>/fix-promises/", FixPromisesView.as_view(), name="deployment-fix-promises"),
    path(
        "deployments/<uuid:uuid>/fix-promises/<uuid:promise>/looks/",
        PromiseLooksView.as_view(),
        name="deployment-fix-promise-looks",
    ),
]
