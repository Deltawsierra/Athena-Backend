"""The one route of :mod:`assurance.advisories`, mounted under ``/api/assurance/`` by
:mod:`assurance.urls` behind a guard of its own: a fault here leaves this route unserved and
nothing else.

- ``GET deployments/<uuid>/ai-stack/``: the AI parts the deployment is built from, what the
  advisories on record say of each, and the secrets found in what its owner handed in, by
  kind and place (:func:`assurance.advisories.ai_stack.stack`).

It reads what is on record and works no advisory out. A deployment the caller cannot see is
404 whether or not it exists. It is no stop and on no stop's path (``safety.stops.NOT_STOPS``).
"""

from __future__ import annotations

from django.shortcuts import get_object_or_404
from django.urls import path
from django.utils import timezone
from rest_framework import permissions
from rest_framework.response import Response
from rest_framework.views import APIView

from assurance.models import Deployment
from assurance.views import _is_privileged

from .ai_stack import stack


class AiStackView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response["Cache-Control"] = "no-store"
        return response

    def get(self, request, uuid):
        deployments = Deployment.objects.all()
        if not _is_privileged(request.user):
            deployments = deployments.filter(owner=request.user)
        return Response(stack(get_object_or_404(deployments, uuid=uuid), now=timezone.now()))


urlpatterns = [path("deployments/<uuid:uuid>/ai-stack/", AiStackView.as_view(), name="deployment-ai-stack")]
