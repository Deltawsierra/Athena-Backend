"""The routes of the handovers, under ``/api/handovers/``: a person's, for one system, and the wire
to the other side of a pair.

A fault in what they load leaves these routes unserved and nothing else: every stop is behind the
same list of routes. None runs in a transaction of its request, so none holds a lock while the
engine is asked."""

import logging

from django.db import transaction
from django.urls import path


def _routes() -> list:
    from . import views, wire

    def route(where: str, view, name: str):
        return path(where, transaction.non_atomic_requests(view.as_view()), name=name)

    one = "deployments/<uuid:uuid>/<uuid:handover>/"
    return [
        route("out/", wire.OutView, "handovers-out"),
        route("deployments/<uuid:uuid>/", views.HandoverListView, "handovers"),
        route("deployments/<uuid:uuid>/offers/", views.OffersView, "handover-offers"),
        route("deployments/<uuid:uuid>/drafts/", views.DraftsView, "handover-drafts"),
        route(one, views.HandoverView, "handover"),
        route(f"{one}words/", views.WordsView, "handover-words"),
        route(f"{one}hand-over/", views.HandOverView, "handover-yes"),
        route(f"{one}take-back/", views.TakeBackView, "handover-take-back"),
        route(f"{one}take-on/", views.TakeOnView, "handover-take-on"),
        route(f"{one}not-for-us/", views.NotForUsView, "handover-not-for-us"),
        route(f"{one}answer/", views.AnswerView, "handover-answer"),
    ]


try:
    urlpatterns = _routes()
except Exception:  # noqa: BLE001 - a stop is behind the same list of routes
    logging.getLogger(__name__).exception("The handovers' routes could not be loaded; they are not served")
    urlpatterns = []
