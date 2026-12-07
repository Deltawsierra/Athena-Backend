"""Every stop route is marked ``transaction.non_atomic_requests`` (#249's finding 3).

Were requests wrapped in a transaction where this service is deployed (``ATOMIC_REQUESTS``),
Django would open that transaction before the view ran -- on SQLite a BEGIN IMMEDIATE, the
whole database's write lock -- so every stop route would wait at the start of the request
for any writer holding it, before its own code could keep its stop first. #249 marked five
routes. This holds ALL of them, read from the one list of stop routes
(``safety.stops.STOP_ROUTES``): every URL pattern that answers a stop route's name is
marked, for every database, so a stop route added to the list fails here until it is
marked too. And with requests wrapped, Django's own wrapping (``make_view_atomic``) leaves
each one's view as it is.

No settings module is read: requests are wrapped here in memory, in the connection's
settings dict, which is where Django reads ``ATOMIC_REQUESTS`` per request.
"""

from __future__ import annotations

import pytest
from django.core.handlers.base import BaseHandler
from django.db import connections
from django.urls import URLPattern, URLResolver, get_resolver

from safety.stops import STOP_ROUTES


def _patterns(resolver=None, namespace=""):
    """Every URL pattern of the URLconf, admin included, with its full name (namespace and
    name, as ``ResolverMatch.view_name`` gives it)."""
    resolver = get_resolver() if resolver is None else resolver
    for entry in resolver.url_patterns:
        if isinstance(entry, URLResolver):
            inner = f"{namespace}{entry.namespace}:" if entry.namespace else namespace
            yield from _patterns(entry, inner)
        elif isinstance(entry, URLPattern) and entry.name:
            yield f"{namespace}{entry.name}", entry.callback


def _callbacks(names) -> dict:
    found: dict = {name: [] for name in names}
    for name, callback in _patterns():
        if name in found:
            found[name].append(callback)
    return found


def _unmarked(callbacks_by_name: dict) -> list:
    """Each stop route with a pattern whose view is not marked non-atomic for every
    database, and each stop route that no pattern answers."""
    aliases = set(connections)
    wrong = []
    for name, callbacks in sorted(callbacks_by_name.items()):
        if not callbacks:
            wrong.append((name, "no URL pattern answers it"))
        for callback in callbacks:
            missing = aliases - set(getattr(callback, "_non_atomic_requests", set()))
            if missing:
                wrong.append((name, f"wrapped for {sorted(missing)}"))
    return wrong


def test_every_stop_route_is_marked_non_atomic_for_every_database():
    found = _callbacks(STOP_ROUTES)
    assert _unmarked(found) == []
    # The list is the whole stop set, and each name is answered.
    assert len(STOP_ROUTES) >= 13 and all(found.values())


def test_a_stop_route_added_unmarked_fails_until_it_is_marked():
    def new_stop(request):  # a view as a new stop route would bring it
        return None

    assert _unmarked({"a-new-stop": [new_stop]}) == [("a-new-stop", "wrapped for ['default']")]
    assert _unmarked({"a-stop-with-no-route": []}) == [("a-stop-with-no-route", "no URL pattern answers it")]
    from django.db import transaction

    assert _unmarked({"a-new-stop": [transaction.non_atomic_requests(new_stop)]}) == []


@pytest.fixture
def requests_wrapped(monkeypatch):
    """ATOMIC_REQUESTS on for every database, in memory, for the test."""
    for alias in connections:
        monkeypatch.setitem(connections[alias].settings_dict, "ATOMIC_REQUESTS", True)


def test_with_requests_wrapped_django_wraps_no_stop_route(requests_wrapped):
    handler = BaseHandler()
    wrapped = [
        name
        for name, callbacks in sorted(_callbacks(STOP_ROUTES).items())
        for callback in callbacks
        if handler.make_view_atomic(callback) is not callback
    ]
    assert wrapped == []
    # And a route that is not a stop is still wrapped as it was: the marking is the stop
    # set's alone.
    (callback,) = [cb for name, cb in _patterns() if name == "failsafe:audit"]
    assert handler.make_view_atomic(callback) is not callback
