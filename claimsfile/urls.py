"""The claims-file routes, for the root URL configuration to include.

The import is guarded. The root configuration serves every stop, and an import that
raised here would take it down with them: a fault in this app leaves these three routes
unserved and nothing else (``tests/test_no_stop_waits_on_a_claims_file.py``). The views load
with the root configuration and the core's format does not: it loads when a route is asked
(``tests/test_the_claims_file_format_loads_when_it_is_used.py``).
"""

from __future__ import annotations

import logging

from django.db import transaction
from django.urls import path

try:
    from claimsfile.api import CurrentView, VersionsView, VersionView
except Exception:
    logging.getLogger(__name__).exception("The claims-file routes could not be loaded; they are not served")
    urlpatterns = []
else:
    urlpatterns = [
        # Never wrapped in a transaction: a version is checked with none open.
        path(
            "<str:subject>/versions",
            transaction.non_atomic_requests(VersionsView.as_view()),
            name="claims-file-versions",
        ),
        path("<str:subject>/versions/<int:version>", VersionView.as_view(), name="claims-file-version"),
        path("<str:subject>/current", CurrentView.as_view(), name="claims-file-current"),
    ]
