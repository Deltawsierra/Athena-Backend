"""What a process that serves loads before it takes its first request.

Django imports the URL configuration, and with it every view and what each view imports,
when the first request asks for it. That is four hundred modules here: half a second of
processor time, and over two seconds on a busy machine. Every new worker starts like that,
so a stop that happened to be a worker's first request waited for all of it, and no limit
on a lock bounds that.

:func:`load_what_a_request_needs` is called where the request handler is built
(:class:`audit.middleware.RequestMetadataMiddleware`): by every server, in the process that
serves, once every app is ready and before the worker takes a request. Not in an app's
ready hook: the apps after it are not ready yet, and a management command, which serves
nothing, would pay for it too.

An error in it ends the worker's start and is said there. It would have answered every
request with a 500."""

from __future__ import annotations

from django.urls import get_resolver


def load_what_a_request_needs() -> None:
    """Import what the first request would. Asks the database nothing; done once, it costs
    nothing again."""
    get_resolver().url_patterns
    # What a stop's first request imports beyond its view: how a token is read, and the
    # rules a deployment's decision is stamped with.
    import assurance.policy  # noqa: F401
    import rest_framework_simplejwt.state  # noqa: F401
