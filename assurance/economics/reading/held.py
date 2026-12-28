"""What a write of the reading desk, the incidents or the watches answers when the database is
busy: held and not done, in the words every held write uses (:mod:`safety.degraded`), with a code
of its own and when to try again."""
from __future__ import annotations

from rest_framework.response import Response

from safety.degraded import EFFECT, degraded_body


def busy(error: Exception) -> Response:
    """The answer to a write that recorded nothing because of ``error``."""
    body = {**degraded_body(EFFECT, error), "code": "busy"}
    body["detail"] += " Nothing was recorded: ask again in a moment."
    return Response(body, status=503, headers={"Retry-After": "2", "Cache-Control": "no-store"})
