"""The words a bank uses, read to an administrator as the core ships them.

``GET /api/assurance/sector-words/`` serves what ``mythos_core.sector_words.shipped()`` holds, one
entry for each shipped file with the digest it is pinned by: each word with its meaning, or that our
paper gives none, whose words they are, and each publication with its publisher, day, addresses,
whether anybody opened it and what is missing. ``what_this_is`` is the core's own sentence and stands
with every answer. Nothing is worked out, added or left out.

It refuses: anybody but an administrator; a file that is not the pinned one or breaks a rule (503 with
one sentence, and no part of any file); a core with no such module (404). It does not edit a word,
fetch a publication or say that any word is a publisher's. It reads no database row of a customer and
it is on no stop's path (``safety.stops.NOT_STOPS``).
"""

from __future__ import annotations

from dataclasses import asdict

from django.urls import path
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsAdmin

NO_CORE_WORDS = "The shared core installed here does not hold the words of a trade."
NOT_READ = (
    "The file of words could not be read as it was shipped, so none of it is shown."
)


class SectorWordsView(APIView):
    """What the core ships of a trade's words. Reads only."""

    permission_classes = [IsAdmin]

    def get(self, request):
        try:
            import mythos_core.sector_words as core
        except ModuleNotFoundError as missing:
            if missing.name != "mythos_core.sector_words":
                raise
            return Response({"code": "no_words", "detail": NO_CORE_WORDS}, status=404)
        from mythos_core.standards_tags import StandardsError

        files = []
        try:
            # One pinned file at a time, so that each digest stands beside what it was checked against.
            for name, pin in sorted(core.SHIPPED.items()):
                for held in core.shipped(pins={name: pin}):
                    files.append(
                        {
                            "file": name,
                            "sha256": pin,
                            **asdict(held),
                            "words": [
                                {**asdict(word), "says": word.says}
                                for word in held.words
                            ],
                        }
                    )
        except StandardsError:
            return Response({"code": "words_not_read", "detail": NOT_READ}, status=503)
        return Response(
            {
                "what_this_is": core.WHAT_THIS_IS,
                # The core refuses a file whose words are anybody's but one of these.
                "words_are": list(core.WORDS_ARE),
                "files": files,
            }
        )


urlpatterns = [path("sector-words/", SectorWordsView.as_view(), name="sector-words")]
