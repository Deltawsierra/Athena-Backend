"""The words a bank uses, read to an administrator as the core ships them.

``GET /api/assurance/sector-words/`` serves the newest version of each trade's words that
``mythos_core.sector_words.shipped()`` holds, with the digest its file is pinned by: each word with
its meaning, or that none is given, whose words it is and where it was read, and each publication
with its publisher, day, addresses, who read it and when, and what is still missing.
``?version=N`` serves that version instead, and ``versions`` lists what there is.
``what_this_is`` is the core's own sentence and stands with every answer. Nothing is worked out or
added. One thing is left out: the title of the internal paper the words were first written in.

It refuses: anybody but an administrator; a file that is not the pinned one or breaks a rule (503 with
one sentence, and no part of any file); a version no file holds, or a core with no such module (404). It does not edit a word,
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
NO_SUCH_VERSION = "No file holds that version of the words."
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

        found = []
        try:
            # One pinned file at a time, so that each digest stands beside what it was checked against.
            # Every file is read, so that one that breaks a rule is never passed over.
            for name, pin in sorted(core.SHIPPED.items()):
                found.extend(
                    (name, pin, held) for held in core.shipped(pins={name: pin})
                )
        except StandardsError:
            return Response({"code": "words_not_read", "detail": NOT_READ}, status=503)
        asked = request.query_params.get("version")
        newest: dict[str, int] = {}
        for _, _, held in found:
            newest[held.sector] = max(held.version, newest.get(held.sector, 0))
        files = []
        for name, pin, held in found:
            if (
                asked != str(held.version)
                if asked is not None
                else held.version != newest[held.sector]
            ):
                continue
            said = {
                **asdict(held),
                "words": [{**asdict(word), "says": word.says} for word in held.words],
            }
            del said["our_paper"]
            files.append({"file": name, "sha256": pin, **said})
        if asked is not None and not files:
            return Response(
                {"code": "no_such_version", "detail": NO_SUCH_VERSION}, status=404
            )
        return Response(
            {
                "what_this_is": core.WHAT_THIS_IS,
                # The core refuses a file whose words are anybody's but one of these.
                "words_are": list(core.WORDS_ARE),
                "versions": sorted({held.version for _, _, held in found}),
                "files": files,
            }
        )


urlpatterns = [path("sector-words/", SectorWordsView.as_view(), name="sector-words")]
