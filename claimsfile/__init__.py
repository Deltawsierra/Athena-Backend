"""The record of signed claims files (docs/claims-file/record.md).

A claims file says what may be said outward about the product or about one deployment,
and how far each sentence has been earned. The format, its rules and its signature are
Mythos-Core's (``mythos_core.claims_file``); this app keeps the versions people signed,
one after another, and says how the newest one reads.

It is an app of its own, beside ``assurance``, because that app serves a stop: nothing a
stop runs through imports this one, reads its table or waits for it
(``tests/test_no_stop_waits_on_a_claims_file.py``).
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


def read(subject, *, at_least=None):
    """How ``subject``'s newest recorded claims file reads now, as the core's
    ``ClaimsFileReading``: its ``state`` is one named word and its ``file`` is set only
    when that word is ``current``. Never raises: a record that cannot be read is
    ``unreadable``. ``at_least`` is the oldest version the caller accepts.

    Imported when asked, so that loading this app loads no part of the format."""
    from .reading import read_subject

    return read_subject(subject, at_least=at_least)


def said(sentences, *, subject="product"):
    """What a report says for each of ``sentences``, by its name: the sentence, when the
    line it cites in ``subject``'s claims file lets it be said now, and its plain fallback
    in every other case.

    Each is ``{"text", "cites", "level", "block", "fallback"}``. ``block`` is a number that
    sentences printed together share, since a line's companions stand beside it
    (:mod:`claimsfile.citing`). Never raises into the report that asks: a file that cannot
    be read or checked leaves every fallback."""
    try:
        from .citing import allowed

        names = allowed(sentences, subject=subject)
    except Exception:
        logger.exception("a report's sentences could not be checked against the claims file; it says their fallbacks")
        names = set()
    return {name: each["text"] if name in names else each["fallback"] for name, each in sentences.items()}
