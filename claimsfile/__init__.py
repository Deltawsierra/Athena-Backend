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


def read(subject, *, at_least=None):
    """How ``subject``'s newest recorded claims file reads now, as the core's
    ``ClaimsFileReading``: its ``state`` is one named word and its ``file`` is set only
    when that word is ``current``. Never raises: a record that cannot be read is
    ``unreadable``. ``at_least`` is the oldest version the caller accepts.

    Imported when asked, so that loading this app loads no part of the format."""
    from .reading import read_subject

    return read_subject(subject, at_least=at_least)
