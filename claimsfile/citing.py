"""What a report may say of the product, sentence by sentence, against the claims file.

A report gives each fixed sentence with the claim line it cites, the level it states the
line at, and a plain fallback. The core's check decides (``claims_file.check``, surface
``report``): a sentence is said only when the file reads ``current`` and nothing in the
check refuses it. Every other sentence is replaced by its fallback, so with no claims file
on record every sentence reads as its fallback.

One read of the record and one check in this process, before the report is laid out: no
network, no wait, and no transaction or lock kept past the read.
"""

from __future__ import annotations

from collections.abc import Mapping

import claimsfile

SURFACE = "report"


def allowed(sentences: Mapping[str, Mapping], *, subject: str) -> set[str]:
    """The names of the ``sentences`` that ``subject``'s claims file lets a report say now.

    A sentence that is refused is taken out of its block and the rest are checked again:
    one whose companion fell is not said without it. A file that lists wording only a
    person can judge (``review_only``) lets nothing be said here, because nobody has
    acknowledged those entries for a report made on request."""
    from mythos_core import claims_file as cf

    reading = claimsfile.read(subject)
    standing = {
        name: {"text": each["text"], "cites": each["cites"], "level": each["level"], "block": each["block"]}
        for name, each in sentences.items()
    }
    while standing:
        report = cf.check(standing.values(), reading, surface=SURFACE, subject=subject)
        if not report.ran or report.needs_acknowledgement:
            return set()
        refused = {finding.sentence for finding in (*report.refusals, *report.by_pattern)}
        if not refused:
            break
        if 0 in refused:  # of the whole text, not of one sentence
            return set()
        standing = {name: each for number, (name, each) in enumerate(standing.items(), start=1) if number not in refused}
    return set(standing)
