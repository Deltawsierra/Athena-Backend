"""What this service can say of the evidence a claims file names, from its own record.

``assurance-claim:<uuid>`` names one version of an assurance claim of the deployment the
file is about. It is found when that version is the claim's current one, reads
``verified``, is not past its evidence's age and has a ``current`` footing: the assurance
app's own reading, asked and never repeated here (``assurance.claim_footing.standings_of``,
``AssuranceClaim.objects.current``). A version that a later one replaced is not found,
whatever the later one reads: the line rests on what was verified then, so its next
version names the claim that stands now.

Taking a claim down is a stop. This only reads, in short statements that hold no lock a
take-down needs, and nothing a take-down runs through imports it
(``tests/test_no_stop_waits_on_a_claims_file.py``).
"""

from __future__ import annotations

import logging
from contextlib import nullcontext

from django.db import connection, transaction

from assurance import claim_footing
from assurance.models import AssuranceClaim, Deployment

logger = logging.getLogger(__name__)

KIND = "assurance-claim"

#: Why an id was not found, or could not be told.
DOES_NOT_STAND = "claim_does_not_stand"
NOT_READ = "claims_not_read"


def _standing_ids(subject: str) -> frozenset[str]:
    """The evidence id of every claim that stands now for the deployment ``subject`` names."""
    deployment = Deployment.objects.get(uuid=subject.removeprefix("deployment:"))
    standings = claim_footing.standings_of(deployment)
    # The statuses are read last, so a take-down made during the reading above is seen.
    verified = deployment.assurance_claims.current().filter(status=AssuranceClaim.ClaimStatus.VERIFIED)
    return frozenset(
        f"{KIND}:{claim.uuid}"
        for claim in verified
        if not claim.is_stale and standings.get(str(claim.uuid), {}).get("standing") == claim_footing.CURRENT
    )


class _AssuranceClaims:
    """A core ``Resolver`` over one reading of a deployment's claims. ``standing`` is None
    when that reading could not be made: then nothing can be told, and nothing is found."""

    def __init__(self, standing: frozenset[str] | None):
        self._standing = standing

    def resolve(self, kind, id, *, line, previous_digest):
        from mythos_core import claims_file as cf

        if kind != KIND or self._standing is None:
            return cf.Resolution(cf.CANNOT_TELL, NOT_READ)
        if id in self._standing:
            return cf.Resolution(cf.FOUND)
        return cf.Resolution(cf.NOT_FOUND, DOES_NOT_STAND)


def assurance_claim_resolver(file) -> _AssuranceClaims:
    """The resolver of the ``assurance-claim`` ids in ``file``, a parsed claims file.

    The claims are read here, once, and not when each id is asked about: the core asks
    from a thread of its own, which would open a database connection of its own. A file
    that names no claim reads nothing. Never raises: a reading that fails is logged, and
    every id then ``cannot_tell``. In a caller's transaction it reads inside a savepoint,
    so a failed statement leaves that one usable."""
    if not any(entry.kind == KIND for line in file.lines for entry in line.evidence):
        return _AssuranceClaims(frozenset())
    try:
        with transaction.atomic() if connection.in_atomic_block else nullcontext():
            return _AssuranceClaims(_standing_ids(file.subject))
    except Exception:
        logger.exception("the assurance claims a claims file rests on could not be read; none of them is found")
        return _AssuranceClaims(None)


def fallen_lines(file) -> tuple[str, ...]:
    """The ids of the lines of ``file`` that rest on an assurance claim which does not
    stand now, or which cannot be read now. A line that names several falls with any."""
    from mythos_core import claims_file as cf

    resolver = assurance_claim_resolver(file)
    return tuple(
        line.id
        for line in file.lines
        if any(
            entry.kind == KIND
            and resolver.resolve(KIND, entry.id, line=line, previous_digest=None).answer != cf.FOUND
            for entry in line.evidence
        )
    )
