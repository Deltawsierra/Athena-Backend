"""The signed scan results the other side's documents name, as this side holds them.

A result is taken only by name, because a document a person of the other side said yes to names it
(:mod:`assurance.handovers.fetch`), and it counts only while the other engine's signature holds under
a key this service's keyring trusts now, for the tenant on the pair's own line. What it says is read by
the reader every signed scan result goes through (:func:`assurance.achilles_results.examine`), and
held to the same rules.

**It makes no finding and lowers none.** It is what "closed" rests on, and nothing else."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache

from mythos_core import handover as ho
from mythos_core import outcome, strict

from assurance import achilles_results, achilles_signed_result, observed_outcomes

from .models import KeptResult
from .pairs import Pair


@dataclass(frozen=True)
class Kept:
    result: ho.SignedResult
    host: str


def signed_part(raw: bytes) -> bytes | None:
    """What of the answer this side keeps: the signature and the result it is over. The engine's answer
    holds the record of each case beside them. Nothing here needs one, so none is kept."""
    try:
        said = strict.loads(raw, floats=True)
        return json.dumps({"envelope": said["envelope"], "result": said["result"]}).encode()
    except (ValueError, KeyError, TypeError, RecursionError):
        return None


def read(raw: bytes, pair: Pair, deployment, keyring, at) -> Kept | None:
    """What a result says that came ``at``, or None where it does not hold for this pair."""
    try:
        body = strict.loads(raw)
        examined = achilles_results.examine(deployment, body, keyring=keyring, now=at, tenant=pair.tenant)
    except (ValueError, RecursionError):
        return None
    if isinstance(examined, achilles_results.Refusal) or examined.document["schema"] != achilles_signed_result.SCHEMA:
        return None  # the first version of a result does not say what it left out, nor what it repeats
    said = examined.document
    if said["receipt"]["lab"]:
        return None  # it was made under a lab's receipt, and not against the customer's system
    first = said["retest_of"]
    return Kept(
        ho.SignedResult(
            digest=outcome.evidence_digest_of(said), scan=said["scan_id"],
            retest_of=None if first is None else first["result"],
            cases={case["id"]: case["word"] for case in said["cases"]},
            at=observed_outcomes._instant(said["observed_at"]),
        ),
        said["target"]["host"],
    )


class _Ring:
    """A keyring by what it trusts, and when each retired key was: equal ones judge alike."""

    def __init__(self, keyring):
        self.keyring = keyring
        retired = sorted((name, at.isoformat()) for name, at in getattr(keyring, "retired", {}).items())
        self.trusts = (observed_outcomes.keyring_fingerprint(keyring), *retired)

    def __eq__(self, other) -> bool:
        return isinstance(other, _Ring) and self.trusts == other.trusts

    def __hash__(self) -> int:
        return hash(self.trusts)


@lru_cache(maxsize=512)
def _held(pk: int, pair: Pair, ring: _Ring) -> Kept | None:
    """Read once for each way the keyring stands."""
    row = KeptResult.objects.select_related("deployment").get(pk=pk)
    return read(bytes(row.answer), pair, row.deployment, ring.keyring, row.at)


def of(pair: Pair, deployment) -> Mapping[str, Kept]:
    """The results of the pair whose signature holds now, by digest."""
    keyring = observed_outcomes.trusted_keyring()
    if keyring is None:
        return {}
    ring, held, found = _Ring(keyring), _without_keyring(pair), {}
    for pk, digest in KeptResult.objects.filter(
            deployment_id=deployment.pk, pair=pair.number).values_list("pk", "digest"):
        one = _held(pk, held, ring)
        if one is not None and one.result.digest == digest:
            found[digest] = one
    return found


def _without_keyring(pair: Pair) -> Pair:
    """The pair by what a result is held to, which can be remembered."""
    return Pair(pair.number, pair.deployment, tenant=pair.tenant)
