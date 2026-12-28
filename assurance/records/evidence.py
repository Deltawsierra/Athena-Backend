"""Which records of a deployment an assurance record may name as its evidence, and which
of the ones it names still stand.

Evidence is named as ``{"kind": ..., "ref": ...}``: text, never a key. A name that is
another deployment's is answered exactly as one that does not exist.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

EVIDENCE = "evidence"
FINDING = "finding"
UNKNOWN = "unknown"
CHAIN_OUTCOME = "chain_outcome"
EFFECT_RECEIPT = "effect_receipt"
COPY_TABLE = "copy_table"
KINDS = (EVIDENCE, FINDING, UNKNOWN, CHAIN_OUTCOME, EFFECT_RECEIPT, COPY_TABLE)
#: What a measured run may name besides: an artifact whoever measured it holds, by its
#: digest. It is no record here, and nothing here says whether it stands.
ARTIFACT = "artifact"

MAX_NAMED = 10

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_RECEIPT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,31}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_SPELLED = {EFFECT_RECEIPT: _RECEIPT, ARTIFACT: _DIGEST}
#: How many names one query asks for.
_AT_ONCE = 500


def malformed(named: object, kinds: tuple[str, ...] = KINDS) -> str | None:
    """Why ``named`` is not a list of evidence of ``kinds``, or None."""
    if not isinstance(named, list) or not 1 <= len(named) <= MAX_NAMED:
        return f"evidence is a list of 1 to {MAX_NAMED} records"
    seen = set()
    for one in named:
        if not isinstance(one, dict) or set(one) != {"kind", "ref"}:
            return "each record of evidence is a kind and a ref, and nothing else"
        kind, ref = one["kind"], one["ref"]
        if not isinstance(kind, str) or kind not in kinds:
            return f"a record of evidence is one of {', '.join(kinds)}"
        if not isinstance(ref, str) or _SPELLED.get(kind, _UUID).fullmatch(ref) is None:
            return f"the ref of a record of {kind} is not one this service gives"
        if (kind, ref) in seen:
            return "a record of evidence is named twice"
        seen.add((kind, ref))
    return None


def pairs(named: object) -> list[tuple[str, str]]:
    """The records ``named`` names, as recorded; none where it cannot be read."""
    return [] if malformed(named) is not None else pairs_of(named)


def pairs_of(named: list[dict]) -> list[tuple[str, str]]:
    """The kind and ref of each record of a list :func:`malformed` has nothing against."""
    return [(one["kind"], one["ref"]) for one in named]


def _signed_outcomes(deployment, refs) -> set[str]:
    """The chain outcomes of ``refs`` that stand: one recorded as demonstrated stands only
    while its signature verifies."""
    from assurance import composition, observed_outcomes
    from assurance.models import WorkflowChainOutcome

    keyring = observed_outcomes.trusted_keyring()
    return {
        str(row.uuid)
        for row in WorkflowChainOutcome.objects.filter(deployment_id=deployment.pk, uuid__in=refs)
        if row.basis != composition.BASIS_DEMONSTRATED
        or observed_outcomes.recorded_outcome_is_authentic(row, keyring, deployment_uuid=str(deployment.uuid))
    }


def _receipts(deployment, refs) -> set[str]:
    from assurance import effect_reconciliation, observed_outcomes
    from assurance.models import EffectReconciliationReceipt

    keyring = observed_outcomes.trusted_keyring()
    return {
        row.receipt_id
        for row in EffectReconciliationReceipt.objects.filter(deployment_id=deployment.pk, receipt_id__in=refs)
        if effect_reconciliation.in_force(row, keyring) is not None
    }


def _copy_tables(deployment, refs) -> set[str]:
    """The tables of copies of ``refs`` that are as they were recorded."""
    from . import copy_tables
    from .models import CopyTable

    rows = CopyTable.objects.filter(deployment_id=deployment.pk, uuid__in=refs).select_related("deployment")
    return {str(row.uuid) for row in rows if copy_tables.as_recorded(row)}


def standing(deployment, named: Iterable[tuple[str, str]]) -> set[tuple[str, str]]:
    """Those of ``named``, kind and ref, that are a record of ``deployment`` and stand now."""
    from assurance.models import Evidence, Finding, Unknown

    def uuids(rows):
        return {str(value) for value in rows.values_list("uuid", flat=True)}

    readers = {
        EVIDENCE: lambda refs: uuids(Evidence.objects.filter(finding__deployment_id=deployment.pk, uuid__in=refs)),
        FINDING: lambda refs: uuids(Finding.objects.filter(deployment_id=deployment.pk, uuid__in=refs)),
        UNKNOWN: lambda refs: uuids(Unknown.objects.filter(deployment_id=deployment.pk, uuid__in=refs)),
        CHAIN_OUTCOME: lambda refs: _signed_outcomes(deployment, refs),
        EFFECT_RECEIPT: lambda refs: _receipts(deployment, refs),
        COPY_TABLE: lambda refs: _copy_tables(deployment, refs),
    }
    asked: dict[str, set[str]] = {}
    for kind, ref in named:
        asked.setdefault(kind, set()).add(ref)
    found = set()
    for kind, refs in asked.items():
        ordered = sorted(refs)
        for start in range(0, len(ordered), _AT_ONCE):
            found |= {(kind, ref) for ref in readers[kind](ordered[start : start + _AT_ONCE])}
    return found


def of_finding(finding_ref: str, refs: Iterable[str]) -> set[str]:
    """Those of ``refs`` that are pieces of evidence of the finding ``finding_ref``."""
    from assurance.models import Evidence

    rows = Evidence.objects.filter(finding__uuid=finding_ref, uuid__in=list(refs))
    return {str(value) for value in rows.values_list("uuid", flat=True)}
