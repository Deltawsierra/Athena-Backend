"""What a recovery receipt v3 will need, collected from what this backend already records.

Owner, 1 Dec: "receipt v3 ships with gaps AND build the provider-job and
credential-history collection for AI-provider keys first". The receipt's format is the
core's and is not changed here. This module collects the two pieces of data, for one
finding's deployment, from the record as it stands, and says exactly what it could not
collect:

- **Pending provider jobs.** Every observed effect this deployment holds
  (:class:`~assurance.models.WorkflowChainOutcome` rows with an effect document, written
  only by the observed-effects route) is an action a provider ACKNOWLEDGED and nobody
  observed completing: in the core's words every version reads ``accepted`` and never
  ``committed`` (``mythos_core.observed_effect.execution_reading``). Each is an entry,
  with where it came from (the row's outcome id and its dispatch) and when it was read.
  A row whose document is not the one its signed digest names cannot be read: it is a
  gap naming that row (``unreadable``), never left out.
- **What these entries cannot say.** No record here names the key, AI-provider or other,
  that a dispatch ran under; and only dispatches made through the gate are recorded at
  all. Both are standing gaps (``not_collected``, ``out_of_scope``), so an empty list of
  entries never reads as "nothing pending".
- **Credential history for AI-provider keys.** Nothing in this backend records an
  AI-provider key: no row holds a key's id, when it was issued, rotated or revoked, or its
  state (the provider records, :class:`~assurance.models.Provider`, hold declared facts;
  the encrypted bindings hold this backend's own outbound credentials and keep no
  history). Nothing is built for it: it is one gap, ``not_collected``, naming exactly
  what is missing.

Never reads a key's value: history would be ids, times and states only, and nothing here
decrypts or touches a credential. Gap reasons are the owner's closed list (``not_collected,
unreadable, out_of_scope, pending, contradicted, withheld, stale``). Reads only; writes
nothing; not on a stop path, and no stop reads it.
"""

from __future__ import annotations

from django.utils import timezone

#: The owner's gap reasons (1 Dec), a closed list. Every gap here is one of them.
GAP_REASONS = ("not_collected", "unreadable", "out_of_scope", "pending", "contradicted", "withheld", "stale")

#: What no record here holds, said once, exactly. Each is a gap of every collection.
NO_KEY_ON_A_DISPATCH = (
    "no record names the key, AI-provider or other, that a dispatch ran under: an entry "
    "cannot be tied to one AI-provider key"
)
ONLY_GATED_DISPATCHES = (
    "only actions dispatched through the gate and observed by its effect key are recorded: a "
    "job started at a provider any other way is not in this record"
)
NO_CREDENTIAL_HISTORY = (
    "no record holds an AI-provider key: not its id, not when it was issued, rotated or "
    "revoked, and not its state"
)


def _gap(source: str, reason: str, detail: str) -> dict:
    if reason not in GAP_REASONS:
        raise ValueError(f"not one of the owner's gap reasons: {reason!r}")
    return {"source": source, "reason": reason, "detail": detail}


def _pending_provider_jobs(deployment, read_at: str) -> dict:
    from . import observed_effects, observed_outcomes
    from .models import WorkflowChainOutcome

    deployment_uuid = str(deployment.uuid)
    entries, gaps = [], []
    keyring = observed_outcomes.trusted_keyring()
    if keyring is None:
        gaps.append(_gap(
            "observed_effects", "unreadable",
            "no outcome keyring is configured, so no entry's signature was checked: each reads as attested",
        ))
    rows = (
        WorkflowChainOutcome.objects.filter(deployment_id=deployment.pk, effect_evidence__isnull=False)
        .order_by("created_at", "pk")
    )
    for row in rows:
        source = f"workflow-chain-outcome:{row.uuid}"
        document = observed_effects.evidence_in_force(row, deployment_uuid)
        if document is None:
            gaps.append(_gap(
                source, "unreadable",
                "the effect document is not the one the row's signed digest names, so what it says cannot be read",
            ))
            continue
        execution = observed_effects._core().execution_reading(document)
        entries.append({
            "source": source,
            "outcome_id": row.outcome_id,
            "dispatch_id": document["dispatch_id"],
            "workflow": document["workflow"],
            "tool": {"kind": document["tool"]["kind"], "identifier": document["tool"]["identifier"]},
            "observed_at": document["observed_at"],
            "execution": {"state": execution.execution.state, "basis": execution.execution.basis,
                          "words": execution.words},
            "pending": True,
            "basis": observed_outcomes.basis_in_force(row, keyring, deployment_uuid=deployment_uuid),
            "read_at": read_at,
        })
    gaps.append(_gap("observed_effects", "not_collected", NO_KEY_ON_A_DISPATCH))
    gaps.append(_gap("observed_effects", "out_of_scope", ONLY_GATED_DISPATCHES))
    return {"entries": entries, "gaps": gaps, "read_at": read_at}


def _credential_history(read_at: str) -> dict:
    return {
        "entries": [],
        "gaps": [_gap("ai_provider_keys", "not_collected", NO_CREDENTIAL_HISTORY)],
        "read_at": read_at,
    }


def collect(finding, *, now=None) -> dict:
    """The provider-job and credential-history collection for ``finding``'s deployment,
    read at ``now`` (the server's clock when not given). Every part says when it was read,
    every entry where it came from, and every source it could not read is a gap with its
    reason. Reads only."""
    read_at = (now or timezone.now()).isoformat()
    deployment = finding.deployment
    return {
        "finding": str(finding.uuid),
        "deployment": str(deployment.uuid),
        "read_at": read_at,
        "pending_provider_jobs": _pending_provider_jobs(deployment, read_at),
        "credential_history": _credential_history(read_at),
    }
