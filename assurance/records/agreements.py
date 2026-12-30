"""The agreement a customer's test runs under, recorded, and what counts under it.

:func:`record` is the only writer of :class:`AssessmentAgreement`: which of the three agreements holds
for one system and its engagement, from when until when, who agreed on the customer's side, what is
measured, and the digest of the agreement's text, which lies outside. It is one version, and a change
is the next one. Nothing here says that a customer did agree: an administrator says so, by name.

**No change reaches back.** A version holds from the later of when it was agreed to begin and when it
was recorded here, so no run already made changes what it counts as. The versions before it stay, and
a run is read against the one that was in force when it was made. To end an agreement early, its next
version says until when.

:func:`of_run` says of a measured run in which mode its gate was, on whose word, and whether it counts.

An agreement is no permission and no stop. Nothing asks it before it does something, it turns no gate's
mode, and no stop, pause, stand-down, terminate or revoke reads it, imports it or waits for it.
"""

from __future__ import annotations

from datetime import datetime

from django.utils import timezone

from . import agreement_words as aw
from . import run_inputs as ri
from . import versions
from .models import AssessmentAgreement
from .refusals import RecordRefused, only
from .repair_plans import _text as text_of

SCHEMA = "mythos.assessment-agreement/v1"
#: The most versions one system's agreement may have.
MAX_VERSIONS = 1000


def digest(row: AssessmentAgreement) -> str:
    return versions.digest_of(SCHEMA, row.deployment, row, {"engagement": row.engagement_ref, "document": row.document})


def record(deployment, said: object, *, by) -> AssessmentAgreement:
    """Record the next version of the agreement ``deployment`` is tested under."""
    said = only(said, aw.SAID | {"why", "supersedes"}, aw.SAID, "an agreement")
    document = aw.check({name: said[name] for name in aw.SAID})
    if deployment.engagement_id is None:
        raise RecordRefused("engagement_missing", "this system stands under no engagement, and an agreement is one engagement's")
    if AssessmentAgreement.objects.filter(deployment_id=deployment.pk).count() >= MAX_VERSIONS:
        raise RecordRefused("list_malformed", f"at most {MAX_VERSIONS} versions of one system's agreement are kept")
    return versions.append(
        AssessmentAgreement, deployment, {}, {"engagement_ref": str(deployment.engagement_id), "document": document},
        what="this system's agreement", why="" if said.get("why") is None else text_of(said["why"], "why"),
        supersedes=said.get("supersedes"), digest=digest, by=by, now=timezone.now())


# ----------------------------------------------------------------------------- reading


def rows(deployment) -> list[AssessmentAgreement]:
    """Every version, the newest first."""
    found = list(AssessmentAgreement.objects.filter(deployment_id=deployment.pk).order_by("-version")[:MAX_VERSIONS])
    for row in found:
        row.deployment = deployment
    return found


def held_of(row: AssessmentAgreement) -> aw.Held:
    """``row`` as the rules read it. One that is not as it was recorded holds from when it was
    recorded, and nothing counts under it: it is never passed over for the version before it."""
    if not versions.intact(row, digest):
        return aw.Held(version=row.version, contract=None, starts=row.at, until=None, digest=row.content_digest)
    said = row.document
    return aw.Held(
        version=row.version, contract=said["contract"], starts=max(row.at, ri.instant(said["from"], "from")),
        until=None if said["until"] is None else ri.instant(said["until"], "until"), digest=row.content_digest,
        engagement=row.engagement_ref)


def history(deployment) -> list[aw.Held]:
    return [held_of(row) for row in rows(deployment)]


def _on_whose_word(mode: str | None, read: dict) -> str:
    if mode is None:
        return "nobody stated it"
    if read["signature"] == "verifies":
        return "signed by the engine that measured it"
    return "an administrator's word, and signed by nobody" if read["signature"] == "none" else "a signature that does not verify now"


def of_run(held: list[aw.Held], inputs: dict, read: dict) -> dict:
    """What a measured run is worth under the agreements ``held``: ``read`` is how it reads now
    (:func:`assurance.records.runs.reading`)."""
    if not read["readable"]:
        return {**aw.of_mode(None), "mode_from": "the run cannot be read", **aw.standing(held, (), None, None)}
    mode = inputs.get("gate_mode")
    opened, closed = ri.window(inputs)
    stands = aw.standing(held, () if mode is None else (mode,), opened, closed, named=inputs["header"].get("contract"))
    if stands["counts"] and read["signature"] == "does_not_verify":
        stands = {**stands, "counts": False, "code": aw.NOT_COUNTED,
                  "says": "It does not count as evidence under an agreement: the signature its mode rests on does not verify now."}
    return {**aw.of_mode(mode), "mode_from": _on_whose_word(mode, read), **stands}


def served(row: AssessmentAgreement, held: aw.Held, now: datetime, newest: aw.Held | None) -> dict:
    """One version as it is read: ``newest`` is the one that is in force now, if any is."""
    whole = held.contract is not None
    return {
        "uuid": str(row.uuid), "version": row.version, "digest": row.content_digest, "supersedes": row.supersedes,
        "why": row.why or None, "by": row.by_name, "at": row.at, "readable": whole, "engagement": row.engagement_ref,
        "said": row.document if whole else None, "name": aw.NAMES[held.contract] if whole else None,
        "holds_from": held.starts if whole else None, "in_force_now": held == newest,
        "not_begun": whole and held.starts > now,
    }


