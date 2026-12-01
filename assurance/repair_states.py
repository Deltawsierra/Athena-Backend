"""A finding's repair, read per property, and the retest and control it stands on (item 49).

A finding's ``status`` is its security disposition and its ``remediation_state`` the
human process of fixing it; neither says whether a repair was shown to work. This module
says that, in six states, from what is on record:

- ``open``                           -- no repair is on record;
- ``contained``                      -- a compensating control limits the attack; the
  defect is still there. A compensating control is recorded apart from a root fix and
  never reads as one, whatever its retest showed;
- ``repaired_pending_verification``  -- a root fix is said to be in, and no retest has
  shown both halves of the rule below. An ``inconclusive`` retest leaves it here: an
  inconclusive retest is its own result and never closes anything;
- ``verified_within_scope``          -- a root fix whose attack retest FAILED (the attack
  no longer works) AND whose legitimate-work control SUCCEEDED (ordinary work still
  does), on that property, and the finding has not been seen since;
- ``invalidated``                    -- a verification that no longer stands: the finding
  was observed after it, or its disposition is ``invalidated``;
- ``incomplete``                     -- the attack still works, or it fails but the
  legitimate-work control is missing or failed: a repair that breaks ordinary work, or
  that nobody showed leaves it working, is not verified.

**One closure per property.** A finding's repair is recorded per property
(:class:`~assurance.models.RepairVerification`, append-only; the latest row of each
property is the one read). The finding reads ``verified_within_scope`` only when every
property ever recorded for it reads so (or is ``not_applicable``); one that does not holds
the finding at the least advanced state among them. A finding with two properties is
closed twice or not closed.

**"Not applicable" needs a reason.** A property recorded ``not_applicable`` names why
(refused blank); it is no repair and no verification, and closes only that property.

**Old states map; history rows are never rewritten.** A finding with no verification on
record reads a state mapped from what it has always recorded (:func:`mapped_state`):
its disposition, its remediation and the closure gate's own verdict
(:func:`assurance.retest_closure.closure_standing`). The gate's ``verified_closed`` holds
a replay whose original effect and every variant are gone (the attack fails) and whose
legitimate use and every preserved behaviour of the current repair contract are
``retained`` (the control succeeds), so it maps to ``verified_within_scope``; nothing
else does.

**The engine's retest checks** (:class:`~assurance.models.RetestCheck`) carry no
legitimate-work control, so none verifies anything. Each is served as it is, an
``inconclusive`` one as ``inconclusive``; a ``still_open`` check collected after the
record a state stands on can only lower it, to ``incomplete``.

Every read is pure and writes nothing. Nothing here is a stop, holds one back, or is read
by one.
"""

from __future__ import annotations

import re

#: The six repair states, least advanced first, and ``not_applicable`` beside them.
OPEN = "open"
CONTAINED = "contained"
REPAIRED_PENDING_VERIFICATION = "repaired_pending_verification"
VERIFIED_WITHIN_SCOPE = "verified_within_scope"
INVALIDATED = "invalidated"
INCOMPLETE = "incomplete"
NOT_APPLICABLE = "not_applicable"
REPAIR_STATES = (OPEN, CONTAINED, REPAIRED_PENDING_VERIFICATION, VERIFIED_WITHIN_SCOPE, INVALIDATED, INCOMPLETE)

#: What a row records. ``kind``: a root fix, a compensating control, or not applicable.
ROOT_FIX = "root_fix"
COMPENSATING_CONTROL = "compensating_control"
KINDS = (ROOT_FIX, COMPENSATING_CONTROL, NOT_APPLICABLE)
#: The attack's retest: it ``failed`` (the attack no longer works), it ``succeeded`` (it
#: still does), ``inconclusive``, or ``not_run``.
ATTACK_FAILED = "failed"
ATTACK_SUCCEEDED = "succeeded"
INCONCLUSIVE = "inconclusive"
NOT_RUN = "not_run"
ATTACK_RESULTS = (ATTACK_FAILED, ATTACK_SUCCEEDED, INCONCLUSIVE, NOT_RUN)
#: The legitimate-work control: ordinary work ``succeeded`` or ``failed``, or no control
#: was run (``missing``).
CONTROL_SUCCEEDED = "succeeded"
CONTROL_FAILED = "failed"
CONTROL_MISSING = "missing"
CONTROL_RESULTS = (CONTROL_SUCCEEDED, CONTROL_FAILED, CONTROL_MISSING)

#: A property is a name: lower-case letters, digits and ``._:-``, at most 128.
PROPERTY = re.compile(r"[a-z0-9][a-z0-9._:-]{0,127}")
MAX_REASON = 2000
_REASON_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


class VerificationRefused(ValueError):
    """A repair verification that cannot be recorded. ``errors`` maps each field to why."""

    def __init__(self, errors: dict):
        self.errors = dict(errors)
        super().__init__("; ".join(f"{k}: {v}" for k, v in self.errors.items()))


class VerificationIsAppendOnly(ValueError):
    """An edit or a delete of a recorded verification. A change is a new row."""


def validate(*, property_name, kind, attack_retest, legitimate_control, reason) -> None:
    """Refuse a row that is not a verification, naming every field that is wrong."""
    errors = {}
    if not isinstance(property_name, str) or not PROPERTY.fullmatch(property_name):
        errors["property"] = "a name: lower-case letters, digits and ._:- , at most 128"
    if kind not in KINDS:
        errors["kind"] = f"one of {', '.join(KINDS)}"
    if attack_retest not in ATTACK_RESULTS:
        errors["attack_retest"] = f"one of {', '.join(ATTACK_RESULTS)}"
    if legitimate_control not in CONTROL_RESULTS:
        errors["legitimate_control"] = f"one of {', '.join(CONTROL_RESULTS)}"
    if not isinstance(reason, str) or len(reason) > MAX_REASON or _REASON_CONTROL.search(reason):
        errors["reason"] = f"text of at most {MAX_REASON} characters"
    elif kind == NOT_APPLICABLE and not reason.strip():
        errors["reason"] = "not applicable needs a recorded reason"
    if kind == NOT_APPLICABLE and (attack_retest != NOT_RUN or legitimate_control != CONTROL_MISSING):
        errors["kind"] = "not applicable records no retest and no control: nothing was repaired"
    if errors:
        raise VerificationRefused(errors)
