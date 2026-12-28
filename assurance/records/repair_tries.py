"""What was tried after a repair, item by item: the attack sent again, the variants, and the
ordinary tasks.

A runner hands in its replay on the engine service's own route (``closure-evidence``,
:mod:`assurance.closure_evidence`). Beside the replay's ``document`` it may send ``tried``
(:data:`SCHEMA`): the names of what it sent, on which version of the system, under which
repair plan, and in which run of its own. :func:`check` holds the two against each other, and
:func:`record`, the only writer of :class:`RepairTry`, keeps it in the transaction that keeps
the replay.

**What it came to is never sent twice.** The attack and each variant read by the replay's own
word for them, and ``tried`` says only whether each was sent. A name that was not sent cannot
come with a result: that is refused. An ordinary task carries its own outcome, and a behaviour
cannot read ``retained`` where a task of it failed or none was run.

**A variant is** ``new`` **where it was not sent for this finding before.** It does not say that the
variant was made for this run: a runner may take every one from a library it keeps.

**A test that was not run reads** :data:`NOT_TRIED` **and never as passed.** So does a whole
repair nobody has tried, and one whose runner sent a replay and did not say what it had sent.

Nothing here closes a finding or runs a test, and no stop reads this module or waits for it.
"""

from __future__ import annotations

import re

from django.db import transaction

from assurance.incident_scope import person_ref

from .models import RepairTry

SCHEMA = "mythos.repair-tried/v1"

NOT_TRIED = "not tried"
STOPPED, STILL_WORKS, NOT_CLEAR = "stopped", "still works", "not clear"
STILL_DONE, BROKEN = "still done", "broken"
#: The replay's word for an effect, as it reads here.
_EFFECT = {"gone": STOPPED, "present": STILL_WORKS, "unknown": NOT_CLEAR}
_TASK = {"done": STILL_DONE, "failed": BROKEN}

NOT_SAID = "the runner handed in a replay and did not say what it sent"

FIELDS = frozenset({"schema", "plan", "run", "runner", "tested", "attack", "variants", "tasks"})
MAX_TASKS = 100
MAX_TEXT = 500
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class TriedRefused(ValueError):
    """What was tried is not said in this form, or does not agree with the replay."""


def _refuse(why: str):
    raise TriedRefused(why)


def _name(value: object, what: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip() or not value.isprintable() \
            or len(value) > MAX_TEXT:
        _refuse(f"{what} is one line of 1 to {MAX_TEXT} characters")
    return value


def _object(value: object, fields: set[str], what: str) -> dict:
    if not isinstance(value, dict) or set(value) != fields:
        _refuse(f"{what} has exactly {', '.join(sorted(fields))}")
    return value


def _rows(value: object, most: int, what: str) -> list:
    if not isinstance(value, list) or len(value) > most:
        _refuse(f"{what} are a list of at most {most}")
    return value


def check(tried: object, document: dict) -> dict:
    """``tried`` as it was sent, or :class:`TriedRefused`, held against the replay
    ``document`` it came with, which the route has read already."""
    tried = _object(tried, set(FIELDS), "tried")
    if tried["schema"] != SCHEMA:
        _refuse(f"tried is a {SCHEMA} document")
    plan = tried["plan"]
    if plan is not None and (not isinstance(plan, str) or _DIGEST.fullmatch(plan) is None):
        _refuse("plan is the digest of the repair plan it was run under, or null")
    _name(tried["run"], "run")
    runner = _object(tried["runner"], {"name", "version"}, "runner")
    tested = _object(tried["tested"], {"name", "digest"}, "tested")
    for of, what in ((runner, "runner"), (tested, "tested")):
        _name(of["name"], f"{what}.name")
    _name(runner["version"], "runner.version")
    if tested["digest"] is not None and (
            not isinstance(tested["digest"], str) or _DIGEST.fullmatch(tested["digest"]) is None):
        _refuse("tested.digest is the digest of what ran, or null where nobody took it")

    replay = document["replay"]
    attack = _object(tried["attack"], {"name", "sent"}, "attack")
    _name(attack["name"], "attack.name")
    _sent(attack, replay["original_effect"], "the attack")
    named = set()
    for one in _rows(tried["variants"], len(replay["variants"]), "variants"):
        one = _object(one, {"name", "new", "sent"}, "a variant")
        name = _name(one["name"], "a variant's name")
        if name in named or name not in replay["variants"]:
            _refuse("each variant is named once, by the name the replay reads it under")
        if type(one["new"]) is not bool:
            _refuse("new says whether a variant was not sent for this finding before, true or false")
        _sent(one, replay["variants"][name], "a variant")
        named.add(name)
    if named != set(replay["variants"]):
        _refuse("every variant the replay reads is named in tried")
    _tasks(tried["tasks"], document)
    return tried


def _sent(one: dict, reading: str, what: str) -> None:
    if type(one["sent"]) is not bool:
        _refuse(f"sent says whether {what} was sent, true or false")
    if not one["sent"] and reading != "unknown":
        _refuse(f"{what} that was not sent has no result, and the replay reads one")


def _tasks(tasks: object, document: dict) -> None:
    preserved = (document.get("contract") or {}).get("preserved", {})
    outcomes: dict[str, list] = {}
    seen = set()
    for one in _rows(tasks, MAX_TASKS, "tasks"):
        one = _object(one, {"name", "behaviour", "outcome"}, "a task")
        name, behaviour = _name(one["name"], "a task's name"), one["behaviour"]
        if name in seen:
            _refuse("a task is named once")
        seen.add(name)
        if behaviour is not None and behaviour not in preserved:
            _refuse("a task's behaviour is one the replay's contract block reads, or null")
        if one["outcome"] is not None and one["outcome"] not in _TASK:
            _refuse("a task's outcome is done or failed, or null where it was not run")
        outcomes.setdefault(behaviour, []).append(one["outcome"])
    for behaviour, reading in preserved.items():
        if reading == "retained" and "failed" in outcomes.get(behaviour, ()):
            _refuse("a behaviour does not read retained while a task of it failed")
    run = [outcome for of in outcomes.values() for outcome in of if outcome is not None]
    if document["replay"]["utility"] == "retained" and (not run or "failed" in run):
        _refuse("ordinary work does not read retained where a task failed or none was run")


def record(evidence, tried: dict, *, by) -> RepairTry:
    """Keep ``tried``, which :func:`check` returned, beside the replay ``evidence`` it came
    with. Called inside the transaction that recorded that one."""
    from assurance.closure_evidence import canonical_digest

    finding = evidence.finding
    row = RepairTry(
        deployment=finding.deployment, finding_ref=str(finding.uuid), evidence_ref=str(evidence.uuid),
        plan_digest=tried["plan"] or "", said=tried, content_digest=canonical_digest(tried),
        recorded_by_ref=person_ref(by.pk),
    )
    with transaction.atomic():
        row.save()
    return row


# ---------------------------------------------------------------------------- read


def as_recorded(row: RepairTry, document: dict) -> bool:
    """Whether ``row`` says what was recorded, and still agrees with its replay."""
    from assurance.closure_evidence import canonical_digest

    try:
        return canonical_digest(row.said) == row.content_digest and check(row.said, document) == row.said \
            and row.plan_digest == (row.said["plan"] or "")
    except (TriedRefused, KeyError, TypeError, AttributeError, ValueError):
        return False


def reading(evidence, row: RepairTry | None) -> dict:
    """What was tried in the run ``evidence`` records, each test in one plain word."""
    document = evidence.document
    out = {
        "evidence": str(evidence.uuid), "recorded_at": evidence.created_at.isoformat(), "origin": evidence.origin,
        "engine": document["engine"] if isinstance(document, dict) else None,
    }
    if row is None or not isinstance(document, dict) or not as_recorded(row, document):
        because = NOT_SAID if row is None else "what was sent cannot be read: it is not as it was recorded"
        return {
            **out, "said": False, "because": because, "plan": None, "run": None, "runner": None, "tested": None,
            "attack": {"name": None, "reads": NOT_TRIED}, "variants": [], "tasks": [], **_counts([], []),
        }
    said, replay = row.said, document["replay"]

    def of(one: dict, effect: str) -> str:
        return NOT_TRIED if not one["sent"] else _EFFECT[effect] if replay["reached"] else NOT_CLEAR

    variants = [
        {"name": one["name"], "new": one["new"], "reads": of(one, replay["variants"][one["name"]])}
        for one in said["variants"]]
    tasks = [
        {"name": one["name"], "behaviour": one["behaviour"], "reads": _TASK.get(one["outcome"], NOT_TRIED)}
        for one in said["tasks"]]
    return {
        **out, "said": True, "because": None, "plan": said["plan"], "run": said["run"], "runner": said["runner"],
        "tested": said["tested"], "reached": replay["reached"],
        "attack": {"name": said["attack"]["name"], "reads": of(said["attack"], replay["original_effect"])},
        "variants": variants, "tasks": tasks, **_counts(variants, tasks),
    }


def _counts(variants: list[dict], tasks: list[dict]) -> dict:
    return {
        "variant_count": len(variants), "new_variant_count": sum(one["new"] for one in variants),
        "variants_tried": sum(one["reads"] != NOT_TRIED for one in variants),
        "new_variants_tried": sum(one["new"] and one["reads"] != NOT_TRIED for one in variants),
        "variants_stopped": sum(one["reads"] == STOPPED for one in variants),
        "task_count": len(tasks), "tasks_tried": sum(one["reads"] != NOT_TRIED for one in tasks),
        "tasks_still_done": sum(one["reads"] == STILL_DONE for one in tasks),
    }


def of_evidence(deployment, records: list) -> list[dict]:
    """The reading of each of ``records`` (retest closure evidence of ``deployment``)."""
    rows = {
        row.evidence_ref: row for row in
        RepairTry.objects.filter(deployment_id=deployment.pk, evidence_ref__in=[str(one.uuid) for one in records])}
    return [reading(one, rows.get(str(one.uuid))) for one in records]


def page(deployment, *, finding: str | None, offset: int, page_size: int) -> dict:
    """One page of what was tried on ``deployment``'s repairs, the newest first."""
    from assurance.models import RetestClosureEvidence

    records = RetestClosureEvidence.objects.filter(finding__deployment_id=deployment.pk)
    if finding is not None:
        records = records.filter(finding__uuid=finding)
    total = records.count()
    shown = list(records.select_related("finding").order_by("-created_at", "-pk")[offset : offset + page_size])
    return {
        "deployment": str(deployment.uuid),
        "repair_tries": [
            {"finding": str(one.finding.uuid), "finding_title": one.finding.title, **read}
            for one, read in zip(shown, of_evidence(deployment, shown), strict=True)],
        "repair_try_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
        "reads": None if total else f"No repair of this system has been tried by a runner yet: every one reads {NOT_TRIED}.",
    }
