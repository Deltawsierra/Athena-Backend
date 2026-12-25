"""The report of a tool the customer already uses, recorded and read beside our own tests.

:func:`record` is the only writer of :class:`OutsideReport`, :func:`examine` the only one of
:class:`LineExamination`. A line is what that tool said. It is no finding here, moves no
decision, and never reads as an effect anybody proved.

WHAT A LINE READS AS (:data:`STANDINGS`):

- ``confirmed``: one of our own tests found the same. It names the finding, which a scan of
  this deployment made, and says how well that finding is known.
- ``not_confirmed``: one of our own tests looked for it and did not find it. It names the
  scan and the check, which that scan says it performed.
- ``not_examined``: nobody here has looked. It is what every line reads until a test is
  named, and what it reads again when the test named no longer stands: a finding judged a
  false positive, a scan that is gone. It is never a pass, whatever the tool's own word was.

Whether two tools speak of the same weakness is a person's judgement, so a person names the
test. :func:`_alike` points at findings of ours that share a line's weakness number or its
place, and confirms nothing.

A line where the tool itself found nothing has nothing to confirm, so no test is recorded on
it: it stays not examined, and is counted apart (``claims``).

A STEP OF A TRACE is the word of the system being looked at that it did something. No test of
ours finds a step, so it is confirmed by one thing alone: a signed receipt of this deployment,
in force now, of a provider read back and found to hold the effect. A receipt that says the
provider does not hold it makes the step ``not_confirmed``. What people and models wrote is
left out of a trace unless whoever records it asks for it (``texts``).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Iterator

from django.db import IntegrityError, transaction

from assurance.incident_scope import person_ref

from . import evidence as ev
from . import outside_formats as of
from . import outside_traces as ot
from .models import LineExamination, OutsideReport
from .refusals import RecordRefused, only

SCHEMA = "mythos.outside-report/v1"
CONFIRMED, NOT_CONFIRMED, NOT_EXAMINED = "confirmed", "not_confirmed", "not_examined"
STANDINGS = (CONFIRMED, NOT_CONFIRMED, NOT_EXAMINED)

#: The letter each claim is kept by (``OutsideReport.line_claims``).
_LETTERS = {of.FOUND: "f", of.NOT_FOUND: "n", of.NOT_SURE: "u", of.STEP: "s"}

#: What our own tests write their evidence as, and nothing else does.
OWN_TESTS = ("engine_scan", "achilles_scan")
#: A check a scan of ours performed: the scan, and the check by the name it gave.
SCAN_CHECK = "scan_check"

MAX_EXAMINATIONS = 10_000
#: How many names one query asks for.
_AT_ONCE = 500
MAX_CHECK = 120
#: The most findings of ours a page of lines is held against, and named for one line.
MAX_HELD, MAX_ALIKE = 500, 3

_SAID_OF_THE_TOOL = {
    of.FOUND: "{tool} reports this.",
    of.NOT_FOUND: "{tool} looked and reports nothing here.",
    of.NOT_SURE: "{tool} reports this and does not say that it is a weakness.",
    of.STEP: "{tool} says in its own trace that it did this.",
}
_SAID_OF_US = {
    CONFIRMED: "One of our own tests found it too.",
    NOT_CONFIRMED: "One of our own tests looked for it and did not find it.",
    NOT_EXAMINED: "Nobody here has examined it, and that is not a pass.",
}
_SAID_OF_A_STEP = {
    CONFIRMED: "A signed receipt of ours says that the effect is there.",
    NOT_CONFIRMED: "A signed receipt of ours says that the effect is not there.",
    NOT_EXAMINED: "Nobody here saw it happen.",
}
NO_LONGER = "The test named for it no longer stands, so it reads as not examined."
UNREADABLE = "this report cannot be read: it is not as it was recorded"


def digest(row: OutsideReport) -> str:
    """``sha256:`` over everything a reader is shown of ``row``: its canonical JSON, what is
    said of the whole report and then each line, a line to each. Taken a line at a time: one
    call over them all would hold the interpreter, and a stop served beside it, for longer."""
    whole = {
        "schema": SCHEMA, "deployment": str(row.deployment.uuid), "form": row.form, "file": row.file_digest,
        "file_bytes": row.file_bytes, "tools": row.tools, "summary": row.summary, "claims": row.line_claims,
    }
    taken = hashlib.sha256()
    for one in (whole, *(row.lines if isinstance(row.lines, list) else [])):
        said = json.dumps(one, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        taken.update(said.encode("ascii") + b"\n")
    return "sha256:" + taken.hexdigest()


# -------------------------------------------------------------------- recording


def record(deployment, raw: bytes, form: object, *, by, texts: bool = False) -> OutsideReport:
    """Record the report or the trace ``raw``, written in ``form``, for ``deployment``. With
    ``texts``, what people and models wrote is kept from a trace: a report keeps none."""
    # A credential a tool printed is taken out as it is out of the audit trail. Loaded here:
    # nothing a stop loads reads this module, and this is the one thing in it that needs that one.
    from audit.middleware import redact

    a_trace = type(form) is str and form in ot.FORMATS
    if texts and not a_trace:
        raise RecordRefused("malformed", "texts are asked for of a trace alone: a report keeps none")
    try:
        read = ot.read_trace(raw, form, texts=texts) if a_trace else of.read_report(raw, form)
    except of.ReportRefused as refused:
        raise RecordRefused(refused.code, str(refused)) from None
    file_digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    held = OutsideReport.objects.filter(deployment_id=deployment.pk, file_digest=file_digest)
    if held.exists():
        raise RecordRefused("already_recorded", "this file is recorded already")
    lines = [
        {**line, **{name: redact(line[name]) if line[name] else "" for name in ("rule", "says", "place")}}
        for line in read.lines
    ]
    for line in lines:
        if "texts" in line:
            line["texts"] = [{**one, "text": redact(one["text"])} for one in line["texts"]]
    claims = {claim: sum(line["claim"] == claim for line in lines) for claim in of.CLAIMS}
    row = OutsideReport(
        deployment=deployment, form=read.format, tools=list(read.tools), line_count=len(lines), lines=lines,
        summary={
            "claims": claims, "unread": read.unread, "unread_places": list(read.unread_places),
            "left_out": dict(sorted(read.left_out.items())), "texts_kept": texts,
        },
        line_claims="".join(_LETTERS[line["claim"]] for line in lines),
        file_digest=file_digest, file_bytes=len(raw), recorded_by_ref=person_ref(by.pk),
    )
    row.content_digest = digest(row)
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("raced", "this file was recorded at the same moment") from None
    return row


def examine(deployment, row: OutsideReport, body: object, *, by) -> LineExamination:
    """Record what one of our own tests has to say of one line of ``row``. Reads none of its
    lines but by their claims."""
    body = only(body, frozenset({"line", "result", "evidence"}), frozenset({"line", "result", "evidence"}), "an examination")
    line, result, evidence = body["line"], body["result"], body["evidence"]
    if type(line) is not int or not 1 <= line <= row.line_count:
        raise RecordRefused("line_unknown", f"a line of this report is a number from 1 to {row.line_count}")
    if result not in (CONFIRMED, NOT_CONFIRMED):
        raise RecordRefused("malformed", f"a result is {CONFIRMED} or {NOT_CONFIRMED}")
    if row.line_claims[line - 1 : line] == _LETTERS[of.NOT_FOUND]:
        raise RecordRefused("nothing_claimed", "the tool reports nothing on that line, so there is nothing to confirm")
    a_step = row.line_claims[line - 1 : line] == _LETTERS[of.STEP]
    if a_step:
        refusal = ev.malformed(evidence, (ev.EFFECT_RECEIPT,))
    else:
        refusal = ev.malformed(evidence, (ev.FINDING,)) if result == CONFIRMED else _checks_malformed(evidence)
    if refusal is not None:
        raise RecordRefused("malformed", refusal)
    tests = _Tests(deployment, [evidence])
    if not tests.stand(result, evidence):
        raise RecordRefused(
            "evidence_unknown",
            "a step is confirmed, or not, by a signed receipt of this deployment that is in force and says so"
            if a_step else
            "a line is confirmed by a finding that one of our own tests of this deployment made and that stands"
            if result == CONFIRMED else
            "a line is not confirmed by a check that a completed scan of this deployment says it performed")
    if LineExamination.objects.filter(report_id=row.pk).count() >= MAX_EXAMINATIONS:
        raise RecordRefused("report_too_many", f"a report has at most {MAX_EXAMINATIONS} examinations")
    examination = LineExamination(
        report=row, line=line, result=result, evidence=evidence, examined_by_ref=person_ref(by.pk))
    with transaction.atomic():
        examination.save()
    return examination


def _checks_malformed(named: object) -> str | None:
    if not isinstance(named, list) or not 1 <= len(named) <= ev.MAX_NAMED:
        return f"evidence is a list of 1 to {ev.MAX_NAMED} records"
    for one in named:
        if not isinstance(one, dict) or set(one) != {"kind", "ref", "check"} or one["kind"] != SCAN_CHECK:
            return f"each record is a kind, {SCAN_CHECK}, the ref of a scan and the name of a check of it"
        if ev.malformed([{"kind": ev.FINDING, "ref": one["ref"]}]) is not None:
            return "the ref of a scan is not one this service gives"
        if not isinstance(one["check"], str) or not 1 <= len(one["check"]) <= MAX_CHECK:
            return f"a check is a name of 1 to {MAX_CHECK} characters"
    return None


# ------------------------------------------------------------- our own tests, now


class _Tests:
    """Those of our own tests that ``evidence`` names, as they stand now."""

    def __init__(self, deployment, evidence: Iterable[list]) -> None:
        named = [one for records in evidence for one in records]
        self.findings = _own_findings(deployment, {one["ref"] for one in named if one["kind"] == ev.FINDING})
        self.checks = _performed(deployment, {one["ref"] for one in named if one["kind"] == SCAN_CHECK})
        self.answers = _read_back(deployment, {one["ref"] for one in named if one["kind"] == ev.EFFECT_RECEIPT})

    def stand(self, result: str, evidence: list) -> bool:
        if evidence[0]["kind"] == ev.EFFECT_RECEIPT:
            answer = "applied" if result == CONFIRMED else "not_applied"
            return all(one["kind"] == ev.EFFECT_RECEIPT and self.answers.get(one["ref"]) == answer for one in evidence)
        if result == CONFIRMED:
            return all(one["kind"] == ev.FINDING and one["ref"] in self.findings for one in evidence)
        return all(one["kind"] == SCAN_CHECK and one["check"] in self.checks.get(one["ref"], ()) for one in evidence)

    def said(self, evidence: list) -> list[dict]:
        """Each test named, as it is shown: a finding with how well it is known."""
        out = []
        for one in evidence:
            finding = self.findings.get(one["ref"]) if one["kind"] == ev.FINDING else None
            out.append(dict(one) if finding is None else {
                **one, "title": finding.title, "severity": finding.severity,
                "evidence_class": finding.standing_evidence_class})
        return out


def _in_parts(refs: set[str]) -> Iterator[list[str]]:
    ordered = sorted(refs)
    for start in range(0, len(ordered), _AT_ONCE):
        yield ordered[start : start + _AT_ONCE]


def _own_findings(deployment, refs: set[str]) -> dict:
    from assurance.models import Finding

    ours = Finding.objects.filter(deployment_id=deployment.pk, evidence__source__in=OWN_TESTS).exclude(
        status=Finding.Status.FALSE_POSITIVE).distinct().prefetch_related("evidence")
    return {str(row.uuid): row for part in _in_parts(refs) for row in ours.filter(uuid__in=part)}


def _read_back(deployment, refs: set[str]) -> dict[str, str]:
    """What each receipt of ``refs`` says the provider answered, of those in force now."""
    from assurance import effect_reconciliation, observed_outcomes
    from assurance.models import EffectReconciliationReceipt

    if not refs:
        return {}
    keyring = observed_outcomes.trusted_keyring()
    ours = EffectReconciliationReceipt.objects.filter(deployment_id=deployment.pk)
    return {
        row.receipt_id: row.answer for part in _in_parts(refs) for row in ours.filter(receipt_id__in=part)
        if effect_reconciliation.in_force(row, keyring) is not None
    }


def _performed(deployment, refs: set[str]) -> dict[str, frozenset[str]]:
    from assurance.coverage import performed_checks

    return {ref: checks for part in _in_parts(refs) for ref, checks in performed_checks(deployment, part).items()}


# ---------------------------------------------------------------------- reading


def _latest(rows: list[OutsideReport]) -> dict[int, dict[int, LineExamination]]:
    """The latest examination of each line of each of ``rows``."""
    latest: dict[int, dict[int, LineExamination]] = {row.pk: {} for row in rows}
    for one in LineExamination.objects.filter(report_id__in=list(latest)).order_by("id"):
        latest[one.report_id][one.line] = one
    return latest


def _standing(examined: dict[int, LineExamination], tests: _Tests) -> dict[int, str]:
    """What each line with an examination reads as, now."""
    return {
        line: one.result if tests.stand(one.result, one.evidence) else NOT_EXAMINED for line, one in examined.items()}


def _head(row: OutsideReport, standing: dict[int, str]) -> dict:
    counted = {name: sum(one == name for one in standing.values()) for name in (CONFIRMED, NOT_CONFIRMED)}
    return {
        "uuid": str(row.uuid), "format": row.form, "tools": row.tools, "lines": row.line_count,
        **counted, NOT_EXAMINED: row.line_count - sum(counted.values()), **row.summary,
        "basis": "reported", "rests_on": "what the tool said: nothing here proved it",
        "file_digest": row.file_digest, "file_bytes": row.file_bytes,
        "recorded_at": row.recorded_at, "recorded_by": row.recorded_by_ref,
    }


def head(deployment, row: OutsideReport) -> dict:
    """``row`` without its lines, as it reads now."""
    examined = _latest([row])[row.pk]
    return _head(row, _standing(examined, _Tests(deployment, [one.evidence for one in examined.values()])))


def page(deployment, *, offset: int, page_size: int) -> dict:
    """One page of ``deployment``'s reports, the newest first, without their lines."""
    rows = OutsideReport.objects.filter(deployment_id=deployment.pk)
    total = rows.count()
    shown = list(rows.defer("lines").order_by("-id")[offset : offset + page_size])
    latest = _latest(shown)
    tests = _Tests(deployment, [one.evidence for lines in latest.values() for one in lines.values()])
    return {
        "deployment": str(deployment.uuid),
        "outside_reports": [_head(row, _standing(latest[row.pk], tests)) for row in shown],
        "outside_report_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }


def lines_page(deployment, row: OutsideReport, *, standing: str | None, claim: str | None, offset: int, page_size: int) -> dict:
    """One page of the lines of ``row``, in the report's order, each with what our own tests
    have to say of it now."""
    if digest(row) != row.content_digest:
        return {
            "uuid": str(row.uuid), "readable": False, "rests_on": UNREADABLE, "returned_lines": None,
            **dict.fromkeys(("lines", *STANDINGS, "claims")),
        }
    examined = _latest([row])[row.pk]
    tests = _Tests(deployment, [one.evidence for one in examined.values()])
    reads = _standing(examined, tests)
    asked = [
        (number, line) for number, line in enumerate(row.lines, 1)
        if (standing is None or reads.get(number, NOT_EXAMINED) == standing) and (claim is None or line["claim"] == claim)
    ]
    shown = asked[offset : offset + page_size]
    alike = _alike(deployment, [(number, line) for number, line in shown if number not in reads])
    return {
        **_head(row, reads), "readable": True,
        "returned_lines": [
            _served(number, line, reads.get(number, NOT_EXAMINED), examined.get(number), tests, alike.get(number, []))
            for number, line in shown
        ],
        "asked_for": len(asked), "returned": len(shown), "truncated": offset + len(shown) < len(asked),
        "page_size": page_size, "offset": offset,
    }


def _served(number: int, line: dict, reads: str, one: LineExamination | None, tests: _Tests, alike: list[dict]) -> dict:
    said = f"{_SAID_OF_THE_TOOL[line['claim']].format(tool=line['tool'])} "
    ours = _SAID_OF_A_STEP if line["claim"] == of.STEP else _SAID_OF_US
    said += NO_LONGER if one is not None and reads == NOT_EXAMINED else ours[reads]
    return {
        "line": number, **line, "standing": reads, "said": said,
        "examination": None if one is None else {
            "result": one.result, "evidence": tests.said(one.evidence), "examined_at": one.examined_at,
            "examined_by": one.examined_by_ref},
        "alike": alike,
    }


def _alike(deployment, lines: list[tuple[int, dict]]) -> dict[int, list[dict]]:
    """For each of ``lines``, findings of our own that share its weakness number or its
    place: somewhere to look, and no more."""
    from assurance.models import Finding

    if not any(line["weaknesses"] or line["place"] for _number, line in lines):
        return {}
    held = []
    ours = Finding.objects.filter(deployment_id=deployment.pk, evidence__source__in=OWN_TESTS).exclude(
        status=Finding.Status.FALSE_POSITIVE).distinct().order_by("-id")
    for uuid, title, location, mapping in ours.values_list("uuid", "title", "location", "control_mapping")[:MAX_HELD]:
        named = mapping.get("cwe") if isinstance(mapping, dict) else None
        named = named if isinstance(named, list) else [str(named)] if named else []
        held.append((str(uuid), title, of.place(location), set(of.weaknesses([str(one) for one in named]))))
    found: dict[int, list[dict]] = {}
    for number, line in lines:
        for ref, title, at, numbers in held:
            shared = sorted(numbers & set(line["weaknesses"]))
            why = [f"names {', '.join(shared)} too"] if shared else []
            why += ["is at the same place"] if at and at == line["place"] else []
            if why:
                found.setdefault(number, []).append({"finding": ref, "title": title, "because": " and ".join(why)})
            if len(found.get(number, ())) == MAX_ALIKE:
                break
    return found
