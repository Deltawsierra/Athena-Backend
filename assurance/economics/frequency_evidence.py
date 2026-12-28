"""The records behind an event's yearly frequency, found, checked and counted for
:mod:`.engine.frequency_evidence`: attempts a year x share that succeeds x share that does harm.

What a statement names, and what is read of it:

- **Attempts**: measured runs (:class:`~assurance.records.models.MeasuredRun`) made in the
  deployment itself of one case family, each with its window: the attempts blocked, allowed,
  and of unknown outcome. A run that names a set of cases is our own attack test, and is
  never counted as an attempt somebody made.
- **Share that succeeds**: finished attack tests of the same family: tries and successes.
- **Share that does harm**: findings recorded as incidents (their scope or their recovery is
  on record), first seen in the window, which whoever states them says did harm; or an
  estimate with its author and source.

Every record is one of THIS deployment. One of another customer or system is refused by
name, in the words of one that does not exist. A run that was corrected, cannot be read or
was stopped is refused by name too, and so is a statement that leaves out a run the same
window, or the same version, holds: nobody picks the counts that suit them.

Not counted, and said when named: the gateway's own counts are of the whole service, and an
uploaded detection is of a file: neither names a deployment.

It writes nothing, and no stop reads it.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, time, timedelta
from decimal import Decimal
from uuid import UUID

from assurance.records import run_inputs as ri
from assurance.records import runs
from assurance.records.models import MeasuredRun

from .engine import frequency_evidence as fe
from .engine import occurrence as oc
from .engine import parameter_set as pset
from .engine.money import decimal_text
from .engine.parameters import ParameterRefused
from .engine.provenance import SourceType

RUN, INCIDENT = "measured_run", "finding"
UNITS = {"campaign": "unauthorized_campaigns", "action": "unauthorized_actions"}
#: Two windows this close are one after the other: a clock's last second is no gap.
SEAM = timedelta(minutes=1)
_DAY = Decimal(86400)


def _text(value, path: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > ri.MAX_TEXT:
        raise ParameterRefused("field_malformed", f"{path} is a text of 1 to {ri.MAX_TEXT} characters")
    return value


def _refs(value, kind: str, path: str) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= fe.MAX_SOURCES:
        raise ParameterRefused("field_malformed", f"{path} names 1 to {fe.MAX_SOURCES} records")
    found = []
    for one in value:
        one = pset._object(one, path, frozenset({"kind", "ref"}), frozenset())
        if one["kind"] != kind:
            raise fe.EvidenceRefused("record_not_counted", f"{path}: {str(one['kind'])[:60]}")
        try:
            found.append(str(UUID(one["ref"])))
        except (TypeError, ValueError, AttributeError):
            raise ParameterRefused("field_malformed", f"{path}: a ref is a record's uuid") from None
    if len(set(found)) != len(found):
        raise fe.EvidenceRefused("record_counted_twice", path)
    return found


class _Runs:
    """The measured runs of one deployment and one case family, as they read now."""

    def __init__(self, deployment, family: str, unit: str):
        self.deployment, self.family, self.count = deployment, family, UNITS[unit]
        self.keyring = runs.observed_outcomes.trusted_keyring()
        self.rows = {str(row.uuid): row for row in MeasuredRun.objects.filter(deployment_id=deployment.pk, family=family)}
        self.corrected = set(MeasuredRun.objects.filter(deployment_id=deployment.pk, supersedes__isnull=False)
                             .values_list("supersedes", flat=True))

    def _why_not(self, row: MeasuredRun) -> str | None:
        if row.inputs_digest in self.corrected:
            return "record_corrected"
        if not runs.reading(row, self.deployment, self.keyring)["readable"]:
            return "record_unreadable"
        if row.inputs["ended"] != ri.COMPLETED:
            return "record_unfinished"
        return None if self.count in row.inputs["counts"] else "record_counts_nothing"

    @staticmethod
    def is_test(row: MeasuredRun) -> bool:
        return row.inputs["setting"] == ri.LAB or row.inputs["header"].get("case_set_version") is not None

    def named(self, refs: list[str], *, tests: bool) -> list[MeasuredRun]:
        found = []
        for ref in refs:
            row = self.rows.get(ref)
            if row is None:
                raise fe.EvidenceRefused("record_not_found", f"{RUN} {ref}, family {self.family}")
            why = self._why_not(row)
            if why is None and self.is_test(row) is not tests:
                why = "record_no_test" if tests else "record_is_a_test"
            if why is not None:
                raise fe.EvidenceRefused(why, f"{RUN} {ref}")
            found.append(row)
        return found

    def all_named(self, named: list[MeasuredRun], *, tests: bool, belongs) -> None:
        """Refuse a statement that leaves out a run that ``belongs`` beside the ones it names."""
        held = {row.pk for row in named}
        for ref, row in self.rows.items():
            if row.pk not in held and self._why_not(row) is None and self.is_test(row) is tests and belongs(row):
                raise fe.EvidenceRefused("record_left_out", f"{RUN} {ref}")

    def total(self, rows: list[MeasuredRun]) -> tuple[int, int, int]:
        """What did not succeed, what did, and what nobody knows."""
        counts = [row.inputs["counts"][self.count] for row in rows]
        allowed = sum(count["numerator"] for count in counts)
        return sum(count["denominator"] for count in counts) - allowed, allowed, sum(count["unknown"] for count in counts)

    def source_type(self, rows: list[MeasuredRun]) -> str:
        """Observed where a measuring key signed every one, the customer's own otherwise."""
        signed = all(runs.reading(row, self.deployment, self.keyring)["signature"] == "verifies" for row in rows)
        return (SourceType.MYTHOS_OBSERVED if signed else SourceType.CUSTOMER_PROVIDED).value

    def sources(self, rows: list[MeasuredRun]) -> list[dict]:
        return [{
            "kind": RUN, "ref": str(row.uuid), "digest": row.inputs_digest, "run": row.inputs["run"],
            "from": row.window_start.isoformat() if row.window_start else None,
            "to": row.window_end.isoformat() if row.window_end else None, "version": version_of(row),
        } for row in rows]


def version_of(row: MeasuredRun) -> dict:
    header = row.inputs["header"]
    return {name: header.get(name) for name in ("deployment_identity", "policy_version")}


def _days(seconds: float) -> str:
    return decimal_text((Decimal(str(seconds)) / _DAY).quantize(Decimal("0.000001")))


def _attempts(held: _Runs, body, version: dict, path: str) -> tuple[dict, datetime, datetime]:
    body = pset._object(body, path, frozenset({"from", "to", "runs"}), frozenset({"gaps_because"}))
    since, until = (pset._date(body[at], f"{path}.{at}") for at in ("from", "to"))
    opens = datetime.combine(since, time.min, UTC)
    closes = datetime.combine(until, time.min, UTC) + timedelta(days=1)
    if closes <= opens:
        raise ParameterRefused("date_inversion", path)
    rows = held.named(_refs(body["runs"], RUN, f"{path}.runs"), tests=False)
    for row in rows:
        if row.window_start is None or row.window_end is None:
            raise fe.EvidenceRefused("record_no_window", f"{RUN} {row.uuid}")
        if row.window_start < opens or row.window_end > closes:
            raise fe.EvidenceRefused("record_outside_window", f"{RUN} {row.uuid}")
    rows.sort(key=lambda row: (row.window_start, row.pk))
    held.all_named(rows, tests=False, belongs=lambda row: row.window_start is None or row.window_end is None
                   or (row.window_start < closes and row.window_end > opens))
    covered = gap = timedelta()
    at = opens
    for row in rows:
        if row.window_start < at:
            raise fe.EvidenceRefused("record_counted_twice", f"{RUN} {row.uuid}")
        gap += row.window_start - at if row.window_start - at > SEAM else timedelta()
        covered += row.window_end - row.window_start
        at = row.window_end
    gap += closes - at if closes - at > SEAM else timedelta()
    ran_as = next((v for v in map(version_of, reversed(rows)) if all(v.values())), None)
    if ran_as is not None and ran_as != version:
        raise fe.EvidenceRefused("version_not_in_use", f"{path}: the newest record names {ran_as}")
    blocked, allowed, unknown = held.total(rows)
    return {
        "from": since.isoformat(), "to": until.isoformat(), "days": _days(covered.total_seconds()),
        "gap_days": _days(gap.total_seconds()), "gaps_because": body.get("gaps_because") if gap else None,
        "blocked": blocked, "allowed": allowed, "unknown": unknown, "source_type": held.source_type(rows),
        "sources": held.sources(rows),
    }, opens, closes


def _succeeds(held: _Runs, body, version: dict, path: str) -> dict:
    body = pset._object(body, path, frozenset({"runs"}), frozenset({"other_version_because"}))
    if body["runs"] == []:
        raise fe.EvidenceRefused("succeeds_no_tries", path)
    rows = sorted(held.named(_refs(body["runs"], RUN, f"{path}.runs"), tests=True), key=lambda row: row.pk)
    held.all_named(rows, tests=True, belongs=lambda row: version_of(row) == version)
    others = sum(version_of(row) != version for row in rows)
    failed, successes, unknown = held.total(rows)
    return {
        "tries": failed + successes, "successes": successes, "unknown": unknown,
        "tested_until": max(row.window_end or row.recorded_at for row in rows).date().isoformat(),
        "other_versions": others, "other_version_because": body.get("other_version_because") if others else None,
        "source_type": held.source_type(rows), "sources": held.sources(rows),
    }


def _incidents(deployment, body, allowed: int, opens: datetime, closes: datetime, path: str) -> dict:
    from assurance.models import Finding, IncidentScopeRevision, RecoveryRecord

    if isinstance(body, dict) and "estimate" in body:
        return body
    body = pset._object(body, path, frozenset({"incidents"}), frozenset())
    if body["incidents"] == []:
        raise fe.EvidenceRefused("harms_not_recorded", path)
    refs = _refs(body["incidents"], INCIDENT, f"{path}.incidents")
    rows = {str(row.uuid): row for row in Finding.objects.filter(deployment_id=deployment.pk, uuid__in=refs)}
    sources = []
    for ref in sorted(refs):
        row = rows.get(ref)
        if row is None:
            raise fe.EvidenceRefused("record_not_found", f"{INCIDENT} {ref}")
        scope = IncidentScopeRevision.objects.filter(finding=row).order_by("-revision").values_list("uuid", flat=True).first()
        recovery = RecoveryRecord.objects.filter(finding=row).order_by("-version").values_list("uuid", flat=True).first()
        if scope is None and recovery is None:
            raise fe.EvidenceRefused("record_no_incident", f"{INCIDENT} {ref}")
        if not opens <= row.first_seen < closes:
            raise fe.EvidenceRefused("record_outside_window", f"{INCIDENT} {ref}")
        stands = {"finding": ref, "fingerprint": row.fingerprint, "first_seen": row.first_seen.isoformat(),
                  "scope": str(scope) if scope else None, "recovery": str(recovery) if recovery else None}
        sources.append({"kind": INCIDENT, "ref": ref, "digest": oc.digest_of(stands), "first_seen": stands["first_seen"]})
    return {"incidents": len(sources), "of": allowed, "source_type": SourceType.CUSTOMER_PROVIDED.value, "sources": sources}


def document_of(deployment, body, *, stated_by: str) -> dict:
    """The document the statement ``body`` makes of ``deployment``'s own records, held to
    every rule of its form, or refused."""
    body = pset._object(body, "body", frozenset({"events"}), frozenset())
    if not isinstance(body["events"], list) or len(body["events"]) > oc.MAX_EVENTS:
        raise ParameterRefused("field_malformed", f"events is a list of at most {oc.MAX_EVENTS}")
    events = []
    for index, item in enumerate(body["events"]):
        path = f"events[{index}]"
        item = pset._object(item, path, frozenset({"event_key", "family", "unit", "version", *fe.PARTS}), frozenset())
        if item["unit"] not in UNITS:
            raise ParameterRefused("field_malformed", f"{path}.unit is one of {', '.join(UNITS)}")
        version = pset._object(item["version"], f"{path}.version", frozenset({"deployment_identity", "policy_version"}), frozenset())
        version = {name: _text(value, f"{path}.version.{name}") for name, value in sorted(version.items())}
        held = _Runs(deployment, _text(item["family"], f"{path}.family"), item["unit"])
        attempts, opens, closes = _attempts(held, item["attempts"], version, f"{path}.attempts")
        events.append({
            "event_key": item["event_key"], "family": item["family"], "unit": item["unit"], "version": version,
            "stated_by": stated_by, "attempts": attempts,
            "succeeds": _succeeds(held, item["succeeds"], version, f"{path}.succeeds"),
            "harms": _incidents(deployment, item["harms"], attempts["allowed"], opens, closes, f"{path}.harms"),
        })
    return dict(fe.parse({"schema": fe.SCHEMA, "events": events}).document)


def corrected_since(deployment, document: Mapping) -> list[str]:
    """The runs ``document`` counts that another run has corrected since it was stated."""
    named = {source["digest"]: source["ref"] for event in document["events"] for part in fe.PARTS
             for source in event[part].get("sources", []) if source["kind"] == RUN}
    return sorted(named[digest] for digest in MeasuredRun.objects.filter(
        deployment_id=deployment.pk, supersedes__in=sorted(named)).values_list("supersedes", flat=True))


__all__ = ["corrected_since", "document_of", "version_of"]
